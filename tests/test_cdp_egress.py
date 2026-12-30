"""The automated Chromium (``cdp.Browser``: agent window, JS crawl, DOM scan, render) must not reach
the network around Blackwall's proxy, (WebRTC).

Behaviour tests against a real headless Chromium:

* WebRTC: a page script asks for ICE candidates from a STUN / TURN server on a local UDP port. Chromium
  159 ignores ``--force-webrtc-ip-handling-policy``; without the policy the datagrams go straight to the
  server (no History, no scope check, no internal-address guard), and a TURN username carries data out."""
from __future__ import annotations

import json
import os
import socket
import struct

import pytest

from blackwall import browser, cdp
from conftest import _free_port

needs_browser = pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")


_ICE_JS = ("new Promise(async r=>{try{var pc=new RTCPeerConnection({iceServers:[%s]});pc.createDataChannel('x');"
           "var c=[];pc.onicecandidate=e=>{if(e.candidate)c.push(e.candidate.candidate)};"
           "await pc.setLocalDescription(await pc.createOffer());"
           "setTimeout(()=>r(JSON.stringify(c)),3000)}catch(e){r('EXC '+e)}})")


def _ice_probe(b: cdp.Browser) -> tuple[list[str], int]:
    """ICE candidates the page sees and datagrams a local STUN/TURN port receives."""
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(0.3)
    port = udp.getsockname()[1]
    try:
        sid = b.new_page()
        servers = ("{urls:'stun:127.0.0.1:%d'},{urls:'turn:127.0.0.1:%d?transport=udp',username:'SECRET',credential:'x'}"
                   % (port, port))
        res = b.call("Runtime.evaluate", {"expression": _ICE_JS % servers, "returnByValue": True,
                                          "awaitPromise": True}, sid, timeout=15)
        value = res.get("result", {}).get("value")
        assert isinstance(value, str) and not value.startswith("EXC"), value
        got = 0
        try:
            while True:
                data, _ = udp.recvfrom(2048)
                if len(data) >= 8 and struct.unpack("!I", data[4:8])[0] == 0x2112A442:
                    got += 1
        except OSError:
            pass
        return json.loads(value), got
    finally:
        udp.close()


@needs_browser
def test_webrtc_sends_no_udp_around_the_proxy(tmp_path):
    with cdp.Browser(f"127.0.0.1:{_free_port()}", headless=True, timeout=30) as b:
        cands, datagrams = _ice_probe(b)
    assert datagrams == 0
    assert not [c for c in cands if " typ host" in c or " typ srflx" in c or " typ relay" in c], cands


@needs_browser
def test_webrtc_policy_holds_in_a_persistent_profile(tmp_path):
    """The agent window keeps its profile: a Preferences file already there (other settings, an old
    policy) must still end up with the policy, and its other settings must survive."""
    prof = tmp_path / "prof"
    (prof / "Default").mkdir(parents=True)
    (prof / "Default" / "Preferences").write_text(json.dumps({
        "webrtc": {"ip_handling_policy": "default"}, "bw_marker": {"kept": 1}}))
    with cdp.Browser(f"127.0.0.1:{_free_port()}", headless=True, timeout=30, profile_dir=str(prof),
                     isolate_services=False) as b:
        cands, datagrams = _ice_probe(b)
    assert datagrams == 0
    assert not [c for c in cands if " typ host" in c or " typ srflx" in c], cands
    prefs = json.loads((prof / "Default" / "Preferences").read_text())
    assert prefs["webrtc"]["ip_handling_policy"] == "disable_non_proxied_udp"
    assert prefs.get("bw_marker") == {"kept": 1}


def test_webrtc_flags_and_profile_preference(tmp_path, monkeypatch):
    """Both layers are set at launch (a later Chromium may drop either one)."""
    seen = {}

    class _Stop(Exception):
        pass

    def fake_popen(args, **kw):
        seen["args"] = list(args)
        udd = next(a.split("=", 1)[1] for a in args if a.startswith("--user-data-dir="))
        with open(os.path.join(udd, "Default", "Preferences")) as f:
            seen["prefs"], seen["profile"] = json.load(f), udd
        raise _Stop

    monkeypatch.setattr(cdp.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(cdp.browser, "find_browser", lambda: "/bin/true")
    for prof in (None, str(tmp_path / "p")):
        with pytest.raises(_Stop):
            cdp.Browser("127.0.0.1:1", profile_dir=prof)
        args = seen["args"]
        assert "--webrtc-ip-handling-policy=disable_non_proxied_udp" in args
        assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in args
        assert seen["prefs"]["webrtc"]["ip_handling_policy"] == "disable_non_proxied_udp"
        assert os.path.exists(seen["profile"]) == (prof is not None)        # a browser that never ran leaves no profile


def test_browser_resolves_no_names_itself(tmp_path, monkeypatch):
    """Behind the proxy the browser looks up nothing itself (only the proxy's own host): a page-chosen name
    in an ICE config (``turn:<name>?transport=tcp``) was resolved through the system resolver before the
    proxied CONNECT - a DNS channel around scope and History. Measured in a network namespace with a fake
    DNS server; here the launch arguments are checked."""
    seen = {}

    class _Stop(Exception):
        pass

    def fake_popen(args, **kw):
        seen["args"] = list(args)
        raise _Stop

    monkeypatch.setattr(cdp.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(cdp.browser, "find_browser", lambda: "/bin/true")
    for proxy, host in (("127.0.0.1:8081", "127.0.0.1"), ("http://localhost:9", "localhost"), ("[::1]:8081", "::1")):
        with pytest.raises(_Stop):
            cdp.Browser(proxy)
        rules = next(a.split("=", 1)[1] for a in seen["args"] if a.startswith("--host-resolver-rules="))
        parts = [r.strip() for r in rules.split(",")]
        assert "MAP * ~NOTFOUND" in parts and f"EXCLUDE {host}" in parts, rules
    assert cdp._proxy_host("127.0.0.1:8081") == "127.0.0.1"
