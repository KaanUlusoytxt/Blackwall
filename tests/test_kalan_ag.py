"""What the bug hunts had left open in the network: the sixth http:// host behind an upstream proxy, requests a server
turned away with GOAWAY, and the controls of a page after a click that opened another one."""
from __future__ import annotations

import contextlib
import os
import socket
import ssl
import threading
import time

import h2.config
import h2.connection
import h2.events
import pytest

from blackwall import browser, config, jscrawl
from conftest import _self_signed
from test_hunt2_proxy import OK, conn, mlog, rows, settings  # noqa: F401 - fixtures
from test_hunt2_target import HTML, _browser_crawl, _pages, serve  # noqa: F401 - fixtures
from test_hunt3_proxy import Upstream, network, upstream  # noqa: F401 - fixtures

chromium = pytest.mark.skipif(browser.find_browser() is None, reason="no Chromium/Chrome on this machine")


# -- the upstream proxy ------------------------------------------------------------------------------------------------
def test_one_connection_reaches_any_number_of_http_hosts_through_the_upstream(proxy, network, upstream):  # noqa: F811
    network(upstream=f"http://127.0.0.1:{upstream.port}")
    hosts = [b"h%d.test" % i for i in range(12)]
    with socket.create_connection(("127.0.0.1", proxy), 5) as s:
        s.settimeout(5)
        for host in [*hosts, hosts[0], hosts[-1]]:      # the first one's connection made room, the last one's is open
            s.sendall(b"GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n" % (host, host))
            out = b""
            while not out.endswith(b"\r\n\r\nok"):
                more = s.recv(65536)
                assert more, (host, out)
                out += more
            assert out.startswith(b"HTTP/1.1 200")
    assert [h.split(b"/")[2] for h in upstream.heads] == [*hosts, hosts[0], hosts[-1]]


def test_the_open_connections_to_the_upstream_stay_few_and_are_used_again(proxy, network):  # noqa: F811
    class Counting(Upstream):
        opened, now, most = 0, 0, 0

        def _one(self, c):
            self.opened, self.now = self.opened + 1, self.now + 1
            self.most = max(self.most, self.now)
            super()._one(c)
            self.now -= 1
    up = Counting()
    network(upstream=f"http://127.0.0.1:{up.port}")
    with socket.create_connection(("127.0.0.1", proxy), 5) as s:
        s.settimeout(5)
        for i in [0, 1, 2, 3, 4, 0, 1, 2, 3, 4, 5, 6, 7, 8]:
            s.sendall(b"GET http://h%d.test/ HTTP/1.1\r\nHost: h\r\n\r\n" % i)
            out = b""
            while not out.endswith(b"\r\n\r\nok"):
                more = s.recv(65536)
                assert more, out
                out += more
    up.sock.close()
    assert up.opened == 9 and up.most <= 6          # (one more while the oldest is closing)


# -- GOAWAY ------------------------------------------------------------------------------------------------------------
class H2Site:
    """An HTTP/2 server. ``plan(site, connection number, h2 connection, streams so far)`` says what to send after each
    complete request; it returns True to end the connection. ``seen``: every request that arrived, (path, body)."""

    def __init__(self, tmp_path, plan, streams=100) -> None:
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(*_self_signed(tmp_path))
        self.tls.set_alpn_protocols(["h2"])
        self.plan, self.streams, self.seen, self.conns = plan, streams, [], 0
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        with contextlib.suppress(OSError):
            while True:
                threading.Thread(target=self._one, args=(self.sock.accept()[0],), daemon=True).start()

    def _one(self, raw) -> None:
        with contextlib.suppress(OSError), self.tls.wrap_socket(raw, server_side=True) as s:
            s.settimeout(10)
            self.conns += 1
            number = self.conns
            c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False, header_encoding="utf-8"))
            c.local_settings.max_concurrent_streams = self.streams
            c.local_settings.acknowledge()          # (it is what the first SETTINGS frame says)
            c.initiate_connection()
            s.sendall(c.data_to_send())
            open_, done = {}, []
            while data := s.recv(65536):
                for ev in c.receive_data(data):
                    if isinstance(ev, h2.events.RequestReceived):
                        open_[ev.stream_id] = [dict(ev.headers)[":path"], b""]
                    elif isinstance(ev, h2.events.DataReceived):
                        open_[ev.stream_id][1] += ev.data
                        c.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                    elif isinstance(ev, h2.events.StreamEnded):
                        done.append(ev.stream_id)
                        self.seen.append(tuple(open_[ev.stream_id]))
                        if self.plan(number, c, done, s):
                            s.sendall(c.data_to_send())
                            # an orderly end: closed with something unread, a reset could overtake the GOAWAY
                            with contextlib.suppress(OSError):
                                s.settimeout(2)
                                s.shutdown(socket.SHUT_WR)
                                while s.recv(65536):
                                    pass
                            return
                s.sendall(c.data_to_send())


def answer(c, stream_id, body=b"ok"):
    c.send_headers(stream_id, [(":status", "200"), ("content-length", str(len(body)))])
    c.send_data(stream_id, body, end_stream=True)


def goaway(last, code=0):
    return b"\x00\x00\x08\x07\x00\x00\x00\x00\x00" + last.to_bytes(4) + code.to_bytes(4)


@contextlib.contextmanager
def h2_client(port, site):
    """(socket, h2 connection) through the proxy, as a browser has it: HTTP/2 in a CONNECT tunnel."""
    with socket.create_connection(("127.0.0.1", port), 5) as raw:
        raw.settimeout(10)
        raw.sendall(b"CONNECT localhost:%d HTTP/1.1\r\nHost: localhost:%d\r\n\r\n" % (site.port, site.port))
        head = raw.recv(65536)
        if b" 200 " not in head:            # (the settings of the test before: see ready)
            raise ConnectionError(head)
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2"])
        with ctx.wrap_socket(raw, server_hostname="localhost") as s:
            c = h2.connection.H2Connection(h2.config.H2Configuration(header_encoding="utf-8"))
            c.initiate_connection()
            yield s, c


def ask_many(port, site, requests):
    """The requests at once, as a browser sends them. Gives [(status, body)]."""
    with h2_client(port, site) as (s, c):
        for i, (path, body) in enumerate(requests):
            c.send_headers(2 * i + 1, [(":method", "POST" if body else "GET"), (":scheme", "https"),
                                       (":authority", f"localhost:{site.port}"), (":path", path)], end_stream=not body)
            if body:
                c.send_data(2 * i + 1, body, end_stream=True)
        got, ended = {2 * i + 1: ["", b""] for i in range(len(requests))}, 0
        while ended < len(requests):
            s.sendall(c.data_to_send())
            data = s.recv(65536)
            if not data:
                raise ConnectionError(got)
            for ev in c.receive_data(data):
                if isinstance(ev, h2.events.ResponseReceived):
                    got[ev.stream_id][0] = dict(ev.headers)[":status"]
                elif isinstance(ev, h2.events.DataReceived):
                    got[ev.stream_id][1] += ev.data
                elif isinstance(ev, (h2.events.StreamEnded, h2.events.StreamReset)):
                    ended += 1
        return [(status, body) for status, body in got.values()]


@pytest.fixture
def h2site(tmp_path, settings):  # noqa: F811
    settings(scope_enabled=False, match_replace=[],
             network=dict(config.load()["network"], passthrough=[], verify_upstream_tls=False))
    made = []

    def start(plan, **kw):
        made.append(H2Site(tmp_path, plan, **kw))
        return made[-1]
    yield start
    for site in made:
        site.sock.close()


def ready(port, site):
    """Until the proxy has the settings (it looks once a second)."""
    end = time.monotonic() + 10
    while True:
        # With the settings of the test before the tunnel is refused; while the proxy takes the new ones it is cut off.
        with contextlib.suppress(OSError):
            if ask_many(port, site, [("/ready", b"")]) == [("200", b"ok")]:
                break
        assert time.monotonic() < end
        time.sleep(0.2)
    site.seen.clear()
    site.conns = 0


def two_each(number, c, done, s):
    """Two requests per connection, as nginx does it with keepalive_requests: the rest is not looked at."""
    if len(done) <= 2:
        answer(c, done[-1])
    if len(done) == 2:
        s.sendall(c.data_to_send() + goaway(done[-1]))
    return False


def test_requests_the_server_turned_away_are_sent_again(proxy, h2site, conn):  # noqa: F811
    site = h2site(two_each)
    ready(proxy, site)
    asked = [(f"/g{i}", b"body%d" % i if i % 2 else b"") for i in range(8)]
    assert ask_many(proxy, site, asked) == [("200", b"ok")] * 8
    assert {p for p, _ in site.seen} == {p for p, _ in asked} and set(site.seen) == set(asked)     # with their bodies
    assert site.conns >= 4
    for path, _ in asked:           # one exchange in History, however often it was sent
        assert [(r["status_code"], r["error"]) for r in rows(conn, path)] == [(200, None)]


def test_a_request_the_server_may_have_processed_is_never_sent_twice(proxy, h2site):
    """GOAWAY names the second stream as the last one looked at; the server answers the first and leaves."""
    def plan(number, c, done, s):
        if number > 1 or not arm:
            answer(c, done[-1])
        elif len(done) == 4:
            answer(c, done[0])
            s.sendall(goaway(done[1]) + c.data_to_send())
            return True
        return False
    arm = []
    site = h2site(plan)
    ready(proxy, site)
    arm.append(1)
    got = ask_many(proxy, site, [(f"/t{i}", b"x%d" % i) for i in range(4)])
    assert [g[0] for g in got] == ["200", "502", "200", "200"]
    paths = [p for p, _ in site.seen]
    assert [paths.count(f"/t{i}") for i in range(4)] == [1, 1, 2, 2]


def test_accepted_requests_are_finished_after_goaway(proxy, h2site):
    """A shutdown in two steps, as Go and Envoy do it: "no more" with the highest number first, then the real one."""
    def plan(number, c, done, s):
        if number == 1 and arm:
            if len(done) == 3:
                s.sendall(goaway(2**31 - 1))
                time.sleep(0.1)
                answer(c, done[0], b"first")
                s.sendall(goaway(done[2]) + c.data_to_send())       # the answer in one piece with the GOAWAY
                time.sleep(0.1)
                answer(c, done[1], b"second")
                answer(c, done[2], b"third")
        else:
            answer(c, done[-1])
        return False
    arm = []
    site = h2site(plan)
    ready(proxy, site)
    arm.append(1)
    got = ask_many(proxy, site, [(f"/f{i}", b"") for i in range(3)])
    assert got == [("200", b"first"), ("200", b"second"), ("200", b"third")]
    assert len(site.seen) == 3


def test_requests_waiting_for_a_free_stream_go_to_the_new_connection(proxy, h2site):
    def plan(number, c, done, s):
        answer(c, done[-1])
        if number == 1 and arm:
            s.sendall(goaway(done[-1]) + c.data_to_send())
        return False
    arm = []
    site = h2site(plan, streams=2)
    ready(proxy, site)
    arm.append(1)
    assert ask_many(proxy, site, [(f"/q{i}", b"") for i in range(9)]) == [("200", b"ok")] * 9


@pytest.mark.parametrize("code, most", [(1, 1), (0, 6)])
def test_resending_has_an_end(proxy, h2site, code, most):
    """With an error the request may be its reason: not again. Without one: a few times."""
    def plan(number, c, done, s):
        if not arm:
            answer(c, done[-1])
            return False
        s.sendall(goaway(0, code))
        return True
    arm = []
    site = h2site(plan)
    ready(proxy, site)
    arm.append(1)
    assert ask_many(proxy, site, [("/never", b"")])[0][0] == "502"
    assert len(site.seen) == most


def test_a_request_the_client_gave_up_does_not_keep_a_left_connection_open(proxy, h2site):
    """The server says GOAWAY and waits for the proxy to close: five of those would leave no room for a sixth."""
    def plan(number, c, done, s):
        if arm and site.seen[-1][0].startswith("/hang"):
            return False
        answer(c, done[-1])
        if arm:
            s.sendall(c.data_to_send() + goaway(done[-1]))
            with contextlib.suppress(OSError):
                while s.recv(65536):
                    pass
            return True
        return False
    arm = []
    site = h2site(plan)
    ready(proxy, site)
    arm.append(1)
    with h2_client(proxy, site) as (s, c):
        started = time.monotonic()
        for n in range(7):
            for i, path in ((4 * n + 1, f"/hang{n}"), (4 * n + 3, f"/go{n}")):
                c.send_headers(i, [(":method", "GET"), (":scheme", "https"), (":authority", f"localhost:{site.port}"),
                                   (":path", path)], end_stream=True)
                s.sendall(c.data_to_send())
                if path.startswith("/hang"):
                    end = time.monotonic() + 5
                    while path not in [p for p, _ in site.seen] and time.monotonic() < end:
                        time.sleep(0.01)
                    c.reset_stream(i, 8)
                    s.sendall(c.data_to_send())
                    time.sleep(0.05)
                    continue
                while not any(isinstance(ev, h2.events.StreamEnded) and ev.stream_id == i for ev in c.receive_data(s.recv(65536))):
                    s.sendall(c.data_to_send())
        assert time.monotonic() - started < 6


def test_giving_up_a_request_that_waits_for_a_stream_leaves_the_others(proxy, h2site):
    """Request 1 comes complete last and waits (two streams are busy); it has no number yet that the server knows."""
    go = threading.Event()

    def plan(number, c, done, s):
        if not arm:
            answer(c, done[-1])
        elif len(done) == 2:
            go.wait(5)
            for i in done:
                answer(c, i)
        return False
    arm = []
    site = h2site(plan, streams=2)
    ready(proxy, site)
    arm.append(1)
    with h2_client(proxy, site) as (s, c):
        def head(i, method, end):
            c.send_headers(i, [(":method", method), (":scheme", "https"), (":authority", f"localhost:{site.port}"),
                               (":path", f"/w{i}")], end_stream=end)
            s.sendall(c.data_to_send())
        head(1, "POST", False)
        head(3, "GET", True)
        head(5, "GET", True)
        end = time.monotonic() + 5
        while len(site.seen) < 2 and time.monotonic() < end:
            time.sleep(0.01)
        c.send_data(1, b"late", end_stream=True)
        s.sendall(c.data_to_send())
        time.sleep(0.3)
        c.reset_stream(1, 8)
        s.sendall(c.data_to_send())
        time.sleep(0.3)
        go.set()
        got = {}
        while len(got) < 2:
            data = s.recv(65536)
            assert data, got
            for ev in c.receive_data(data):
                if isinstance(ev, h2.events.ResponseReceived):
                    got[ev.stream_id] = dict(ev.headers)[":status"]
            s.sendall(c.data_to_send())
    assert got == {3: "200", 5: "200"} and [p for p, _ in site.seen][:2] == ["/w3", "/w5"]


# -- the browser crawl's clicks ----------------------------------------------------------------------------------------
def _count(site, path):
    return sum(p.split("?")[0] == path for _, p, _ in site.sent)


@chromium
def test_the_controls_after_one_that_opens_a_page_are_clicked_too(serve):  # noqa: F811
    site = serve(_pages({
        "/": "<button onclick=\"location.href='/one'\">One</button><button onclick=\"fetch('/api/two')\">Two</button>"
             "<button onclick=\"fetch('/api/three', {method: 'POST'})\">Three</button>",
        "/one": "<a href=/deeper>x</a>", "/deeper": "y"}))
    job = _browser_crawl(site)
    assert [_count(site, p) for p in ("/api/two", "/api/three", "/deeper")] == [1, 1, 1]
    assert _count(site, "/") == 2 and job["done"] == 3


@chromium
def test_no_control_is_clicked_twice_and_the_exclusion_holds_after_a_reload(serve):  # noqa: F811
    """The page is another one on each load: a token in the first button, a line above the last, a changed label."""
    loads = []

    def answer_(method, path, body):
        if path != "/":
            return 200, HTML, b"ok"
        loads.append(1)
        n = len(loads)
        return 200, HTML, (
            f"<button data-t={n} onclick=\"fetch('/api/token', {{method: 'POST'}}).then(() => location.href = '/a')\">Pay</button>"
            f"<button onclick=\"fetch('/api/toggle', {{method: 'POST'}}).then(() => location.href = '/b')\">{'Off' if n > 1 else 'On'}</button>"
            "<button onclick=\"fetch('/api/delete')\">Delete all</button>"
            "<button id=last onclick=\"fetch('/api/last')\">Last</button>").encode()
    site = serve(answer_)
    _browser_crawl(site)
    assert _count(site, "/api/token") == 1 and _count(site, "/api/toggle") <= 1
    assert _count(site, "/api/delete") == 0 and _count(site, "/api/last") == 1


@chromium
@pytest.mark.parametrize("gone", [False, True])
@pytest.mark.parametrize("mark", ["id=b{0}", "id='radix-:r{0}:' aria-controls='radix-:r{1}:'", "id=b{0} data-testid=btn-0x{1}",
                                  "data-index={0}"])
def test_numbers_that_moved_on_are_no_second_click(serve, gone, mark):  # noqa: F811
    """After the first purchase the cart button comes first and takes the first id. ``gone``: the bought item leaves."""
    cart = []

    def answer_(method, path, body):
        if path.startswith("/api/add"):
            cart.append(path[-1])
        if path != "/":
            return 200, HTML, b"ok"
        items = [i for i in "ABC" if not (gone and i in cart)]
        shown = [f"<button {mark.format(1, 2)}>Cart ({len(cart)})</button>"] if cart else []
        shown += [f"<p data-item={i}><button {mark.format(n, n + 1)} class=add>Add</button></p>"
                  for n, i in enumerate(items, len(shown) + 1)]
        return 200, HTML, ("".join(shown) + "<script>document.querySelectorAll('.add').forEach((e) => e.addEventListener('click', "
                           "() => fetch('/api/add?' + e.parentNode.dataset.item, {method: 'POST'}).then(() => location.href = '/cart')))"
                           "</script>").encode()
    _browser_crawl(serve(answer_), max_pages=1)
    assert len(cart) == len(set(cart)) >= 1


@chromium
@pytest.mark.parametrize("urls", ["5", "[{}]", "[[1]]", "null"])
def test_a_page_that_fakes_the_recorded_addresses_does_not_end_the_crawl(serve, urls):  # noqa: F811
    site = serve(_pages({"/": f"<a href=/next>n</a><button onclick=1>B</button><script>window.__bw = {{urls: {urls}}}</script>",
                         "/next": "x"}))
    assert _browser_crawl(site)["state"] == "done"


@chromium
def test_a_page_starts_no_program_on_the_desktop(serve, tmp_path, monkeypatch):  # noqa: F811
    ran = tmp_path / "ran"
    (tmp_path / "xdg-open").write_text(f"#!/bin/sh\necho \"$@\" >> {ran}\n")
    (tmp_path / "xdg-open").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    _browser_crawl(serve(_pages({"/": "<button onclick=\"location.href='mailto:a@b.test'\">Mail</button>"
                                      "<button onclick=\"fetch('/api/x')\">X</button>"})))
    time.sleep(1)
    assert not ran.exists()


@chromium
def test_a_button_that_posts_to_its_own_page_posts_once(serve):  # noqa: F811
    site = serve(_pages({"/": "<form method=POST action='/'></form><button onclick=\"document.forms[0].submit()\">Buy</button>"
                              "<button onclick=\"fetch('/api/after')\">After</button>"}))
    _browser_crawl(site)
    assert sum(m == "POST" for m, _, _ in site.sent) == 1 and _count(site, "/api/after") == 1


@chromium
def test_reloads_clicks_and_time_are_limited(serve):  # noqa: F811
    pages = {"/": "".join(f"<button onclick=\"location.href='/p{i}'\">{i}</button>" for i in range(12))}
    site = serve(_pages(pages))
    job = _browser_crawl(site, max_pages=1)
    assert _count(site, "/") == 1 + jscrawl.MAX_RELOADS and job["done"] == 1
    assert [_count(site, f"/p{i}") for i in range(12)] == [1] * (1 + jscrawl.MAX_RELOADS) + [0] * (11 - jscrawl.MAX_RELOADS)
    site.sent.clear()
    _browser_crawl(site, max_pages=1, max_clicks=2)
    assert [_count(site, f"/p{i}") for i in range(3)] == [1, 1, 0]
    site.sent.clear()
    started = time.monotonic()
    _browser_crawl(serve(lambda m, p, b: time.sleep(0 if p == "/" else 3) or (200, HTML, pages["/"].encode())),
                   max_pages=1, timeout=2)
    assert time.monotonic() - started < 12


@chromium
def test_a_download_does_not_reload_the_page(serve):  # noqa: F811
    site = serve(lambda m, p, b: (204, HTML, b"") if p == "/none" else (
        200, HTML, b"<button onclick=\"location.href='/none'\">N</button><button onclick=\"fetch('/api/x')\">X</button>"))
    _browser_crawl(site, max_pages=1)
    assert [_count(site, p) for p in ("/", "/none", "/api/x")] == [1, 1, 1]
