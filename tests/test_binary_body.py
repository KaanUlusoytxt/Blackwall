"""Binary request bodies in the Repeater text editor: {{hex:..}} / {{b64:..}} markers."""
from __future__ import annotations

import base64

from blackwall import httpsend

PNG_HEAD = bytes.fromhex("89504e470d0a1a0a0000000d49484452")


def test_expand_bytes():
    assert httpsend.expand_bytes(b"a{{hex:89 50\n4e47}}b{{b64:/9j/}}c") == b"a\x89PNGb\xff\xd8\xffc"
    # not markers: SSTI payloads, bad hex, other words
    for keep in (b"{{7*7}}", b"{{hex:zz}}", b"{{b64:***}}", b"{{config.items()}}"):
        assert httpsend.expand_bytes(keep) == keep
    assert httpsend.expand_bytes(None) is None


def test_polyglot_upload_through_repeater(api, wire):
    php = b"<?php echo file_get_contents('/home/carlos/secret'); ?>"
    body = ("--B\nContent-Disposition: form-data; name=\"avatar\"; filename=\"exploit.php\"\n"
            "Content-Type: image/png\n\n{{hex:" + PNG_HEAD.hex() + "}}" + php.decode() + "\n--B--\n")
    raw = (f"POST /my-account/avatar HTTP/1.1\nHost: 127.0.0.1:{wire.port}\n"
           f"Content-Type: multipart/form-data; boundary=B\n\n{body}")
    f = api.post("/api/repeater/send", json={"raw": raw, "target": wire.origin}).json()
    assert f["error"] is None
    got = wire.requests[-1]
    sent = got.split(b"\r\n\r\n", 1)[1]
    assert sent == (b'--B\r\nContent-Disposition: form-data; name="avatar"; filename="exploit.php"\r\n'
                    b"Content-Type: image/png\r\n\r\n" + PNG_HEAD + php + b"\r\n--B--\r\n")
    assert f"Content-Length: {len(sent)}\r\n".encode() in got     # counted in bytes, not marker text


def test_b64_file_marker(api, wire):
    blob = bytes(range(256))
    raw = (f"PUT /upload HTTP/1.1\nHost: 127.0.0.1:{wire.port}\nContent-Type: application/octet-stream\n\n"
           "{{b64:" + base64.b64encode(blob).decode() + "}}")
    api.post("/api/repeater/send", json={"raw": raw, "target": wire.origin})
    assert wire.requests[-1].split(b"\r\n\r\n", 1)[1] == blob


def test_markers_in_verbatim_mode(api, wire):
    raw = (f"POST / HTTP/1.1\nHost: 127.0.0.1:{wire.port}\nHost: other\nContent-Length: 1\n\n"
           "{{hex:00ff10}}")
    f = api.post("/api/repeater/send", json={"raw": raw, "target": wire.origin}).json()
    assert f["verbatim"]
    got = wire.requests[-1]
    assert got.endswith(b"Content-Length: 3\r\n\r\n\x00\xff\x10")
