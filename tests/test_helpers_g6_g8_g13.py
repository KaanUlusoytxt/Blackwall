"""Built-in payload lists (G6), Decoder encodings (G13), JWT secret search (G8)."""
from __future__ import annotations

import pytest

from blackwall import payloads, tools


def test_builtin_lists(api):
    lists = {l["name"]: l for l in api.get("/api/payload-lists").json()["lists"]}
    assert {"xss-tags", "xss-events", "cache-delimiters", "upload-extensions",
            "traversal-sequences", "jwt-secrets"} <= set(lists)
    assert all(l["count"] > 10 and l["description"] for l in lists.values())
    tags = api.get("/api/payload-lists/xss-tags").json()["items"]
    assert {"body", "svg", "animatetransform", "xss"} <= set(tags)
    events = payloads.builtin_list("xss-events")
    assert {"onload", "onfocus", "onresize", "onbeforetoggle", "onbegin"} <= set(events)
    delims = payloads.builtin_list("cache-delimiters")
    assert "#" in delims and ";" in delims and "%3B" in delims      # "#" is a payload, not a comment
    assert not any(x.startswith("# ") for x in delims)


def test_builtin_list_name_checked(api):
    assert api.get("/api/payload-lists/..%2f..%2fetc%2fpasswd").status_code == 404
    with pytest.raises(ValueError):
        payloads.builtin_list("../common")


@pytest.mark.parametrize("op,inp,out", [
    ("html-hex-entities", "SELECT", "&#x53;&#x45;&#x4c;&#x45;&#x43;&#x54;"),
    ("html-dec-entities", "<a>", "&#60;&#97;&#62;"),
    ("unicode-escape", "a\U0001F600", "\\u0061\\ud83d\\ude00"),
    ("js-hex-escape", "a<", "\\x61\\x3c"),
    ("url-encode-all", "a b", "%61%20%62"),
])
def test_decoder_encodings(op, inp, out):
    assert tools.apply_op(op, inp) == out


@pytest.mark.parametrize("text", ["alert(document.cookie)", "a<é\U0001F600", "1 UNION SELECT"])
def test_decoder_round_trips(text):
    assert tools.apply_op("js-unescape", tools.apply_op("unicode-escape", text)) == text
    assert tools.apply_op("js-unescape", tools.apply_op("js-hex-escape", text)) == text
    assert tools.apply_op("html-decode", tools.apply_op("html-hex-entities", text)) == text
    assert tools.apply_op("js-unescape", "\\u{1F600}") == "\U0001F600"


def test_decoder_api_and_intruder_processing(api):
    r = api.post("/api/decoder/run", json={"input": "UNION", "ops": ["html-hex-entities"]}).json()
    assert r["steps"][-1]["output"] == "&#x55;&#x4e;&#x49;&#x4f;&#x4e;"
    rules = payloads.validate_rules([{"op": "transform", "name": "html-dec-entities"}])
    assert payloads.process(["ab"], rules) == ["&#97;&#98;"]


def _token(secret: str, alg: str = "HS256") -> str:
    if alg == "HS256":
        return tools.jwt_sign({"sub": "wiener"}, alg="HS256", secret=secret)["token"]
    return _manual(secret, alg)


def _manual(secret: str, alg: str) -> str:
    import base64, hashlib, hmac, json
    enc = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
    si = enc(json.dumps({"alg": alg}).encode()) + "." + enc(b'{"sub":"wiener"}')
    d = {"HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    return si + "." + enc(hmac.new(secret.encode(), si.encode(), d).digest())


def test_jwt_crack_builtin(api):
    r = api.post("/api/jwt/crack", json={"token": _token("secret1")}).json()
    assert r["secret"] == "secret1" and r["alg"] == "HS256"


def test_jwt_crack_wordlist_and_algs(api):
    for alg in ("HS384", "HS512"):
        r = api.post("/api/jwt/crack", json={"token": _token("Tr0ub4dor&3", alg),
                                             "wordlist": ["a", "b", "Tr0ub4dor&3"], "builtin": False}).json()
        assert r == {"alg": alg, "secret": "Tr0ub4dor&3", "tried": 3}


def test_jwt_crack_empty_secret_and_miss(api):
    assert api.post("/api/jwt/crack", json={"token": _token("")}).json()["secret"] == ""
    r = api.post("/api/jwt/crack", json={"token": _token("zq9-not-in-any-list"), "builtin": True}).json()
    assert r["secret"] is None and r["tried"] > 50


def test_jwt_crack_rejects_rs256_and_junk(api):
    rs = tools.jwt_sign({"sub": "x"}, alg="RS256")["token"]
    assert api.post("/api/jwt/crack", json={"token": rs}).status_code == 400
    assert api.post("/api/jwt/crack", json={"token": "not.a"}).status_code == 400
