"""Small fixes: nested JSON insertion points, empty form parts, Origin port check."""
import json
from urllib.parse import urlsplit

from blackwall import active, security
from blackwall.active import Base, build, insertion_points, _op_request


def _json_base(obj) -> Base:
    return Base("POST", "http://t.test/api", [("Content-Type", "application/json")], json.dumps(obj).encode())


def _points(base: Base, kinds=("body",)):
    return {ip.label: ip for ip in insertion_points(base, kinds)}


# -- nested JSON ---------------------------------------------------------------------------
def test_nested_json_leaves_are_points_with_path_labels():
    obj = {"q": "x", "n": 5, "user": {"name": "bob", "age": 30, "admin": False, "nick": None,
                                      "addr": {"city": "Ankara"}},
           "items": [{"id": 7}, "tag"]}
    pts = _points(_json_base(obj))
    for label, value in [("json:q", "x"), ("json:n", "5"), ("json:user.name", "bob"), ("json:user.age", "30"),
                         ("json:user.admin", "false"), ("json:user.nick", "null"),
                         ("json:user.addr.city", "Ankara"), ("json:items[0].id", "7"), ("json:items[1]", "tag")]:
        assert pts[label].value == value, label
    # the classic top-level points come first, unchanged
    first = [ip.label for ip in insertion_points(_json_base(obj), ("body",))][:2]
    assert first == ["json:q", "json:n"]


def test_nested_json_build_changes_only_the_target_leaf():
    obj = {"q": "x", "user": {"name": "bob", "age": 30, "admin": False}, "items": [{"id": 7}, {"id": 8}]}
    base = _json_base(obj)
    pts = _points(base)
    _, _, body = build(base, pts["json:items[1].id"], "PAY'")
    assert json.loads(body) == {"q": "x", "user": {"name": "bob", "age": 30, "admin": False},
                                "items": [{"id": 7}, {"id": "PAY'"}]}
    _, _, body = build(base, pts["json:user.name"], "<x>")
    assert json.loads(body)["user"] == {"name": "<x>", "age": 30, "admin": False}


def test_root_array_points():
    base = _json_base([{"id": 1, "tags": ["a"]}, 2])
    pts = _points(base)
    assert set(pts) == {"json:[0].id", "json:[0].tags[0]", "json:[1]"}
    _, _, body = build(base, pts["json:[0].tags[0]"], "P")
    assert json.loads(body) == [{"id": 1, "tags": ["P"]}, 2]


def test_nested_json_operator_injection_and_nested_layers():
    base = _json_base({"user": {"name": "bob"}})
    ip = _points(base)["json:user.name"]
    _, _, body = _op_request(base, ip, "$ne", "z")
    assert json.loads(body) == {"user": {"name": {"$ne": "z"}}}
    # nested data inside a nested leaf keeps the JSON path
    base = _json_base({"user": {"tok": "a:b"}})
    ip = next(p for p in insertion_points(base, ("body", "nested")) if p.layers)
    assert ip.label == "json:user.tok [split ':' #0]"
    _, _, body = build(base, ip, "P")
    assert json.loads(body) == {"user": {"tok": "P:b"}}


def test_nested_json_points_are_capped():
    base = _json_base({"top": 1, "data": [{"v": i} for i in range(1000)]})
    pts = insertion_points(base, ("body",))
    assert pts[0].label == "json:top"
    assert len([p for p in pts if p.path]) == active.JSON_MAX_POINTS
    body = b'{"x": "1", "d": ' + b'{"a": ' * 5000 + b'"leaf"' + b'}' * 5001
    raw = Base("POST", "http://t.test/", [("Content-Type", "application/json")], body)
    insertion_points(raw, ("body",))          # no RecursionError out of the parser


def test_flat_json_unchanged():
    base = _json_base({"a": "1", "b": 2, "c": True, "d": None})
    pts = insertion_points(base, ("body",))
    assert [p.label for p in pts] == ["json:a", "json:b"]          # top-level bool/null: as before
    assert all(p.path == () for p in pts)
    _, _, body = build(base, pts[1], "X")
    assert json.loads(body) == {"a": "1", "b": "X", "c": True, "d": None}


# -- empty parts in urlencoded data ------------------------------------------------------------
def test_empty_parts_do_not_shift_the_index():
    base = Base("POST", "http://t.test/p?x=1&&y=2&", [("Content-Type", "application/x-www-form-urlencoded")],
                b"a=1&&b=2")
    pts = _points(base, ("query", "body"))
    _, _, body = build(base, pts["body:b"], "P")
    assert body == b"a=1&&b=P"
    _, _, body = build(base, pts["body:a"], "P")
    assert body == b"a=P&&b=2"
    url, _, _ = build(base, pts["query:y"], "P")
    assert urlsplit(url).query == "x=1&&y=P&"
    _, _, body = _op_request(base, pts["body:b"], "$ne", "z")
    assert body == b"a=1&&b[$ne]=z"


def test_plain_form_unchanged():
    base = Base("POST", "http://t.test/p?x=1&y=2", [("Content-Type", "application/x-www-form-urlencoded")],
                b"a=1&b=2")
    pts = _points(base, ("query", "body"))
    assert build(base, pts["body:b"], "P")[2] == b"a=1&b=P"
    assert urlsplit(build(base, pts["query:x"], "P")[0]).query == "x=P&y=2"


# -- Origin port ---------------------------------------------------------------------------------
def _post(origin, host="127.0.0.1:8765"):
    return security.check_request("POST", "/x", {"host": host, "origin": origin}, {}, require_token_prefix="")


def test_origin_on_another_local_port_is_refused():
    assert _post("http://127.0.0.1:9999") == (403, "Origin not allowed")
    assert _post("http://localhost:3000") == (403, "Origin not allowed")
    assert _post("http://localhost", host="localhost:8765") == (403, "Origin not allowed")
    assert _post("http://[::1]:1", host="[::1]:8765") == (403, "Origin not allowed")


def test_own_origins_still_allowed():
    assert _post("http://127.0.0.1:8765") is None
    assert _post("http://localhost:8765") is None                 # loopback names are interchangeable
    assert _post("http://127.0.0.1:8000", host="127.0.0.1:8000") is None     # TestClient base_url
    assert _post("http://localhost", host="localhost") is None    # default port, not written
    assert _post("http://localhost:80", host="localhost") is None
    assert _post("https://localhost", host="localhost:443") is None
    assert _post("http://[::1]:8765", host="[::1]:8765") is None
    assert security.check_request("POST", "/x", {"host": "bw.lan:8765", "origin": "http://bw.lan:8765"}, {},
                                  extra_hosts=["bw.lan"], require_token_prefix="") is None
    assert _post("http://evil.test:8765") == (403, "Origin not allowed")
    # no Origin header (MCP / CLI clients): unchanged
    assert security.check_request("POST", "/x", {"host": "127.0.0.1:8765"}, {}, require_token_prefix="") is None
