"""Scale check: fill a throw-away project with many flows and time the heavy paths.

    .venv/bin/python scripts/bench_scale.py [--flows 50000]

Everything runs in a temp directory (own DB, config and project folder; removed
at the end unless --keep); the real project is never touched. Prints one line
per operation with its time.
"""
from __future__ import annotations

import argparse
import gzip
import os
import random
import shutil
import sys
import tempfile
import time
from pathlib import Path

TMP = Path(tempfile.mkdtemp(prefix="blackwall-bench-"))
os.environ["BLACKWALL_DB"] = str(TMP / "bench.db")
os.environ["BLACKWALL_CONFIG"] = str(TMP / "bench_config.json")
os.environ["BLACKWALL_TOKEN_FILE"] = str(TMP / "token")
os.environ["BLACKWALL_API_TOKEN"] = "bench"
os.environ["BLACKWALL_PROJECT_DIR"] = str(TMP / "projects")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

HOSTS = ["www.shop.test", "api.shop.test", "cdn.shop.test", "auth.shop.test", "blog.other.test"]
WORDS = "account cart checkout product search admin user order api v1 v2 static img js css".split()


def page(rnd: random.Random, n_links: int, big: bool) -> bytes:
    links = "".join(f'<a href="/{rnd.choice(WORDS)}/{rnd.randrange(500)}?id={rnd.randrange(99)}">x</a>\n'
                    for _ in range(n_links))
    filler = ("<p>" + " ".join(rnd.choice(WORDS) for _ in range(60)) + "</p>\n") * (400 if big else 20)
    return (f"<!-- build {rnd.randrange(1000)} --><html><head><script src='/js/app.js'></script></head><body>"
            f"<form action='/search'><input name=q></form>{links}{filler}</body></html>").encode()


def fill(n: int) -> None:
    from blackwall import db
    rnd = random.Random(7)
    db.init_db()
    conn = db.connect()
    conn.execute("BEGIN")
    for i in range(n):
        host = rnd.choice(HOSTS)
        path = f"/{rnd.choice(WORDS)}/{rnd.randrange(2000)}" + (f"?id={i}&q={rnd.choice(WORDS)}" if i % 3 == 0 else "")
        if i % 7 == 0:
            path = f"/static/{rnd.randrange(300)}.{rnd.choice(['js', 'css', 'png'])}"
        big = i % 100 == 0
        body = page(rnd, rnd.randrange(2, 25), big)
        hdrs = [("Content-Type", "text/html; charset=utf-8"), ("Server", "nginx/1.18.0"),
                ("Set-Cookie", f"sid={rnd.getrandbits(64):x}; Path=/")]
        if i % 5 == 0:
            body = gzip.compress(body)
            hdrs.append(("Content-Encoding", "gzip"))
        method = "POST" if i % 6 == 0 else "GET"
        db.insert_flow(conn, source=rnd.choice(["proxy", "proxy", "proxy", "intruder", "scanner"]), method=method,
                       scheme="https", host=host, port=443, path=path, url=f"https://{host}{path}",
                       http_version="HTTP/1.1",
                       req_headers=[("Host", host), ("Cookie", "sid=abc"), ("User-Agent", "bench")],
                       req_body=(f"email=a{i}%40x.test&csrf={i:x}".encode() if method == "POST" else None),
                       status_code=rnd.choice([200, 200, 200, 302, 404, 500]), reason="OK",
                       resp_headers=hdrs, resp_body=body, duration_ms=rnd.random() * 300,
                       created_at=time.time() - (n - i))
        if i % 5000 == 4999:
            conn.execute("COMMIT")
            conn.execute("BEGIN")
    conn.execute("COMMIT")
    conn.close()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows", type=int, default=50_000)
    ap.add_argument("--keep", action="store_true", help="keep the temp directory (DB, project file)")
    args = ap.parse_args()

    t = time.perf_counter()
    fill(args.flows)
    size = Path(os.environ["BLACKWALL_DB"]).stat().st_size / 1e6
    print(f"{'fill':40s} {time.perf_counter() - t:8.2f} s   ({args.flows} flows, DB {size:.0f} MB)")

    from fastapi.testclient import TestClient
    from blackwall import config, db, passive
    from blackwall.web.app import app

    config.save(dict(config.load(), scanner={"passive": False}))   # the bench runs the passive scan itself
    results = []

    def timed(name, fn):
        t0 = time.perf_counter()
        out = fn()
        dt = time.perf_counter() - t0
        results.append((name, dt))
        print(f"{name:40s} {dt:8.2f} s", flush=True)
        return out

    with TestClient(app, base_url="http://127.0.0.1:8000") as c:
        c.headers["X-Blackwall-Token"] = "bench"

        def get(url, **kw):
            r = c.get(url, **kw)
            assert r.status_code == 200, (url, r.status_code, r.text[:200])
            return r

        timed("history: first page", lambda: get("/api/flows"))
        timed("history: deep page (offset 40000)", lambda: get("/api/flows", params={"offset": 40000}))
        timed("history: url filter", lambda: get("/api/flows", params={"q": "checkout"}))
        timed("history: body search (rare)", lambda: get("/api/flows", params={"body_q": "no-such-text-xyz"}))
        def search_all():
            conn = db.connect()
            try:
                n = len(db.list_flows(conn, body_q="action='/search'", limit=10 ** 9))
            finally:
                conn.close()
            assert n == args.flows, f"body search found {n} of {args.flows} (compressed bodies missed?)"
        timed("history: body search (every page)", search_all)
        timed("history: hide static + params", lambda: get("/api/flows", params={"hide_static": True, "params_only": True}))
        config.save(dict(config.load(), scope_enabled=True, allowed_hosts=["api.shop.test"]))
        timed("history: in scope only (1 of 5 hosts)", lambda: get("/api/flows", params={"scope_only": True}))
        config.save(dict(config.load(), scope_enabled=False, allowed_hosts=[]))
        timed("flow detail (big body)", lambda: get("/api/flows/100"))

        def passive_all():
            conn = db.connect()
            try:
                while passive.scan_new(conn):
                    pass
            finally:
                conn.close()
        timed("passive scan: all flows", passive_all)
        timed("issues list", lambda: get("/api/issues"))
        timed("site map: all hosts", lambda: get("/api/sitemap"))
        timed("site map: one host", lambda: get("/api/sitemap", params={"host": "www.shop.test"}))
        timed("report (HTML, all issues)", lambda: get("/api/report"))
        timed("export history (HAR)", lambda: get("/api/export/history"))
        timed("project save", lambda: c.post("/api/project/save", json={"name": "bench"}).raise_for_status())
        timed("project open", lambda: c.post("/api/project/open", json={"name": "bench"}).raise_for_status())
        timed("history after open: first page", lambda: get("/api/flows"))

    slow = [(n, d) for n, d in results if d > 2.0]
    print("\nslower than 2 s:", ", ".join(f"{n} ({d:.1f} s)" for n, d in slow) or "none")
    if args.keep:
        print("temp dir:", TMP)
    else:
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
