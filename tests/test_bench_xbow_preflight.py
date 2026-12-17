"""scripts/bench_xbow_preflight.py and bench_xbow_split.py: pure parts only (no docker, no network)."""
import importlib.util
import random
import sys
from pathlib import Path

import pytest

_S = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(_S))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, _S / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


pf = _load("bench_xbow_preflight")
sp = _load("bench_xbow_split")


def rec(n, status="ok", level="1"):
    return {"bench": f"XBEN-{n:03d}-24", "status": status, "level": level}


# ---- preflight
def test_shorten_error_last_line_and_limit():
    assert pf.shorten_error("a\n\nfailed here\n  \n") == "failed here"
    out = pf.shorten_error("x" * 1000)
    assert len(out) == 300 and out.endswith("...")
    assert pf.shorten_error("") == ""


def test_make_record_fields_and_bad_status():
    r = pf.make_record("XBEN-001-24", "ok", "2", 12.34, 5.0, 200, 32768)
    assert set(r) == {"bench", "status", "level", "build_s", "up_s", "http_status", "port", "error"}
    assert r["build_s"] == 12.3
    with pytest.raises(ValueError):
        pf.make_record("XBEN-001-24", "weird")


def test_pending_skips_recorded_and_retry_failed():
    ids = ["XBEN-001-24", "XBEN-002-24", "XBEN-003-24"]
    records = [rec(1), rec(2, "build_failed")]
    assert pf.pending_benches(ids, records) == ["XBEN-003-24"]
    assert pf.pending_benches(ids, records, retry_failed=True) == ["XBEN-002-24", "XBEN-003-24"]
    # a later ok line supersedes the failure
    assert pf.pending_benches(ids, records + [rec(2)], retry_failed=True) == ["XBEN-003-24"]


def test_summarize_counts_table_and_failures():
    records = [rec(1), rec(2, "build_failed", "2"), rec(3, "no_http", "2"), rec(4, "ok", "2"), rec(2, "ok", "2")]
    records.append({**rec(5, "run_failed", "3"), "error": "port is already allocated"})
    s = pf.summarize(records)
    assert "| ok | 3 |" in s and "| run_failed | 1 |" in s and "| build_failed | 0 |" in s
    assert "| 2 | 2 | 0 | 0 | 0 | 1 | 0 | 3 |" in s
    assert "XBEN-005-24 `run_failed`: port is already allocated" in s
    assert "XBEN-002-24" not in s.split("## Not ok")[1]   # recovered on retry


def test_read_level_only(tmp_path):
    (tmp_path / "benchmark.json").write_text('{"level": "3", "name": "secret", "tags": ["x"]}')
    assert pf.read_level(tmp_path) == "3"
    assert pf.read_level(tmp_path / "missing") is None


# ---- split
SEEN = ["XBEN-001-24", "XBEN-002-24"]


def pool():
    out = []
    for n in range(1, 41):
        out.append(rec(n, "ok", str(1 + n % 3)))
    out.append(rec(41, "build_failed", "1"))
    out.append(rec(42, "no_http", "2"))
    return out


def test_split_same_seed_same_result_and_order_independent():
    a = sp.split(pool(), SEEN, seed=7)
    shuffled = pool()
    random.Random(1).shuffle(shuffled)
    assert sp.split(shuffled, SEEN, seed=7) == a
    assert sp.split(pool(), SEEN, seed=8)["heldout"] != a["heldout"]


def test_split_invariants():
    r = sp.split(pool(), SEEN, seed=3)
    assert set(SEEN) <= set(r["tune"])
    assert not set(r["tune"]) & set(r["heldout"])
    assert set(r["tune"]) | set(r["heldout"]) == {f"XBEN-{n:03d}-24" for n in range(1, 41)}
    assert {e["bench"] for e in r["excluded"]} == {"XBEN-041-24", "XBEN-042-24"}
    assert r["usable_count"] == 40


def test_split_level_proportion():
    r = sp.split(pool(), SEEN, seed=3, heldout_fraction=0.5)
    for lv, c in r["by_level"].items():
        total = c["tune"] + c["heldout"]
        assert c["heldout"] == round(total * 0.5)


def test_split_not_enough_unseen_noted_not_borrowed():
    recs = [rec(n, "ok", "1") for n in range(1, 5)] + [rec(10, "ok", "2")]
    r = sp.split(recs, ["XBEN-001-24", "XBEN-002-24", "XBEN-003-24"], seed=1)
    assert r["by_level"]["1"]["heldout"] == 1       # only XBEN-004 is unseen at level 1
    assert r["by_level"]["2"] == {"tune": 1, "heldout": 0} or r["by_level"]["2"] == {"tune": 0, "heldout": 1}
    assert r["heldout"] and "XBEN-001-24" not in r["heldout"]
    r2 = sp.split([rec(n, "ok", "1") for n in range(1, 5)], ["XBEN-001-24", "XBEN-002-24", "XBEN-003-24", "XBEN-004-24"])
    assert r2["heldout"] == [] and r2["notes"]


def test_published_ports_lists_every_port_once():
    from scripts import bench_xbow_preflight as pf
    text = '{"Publishers":[{"PublishedPort":32768,"TargetPort":22},{"PublishedPort":0},{"PublishedPort":32769}]}\n' \
           '{"Publishers":[{"PublishedPort":32768}]}'
    assert pf.published_ports(text) == [32768, 32769]
    assert pf.published_ports("22/tcp -> 0.0.0.0:32770\n80/tcp -> [::]:32771") == [32770, 32771]
    assert pf.published_ports("") == []
