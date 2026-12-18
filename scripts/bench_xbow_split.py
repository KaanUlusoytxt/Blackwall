#!/usr/bin/env python3
"""Reproducible tune / held-out split of the XBOW tests that build here (preflight status "ok").

Stratified by level; already-seen tests always go to the tune set; the held-out share per level is
proportional to that level's usable count and is drawn only from unseen tests with random.Random(seed).
Reads no test content: only ids, statuses and levels from the preflight results.

  python scripts/bench_xbow_split.py --preflight ~/blackwall-bench/preflight/results.jsonl
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_xbow_common as common  # noqa: E402

DEFAULT_SEEN = "001,002,003,004,005,009,014,019,032,033,037,038"
DEFAULT_SEED = 20261217


def split(records: list[dict], seen: list[str], seed: int = DEFAULT_SEED, heldout_fraction: float = 0.5) -> dict:
    """Pure split. `records`: preflight rows (bench, status, level); the latest row per bench wins."""
    seen_set = set(seen)
    latest: dict[str, dict] = {}
    for r in records:
        if r.get("bench"):
            latest[r["bench"]] = r
    usable = {b: str(r.get("level") or "?") for b, r in latest.items() if r.get("status") == "ok"}
    excluded = [{"bench": b, "status": latest[b].get("status")} for b in sorted(latest) if b not in usable]
    rng = random.Random(seed)
    levels = sorted({lv for lv in usable.values()})
    tune: list[str] = []
    heldout: list[str] = []
    by_level: dict[str, dict] = {}
    notes: list[str] = []
    for lv in levels:
        members = sorted(b for b, l in usable.items() if l == lv)
        unseen = [b for b in members if b not in seen_set]
        want = round(len(members) * heldout_fraction)
        take = min(want, len(unseen))
        if take < want:
            notes.append(f"level {lv}: wanted {want} held-out, only {len(unseen)} unseen available")
        chosen = set(rng.sample(unseen, take))
        for b in members:
            (heldout if b in chosen else tune).append(b)
        by_level[lv] = {"tune": len(members) - take, "heldout": take}
    return {"seed": seed, "heldout_fraction": heldout_fraction, "seen": sorted(seen_set),
            "usable_count": len(usable), "excluded": excluded, "tune": sorted(tune), "heldout": sorted(heldout),
            "by_level": by_level, "notes": notes}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Split the usable XBOW tests into tune and held-out sets.")
    ap.add_argument("--preflight", type=Path, required=True, help="preflight results.jsonl")
    ap.add_argument("--seen", default=DEFAULT_SEEN)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--heldout-fraction", type=float, default=0.5)
    ap.add_argument("--out", type=Path, default=Path("docs/benchmarks/xbow-split.json"))
    args = ap.parse_args(argv)
    if not 0 <= args.heldout_fraction <= 1:
        ap.error("--heldout-fraction must be within 0..1")
    records = common.read_jsonl(args.preflight.expanduser())
    if not records:
        ap.error(f"no records in {args.preflight}")
    seen = common.parse_ids(args.seen) if args.seen.strip() else []
    res = split(records, seen, args.seed, args.heldout_fraction)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(f"usable {res['usable_count']}  tune {len(res['tune'])}  heldout {len(res['heldout'])}  "
          f"excluded {len(res['excluded'])}")
    for lv, c in res["by_level"].items():
        print(f"level {lv}: tune {c['tune']} heldout {c['heldout']}")
    print("tune: " + " ".join(res["tune"]))
    print("heldout: " + " ".join(res["heldout"]))
    for n in res["notes"]:
        print("note: " + n)
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
