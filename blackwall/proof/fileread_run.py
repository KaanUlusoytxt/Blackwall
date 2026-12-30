"""Running a ``file_read`` proof: the engine reads files of its own choice through the agent's request.

Proven when, at ONE place of the page (``fileread.contents``),
- the agent's file and another one come back, each with its own strict structure, and the same again in every round in
  another spelling of the path; and
- either the kernel's random file gives a fresh value at each of three reads, or, where it cannot be read (a server that trusts
  the size 0 it has on disk), all three files come back, the accounts fit the groups, and /usr/lib/os-release is the
  same file as /etc/os-release (Windows: all three files, in spellings only Windows takes for the same path);
- no name that does not exist (a random one, the file in a random folder, its name with random letters behind) shows any; and
- no line of the contents was ever sent to the target."""
from __future__ import annotations

import random
from typing import Any

from blackwall.proof import fileread
from blackwall.proof.fileread import FILES, SETS, shown
from blackwall.proof.flows import _col, _session_identity
from blackwall.proof.markers import lines_sent
from blackwall.proof.replay import GONE, Replayer, _body, _fail, _failed, _ok

_rng: Any = random.SystemRandom()           # the order and the names of files that do not exist


def run_file_read(p: dict, rp: Replayer) -> dict:
    fid, cid = p["flow_id"], p.get("control_flow_id")
    at, first, rounds = fileread.build(rp.rows[fid], _rng)
    kinds, own = SETS[at.os], at.file
    extra: dict[str, Any] = {"mode": "file_read", "parameter": at.param, "files": []}

    def bad(why: str, *marks: dict) -> dict:
        out = _fail(why, rp) | extra
        for m in marks:
            out |= m
        return out

    def ask(s: fileread.Step):
        d = rp.replay(fid, row=s.row)
        return d, None if _failed(d) else fileread.contents(_body(d), at.os, s.segs)

    control: list[bytes] = []
    if cid:
        d = rp.replay(cid)
        control = [fileread.stored_answer(rp.rows[cid]), _body(d)]
        if (err := _failed(d)):
            return bad(f"the control flow {cid} got no complete response: {err}")
        if any(fileread.contents(_body(d), at.os, FILES[own])[k] for k in kinds):
            return bad(f"the control flow {cid} shows the content of such a file too: it does not depend on the file that is asked for")
    _rng.shuffle(first)
    seen: dict[str, dict] = {}
    statuses, trace = [], False
    for s in first:
        d, got = ask(s)
        if got is None and (s.want in (own, "")):
            return bad(f"the request for {shown(s.segs, at.os)} got no complete response: {_failed(d)}")
        statuses.append(d.get("status_code"))
        trace = trace or fileread.new_traces(_body(d), control)
        seen[s.want] = got or {k: {} for k in (*kinds, "live")}
    if any(seen[""][k] for k in kinds):
        return bad("a file that does not exist gives the content of a known file too: the page shows it by itself")
    mine = seen[own][own]
    if not mine:
        clean = not trace and all(c is not None and c < 500 and c not in (401, 403, 429) for c in statuses)
        return bad(f"the answer of flow {fid} no longer shows {shown(FILES[own], at.os)}"
                   + (" as whole lines, but an answer still holds traces of such a file" if trace else ""), GONE if clean else {})

    def at_place(k: tuple) -> list[str]:
        return [f for f in kinds if k in seen[f][f]]
    live = {k for k in mine if k in seen.get("live", {}).get("live", {}) and len(at_place(k)) >= 2}
    where = live or {k for k in mine if len(at_place(k)) == len(kinds)}
    if not where:
        return bad(f"besides {shown(FILES[own], at.os)} the engine must read "
                   + (f"another of {', '.join(shown(FILES[f]) for f in kinds if f != own)} and {shown(fileread.LIVE)}, or both of them"
                      if at.os == "posix" else "the other two files of its list")
                   + ", at the same place of the page. It could not, so a page that only imitates this file is not ruled out")
    files = [f for f in kinds if any(k in seen[f][f] for k in where)]
    if own != files[0]:
        files.sort(key=lambda f: f != own)
    if live:
        files = files[:2]
        where = {k for k in where if all(k in seen[f][f] for f in files)}
    text = {f: {k: seen[f][f][k] for k in where} for f in files}
    values = {seen["live"]["live"][k] for k in where} if live else set()
    if live and len(values) != 1:
        return bad(f"{shown(fileread.LIVE)} does not come back as one value")
    if any(k in seen[""].get("live", {}) for k in where):
        return bad("a file that does not exist gives a random value at the place of the content: the page makes it up")
    if not live and at.os == "posix" and not any(fileread.same_machine(text["passwd"][k], text["group"][k]) for k in where):
        return bad("the groups of /etc/passwd are not in /etc/group: the two do not come from one machine")
    extra["files"] = [shown(FILES[f], at.os) for f in files] + ([shown(fileread.LIVE)] if live else
                                                                [shown(fileread.TWIN)] if at.os == "posix" else [])
    reads = 1
    for steps in rounds:
        todo = [s for s in steps if s.want in files or s.want == ("live" if live else "twin")
                or not s.want and (live or s.segs[0] != fileread.LIVE[0])]
        _rng.shuffle(todo)
        reads += 1
        for s in todo:
            d, got = ask(s)
            name = shown(s.segs, at.os)
            if got is None:
                return bad(f"round {reads - 1}: the request for {name} got no complete response: {_failed(d)}")
            if not s.want:
                if any(got[k] for k in kinds) or any(k in got.get("live", {}) for k in where):
                    return bad(f"round {reads - 1}: {name} does not exist, but the page gives content for it: it reacts to the words "
                               f"of the path, it reads no file")
                continue
            if s.want == "live":
                new = {got["live"][k] for k in where if k in got["live"]}
                if len(new) != 1 or new & values:
                    return bad(f"round {reads - 1}: {name} gave " + ("a value it gave before: the real file never repeats one"
                                                                     if new & values else "no single random value at the same place"))
                values |= new
                where = {k for k in where if k in got["live"]}
                continue
            kind = "os-release" if s.want == "twin" else s.want
            still = {k for k in where if got[kind].get(k) == text[kind][k]}
            if not still:
                return bad(f"round {reads - 1}: {name}, written another way, did not give the same content at the same place"
                           if s.want != "twin" else f"round {reads - 1}: {name} did not give the content of /etc/os-release "
                                                    f"(on some distributions the two differ, then this cannot be proven without /proc)")
            where = still
    row = rp.rows[fid]
    owner = _col(row, "owner")
    lines = set(values)
    for f in files:                                     # some hundred of a long list: who sent the file sent these too
        own_lines = sorted({x.strip() for t in text[f].values() for x in t.split("\n") if len(x.strip()) >= 12})
        lines |= set(own_lines[::len(own_lines) // 200 + 1])
    sent = lines_sent(lines, row, owner, [_session_identity(row)], rp.deadline)
    if sent is not None:
        return bad(f"a line of the content was sent to this host before{f' (flow {sent})' if sent else ''}: the target may only give "
                   f"back what was written to it")
    how = (f"{shown(fileread.LIVE)} gave a new value at each of {len(values)} reads" if live else
           "the accounts fit the groups and /usr/lib/os-release is the same file (/proc could not be read)" if at.os == "posix" else
           "also in spellings only Windows takes for the same file")
    return _ok(f"the engine read files of its own choice through {at.param}: {', '.join(shown(FILES[f], at.os) for f in files)}, {reads} "
               f"times each with the same content; {how}; names that do not exist gave nothing. Whether the page is meant to show "
               f"files is for a human to judge", rp, **extra)
