"""The boolean payload of a differential proof: evaluating its comparisons and building the engine's own probes."""
from __future__ import annotations

import html
import json
import os
import re
from typing import Optional
from urllib.parse import quote

from blackwall.proof.base import ProofError
from blackwall.proof.flows import (
    _cookie_diff, _cookies_of, _headers_of, _params_of, _plain_value, _plain_values, _scrub, _set_cookie, _shown,
    one_param_variant,
)

# -- differential: the four values are ONE boolean payload -----------------------------------------------------------
# A differential proves a BOOLEAN injection: the input is evaluated as a condition. So the true and false values must
# be the same payload (the "skeleton") in which only a comparison of two literals flips from evidently true to
# evidently false (1=1 / 1=2, 'a'='a' / 'a'='b', 7*7==49 / 7*7==50): each true value has a false twin that is the same
# text with one evaluable comparison flipped from true to false, and any two of the four values differ in at most
# DIFF_MAX_SPAN characters (after taking away their common start and end). Two different file names, an existing / a
# missing id, an empty / a filled value or a padded payload hold no such comparison, or differ outside it: they
# show only "another value, another page", which any parameter does. The engine evaluates the literals itself, so
# "true" and "false" are what the values say, not what the agent labels them.
DIFF_MAX_SPAN = 24          # characters a true and a false value (or the two trues, the two falses) may differ in
_B_NUM = r"-?\d{1,9}(?:\.\d{1,6})?"
_B_ARITH = rf"{_B_NUM}(?:\s*[-+*]\s*{_B_NUM}){{0,3}}"
_B_STR = r"'[^'\n]{0,32}'|\"[^\"\n]{0,32}\""
# x' OR 'a'='a : the application's own quote closes the last one (at the end of the value, or of an XML text node)
# (or of a multipart field: before the line break and the boundary)
_B_OPEN = r"'[^'\r\n<]{0,32}(?=$|<|\r?\n--)|\"[^\"\r\n<]{0,32}(?=$|<|\r?\n--)"
# what may stand before the left literal: no word character; a quoted one also right behind a keyword (q'AND'a'='a)
_B_BEFORE = (r"(?:(?<![\w.'\"\\])|(?i:(?<=\bAND)|(?<=\bOR)|(?<=\bXOR)|(?<=\bNOT)|(?<=\bWHERE)|(?<=\bHAVING))(?=['\"]))")
_B_GAP = r"(?:\s|/\*[^*]{0,20}\*/)*"               # whitespace or short SQL comments around the operator
_B_CMP = re.compile(rf"{_B_BEFORE}(?P<l>{_B_ARITH}|{_B_STR}){_B_GAP}"
                    rf"(?P<op>===|!==|==|!=|<>|<=|>=|=|<|>){_B_GAP}(?P<r>{_B_ARITH}|{_B_STR}|{_B_OPEN})(?![\w.])")
# constant conditions: LDAP absolute true / false filters (RFC 4526), XPath true() / false()
_B_CONST = re.compile(r"\(&\)|\(\|\)|(?<![\w.])(?:true|false)\(\)", re.I)


def _arith(text: str) -> Optional[float]:
    """The value of a literal like 7*7 or 3+4 (numbers and + - * only), None otherwise."""
    import ast
    try:
        node = ast.parse(text.replace(" ", ""), mode="eval").body
    except (SyntaxError, ValueError):
        return None

    def ev(n) -> float:
        if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)) and not isinstance(n.value, bool):
            return float(n.value)
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
            return -ev(n.operand)
        if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Sub, ast.Mult)):
            a, b = ev(n.left), ev(n.right)
            return a + b if isinstance(n.op, ast.Add) else a - b if isinstance(n.op, ast.Sub) else a * b
        raise ValueError
    try:
        return ev(node)
    except ValueError:
        return None


def _b_truth(left: str, op: str, right: str) -> Optional[bool]:
    """Whether ``left op right`` is evidently true / false whatever the interpreter; None when it depends on one
    (a number against a string, strings equal but for case: a case-insensitive collation)."""
    def val(t: str):
        if t[0] in "'\"":
            return "s", (t[1:-1] if len(t) >= 2 and t[-1] == t[0] else t[1:])
        return "n", _arith(t)
    (ka, a), (kb, b) = val(left), val(right)
    if ka != kb or a is None or b is None:
        return None
    if ka == "s":
        if a != b and a.lower() == b.lower():
            return None
        return {"=": a == b, "==": a == b, "===": a == b, "!=": a != b, "!==": a != b, "<>": a != b}.get(op)
    eq = abs(a - b) < 1e-9
    return {"=": eq, "==": eq, "===": eq, "!=": not eq, "!==": not eq, "<>": not eq,
            "<": a < b and not eq, ">": a > b and not eq, "<=": a < b or eq, ">=": a > b or eq}[op]


def _b_parts(text: str) -> list[tuple[int, int, bool, Optional[re.Match]]]:
    """Every literal comparison (match) and constant condition (match None) of ``text`` the engine can evaluate, in
    order, not overlapping: (start, end, truth, match)."""
    found = [(m.start(), m.end(), _b_truth(m["l"], m["op"], m["r"]), m) for m in _B_CMP.finditer(text)]
    found += [(m.start(), m.end(), m.group().lower() in ("(&)", "true()"), None) for m in _B_CONST.finditer(text)]
    out, pos = [], 0
    for s, e, t, m in sorted(found, key=lambda x: (x[0], x[1])):
        if s < pos or t is None:
            continue
        out.append((s, e, t, m))
        pos = e
    return out


def _b_shape(text: str) -> tuple[str, list[bool]]:
    """(skeleton, truths): ``text`` with every literal comparison the engine can evaluate replaced by one mark, and
    the truth of each, in order. A comparison it cannot evaluate stays text (so it must be identical everywhere)."""
    esc = lambda x: x.replace("\x00", "\x00n")      # noqa: E731 - a NUL of the value never reads as a mark
    out, pos, truths = [], 0, []
    for s, e, t, _m in _b_parts(text):
        out += [esc(text[pos:s]), "\x00c"]
        truths.append(t)
        pos = e
    out.append(esc(text[pos:]))
    return "".join(out), truths


def _span(a: str, b: str) -> int:
    """How many characters two values differ in once their common start and end are taken away (the longer side)."""
    p = 0
    while p < min(len(a), len(b)) and a[p] == b[p]:
        p += 1
    s = 0
    while s < min(len(a), len(b)) - p and a[-1 - s] == b[-1 - s]:
        s += 1
    return max(len(a) - p - s, len(b) - p - s)


# A template prints what an expression returns, so the page of 1{{1==1}} reads "1True", not like the original "1":
# the condition has to choose between nothing (true) and some text (false). With spaces around ==, which Jinja2 and
# Twig allow and Django needs. (original, true, true, false, false)
SSTI_EXAMPLE = ("1", "1{% if 1 == 1 %}{% else %}2{% endif %}", "1{% if 2 == 2 %}{% else %}2{% endif %}",
                "1{% if 1 == 2 %}{% else %}2{% endif %}", "1{% if 2 == 3 %}{% else %}2{% endif %}")
TRUE_ADDS_NOTHING = ("The payload must add nothing to the page when its condition is true: a template prints the result of "
                     f"{{{{1==1}}}}, so choose between nothing and some text instead, e.g. original {SSTI_EXAMPLE[0]}, "
                     f"true {SSTI_EXAMPLE[1]}, false {SSTI_EXAMPLE[3]}")
BOOLEAN_HOWTO = ("a differential proves a BOOLEAN injection: the four values must be ONE payload in which ONE comparison "
                 "of two literals is evidently true in both trues and evidently false in both falses, each value with "
                 "its own literals, everything else identical, e.g. a' AND 1=1-- / a' AND 2=2-- / a' AND 1=2-- / "
                 "a' AND 2=3-- (numbers, or quoted strings of letters / digits: 'a'='a' / 'a'='b'; 7*7==49 / 7*7==50), "
                 "and an original value without any comparison that each of the four values starts with (here a). "
                 f"Template injection: original {SSTI_EXAMPLE[0]}, values {' / '.join(SSTI_EXAMPLE[1:])} (a true "
                 "condition must add nothing to the page: 1{{1==1}} prints True and fails). The engine "
                 "then sends the same payload again with literals of its own (N=N and N=M; for two single numbers "
                 "also N<M and M<N). A value that only fetches other content (another file, page "
                 "or record) is no condition, and there is no proof kind for that at present (path traversal, file "
                 "include, template include): record it without a proof (a candidate), put what you saw in evidence, "
                 "and a human confirms it")
# LDAP (&) / (|) and XPath true() / false() have no literals the engine could replace with its own
_CONST_NO_PROBE = ("the condition that flips is a constant (LDAP (&) / (|), XPath true() / false()): it has no literals, so "
                   "the engine cannot send the same payload with fresh literals of its own to show that the difference "
                   "follows the truth of the condition, not the characters. XPath: use a literal comparison instead "
                   "(x' or 'a'='a / x' or 'a'='b). LDAP: there is no proof kind for it at present: record it without a "
                   "proof (a candidate), put what you saw in evidence, and a human confirms it")
PROBE_ROUNDS = 3            # the engine's own probes are sent this many times, each round with fresh literals


_PROBE_LABELS = ("engine probe: the comparison with fresh literals that make it TRUE",
                 "engine probe: the comparison with fresh literals that make it FALSE",
                 "engine probe 2: the same two fresh numbers in the order that makes it TRUE",
                 "engine probe 2: the same two fresh numbers in the order that makes it FALSE")


def _added_to_one(rows: dict, pname: str, oid: int, ids: tuple) -> bool:
    """Parameter ``pname`` is sent several times (id=1&id=5, a JSON array) and in every flow of ``ids`` the SAME one of
    its values, and only that one, is the original's with something added. No comparison may reach from one value into
    the next (they are read as one text elsewhere; the target never reads them so)."""
    orig = _plain_values(rows[oid], pname)
    where = set()
    for i in ids:
        vals = _plain_values(rows[i], pname)
        changed = [n for n, (a, b) in enumerate(zip(orig, vals)) if a != b]
        if len(vals) != len(orig) or len(changed) != 1 or not vals[changed[0]].startswith(orig[changed[0]]):
            return False
        where.add(changed[0])
        spans, pos = [], 0
        for v in vals:
            spans += [(pos + s, pos + e) for s, e, _t, _m in _b_parts(v)]
            pos += len(v) + 1
        if spans != [(s, e) for s, e, _t, _m in _b_parts("\n".join(vals))]:
            return False
    return len(where) == 1


def _added_to_body(orig: str, vals: list[str]) -> bool:
    """Every value is the opaque body ``orig`` (XML, multipart, text) with one piece added at the same place in all: a
    closing tag or a boundary follows the field, so the whole body cannot start with the original one."""
    p = min(len(os.path.commonprefix([orig, v])) for v in vals)
    s = min(len(os.path.commonprefix([orig[::-1], v[::-1]])) for v in vals)
    return p + s >= len(orig) and all(len(v) > len(orig) for v in vals)


def _check_boolean(proof: dict, rows: dict, pname: str) -> dict:
    """The static rule of a differential (above). -> {pname, true, k}: the true flow the engine builds its own probe
    from and the index of its comparison that flips. Raises ProofError."""
    trues, falses = proof["true_flow_ids"], proof["false_flow_ids"]
    vals = {i: _plain_value(rows[i], pname) for i in (*trues, *falses)}
    parts = {i: _b_parts(v) for i, v in vals.items()}
    shapes = {i: _b_shape(v) for i, v in vals.items()}
    oid = proof.get("original_flow_id")
    ov = _plain_value(rows[oid], pname) if oid in rows else None
    q = lambda i: _scrub(repr(_shown(pname, vals[i], ov)))[:70]          # noqa: E731
    qo = _scrub(repr(_shown(pname, ov or "", ov)))[:70]
    name = pname.split(":", 1)[-1]

    def flips(t: int, f: int) -> tuple[Optional[int], str]:
        """(index of THE comparison that flips, "") when the false value is the true one with exactly one comparison
        flipped from true to false and nothing else changed; else (None, what is wrong)."""
        (st, tt), (sf, tf) = shapes[t], shapes[f]
        if st != sf or len(tt) != len(tf):
            return None, "outside"
        ks = [n for n, (a, b) in enumerate(zip(tt, tf)) if a != b]
        if len(ks) > 1:
            return None, "several"
        if len(ks) == 1 and tt[ks[0]] and not tf[ks[0]]:
            return ks[0], ""
        return None, "evidently"

    # each true has its own false twin: the same skeleton, one comparison flipped (t1/f1 and t2/f2, either pairing);
    # the twins may differ from each other in a few characters (below)
    t1, t2 = trues
    f1, f2 = falses
    pairings = (((t1, f1), (t2, f2)), ((t1, f2), (t2, f1)))
    good = next(((x, y) for x, y in pairings if flips(*x)[0] is not None and flips(*y)[0] is not None), None)
    if good is None:
        whys = {flips(t, f)[1] for t in trues for f in falses}
        if "several" in whys and "evidently" not in whys:
            raise ProofError(f"more than one comparison in {name} changes between a true and a false value ({q(t1)}, "
                             f"{q(t2)} vs {q(f1)}, {q(f2)}): exactly ONE comparison may flip from true to false, the "
                             f"others must stay as they are: {BOOLEAN_HOWTO}")
        if "evidently" in whys or "several" in whys:
            raise ProofError(f"no literal comparison in {name} is evidently true in both trues and evidently false in "
                             f"both falses ({q(t1)}, {q(t2)} vs {q(f1)}, {q(f2)}): {BOOLEAN_HOWTO}")
        raise ProofError(f"the true and false values of {name} ({q(t1)}, {q(t2)} vs {q(f1)}, {q(f2)}) differ outside "
                         f"a literal comparison the engine can evaluate: {BOOLEAN_HOWTO}")
    for a, b in [(t, f) for t in trues for f in falses] + [tuple(trues), tuple(falses)]:
        if (w := _span(vals[a], vals[b])) > DIFF_MAX_SPAN:
            raise ProofError(f"the values of {name} in flows {a} and {b} differ in {w} characters (at most "
                             f"{DIFF_MAX_SPAN}: only the condition may change, not the size of the payload): "
                             f"{BOOLEAN_HOWTO}")
    flip = {}
    for t, f in good:
        k = flips(t, f)[0]
        flip[t] = flip[f] = k
    for i in (t1, *falses):
        if parts[i][flip[i]][3] is None:
            raise ProofError(_CONST_NO_PROBE)

    # each value its own literals: 1=1 and 1==1 are the same condition twice (a value read as a number reads 1 both
    # times), so they show nothing the first one did not
    def lits(i: int) -> tuple[str, str]:
        m = parts[i][flip[i]][3]
        return (m["l"].replace(" ", ""), m["r"].replace(" ", "")) if m else ("", "")
    for a, b, what in ((t1, t2, "true"), (f1, f2, "false")):
        if lits(a) == lits(b):
            raise ProofError(f"the two {what} values of {name} ({q(a)}, {q(b)}) compare the same literals "
                             f"{lits(a)[0]!r} and {lits(a)[1]!r}: each value needs its own pair (1=1 and 2=2, "
                             f"1=2 and 2=3), so that the literals themselves cannot be what the page reacts to: "
                             f"{BOOLEAN_HOWTO}")
    # the original value holds no condition: an answer that already reacts to a comparison in it (a filter that
    # blocks 3=3) says nothing about the true / false values built from it
    if ov is not None:
        if _b_parts(ov):
            raise ProofError(f"the original value of {name} ({qo}) already holds a comparison or "
                             f"condition the engine evaluates: the original must be a plain value (the true and "
                             f"false values add the condition to it). Send the request again with a plain value such "
                             f"as 1 as the original, and four new values that are this plain value with the condition "
                             f"after it: {BOOLEAN_HOWTO}")
        # ... and the four values are that original with the condition ADDED: an unrelated original (<script>, a
        # word a filter blocks) says nothing about how the page answers the payload
        if pname == "body" and ov and not _added_to_body(ov, list(vals.values())):
            raise ProofError(f"the four bodies are not the original body with ONE piece added at the same place: each "
                             f"must be the original with the condition added after the field's value "
                             f"(<id>1</id> / <id>1 AND 1=1</id>), every other byte the same (a multipart boundary too): "
                             f"{BOOLEAN_HOWTO}")
        if ov and pname != "body" and not _added_to_one(rows, pname, oid, (*trues, *falses)) and (bad := [i for i in (*trues, *falses) if not vals[i].startswith(ov)]):
            raise ProofError(f"the {'true' if bad[0] in trues else 'false'} value of {name} ({q(bad[0])}) does not start "
                             f"with the original value ({qo}): each of the four values must be the "
                             f"original with the condition added to it (1 / 1 AND 1=1, bob / bob' AND 'a'='a): "
                             f"{BOOLEAN_HOWTO}")
    info = {"pname": pname, "true": t1, "k": flip[t1]}
    _probe_rows(rows, info, None)           # raises when the engine cannot build its own probe from this payload
    return info


def _probe_pieces(m: re.Match, want: bool, rng) -> Optional[list[tuple[int, int, str]]]:
    """The literals of comparison ``m`` (positions in its value) replaced by fresh ones that make it ``want``:
    [(start, end, new text)]. Numbers get random numbers (6 digits; 3 inside a product), quoted strings random
    letters. ``rng`` None: placeholders (NNNNNN / MMMMMM) for the approval text. None when this comparison has no
    literal the engine can replace (an empty string, a decimal, both sides sums)."""
    l, r, op = m["l"], m["r"], m["op"]
    ls, rs = m.start("l"), m.start("r")
    if l[0] in "'\"" or r[0] in "'\"":
        def inner(t: str, s: int) -> Optional[tuple[int, int]]:
            stop = len(t) - 1 if len(t) >= 2 and t[-1] == t[0] else len(t)
            return (s + 1, s + stop) if re.fullmatch(r"[A-Za-z0-9]{1,32}", t[1:stop]) else None
        cl, cr = inner(l, ls), inner(r, rs)
        if not cl or not cr:
            return None
        for _ in range(50):
            a = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(6)) if rng else "nnnnnn"
            b = a if want == (op in ("=", "==", "===")) else (
                "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(6)) if rng else "mmmmmm")
            nl = l[:cl[0] - ls] + a + l[cl[1] - ls:]
            nr = r[:cr[0] - rs] + b + r[cr[1] - rs:]
            if rng is None or _b_truth(nl, op, nr) is want:
                return [(cl[0], cl[1], a), (cr[0], cr[1], b)]
        return None
    if "." in l or "." in r:
        return None
    runs_l = [(ls + x.start(), ls + x.end()) for x in re.finditer(r"\d+", l)]
    runs_r = [(rs + x.start(), rs + x.end()) for x in re.finditer(r"\d+", r)]
    if len(runs_r) == 1:
        free, fixed, fixed_left = runs_l, runs_r[0], False
    elif len(runs_l) == 1:
        free, fixed, fixed_left = runs_r, runs_l[0], True
    else:
        return None
    width = 3 if "*" in l + r else 6
    if rng is None:
        return [(s, e, "N" * width) for s, e in free] + [(fixed[0], fixed[1], ("N" if want else "M") * 6)]
    text, base = m.group(), m.start()

    def put(pieces) -> str:
        out = text
        for s, e, new in sorted(pieces, reverse=True):
            out = out[:s - base] + new + out[e - base:]
        return out
    for _ in range(50):
        pieces = [(s, e, str(rng.randint(10 ** (width - 1), 10 ** width - 1))) for s, e in free]
        mm = _B_CMP.fullmatch(put(pieces))
        v = _arith(mm["r"] if fixed_left else mm["l"]) if mm else None
        if v is None or v != int(v):
            continue
        neg = (l if fixed_left else r).lstrip().startswith("-")
        d = rng.randint(1, 99999)
        for x in (int(v), int(v) + d, int(v) - d):
            if (x < 0) != neg or x == 0 and neg:
                continue
            got = pieces + [(fixed[0], fixed[1], str(abs(x)))]
            mm = _B_CMP.fullmatch(put(got))
            if mm and _b_truth(mm["l"], op, mm["r"]) is want:
                return got
    return None


def _with_value(row, pname: str, plain: str, pieces: list[tuple[int, int, str]]):
    """A copy of ``row`` whose parameter ``pname`` reads ``plain`` with ``pieces`` replaced, every other parameter
    unchanged. The replaced characters are letters and digits, which no URL / JSON / HTML encoding changes, so the same
    characters are replaced in the raw URL / body, at the place that decodes to the right value (tried in turn). None
    when there is none."""
    cur, text = dict(row), plain
    others = {k: v for k, v in _params_of(row).items() if k != pname}
    alnum = re.compile(r"[A-Za-z0-9]+")
    for s, e, new in sorted(pieces, reverse=True):
        old, want = text[s:e], text[:s] + new + text[e:]
        if alnum.fullmatch(old) and alnum.fullmatch(new):
            forms = [(old, new)]
        else:                           # an operator: in the encoding it has in the raw request (an XML body: &lt;)
            encs = _OP_ENCODINGS[::-1] if pname == "body" else _OP_ENCODINGS
            forms = list(dict.fromkeys((f(old), f(new)) for f in encs))
        hit = None
        if pname.startswith("cookie:"):
            hit = _in_cookie(cur, pname, forms, want, others)
            if hit is None:
                return None
            cur, text = hit, want
            continue
        for (fo, fn), field in [(x, y) for x in forms for y in ("url", "req_body")]:
            hay = cur[field]
            if not hay or hit is not None:
                continue
            isb = isinstance(hay, (bytes, bytearray))
            hay = bytes(hay) if isb else str(hay)
            needle, repl = (fo.encode(), fn.encode()) if isb else (fo, fn)
            if field == "url" and fo == old and re.search("[<>]", new) and not re.search("[<>]", hay):
                repl = quote(new, safe="")          # no raw < where the agent sent none: strict servers answer 400
            pos, tries = hay.find(needle), 0
            while pos >= 0 and tries < 500 and hit is None:
                if isb and pname == "body" and "<" in new and not alnum.fullmatch(new) \
                        and (repl != b"<") != _in_markup(row, hay, pos) and repl in (b"<", b"&lt;"):
                    pos, tries = hay.find(needle, pos + 1), tries + 1
                    continue
                cand = dict(cur, **{field: hay[:pos] + repl + hay[pos + len(needle):]})
                if _plain_value(cand, pname) == want and \
                        {k: v for k, v in _params_of(cand).items() if k != pname} == others:
                    hit = cand
                pos, tries = hay.find(needle, pos + 1), tries + 1
        if hit is None:
            return None
        cur, text = hit, want
    return cur


def _in_markup(row, body: bytes, pos: int) -> bool:
    """Whether the target reads entities at ``pos`` of an opaque body: in XML / HTML text (the body's, or that of the
    multipart field ``pos`` is in), not in plain text and not in a CDATA section."""
    ctype = next((v for k, v in _headers_of(row) if k.lower() == "content-type"), "")
    if (m := re.search(r"multipart/.*?boundary=\"?([^\";]+)", ctype, re.I)):
        start = max(body.rfind(b"--" + m[1].strip().encode("utf-8", "replace"), 0, pos), 0)
        head = re.compile(rb"\r?\n\r?\n").search(body, start)
        start = head.end() if head and head.end() <= pos else pos
        markup = False
    else:
        start, markup = 0, bool(re.search(r"[/+](?:xml|html)\b", ctype, re.I))
    if not markup and not body[start:pos].removeprefix(b"\xef\xbb\xbf").lstrip().startswith(b"<"):
        return False
    return body.rfind(b"<![CDATA[", start, pos) <= body.rfind(b"]]>", start, pos)


def _in_cookie(cur, pname: str, forms: list[tuple[str, str]], want: str, others: dict) -> Optional[dict]:
    """``_with_value``'s step for a cookie parameter: ``forms`` (old, new) replaced in the cookie's raw value at the
    place that makes it read ``want``, nothing else changed (query / body parameters ``others``, every other cookie
    and header). None when there is no such place."""
    name = pname.split(":", 1)[1]
    raw = next((v for k, v in (_cookies_of(cur) or []) if k == name), None)
    if raw is None:
        return None
    for fo, fn in forms:
        pos, tries = raw.find(fo), 0
        while pos >= 0 and tries < 500:
            cand = _set_cookie(cur, name, raw[:pos] + fn + raw[pos + len(fo):])
            if cand is not None and _plain_value(cand, pname) == want and \
                    {k: v for k, v in _params_of(cand).items() if k != pname} == others and \
                    [n for n, _a, _b in (_cookie_diff(cur, cand)[0] or [("?", "", "")])] in ([name], []):
                return cand
            pos, tries = raw.find(fo, pos + 1), tries + 1
    return None


def _order_pieces(m: re.Match, want: bool, rng, nm: tuple[str, str]) -> Optional[list[tuple[int, int, str]]]:
    """The second probe of a comparison of two single numbers: the SAME two fresh numbers ``nm`` (N < M) on both
    probes, only their order swapped, with an ordering operator (the proof's own when it is one, else ``<``):
    ``N<M`` true, ``M<N`` false. Both carry the same tokens, so a page that reacts to how many different terms the
    value holds (a search that lists its distinct terms) answers both alike. None when it cannot read ``want``."""
    l, r, op = m["l"], m["r"], m["op"]
    rl, rr = list(re.finditer(r"\d+", l)), list(re.finditer(r"\d+", r))
    if len(rl) != 1 or len(rr) != 1 or "." in l + r:
        return None
    new_op = op if op in ("<", ">", "<=", ">=") else "<"
    ls, rs = m.start("l"), m.start("r")
    for a, b in (nm, nm[::-1]):
        nl, nr = l[:rl[0].start()] + a + l[rl[0].end():], r[:rr[0].start()] + b + r[rr[0].end():]
        if rng is None and (a, b) == (nm if want else nm[::-1]) or rng is not None and _b_truth(nl, new_op, nr) is want:
            out = [(ls + rl[0].start(), ls + rl[0].end(), a), (rs + rr[0].start(), rs + rr[0].end(), b)]
            if new_op != op:
                out.append((m.start("op"), m.end("op"), new_op))
            return out
    return None


# the encodings an operator character may have in the raw request (tried in turn; the decoded value decides)
_OP_ENCODINGS = (lambda x: x, lambda x: quote(x, safe=""), lambda x: quote(x, safe="").lower(),
                 lambda x: quote(quote(x, safe=""), safe=""), lambda x: quote(quote(x, safe=""), safe="").lower(),
                 lambda x: html.escape(x, quote=False))


def _probe_rows(rows: dict, info: dict, rng) -> list[dict]:
    """The engine's own probe of a differential, built from the first true flow's flipping comparison: (1) fresh
    literals, once true (N=N) and once false (N=M); (2) for a comparison of two single numbers also the same two
    fresh numbers in both orders (N<M true, M<N false). ``rng`` None: placeholders, for the plan / approval text.
    Raises ProofError when it cannot be built."""
    t, pname = info["true"], info["pname"]
    plain = _plain_value(rows[t], pname)
    _s, _e, _t, m = _b_parts(plain)[info["k"]]
    why = (f"the engine cannot build its own probe from the comparison {_scrub(m.group() if m else '')!r} of "
           f"{pname.split(':', 1)[-1]} (it replaces the literals with fresh ones: numbers without decimals, quoted "
           f"strings of letters / digits, one side a single number; two single numbers also in both orders with < "
           f"or the proof's own ordering operator): {BOOLEAN_HOWTO}")
    plans = [(want, label, _probe_pieces(m, want, rng) if m else None) for want, label in zip((True, False), _PROBE_LABELS)]
    numeric = m is not None and m["l"][0] not in "'\"" and m["r"][0] not in "'\""
    if numeric and len(re.findall(r"\d+", m["l"])) == 1 and len(re.findall(r"\d+", m["r"])) == 1:
        if rng is None:
            nm = ("N" * 6, "M" * 6)
        else:
            a, b = sorted(rng.sample(range(100000, 1000000), 2))
            nm = (str(a), str(b))
        plans += [(want, label, _order_pieces(m, want, rng, nm)) for want, label in zip((True, False), _PROBE_LABELS[2:])]
    out = []
    for want, label, pieces in plans:
        row = _with_value(rows[t], pname, plain, pieces) if pieces else None
        if row is None:
            raise ProofError(why)
        row["id"] = -abs(int(rows[t]["id"])) if "id" in row else -t
        row["_label"] = label
        _fit_length(row)
        if rng is not None:                 # the value the target gets reads as intended, and nothing else changed
            st, tt = _b_shape(_plain_value(rows[t], pname))
            sp, tp = _b_shape(_plain_value(row, pname))
            if sp != st or tp != [want if n == info["k"] else x for n, x in enumerate(tt)]:
                raise ProofError(f"the engine's own probe of {pname.split(':', 1)[-1]} did not read as intended")
        out.append(row)
    return out


def _fit_length(row: dict) -> None:
    """A request the engine built with another body: its Content-Length header (if it has one) says the size of
    THAT body, so the approval line and the request agree (the probe's literals have the width of its placeholders,
    so the approval text stays the same for every run)."""
    hs = _headers_of(row)
    if any(k.lower() == "content-length" for k, _ in hs):
        n = str(len(row.get("req_body") or b""))
        row["req_headers"] = json.dumps([[k, n if k.lower() == "content-length" else v] for k, v in hs])


def _diff_info(proof: dict, rows: dict) -> dict:
    """``_check_boolean``'s result for a proof whose flows were already checked."""
    ch, _ = one_param_variant(rows[proof["original_flow_id"]], rows[proof["true_flow_ids"][0]], cookies=True)
    if not ch:
        raise ProofError("the true flow is not the original flow with one parameter value changed")
    return _check_boolean(proof, rows, ch[0])
