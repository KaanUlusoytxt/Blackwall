"""The bytes of a ``smuggling`` proof: which ambiguity the agent's raw attack uses, and the engine's own harmless version of it.

The engine never sends the agent's hidden request. It takes from the flow the method and path, the Host, the spelling of the two
framing headers and a few plain ones (``_KEPT``), and writes everything else itself: the chunked body, the lengths and the hidden
request, a complete GET of a random path or of the ordinary page. Whatever it cannot rebuild for certain is refused, and what it
built is read once more in every way the send checks know (``_only``) before it may be sent.
"""
from __future__ import annotations

import base64
import re
import secrets
from typing import NamedTuple
from urllib.parse import urlsplit

from blackwall.proof.base import ProofError

ROUNDS = 3                      # attack rounds of each of the two ways round
CONTROLS = 2                    # rounds without the ambiguity, of each of the two ways round
FILLERS = 2                     # at most so many ordinary requests before an attack round (a random number)
SAMPLES = (4, 3)                # direct requests before anything else: an unknown path, the ordinary request
START_PAUSE = 15.0              # quiet seconds before the one second try of them: the agent's own attack may still be felt
PAUSES = (0.0, 12.0, 30.0)      # quiet seconds before each look whether the normal answers are back
FIRST = 4                       # bytes of the request behind that go out first, alone ("GET ")
PLACE = "random-path-000000"    # stands for the random path until a request is sent (same length)

_METHOD = re.compile(rb"([A-Z]{3,20}) (/[\x21-\x7e]*) HTTP/1\.1")
_CL_LINE = re.compile(rb"(?i)(content-length:[ \t]*)([0-9]{1,9})([ \t]*)")
_BLANK = re.compile(rb"\n\r?\n")
_TE = re.compile(rb"(?i)transfer[-_ ]?encoding")
_GAP = rb"[ \t\x0b\x0c]*+"           # (old servers took a vertical tab or a form feed for a blank)
_WORD = rb"[\"']?[A-Za-z0-9_-]{0,20}+[\"']?"
_TE_VALUE = _GAP + _WORD + rb"(?:" + _GAP + rb"[,;]" + _GAP + _WORD + rb"){0,3}+" + _GAP
_TE_LINE = re.compile(rb"(?i)[\x0b\x0c]?transfer[-_ ]?encoding" + _GAP + rb":" + _TE_VALUE)
_TE_FOLD = re.compile(rb"[ \t]" + _TE_VALUE)                           # ``Transfer-Encoding:`` / ``<blank>chunked``
_TE_UNDER = re.compile(rb"[ \t]" + _GAP + _TE_LINE.pattern[4:], re.I)  # ``X: y`` / ``<blank>Transfer-Encoding: chunked``
_KEPT = re.compile(rb"(?i)(?:content-type|accept|accept-language|user-agent):[ \t]*[\x20-\x7e]{0,300}|connection:[ \t]*keep-alive[ \t]*")
_HIDDEN_BREAK = re.compile(rb"(?i)%(?:25)*0[ad]|%(?:25)*u000[ad]|%(?:25)*c4%(?:25)*8[ad]|\\[rn]")
_NO_BODY = b"0\r\n\r\n"         # an empty chunked body: the only one the engine sends
_TAIL = b"\r\n0\r\n\r\n"        # what a chunked body still has behind the hidden request


class Attack(NamedTuple):
    """Everything one verification sends, ``PLACE`` in place of the random path."""
    form: str                   # CL.TE | TE.CL | CL.0
    host: str
    follow_path: str
    attack: bytes               # the ambiguous request, a GET of the random path hidden in it; ``ordinary`` follows
    reverse: bytes              # the same with a GET of ``follow_path`` hidden in it; ``unknown`` follows
    control: bytes              # ``attack`` without the ambiguity
    control_reverse: bytes      # ``reverse`` without the ambiguity
    agreeing: bytes             # the outer head with a body both ways of reading agree on, and a GET of the random path behind it
    ordinary: bytes             # GET ``follow_path``
    unknown: bytes              # GET of the random path
    left_out: tuple[str, ...]   # the names of the header lines of the flow that are not sent
    own_headers: tuple[str, ...]        # the names of the user's global headers: they are in every request
    note: str                   # about the global headers


def fill(data: bytes, name: str) -> bytes:
    return data.replace(PLACE.encode(), name.encode())


def new_name() -> str:
    return secrets.token_hex(len(PLACE) // 2)


def is_smuggling(vuln_class: str) -> bool:
    words = re.sub(r"[^a-z0-9]+", " ", (vuln_class or "").lower())
    return "request smuggling" in words or "desync" in words


def _send_request(row, payloads: list[bytes]):
    """The raw send of ``payloads`` to where ``row`` went, as the send_raw endpoint takes it."""
    from blackwall.web import raw_routes
    return raw_routes.RawSendRequest(
        host=str(row["host"]), port=int(row["port"]), tls=str(row["scheme"]).lower() == "https", sequential=True,
        payloads_base64=[base64.b64encode(p).decode("ascii") for p in payloads])


def _shown(name: bytes) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "?", name.decode("latin-1"))[:40] or "?"


def _lines(head: bytes) -> tuple[list[bytes], list[bytes], bytes, bytes, tuple[str, ...]]:
    """(the lines the engine keeps, the same without Transfer-Encoding or [] if there is none, the Content-Length line, the Host
    value, the names of the lines left out) of an outer head."""
    odd = ("the request head holds a control character, a bare CR or LF or a byte outside ASCII: how it is read is not certain, so "
           "the engine does not send it")
    if re.search(rb"[^\t\x0b\x0c\x20-\x7e]", head.replace(b"\r\n", b"")):
        raise ProofError(odd)
    lines = head.split(b"\r\n")
    kept, plain, out = [lines[0]], [lines[0]], []
    length_line = host = b""
    units = re.sub(rb"\r\n(?=[ \t])", b"\n", b"\r\n".join(lines[1:])).split(b"\r\n") if lines[1:] else []
    for unit in units:                                       # a header line with the folded lines under it (LF between them here)
        first, *folded = unit.split(b"\n")
        name = first.partition(b":")[0]
        if folded:
            if _TE_LINE.fullmatch(first) and len(folded) == 1 and _TE_FOLD.fullmatch(folded[0]):
                kept.append(b"\r\n".join((first, *folded)))
            elif len(folded) == 1 and _TE_UNDER.fullmatch(folded[0]) and not re.search(
                    rb"(?i)content[-_]?length|host|encoding|[\x0b\x0c]", first):
                kept.append(b"X: y\r\n" + folded[0])         # (the line above it only has to be there)
                out.append(_shown(name))
            else:
                raise ProofError("a folded line stands in the request head: the engine takes one only to spell Transfer-Encoding "
                                 "(its value alone on the folded line, or the whole of it under another header)")
        elif _TE.search(name):
            if not _TE_LINE.fullmatch(unit):
                raise ProofError("the engine cannot rebuild this spelling of the Transfer-Encoding line for certain: it takes the name, "
                                 "blanks around it and up to four words such as chunked or identity")
            kept.append(unit)
        elif re.search(rb"[\x0b\x0c]", unit):
            raise ProofError(odd)
        elif re.search(rb"(?i)content[-_]?length", unit):
            if length_line or not _CL_LINE.fullmatch(unit):
                raise ProofError(("the attack has more than one Content-Length line" if length_line else
                                  "the Content-Length line of the attack is not written plainly") + _COVERED)
            length_line = unit
            kept.append(unit)
            plain.append(unit)
        elif re.match(rb"(?i)[^:]*\bhost[ \t]*:", unit) and not re.match(rb"(?i)x-", unit):
            if host or not (m := re.fullmatch(rb"(?i)host:[ \t]*([\x21-\x7e]+)[ \t]*", unit)):
                raise ProofError(_ONE_HOST)
            host = m.group(1)
            kept.append(b"Host: " + host)
            plain.append(b"Host: " + host)
        elif re.match(rb"(?i)connection[ \t]*:.*\bclose\b", unit):
            raise ProofError("the attack asks for Connection: close: the ordinary request behind it has to go over the same "
                             "connection. Send the attack without that line")
        elif re.match(rb"(?i)(?:expect|upgrade)[ \t]*:", unit):
            raise ProofError("the attack carries Expect or Upgrade: how the body is read then is another question")
        elif _KEPT.fullmatch(unit):
            kept.append(unit)
            plain.append(unit)
        else:
            out.append(_shown(name))
    if not length_line:
        raise ProofError("the attack has no Content-Length line" + _COVERED)
    if not host:
        raise ProofError(_ONE_HOST)
    return kept, plain if len(kept) > len(plain) else [], length_line, host, tuple(dict.fromkeys(out))


_COVERED = (": this proof covers CL.TE, TE.CL (also with an oddly written Transfer-Encoding) and CL.0 with one plain "
            "Content-Length")
_ONE_HOST = "the attack needs exactly one plain Host line: the engine's own requests take their Host from it"


def _with_length(lines: list[bytes], length_line: bytes, n: int) -> bytes:
    m = _CL_LINE.fullmatch(length_line)
    new = m.group(1) + str(n).encode() + m.group(3)
    return b"\r\n".join(new if x is length_line else x for x in lines) + b"\r\n\r\n"


def _chunks_end(body: bytes, fid: int, more: str) -> tuple[int, int]:
    """(where the chunked body ends, where its first size line ends). Only a plain one: no extension, no trailer."""
    at = first = 0
    while True:
        end = body.find(b"\r\n", at)
        size = re.fullmatch(rb"[0-9a-fA-F]{1,8}", body[at:end]) if end >= 0 else None
        if size is None:
            raise ProofError(f"the body of flow {fid} is not a complete, plain chunked body{more} (a size line is a hexadecimal "
                             f"number and CR LF, without an extension): where the chunked reading ends is not known")
        n, first = int(size.group(), 16), first or end + 2
        at = end + 2 + n
        if body[at:at + 2] != b"\r\n":
            raise ProofError(f"the chunked body of flow {fid} " + ("has a trailer or does not end with an empty line" if not n else
                             "is not complete, or a chunk is longer than its size line says") + f"{more}: the engine does not "
                             f"send such a body")
        at += 2
        if not n:
            return at, first


_LINES = re.compile(rb"(?i)|[0-9a-f]{1,8}|host:[ \t]*[\x21-\x7e]+|x: y|" + _METHOD.pattern + rb"|" + _CL_LINE.pattern[4:] + rb"|" +
                    _KEPT.pattern[4:])


def _only(name: str, wire: bytes, ours: frozenset[str], *targets: str) -> None:
    """The last look at what was built. Raise unless every line of it is of a kind the engine sends (``ours``: the names of the
    user's global headers), and the only requests that can be read in it, in any way, are GETs of ``targets`` and its own first
    line."""
    from blackwall import hostguard
    for line in wire.split(b"\r\n"):
        if not (_LINES.fullmatch(line) or _TE_LINE.fullmatch(line) or _TE_FOLD.fullmatch(line) or _TE_UNDER.fullmatch(line)
                or line.partition(b":")[0].decode("latin-1").strip().lower() in ours):
            raise ProofError(f"the engine's version of the attack ({name}) holds a line it does not send "
                             f"({_shown(line.partition(b':')[0])}): it is not sent")
    line = wire.partition(b"\r\n")[0].decode("latin-1").split(" ")
    want = {(line[0], line[1])} | {("GET", t) for t in targets}
    try:
        seen = {(r.method, r.target) for _text, r, _decoded in hostguard.stream_requests(wire)}
    except hostguard.TooMuchPacked as exc:
        raise ProofError(f"the engine's version of the attack ({name}) cannot be read for certain: {exc}")
    if seen != want:
        odd = ", ".join(sorted(f"{m} {t}"[:80] for m, t in seen ^ want)[:3])
        raise ProofError(f"the engine's version of the attack ({name}) could be read as other requests than its own ({odd}): it is "
                         f"not sent. Send the attack with a plainer path and plainer headers")


def follow_path(row) -> str:
    """The path and query of the follow-up flow: nothing else of it is used."""
    u = urlsplit(str(row["url"]))
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    if str(row["method"]).upper() != "GET" or not re.fullmatch(r"/[\x21-\x7e]*", path):
        raise ProofError("proof.followup_flow_id must be a plain GET: the engine sends its path as an ordinary request")
    return path


def build(proof: dict, rows: dict) -> Attack:
    """The engine's version of the attack in ``proof``'s raw flow. Raises ProofError with the precise reason."""
    from blackwall import config
    from blackwall.web import raw_routes
    fid = proof["flow_id"]
    row = rows[fid]
    path = follow_path(rows[proof["followup_flow_id"]]) if proof.get("followup_flow_id") else "/"
    wire = bytes(row["req_body"] or b"")

    def sent(data: bytes) -> tuple[bytes, str]:
        """``data`` as send_raw sends it: with the global headers."""
        try:
            payloads, note = raw_routes.agent_payloads(_send_request(row, [data]))
        except ValueError as exc:
            raise ProofError(f"flow {fid} cannot be rebuilt: {exc}")
        return payloads[0], note
    if PLACE.encode() in wire or PLACE in path:
        raise ProofError(f"flow {fid} holds the text {PLACE}, which the engine uses for its own path")
    end = wire.find(b"\r\n\r\n")
    blank = _BLANK.search(wire)
    if end < 0 or blank is None or blank.start() != end + 1:
        raise ProofError(f"the first request head of flow {fid} does not end with one plain empty line (CR LF CR LF)")
    head, rest = wire[:end], wire[end + 4:]
    first = _METHOD.fullmatch(head.partition(b"\r\n")[0])
    if not first or first.group(1) in (b"HEAD", b"CONNECT", b"TRACE"):
        raise ProofError(f"flow {fid} must begin with 'METHOD /path HTTP/1.1' (not HEAD, CONNECT or TRACE)")
    for target in (first.group(2), path.encode()):
        if _HIDDEN_BREAK.search(target):
            raise ProofError("a path of the attack or the follow-up holds an encoded line break: a server that decodes it could "
                             "read a request in it. Use a plain path")
    lines, plain, length_line, host, left_out = _lines(head)
    n = int(_CL_LINE.fullmatch(length_line).group(2))

    def get(target: str, more: str = "") -> bytes:
        text = (f"GET {target} HTTP/1.1\r\nHost: {host.decode('latin-1')}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n"
                f"{more}\r\n").encode("latin-1")
        return sent(text)[0]
    unknown, ordinary = get(f"/{PLACE}"), get(path)
    split = "" if len(rest) >= n else (f" (its Content-Length says {n}, the flow holds {len(rest)} behind the head; one write "
                                       f"is one flow, so send the whole attack in one write)")
    if plain:                                            # there is a Transfer-Encoding line, in whatever spelling
        chunk_end, first_line = _chunks_end(rest, fid, split)
        if n == chunk_end:
            raise ProofError(f"both readings of flow {fid} end at the same place (byte {n} of the body): nothing is hidden in it")
        if n > chunk_end:
            if split:
                raise ProofError(f"the body of flow {fid} is shorter than its Content-Length{split}")
            if not rest[chunk_end:n].strip():
                raise ProofError(f"only empty lines stand behind the chunked body of flow {fid}: no request is hidden there")
            form = "CL.TE"

            def pair(target: str) -> tuple[bytes, bytes]:
                body = _NO_BODY + get(target)
                return tuple(_with_length(x, length_line, len(body)) + body for x in (lines, plain))
        elif n == first_line and first_line > 3 and rest[:first_line].strip(b"0\r\n"):
            form = "TE.CL"

            def pair(target: str) -> tuple[bytes, bytes]:
                # the hidden request takes in the end of the chunked body, or that would be one more (broken) request
                hidden = get(target, f"Content-Length: {len(_TAIL)}\r\n")
                size_line = b"%x\r\n" % len(hidden)
                body = size_line + hidden + _TAIL
                return (_with_length(lines, length_line, len(size_line)) + body, _with_length(plain, length_line, len(body)) + body)
        else:
            raise ProofError(f"the Content-Length of flow {fid} ends in the middle of the chunked body, not right behind its "
                             f"first size line: the engine cannot tell where the hidden request begins")
        agreeing = _with_length(lines, length_line, len(_NO_BODY)) + _NO_BODY + unknown
    else:
        if n == 0 or split:
            raise ProofError(f"flow {fid} has no Transfer-Encoding and " + ("no body: nothing is hidden in it" if n == 0 else
                             f"a shorter body than its Content-Length{split}"))
        if not _METHOD.match(rest[:n]):
            raise ProofError(f"flow {fid} has no Transfer-Encoding, and its body does not begin with a request line: that is an "
                             f"ordinary request with a body (for CL.0 the body is the hidden request)")
        form, empty = "CL.0", _with_length(lines, length_line, 0)

        def pair(target: str) -> tuple[bytes, bytes]:
            # the same body cannot be sent without the ambiguity here: it IS the ambiguity. So the control sends no body
            hidden = get(target)
            return _with_length(lines, length_line, len(hidden)) + hidden, empty
        agreeing = empty + unknown
    own_headers = tuple(k for k, _v in config.active_headers(config.load()))
    attack, note = sent(pair(f"/{PLACE}")[0])
    control, reverse, control_reverse, agreeing = (sent(x)[0] for x in (pair(f"/{PLACE}")[1], *pair(path), agreeing))
    now = attack.partition(b"\r\n\r\n")[0].lower()
    left_out = tuple(x for x in left_out if f"\n{x}:".lower().encode() not in now)        # (a global header is there again)
    hidden_too = form != "CL.0"
    ours = frozenset(k.lower() for k in own_headers)
    _only("the attack", attack, ours, f"/{PLACE}")
    _only("the attack the other way round", reverse, ours, path)
    _only("without the ambiguity", control, ours, *[f"/{PLACE}"] * hidden_too)
    _only("without the ambiguity, the other way round", control_reverse, ours, *[path] * hidden_too)
    _only("both readings agree", agreeing, ours, f"/{PLACE}")
    _only("the ordinary request", ordinary, ours)
    _only("the unknown path", unknown, ours)
    return Attack(form, host.decode("latin-1"), path, attack, reverse, control, control_reverse, agreeing, ordinary, unknown,
                  left_out, own_headers, note)


# -- what a verification costs and what a human sees of it --------------------------------------------------------------
def exchanges(a: Attack) -> list[tuple[str, int, list[bytes]]]:
    """(what it is, how often at most, its writes on one connection) of everything a verification sends."""
    attacks, looks = 2 * ROUNDS, 2 * ROUNDS + len(PAUSES) - 1         # (a pause that was too short is not tried again)
    unknown, own = 2 * SAMPLES[0] + looks, 2 * SAMPLES[1] + looks + attacks * FILLERS
    return [
        (f"smuggling proof, the attack: up to {ROUNDS} times. {PLACE} stands for a random path, new each time; the second "
         f"write goes out once the first is answered",
         ROUNDS, [a.attack, a.ordinary]),
        (f"smuggling proof, the attack the other way round (the ordinary page is hidden, the random path follows): up to {ROUNDS} "
         f"times", ROUNDS, [a.reverse, a.unknown]),
        (f"smuggling proof, the same without the ambiguity: up to {CONTROLS} times", CONTROLS, [a.control, a.ordinary]),
        (f"smuggling proof, the other way round without the ambiguity: up to {CONTROLS} times", CONTROLS,
         [a.control_reverse, a.unknown]),
        ("smuggling proof, both readings agree, one more request in the same write, then the ordinary one: once", 1,
         [a.agreeing, a.ordinary]),
        (f"smuggling proof, two ordinary requests in one write: up to {1 + 2 * attacks} times", 1 + 2 * attacks,
         [a.ordinary + a.unknown]),
        (f"smuggling proof, an unknown path: up to {unknown} times", unknown, [a.unknown]),
        (f"smuggling proof, the ordinary request: up to {own} times", own, [a.ordinary])]


def most_writes(a: Attack) -> int:
    return sum(times * len(payloads) for _what, times, payloads in exchanges(a))


def plan(proof: dict, rows: dict) -> dict:
    """``planning.plan`` for this kind: every write is judged and charged as send_raw would. ``shown`` has one card per
    exchange with all its bytes; ``built`` is what will be sent."""
    from blackwall import agentpolicy
    a = build(proof, rows)
    cost, facts, shown = 0, [], []
    for what, times, payloads in exchanges(a):
        m = _send_request(rows[proof["flow_id"]], payloads)
        try:
            c, fx, _summ = agentpolicy._plan_raw(m)
        except agentpolicy.BadArgs as exc:
            raise ProofError(f"the engine's version of flow {proof['flow_id']} cannot be sent: {exc}")
        if fx[0]["wire"] != payloads:
            raise ProofError(f"the global headers would change the engine's version of flow {proof['flow_id']} once more")
        if (why := agentpolicy.name_refusal("raw_send", m, fx)):
            raise ProofError(why)
        for f in fx:
            f["label"] = what
        fx[0]["adds"] = (what, *fx[0]["adds"])
        cost, facts, shown = cost + c * times, facts + fx * times, shown + [fx[0]] * times
    return {"cost": cost, "facts": facts, "unsafe_ids": [proof["flow_id"]], "costs": {}, "shown": shown, "built": a}


def notes(a: Attack) -> list[str]:
    """The lines of the approval text above the requests."""
    left = f" Left out here: {', '.join(a.left_out[:8])}{' ...' if len(a.left_out) > 8 else ''}." if a.left_out else ""
    mine = f" Your own global headers are in every request: {', '.join(_shown(k.encode()) for k in a.own_headers)}." if a.own_headers else ""
    return [f"request smuggling ({a.form}): the engine sends its own version of the attack up to {2 * ROUNDS} times, with a harmless "
            f"GET in place of the agent's hidden request: {ROUNDS} times of a random path (shown as {PLACE}, new for every "
            f"request), {ROUNDS} times of {a.follow_path[:200]}. With all checks around it: at most {most_writes(a)} writes",
            f"from the agent's request it takes the method, path, Host, the framing headers and at most Content-Type, Accept, "
            f"Accept-Language, User-Agent and Connection: keep-alive. The agent's cookies and Authorization are never sent.{left}{mine}",
            f"of a request that follows an attack or its harmless version, the first {FIRST} bytes go out alone and the rest some "
            f"seconds later",
            "RISK TO OTHER USERS: until the server closes the connection behind the front end, other visitors can get answers "
            "that belong to other requests, one after each attack. Approve only where the program allows it",
            "one approval covers this fixed set of sends, for this one verification"]
