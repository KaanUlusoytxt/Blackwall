"""The bytes of a ``smuggling`` proof: which ambiguity the agent's raw attack uses, and the engine's own harmless version of it.

The engine never sends the agent's hidden request. It keeps the outer head and the framing and hides a complete
``GET /<random>`` of its own in the body, with the lengths counted again. Whatever it cannot rebuild for certain is refused.
"""
from __future__ import annotations

import base64
import re
import secrets
from typing import NamedTuple
from urllib.parse import urlsplit

from blackwall import raw
from blackwall.proof.base import ProofError

ROUNDS = 3                              # attack rounds, and as many control rounds
SAMPLES = 3                             # direct requests per path before anything else
START_PAUSES = (0.0, 12.0, 30.0)        # ... again after so many quiet seconds: the agent's own attack may still be felt
PAUSES = (0.0, 1.0, 5.0, 12.0, 30.0)    # quiet seconds before each look whether the normal answers are back
PLACE = "random-path-000000"            # stands for the random path until a request is sent (same length)

_METHOD = re.compile(rb"([A-Z]{3,20}) (/[^ \t\r\n]*) HTTP/1\.1")
_CL_LINE = re.compile(rb"(?i)(content-length:[ \t]*)([0-9]{1,9})([ \t]*)")
_BLANK = re.compile(rb"\n\r?\n")
_TAIL = b"\r\n0\r\n\r\n"                # what a chunked body still has behind the hidden request


class Attack(NamedTuple):
    """Everything one verification sends, ``PLACE`` in place of the random path."""
    form: str                   # CL.TE | TE.CL | CL.0
    host: str
    follow_path: str
    attack: bytes               # the ambiguous request with the engine's hidden request in it
    control: bytes              # the same without the ambiguity
    agreeing: bytes             # the outer head with a body both ways of reading agree on, and an ordinary request behind it
    ordinary: bytes             # the follow-up
    unknown: bytes              # an ordinary request of the random path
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


def _lines(head: bytes) -> tuple[list[bytes], list[bytes], bytes, bytes]:
    """(all lines, the lines without Transfer-Encoding, the Content-Length line, the Host value) of an outer head."""
    lines = head.split(b"\r\n")
    plain, te, prev = [lines[0]], False, False
    for line in lines[1:]:
        folded = line[:1] in (b" ", b"\t")
        if folded and re.search(rb"(?i)content[-_]length|\bhost\b", line):
            raise ProofError("a folded line of the request head names Content-Length or Host: how it is read is not certain")
        prev = prev if folded else bool(re.search(rb"(?i)transfer[-_]encoding", line))
        # a value on the folded line of another header: ``X: y`` / ``<blank>Transfer-Encoding: chunked``
        if folded and re.search(rb"(?i)transfer[-_]encoding", line):
            te = True
            continue
        te = te or prev
        if not prev:
            plain.append(line)
        elif re.search(rb"(?i)content[-_]length|(?:^|[\r\n])[ \t]*host[ \t]*:", line):
            raise ProofError("one line of the request head holds Transfer-Encoding and another framing header: the engine "
                             "cannot take one of them out")
    named = [x for x in plain[1:] if re.search(rb"(?i)content[-_]length", x)]
    if len(named) != 1 or not _CL_LINE.fullmatch(named[0]):
        raise ProofError(("the attack has no Content-Length line" if not named else
                          "the attack has more than one Content-Length line" if len(named) > 1 else
                          "the Content-Length line of the attack is not written plainly") +
                         ": this proof covers CL.TE, TE.CL (also with an oddly written Transfer-Encoding) and CL.0 with one "
                         "plain Content-Length")
    hosts = [x for x in plain[1:] if re.match(rb"(?i)[^:]*\bhost[ \t]*:", x) and not re.match(rb"(?i)x-", x)]
    if len(hosts) != 1 or not re.fullmatch(rb"(?i)host:[ \t]*([\x21-\x7e]+)[ \t]*", hosts[0]):
        raise ProofError("the attack needs exactly one plain Host line: the engine's own requests take their Host from it")
    for x in plain[1:]:
        if re.match(rb"(?i)connection[ \t]*:.*\bclose\b", x):
            raise ProofError("the attack asks for Connection: close: the ordinary request behind it has to go over the same "
                             "connection. Send the attack without that line")
        if re.match(rb"(?i)(?:expect|upgrade)[ \t]*:", x):
            raise ProofError("the attack carries Expect or Upgrade: how the body is read then is another question")
    return lines, plain if te else [], named[0], hosts[0].partition(b":")[2].strip()


def _with_length(lines: list[bytes], length_line: bytes, n: int) -> bytes:
    m = _CL_LINE.fullmatch(length_line)
    new = m.group(1) + str(n).encode() + m.group(3)
    return b"\r\n".join(new if x is length_line else x for x in lines) + b"\r\n\r\n"


def follow_path(row) -> str:
    """The path and query of the follow-up flow: nothing else of it is used."""
    u = urlsplit(str(row["url"]))
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    if str(row["method"]).upper() != "GET" or not re.fullmatch(r"/[\x21-\x7e]*", path):
        raise ProofError("proof.followup_flow_id must be a plain GET: the engine sends its path as an ordinary request")
    return path


def build(proof: dict, rows: dict) -> Attack:
    """The engine's version of the attack in ``proof``'s raw flow. Raises ProofError with the precise reason."""
    from blackwall.web import raw_routes
    fid = proof["flow_id"]
    row = rows[fid]
    path = follow_path(rows[proof["followup_flow_id"]]) if proof.get("followup_flow_id") else "/"
    try:
        payloads, note = raw_routes.agent_payloads(_send_request(row, [bytes(row["req_body"] or b"")]))
        wire = payloads[0]
    except ValueError as exc:
        raise ProofError(f"flow {fid} cannot be rebuilt: {exc}")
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
    lines, plain, length_line, host = _lines(head)
    n = int(_CL_LINE.fullmatch(length_line).group(2))

    def get(target: str, more: str = "") -> bytes:
        text = (f"GET {target} HTTP/1.1\r\nHost: {host.decode('latin-1')}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n"
                f"{more}\r\n").encode("latin-1")
        return raw_routes.agent_payloads(_send_request(row, [text]))[0][0]         # with the global headers, as send_raw
    unknown, ordinary = get(f"/{PLACE}"), get(path)
    split = "" if len(rest) >= n else (f" (its Content-Length says {n}, the flow holds {len(rest)} behind the head; one write "
                                       f"is one flow, so send the whole attack in one write)")
    if plain:                                            # there is a Transfer-Encoding line, in whatever spelling
        chunk_end = raw._chunked_end(rest, 0)
        if chunk_end is None:
            raise ProofError(f"the body of flow {fid} is not a complete chunked body{split}: where the chunked reading ends is "
                             f"not known")
        if n == chunk_end:
            raise ProofError(f"both readings of flow {fid} end at the same place (byte {n} of the body): nothing is hidden in it")
        size_line = rest[:rest.find(b"\r\n") + 2]
        if n > chunk_end:
            if split:
                raise ProofError(f"the body of flow {fid} is shorter than its Content-Length{split}")
            if not rest[chunk_end:n].strip():
                raise ProofError(f"only empty lines stand behind the chunked body of flow {fid}: no request is hidden there")
            form, inner = "CL.TE", rest[:chunk_end]
            body = inner + unknown
            attack = _with_length(lines, length_line, len(body)) + body
        elif n == len(size_line) and raw._chunk_size(size_line[:-2]):
            form, inner = "TE.CL", b"0\r\n\r\n"
            # the hidden request takes in the end of the chunked body, or that would be one more (broken) request
            hidden = get(f"/{PLACE}", f"Content-Length: {len(_TAIL)}\r\n")
            _size, semi, ext = size_line[:-2].partition(b";")
            size_line = b"%x" % len(hidden) + semi + ext + b"\r\n"
            body = size_line + hidden + _TAIL
            attack = _with_length(lines, length_line, len(size_line)) + body
        else:
            raise ProofError(f"the Content-Length of flow {fid} ends in the middle of the chunked body, not right behind its "
                             f"first size line: the engine cannot tell where the hidden request begins")
        control = _with_length(plain, length_line, len(body)) + body
        agreeing = _with_length(lines, length_line, len(inner)) + inner + unknown
    else:
        if n == 0 or split:
            raise ProofError(f"flow {fid} has no Transfer-Encoding and " + ("no body: nothing is hidden in it" if n == 0 else
                             f"a shorter body than its Content-Length{split}"))
        if not _METHOD.match(rest[:n]):
            raise ProofError(f"flow {fid} has no Transfer-Encoding, and its body does not begin with a request line: that is an "
                             f"ordinary request with a body (for CL.0 the body is the hidden request)")
        form = "CL.0"
        attack = _with_length(lines, length_line, len(unknown)) + unknown
        # the same body cannot be sent without the ambiguity here: it IS the ambiguity. So the control sends no body
        control = _with_length(lines, length_line, 0)
        agreeing = control + unknown
    return Attack(form, host.decode("latin-1"), path, attack, control, agreeing, ordinary, unknown, note)


# -- what a verification costs and what a human sees of it --------------------------------------------------------------
def exchanges(a: Attack) -> list[tuple[str, int, list[bytes]]]:
    """(what it is, how often at most, its writes on one connection) of everything a verification sends."""
    direct = SAMPLES * len(START_PAUSES) + ROUNDS * len(PAUSES)
    return [
        (f"smuggling proof, the attack: up to {ROUNDS} times. {PLACE} stands for a random path, new each time; the second "
         f"write goes out once the first is answered",
         ROUNDS, [a.attack, a.ordinary]),
        (f"smuggling proof, the same without the ambiguity: up to {ROUNDS} times", ROUNDS, [a.control, a.ordinary]),
        ("smuggling proof, both readings agree, one more request in the same write: once", 1, [a.agreeing]),
        ("smuggling proof, two ordinary requests in one write: once", 1, [a.ordinary + a.unknown]),
        (f"smuggling proof, an unknown path: up to {direct} times", direct, [a.unknown]),
        (f"smuggling proof, the ordinary request: up to {direct} times", direct, [a.ordinary])]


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
    return [f"request smuggling ({a.form}): the engine sends its own version of the attack up to {ROUNDS} times, with a harmless "
            f"GET of a random path (shown as {PLACE}, new for every request) in place of the agent's hidden request",
            "RISK TO OTHER USERS: until the server closes the connection behind the front end, other visitors can get answers "
            "that belong to other requests, one after each attack. Approve only where the program allows it",
            "one approval covers this fixed set of sends, for this one verification"]

