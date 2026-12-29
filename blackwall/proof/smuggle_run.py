"""Running a ``smuggling`` proof: one exchange per connection, controls between the attacks, and the way back to normal."""
from __future__ import annotations

import base64
import socket
import ssl
import time
from typing import NamedTuple, Optional

from blackwall import raw
from blackwall.proof import smuggling
from blackwall.proof.base import REQUEST_TIMEOUT_S, Stop
from blackwall.proof.replay import GONE, Ended, Replayer, WITNESS_SIMILARITY, _fail, _ok, _page_similarity
from blackwall.proof.smuggling import PAUSES, ROUNDS, SAMPLES, START_PAUSES, Attack, fill, new_name

IDLE_MIN_S = 1.0            # a connection is quiet when nothing came for so long, or for IDLE_FACTOR x the slowest answer
IDLE_FACTOR = 3.0
IDLE_MAX_S = 8.0            # slower than this: a late answer cannot be told from none
KEEP = 1024 * 1024          # bytes read of one step
_NO_UNKNOWN = (401, 403, 429)    # what a login, a block page or a rate limit answers: no sign of an unknown path


# the clock and the socket, in one place for the tests
def _now() -> float:
    return time.monotonic()


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


def _open(host: str, port: int, tls: bool, timeout: float):
    return raw.open_connection(host, port, tls, timeout)[0]


class Answer(NamedTuple):
    status: int
    body: bytes
    close: bool                     # the server says that it closes the connection


class Step(NamedTuple):
    """What came back after one write."""
    answers: list[Answer]
    problem: str                    # "" = the answers are whole and the connection is still open
    took: float                     # seconds until the last byte


def split(data: bytes) -> tuple[list[Answer], str]:
    """(the whole answers in ``data``, what is wrong with the rest or ""). Only answers that say how long they are count."""
    out, at = [], 0
    while at < len(data):
        end = data.find(b"\r\n\r\n", at)
        status = raw._parse_status(data[at:end]) if end >= 0 else None
        if status is None:
            return out, "an answer that is not complete" if data[at:at + 5] in b"HTTP/" else "bytes that are no HTTP answer"
        headers, start = raw._header_dict(data[at:end]), end + 4
        if 100 <= status < 200:
            if status == 101:
                return out, "a switch to another protocol"
            at = start
            continue
        if status in (204, 304):
            stop: Optional[int] = start
            body = b""
        elif "transfer-encoding" in headers:
            from blackwall import rawrequest
            stop = raw._chunked_end(data, start)
            plain = rawrequest.dechunk(data[start:stop]) if stop is not None else None
            if stop is None or plain is None:
                return out, "an answer that is not complete"
            body = plain[0]
        else:
            size = raw._content_length(headers.get("content-length", ""))
            if size is None:
                return out, "an answer without a length (it ends only with the connection)"
            stop, body = start + size, data[start:start + size]
            if stop > len(data):
                return out, "an answer that is not complete"
        close = "close" in headers.get("connection", "").lower() or data[at:at + 8] == b"HTTP/1.0"
        out.append(Answer(status, body, close))
        at = stop
    return out, ""


class Line:
    """One connection of the proof. Every write goes through the checks of a send_raw call and becomes a History row."""

    def __init__(self, run: "Run") -> None:
        self.run, self.sock = run, None

    def __enter__(self) -> "Line":
        return self

    def __exit__(self, *_exc) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass

    def write(self, data: bytes, idle: float, want: int = 0) -> Step:
        """Send ``data`` and read until nothing came for ``idle`` seconds, or, with ``want``, until so many answers are whole."""
        run = self.run
        run.may_send(data)
        started, began = _now(), time.time()
        sent, got, last, problem = False, b"", started, ""
        try:
            if self.sock is None:
                self.sock = _open(run.host, run.port, run.tls, REQUEST_TIMEOUT_S)
            self.sock.settimeout(REQUEST_TIMEOUT_S)
            sent = True
            self.sock.sendall(data)
            while not problem:
                left = started + REQUEST_TIMEOUT_S - last if not got else idle
                left = min(left, run.rp.remaining())
                if left <= 0:
                    problem = "no answer in time"
                    break
                self.sock.settimeout(left)
                try:
                    part = self.sock.recv(65536)
                except (socket.timeout, TimeoutError):
                    if not got:
                        problem = "no answer in time"
                    break
                except ssl.SSLWantReadError:
                    continue
                if not part:
                    problem = "the server closed the connection"
                    break
                got, last = got + part, _now()
                if len(got) > KEEP:
                    problem = f"more than {KEEP} bytes"
                elif last - started > 2 * REQUEST_TIMEOUT_S:
                    problem = "an answer that does not end"
                elif want and not (s := split(got))[1] and len(s[0]) >= want:
                    break
        except OSError as exc:
            problem = f"the connection failed ({type(exc).__name__})"
        answers, broken = split(got)
        if sent:
            run.store(data, got, problem or broken, (last - started) * 1000, began)
        if not problem and any(a.close for a in answers):
            problem = "the server ends the connection after its answer"
        return Step(answers, broken or problem, last - started)


class Run:
    """One verification: what it sends to, what it has learned about the server and what it did."""

    def __init__(self, a: Attack, row, rp: Replayer) -> None:
        self.a, self.row, self.rp = a, row, rp
        self.host, self.port = str(row["host"]), int(row["port"])
        self.scheme = str(row["scheme"]).lower()
        self.tls = self.scheme == "https"
        self.idle = IDLE_MIN_S
        self.slowest = 0.0
        self.own = self.unknown = Answer(0, b"", False)
        self.attacked = self.shifted = False      # an attack went out; an answer on a NEW connection was shifted after one
        self.recovered: Optional[bool] = None
        self.recovery_s = 0.0
        self.pause = 0                            # index in PAUSES that was enough last time
        self.outer: list[int] = []

    # -- sending
    def may_send(self, data: bytes) -> None:
        """What held when the verification began must hold before every write. Raises Stop, Ended or Moved."""
        from blackwall import agentpolicy, hostguard, ratelimit
        from blackwall.web.common import _in_scope
        self.rp.may_send()
        n = sum(1 for _ in hostguard.stream_requests(data)) or 1
        token = ratelimit.should_send.set(lambda: not (self.rp.stopped and self.rp.stopped()) and self.rp.remaining() > 1)
        try:
            for _ in range(n):
                ratelimit.wait_sync(self.host, "agent-race")         # (nothing to wait for where the host has no limit)
        finally:
            ratelimit.should_send.reset(token)
        self.rp.may_send()                                           # it may have waited long
        if not _in_scope(self.host):
            raise Ended(f"host {self.host} is no longer in scope: stopped before request {self.rp.sent + 1}, nothing was concluded")
        try:
            hostguard.enforce(hostguard.stream_names(data), self.host, self.port)
        except OSError as exc:                                       # HostRefused
            raise Stop(f"refused before it was sent: {exc}")
        self.rp.sent += 1
        self.rp.sent_cost += n
        agentpolicy.goals.note_sent([p.decode("utf-8", "replace") for p in hostguard.decoded_parts(data)], time.time())

    def store(self, data: bytes, got: bytes, problem: str, ms: float, began: float) -> None:
        from blackwall import agentpolicy, db
        from blackwall.proof.replay import MOVED, Moved
        from blackwall.web import raw_routes
        from blackwall.web.repeater_routes import _recorded
        flow = raw_routes._raw_flow(
            {"response_base64": base64.b64encode(got).decode("ascii"), "response_truncated": len(got) > KEEP,
             "duration_ms": ms, "send_error": None, "recv_error": problem or None, "started_at": began},
            data, self.scheme, self.host, self.port)
        flow.pop("answers")
        flow["note"] = "sent by the engine for a smuggling proof; " + (flow["note"] or "")
        detail = _recorded(lambda conn: {"id": db.insert_flow(conn, **flow)})
        if detail.get("id") is None:
            agentpolicy.goals.note_sent([data.decode("utf-8", "replace")], began)
        if detail.get("project_changed"):
            self.rp.flow_ids.clear()
            raise Moved(MOVED)
        if detail.get("not_stored"):
            raise Stop(f"a request went out, but its answer could not be stored in History: {detail['not_stored']}")
        self.rp.flow_ids.append(int(detail["id"]))
        self.rp.answers.append({"of": int(self.row["id"]), "flow_id": int(detail["id"]), "status": flow["status_code"],
                                "bytes": len(flow["resp_body"] or b""), "ms": round(ms),
                                "built": "a request the engine built from this flow"})

    def one(self, data: bytes) -> Step:
        """One ordinary request on a connection of its own."""
        with Line(self) as line:
            return line.write(fill(data, new_name()), self.idle, want=1)

    def exchange(self, first: bytes) -> tuple[Step, Optional[Step]]:
        """``first``, then, once it has exactly one whole answer, the ordinary request on the same connection."""
        with Line(self) as line:
            one = line.write(fill(first, new_name()), self.idle)
            if one.problem or len(one.answers) != 1:
                return one, None
            return one, line.write(self.a.ordinary, self.idle)

    # -- reading
    def is_own(self, s: Optional[Step]) -> bool:
        return s is not None and len(s.answers) == 1 and s.answers[0].status == self.own.status

    def is_unknown(self, x: Answer) -> bool:
        return x.status == self.unknown.status and _page_similarity(x.body, self.unknown.body) >= WITNESS_SIMILARITY

    def learn(self, took: float) -> str:
        """The quiet time from the slowest answer so far; why the server is too slow for this proof, or ""."""
        self.slowest = max(self.slowest, took)
        self.idle = max(IDLE_MIN_S, IDLE_FACTOR * self.slowest)
        return "" if self.idle <= IDLE_MAX_S else (
            f"ordinary requests took up to {self.slowest:.1f} s: a late answer cannot be told from none (at most "
            f"{IDLE_MAX_S / IDLE_FACTOR:.1f} s)")

    # -- the steps
    def sample(self) -> tuple[str, bool]:
        """(why the direct answers are no measure or "", may it be otherwise after a pause). Each path twice in a row first: after
        an attack of the agent's own the server can still be one answer behind, and strict turns would only swap the two."""
        a, first = self.a, {}
        for data in (a.unknown, a.unknown, a.ordinary, a.ordinary) + (a.unknown, a.ordinary) * (SAMPLES - 2):
            what = "an unknown path" if data is a.unknown else f"GET {a.follow_path}"
            s = self.one(data)
            if len(s.answers) == 1 and s.answers[0].close:
                return "the server ends the connection after each answer: nothing can follow the attack on it", False
            if s.problem or len(s.answers) != 1:
                return f"a direct request to {what} got no usable answer: {s.problem or f'{len(s.answers)} answers'}", True
            x, was = s.answers[0], first.setdefault(what, s.answers[0])
            if x.status != was.status:
                return (f"{what} is not answered the same way every time ({was.status}, then {x.status}): the answers cannot be "
                        f"told apart for certain"), True
            if data is a.unknown and _page_similarity(x.body, was.body) < WITNESS_SIMILARITY:
                return "the pages of two unknown paths are too different to recognise the hidden request's answer", True
            if (why := self.learn(s.took)):
                return why, False
            self.unknown, self.own = (x, self.own) if data is a.unknown else (self.unknown, x)
        return "", False

    def calibrate(self) -> str:
        """Why nothing can be concluded about this server, or "". No ambiguous byte goes out here."""
        a = self.a
        for pause in START_PAUSES:
            self.rest(pause)
            why, again = self.sample()
            if not again:
                break
        if why:
            return why
        if self.own.status == self.unknown.status:
            return (f"an unknown path and GET {a.follow_path} are both answered {self.own.status}: they cannot be told apart. "
                    f"Give a followup_flow_id whose status is another one")
        if self.unknown.status in _NO_UNKNOWN or self.unknown.status >= 500:
            return (f"an unknown path is answered {self.unknown.status}: a block page or an error after the attack would look "
                    f"just like the hidden request's answer")
        for data, what in ((a.ordinary + a.unknown, "two ordinary requests in one write"),
                           (a.agreeing, "the attack's own head with a body that both readings agree on, and one more request")):
            with Line(self) as line:
                s = line.write(fill(data, new_name()), self.idle, want=2)
            if len(s.answers) < 2:
                return (f"{what} got {len(s.answers)} answer(s) instead of 2 ({s.problem or 'then nothing more came'}): this "
                        f"server does not answer a second request that is already there, so a late answer would look like a "
                        f"hidden request")
            if s.problem or len(s.answers) > 2 or not self.is_unknown(s.answers[1]) or (
                    data is not a.agreeing and s.answers[0].status != self.own.status):
                return (f"{what} got other answers than expected ({', '.join(str(x.status) for x in s.answers)}"
                        f"{'; ' + s.problem if s.problem else ''}): nothing can be concluded from answers on one connection")
            if (why := self.learn(s.took)):
                return why
        return ""

    def control(self) -> str:
        one, two = self.exchange(self.a.control)
        if self.is_own(two) and not two.problem:
            return ""
        return (f"without the ambiguity the ordinary request behind it did not get its own answer "
                f"({describe(one, two)}): what the attack shows would prove nothing")

    def recover(self) -> bool:
        """Ordinary requests until the normal answers are back: an unknown path, then the follow-up, on new connections. (Two
        different ones: a connection that is one answer behind gives the second one the first one's answer.)"""
        began = _now()
        self.recovered = False
        for i in range(self.pause, len(PAUSES)):
            self.rest(PAUSES[i])
            x, y = self.one(self.a.unknown), self.one(self.a.ordinary)
            if not x.problem and not y.problem and self.is_own(y) and len(x.answers) == 1 and self.is_unknown(x.answers[0]):
                self.recovered, self.pause = True, i
                break
            whole = not x.problem and not y.problem and len(x.answers) == len(y.answers) == 1
            self.shifted = self.shifted or (whole and (x.answers[0].status == self.own.status or self.is_unknown(y.answers[0])))
        self.recovery_s = max(self.recovery_s, _now() - began)
        return self.recovered

    def rest(self, seconds: float) -> None:
        end = _now() + seconds
        while (left := end - _now()) > 0:
            self.rp.may_send()
            _sleep(min(left, 0.25))

    def room(self) -> None:
        """No attack without the time to see it through and to look after the server."""
        need = 4 * self.idle + 10 + (PAUSES[self.pause] if self.attacked else sum(PAUSES))
        if self.rp.remaining() < need:
            raise Stop(f"time cap of {self.rp.cap:g} s: not enough left for another attack and for the server to recover")


def describe(one: Step, two: Optional[Step]) -> str:
    def say(s: Step) -> str:
        got = " and ".join(str(a.status) for a in s.answers) or "no answer"
        return got + (f" ({s.problem})" if s.problem else "")
    return f"first answer: {say(one)}" + (f"; after the ordinary request: {say(two)}" if two else "; the ordinary request was not sent")


def run_smuggling(proof: dict, rp: Replayer, built: Optional[Attack] = None, every: bool = False) -> dict:
    """The proof result. ``every`` (a retest): an attack round without effect does not end it, so that "gone" stands on all rounds."""
    r = Run(built or smuggling.build(proof, rp.rows), rp.rows[proof["flow_id"]], rp)
    try:
        return _run(r, rp, every)
    except Stop as exc:
        if r.attacked and not r.recovered:
            exc.args = (f"{exc}. It was not checked that the server gives its normal answers again after the last attack",)
        raise


def _run(r: Run, rp: Replayer, every: bool) -> dict:
    a = r.a
    if (why := r.calibrate()):
        return _fail(why, rp)
    base = {"ambiguity": a.form, "statuses": {"unknown_path": r.unknown.status, "followup": r.own.status}}
    hits = misses = 0
    for n in range(1, ROUNDS + 1):
        if (why := r.control()):
            return _fail(f"control round {n}: {why}", rp) | base | after(r)
        r.room()
        r.attacked, r.recovered = True, None
        one, two = r.exchange(a.attack)
        why = judge(r, one, two)
        r.outer += [x.status for x in one.answers[:1]]
        back = r.recover()
        if why is None:
            hits += 1
        elif why == "":
            misses += 1
        if why or (why == "" and not every) or (hits and misses):
            text = why or (f"the ordinary request got its own answer ({r.own.status})" + (
                f", after {hits} round(s) in which it got the hidden request's: not stable" if hits else
                ": no hidden request was answered"))
            return _fail(f"{warning(r)}attack round {n} ({a.form}): {text}{state(r)}", rp) | base | after(r)
        if not back and n < ROUNDS:
            return _fail(f"{warning(r)}attack round {n} ({a.form}) had the expected effect, but the server did not give its normal answers "
                         f"again within {r.recovery_s:.0f} s: no more attacks were sent, and fewer than {ROUNDS} rounds are no "
                         f"proof{state(r)}", rp) | base | after(r)
    if misses:
        return _fail(f"{warning(r)}in {misses} of {ROUNDS} attack rounds the ordinary request got its own answer{state(r)}", rp) | base | after(r) \
            | {"outer_statuses": r.outer} | (GONE if r.recovered else {})
    return _ok(warning(r) + f"{a.form}: in {hits} of {ROUNDS} rounds a request hidden in the body was answered by a server behind the "
               f"first one: the ordinary GET {a.follow_path} behind it got the answer of a hidden GET of a random path "
               f"({r.unknown.status}), not its own ({r.own.status}). " +
               ("With no body (this form has no harmless version of the same body)" if a.form == "CL.0" else "Without the ambiguity") +
               f" it got its own in {ROUNDS} of {ROUNDS} rounds. Not shown: that a certain page can be reached, or that other "
               f"users were reached" + state(r), rp) | base | after(r)


def judge(r: Run, one: Step, two: Optional[Step]) -> Optional[str]:
    """None: the hidden request was answered in place of the ordinary one. "": the ordinary request got its own answer. Else
    what makes the round worthless."""
    if two is None:
        if len(one.answers) > 1:
            return ("the hidden request was answered at once, before anything else was sent: the first server simply reads it as "
                    "the next request on the connection, which is no smuggling")
        return f"the attack did not get exactly one whole answer on an open connection ({describe(one, two)})"
    if two.problem or len(two.answers) != 1:
        return (f"the ordinary request did not get exactly one whole answer ({describe(one, two)}): a server that answers late, "
                f"or a lost connection, is no smuggling")
    if r.is_own(two):
        return ""
    return None if r.is_unknown(two.answers[0]) else (
        f"the ordinary request got neither its own answer nor that of an unknown path ({describe(one, two)})")


def after(r: Run) -> dict:
    return {"recovered": r.recovered, "shifted_on_new_connection": r.shifted} if r.attacked else {}


def state(r: Run) -> str:
    if not r.shifted:
        return ""
    return (". Requests on new connections got each other's answers for a while (the connection behind the front end is shared)"
            + (f"; the normal answers were back after {r.recovery_s:.0f} s at most" if r.recovered else ""))


def warning(r: Run) -> str:
    """First in the text: a report may cut its end."""
    return "" if r.recovered else (
        f"NOT RECOVERED: {r.recovery_s:.0f} s after the attack the server still does not give its normal answers; other visitors "
        f"may get wrong pages, tell its owner. ")
