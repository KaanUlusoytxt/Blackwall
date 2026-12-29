"""Running a ``smuggling`` proof: attacks both ways round in a random order, controls between them, and the way back to normal.

A server that merely answers unevenly (several back ends, a rate limit, a filter) must not pass. So every answer of the run counts,
not only those to the attacks: the first one that is not as expected ends it, and nothing is tried again. The one exception is the
known trace of an attack, answers that come one or a few requests late (``shifted``, ``recover``)."""
from __future__ import annotations

import base64
import random
import socket
import ssl
import time
from typing import NamedTuple, Optional

from blackwall import raw
from blackwall.proof import smuggling
from blackwall.proof.base import REQUEST_TIMEOUT_S, Stop
from blackwall.proof.replay import GONE, Ended, Replayer, WITNESS_SIMILARITY, _fail, _ok, _page_similarity
from blackwall.proof.smuggling import CONTROLS, FILLERS, FIRST, PAUSES, ROUNDS, START_PAUSE, Attack, fill, new_name

IDLE_MIN_S = 1.5            # a connection is quiet when nothing came for so long, or for IDLE_FACTOR x the slowest answer at
IDLE_FACTOR = 4.0           # the start. Later on no answer may take longer than half of that
IDLE_MAX_S = 8.0            # slower than this: a late answer cannot be told from none. So long the engine also waits for a second one
WRITE_MAX_S = 2 * REQUEST_TIMEOUT_S      # for one write and everything that comes back
INTERIM_MAX = 10            # 1xx answers in front of the real ones
KEEP = 1024 * 1024          # bytes read of one step
_NO_UNKNOWN = (401, 403, 429)    # what a login, a block page or a rate limit answers: no sign of an unknown path


_rng = random.SystemRandom()     # the order of the rounds: a server cannot be in step with it by chance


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
    raw: bytes = b""                # all of it, with its head


class Step(NamedTuple):
    """What came back after one write."""
    answers: list[Answer]
    problem: str                    # "" = the answers are whole and the connection is still open
    took: float                     # seconds until the last byte
    early: bool = False             # something came before the request was complete; the rest of it was not sent


_TOO_MANY = f"more than {INTERIM_MAX} interim (1xx) answers"


def split(data: bytes) -> tuple[list[Answer], str]:
    """(the whole answers in ``data``, what is wrong with the rest or ""). Only answers that say how long they are count."""
    out, at, interim = [], 0, 0
    while at < len(data):
        end = data.find(b"\r\n\r\n", at)
        status = raw._parse_status(data[at:end]) if end >= 0 else None
        if status is None:
            return out, "an answer that is not complete" if data[at:at + 5] in b"HTTP/" else "bytes that are no HTTP answer"
        headers, start = raw._header_dict(data[at:end]), end + 4
        if 100 <= status < 200:
            if status == 101:
                return out, "a switch to another protocol"
            at, interim = start, interim + 1
            if interim > INTERIM_MAX:
                return out, _TOO_MANY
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
        out.append(Answer(status, body, close, data[at:stop]))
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

    def write(self, data: bytes, want: int = 0, listen: float = 0.0) -> Step:
        """Send ``data`` and read until nothing came for ``run.idle`` seconds, or, with ``want``, until so many answers are whole.
        ``listen``: send only the first bytes, and the rest after so many seconds in which nothing came. A server that has an
        answer ready, or that looks at waiting bytes only when more arrive, answers then: no request was asked for yet."""
        run = self.run
        run.may_send(data)
        started, began = _now(), time.time()
        sent, got, last, problem, early = b"", b"", started, "", False
        try:
            if self.sock is None:
                self.sock = _open(run.host, run.port, run.tls, REQUEST_TIMEOUT_S)
            self.sock.settimeout(REQUEST_TIMEOUT_S)
            if listen:
                sent = data[:FIRST]
                self.sock.sendall(sent)
                got, problem = self._read(listen, _now() + listen)
                early, started = bool(got or problem), _now()
                last = started
            if not early:
                self.sock.settimeout(REQUEST_TIMEOUT_S)
                sent = data
                self.sock.sendall(data[FIRST if listen else 0:])
            while not problem and not early:
                left = min(started + REQUEST_TIMEOUT_S - _now() if not got else run.idle, started + WRITE_MAX_S - _now())
                if left <= 0:
                    problem = "an answer that does not end" if got else "no answer in time"
                    break
                part, problem = self._read(left, None)
                if not part:
                    problem = problem or ("" if got else "no answer in time")
                    break
                got, last = got + part, _now()
                answers, broken = split(got)
                if broken == _TOO_MANY or len(got) > KEEP:
                    problem = broken if broken == _TOO_MANY else f"more than {KEEP} bytes"
                elif want and not broken and len(answers) >= want:
                    break
        except OSError as exc:
            problem = f"the connection failed ({type(exc).__name__})"
        answers, broken = split(got)
        if sent:
            run.store(sent, got, problem or broken, (last - started) * 1000, began)
        if not problem and any(a.close for a in answers):
            problem = "the server ends the connection after its answer"
        if not early and (answers or problem):
            run.timed(last - started if got else _now() - started)
        return Step(answers, broken or problem, last - started, early)

    def _read(self, wait: float, until: Optional[float]) -> tuple[bytes, str]:
        """(what came within ``wait`` seconds, what is wrong with the connection). b"" and "": nothing came."""
        self.sock.settimeout(max(0.001, min(wait, self.run.rp.remaining())))
        while True:
            try:
                part = self.sock.recv(65536)
            except (socket.timeout, TimeoutError):
                return b"", ""
            except ssl.SSLWantReadError:
                if until is not None and _now() >= until:
                    return b"", ""
                continue
            return part, "" if part else "the server closed the connection"

    def more(self, seconds: float) -> bytes:
        """What still comes on this connection within ``seconds``; nothing is sent. (A connection that ends meanwhile is normal.)"""
        try:
            return self._read(seconds, _now() + seconds)[0] if seconds > 0 else b""
        except OSError:
            return b""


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
        self.disturbed = False                    # answers were not the normal ones at some time, whatever the cause
        self.recovered: Optional[bool] = None
        self.recovery_s = 0.0
        self.pause = 0                            # index in PAUSES that was enough last time
        self.quiet_since = 0.0                    # when the last request went out
        self.limit = 0.0                          # longer than this no answer may take (0: not known yet)
        self.late = 0.0                           # the slowest answer over the limit
        self.names = False                        # the page of an unknown path holds that path
        self.outer_class = 0                      # how the attack's own request is answered: 2 for 2xx ...
        self.outers: list[int] = []               # first answers of the attacks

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

    def one(self, data: bytes) -> tuple[Step, str]:
        """One ordinary request on a connection of its own, and the random name in it."""
        name = new_name()
        with Line(self) as line:
            return line.write(fill(data, name), want=1), name

    # -- reading
    def is_own(self, x: Answer) -> bool:
        return x.status == self.own.status and _page_similarity(x.body, self.own.body) >= WITNESS_SIMILARITY

    def is_unknown(self, x: Answer, name: str) -> bool:
        """The answer to a random path; where the site's page repeats the path, only that to the path ``name``."""
        return x.status == self.unknown.status and _page_similarity(x.body, self.unknown.body) >= WITNESS_SIMILARITY and (
            not self.names or name.encode() in x.raw)

    def fits(self, data: bytes, x: Answer, name: str) -> bool:
        return self.is_unknown(x, name) if data is self.a.unknown else self.is_own(x)

    def timed(self, took: float) -> None:
        self.quiet_since = _now()
        if self.limit and took > self.limit:
            self.late = max(self.late, took)

    def slow(self) -> str:
        return self.late and (
            f"an answer took {self.late:.1f} s, at the start the slowest took {self.slowest:.1f} s: a server that slows down "
            f"answers late, and a late answer looks like a hidden request's") or ""

    def learn(self, took: float) -> str:
        """The quiet time from the slowest answer so far; why the server is too slow for this proof, or ""."""
        self.slowest = max(self.slowest, took)
        self.idle = max(IDLE_MIN_S, IDLE_FACTOR * self.slowest)
        return "" if self.idle <= IDLE_MAX_S else (
            f"ordinary requests took up to {self.slowest:.1f} s: a late answer cannot be told from none (at most "
            f"{IDLE_MAX_S / IDLE_FACTOR:.1f} s)")

    # -- the steps
    def sample(self) -> tuple[str, bool]:
        """(why the direct answers are no measure or "", do they look like answers that come a few requests late). Each path twice
        in a row first, or strict turns would only swap the two."""
        a, got = self.a, []
        for data in (a.unknown, a.unknown, a.ordinary, a.ordinary, a.unknown, a.ordinary, a.unknown):
            what = "an unknown path" if data is a.unknown else f"GET {a.follow_path}"
            s, name = self.one(data)
            if len(s.answers) == 1 and s.answers[0].close:
                return "the server ends the connection after each answer: nothing can follow the attack on it", False
            if s.problem or len(s.answers) != 1:
                return f"a direct request to {what} got no usable answer: {s.problem or f'{len(s.answers)} answers'}", False
            if (why := self.learn(s.took)):
                return why, False
            got.append((data, s.answers[0], name))
        self.unknown, self.own = got[1][1], got[3][1]
        self.names = all(name.encode() in x.raw for data, x, name in got if data is a.unknown)
        if all(self.fits(data, x, name) for data, x, name in got):
            return "", False
        for data, what in ((a.unknown, "an unknown path"), (a.ordinary, f"GET {a.follow_path}")):
            codes = [x.status for d, x, _n in got if d is data]
            if len(set(codes)) > 1:
                return (f"{what} is not answered the same way every time ({', '.join(map(str, codes))}): the answers cannot be told "
                        f"apart for certain", self.shifted_by(got) > 0)
        return "the pages of the same request are too different from each other to recognise an answer", False

    def shifted_by(self, got: list) -> int:
        """How many requests late the answers in ``got`` come (1 to 3), if that alone explains them; else 0."""
        def alike(xs: list) -> bool:
            return all(x.status == xs[0].status and _page_similarity(x.body, xs[0].body) >= WITNESS_SIMILARITY for x in xs)
        for k in (1, 2, 3):
            kinds: dict[bool, list] = {True: [], False: []}
            for (data, _x, _n), (_d, x, _m) in zip(got, got[k:]):
                kinds[data is self.a.unknown].append(x)
            if alike(kinds[True]) and alike(kinds[False]) and kinds[True][0].status != kinds[False][0].status:
                return k
        return 0

    def calibrate(self) -> str:
        """Why nothing can be concluded about this server, or "". No ambiguous byte goes out here."""
        a = self.a
        why, again = self.sample()
        if again:                                 # the trace of the agent's own attack: once more, and then all must be clean
            self.disturbed = True
            self.rest(START_PAUSE)
            why, again = self.sample()
            if why:
                why += (". That also holds after a pause; if you attacked it just now, wait a minute and verify the finding again"
                        if again else "")
        if why:
            return why
        if self.own.status == self.unknown.status:
            return (f"an unknown path and GET {a.follow_path} are both answered {self.own.status}: they cannot be told apart. "
                    f"Give a followup_flow_id whose status is another one")
        if self.unknown.status in _NO_UNKNOWN or self.unknown.status >= 500:
            return (f"an unknown path is answered {self.unknown.status}: a block page or an error after the attack would look "
                    f"just like the hidden request's answer")
        if (why := self.two_at_once()):
            return why
        what, name = "the attack's own head with a body that both readings agree on, and one more request", new_name()
        with Line(self) as line:
            s = line.write(fill(a.agreeing, name), want=2)
            if (why := self._two(what, s)):
                return why
            if not self.is_unknown(s.answers[1], name):
                return f"{what} got other answers than expected ({say(s)}): nothing can be concluded from answers on one connection"
            two = line.write(a.ordinary, want=1, listen=self.idle)
        if two.early or two.problem or len(two.answers) != 1 or not self.is_own(two.answers[0]):
            return (f"behind {what} the ordinary request did not get its own answer ({say(two)}): the server treats a connection "
                    f"differently after such a request, so what follows an attack would prove nothing")
        self.outer_class = s.answers[0].status // 100
        if (why := self.learn(max(s.took, two.took))):
            return why
        self.limit = self.idle / 2
        return ""

    def _two(self, what: str, s: Step) -> str:
        if len(s.answers) < 2:
            return (f"{what} got {len(s.answers)} answer(s) instead of 2 ({s.problem or 'then nothing more came'}): this "
                    f"server does not answer a second request that is already there, so a late answer would look like a "
                    f"hidden request")
        return f"{what} got other answers than expected ({say(s)})" if s.problem or len(s.answers) > 2 else ""

    def two_at_once(self, shifted: bool = False) -> str:
        """Why two ordinary requests in one write on a new connection do not get their two answers at once, or "". ``shifted``:
        right after an attack the answers may be those of other requests; two there must be."""
        what, name = "two ordinary requests in one write", new_name()
        with Line(self) as line:
            s = line.write(fill(self.a.ordinary + self.a.unknown, name), want=2)
        if (why := self._two(what, s)):
            return why
        if not shifted and not (self.is_own(s.answers[0]) and self.is_unknown(s.answers[1], name)):
            return f"{what} got other answers than expected ({say(s)}): the site does not answer the same way every time"
        return self.slow() if self.limit else self.learn(s.took)

    def plain(self) -> str:
        """Why the ordinary request does not get its own answer any more, or ""."""
        s, _name = self.one(self.a.ordinary)
        if s.problem or len(s.answers) != 1 or not self.is_own(s.answers[0]):
            return f"the ordinary request got another answer than before ({say(s)}): the site does not answer the same way every time"
        return self.slow()

    def behind(self, line: Line, first: bytes, follow: bytes) -> tuple[Step, Optional[Step], bool, bool]:
        """``first``, then, once it has its answer, ``follow`` on the same connection: (their steps, did ``follow`` get its own
        answer, did it get the answer of the request hidden in ``first``)."""
        hidden, name = new_name(), new_name()
        one = line.write(fill(first, hidden), want=1)
        if one.problem or len(one.answers) != 1:
            return one, None, False, False
        two = line.write(fill(follow, name), want=1, listen=self.idle)
        if two.early or two.problem or len(two.answers) != 1:
            return one, two, False, False
        x = two.answers[0]
        return one, two, self.fits(follow, x, name), (
            self.is_own(x) if follow is self.a.unknown else self.is_unknown(x, hidden))

    def outer(self, one: Step) -> str:
        """Why the first answer is not the one this request normally gets, or ""."""
        got = one.answers[0].status
        return "" if got // 100 == self.outer_class else (
            f"the request around the hidden one was answered {got}, and {self.outer_class}xx with a body that both readings agree "
            f"on: the server treats the two differently, so what follows proves nothing")

    def control(self, reverse: bool) -> str:
        a = self.a
        with Line(self) as line:
            one, two, own, _hidden = self.behind(line, *((a.control_reverse, a.unknown) if reverse else (a.control, a.ordinary)))
        if own:
            return self.outer(one) or self.slow()
        return (f"without the ambiguity the request behind it did not get its own answer ({describe(one, two)}): what the attack "
                f"shows would prove nothing")

    def attack(self, reverse: bool) -> Optional[str]:
        """One attack. None: the request behind it got the hidden one's answer. "": it got its own. Else what makes the round
        worthless."""
        a = self.a
        self.attacked, self.recovered = True, None
        with Line(self) as line:
            one, two, own, hidden = self.behind(line, *((a.reverse, a.unknown) if reverse else (a.attack, a.ordinary)))
            self.outers += [x.status for x in one.answers[:1]]
            if two is None:
                return (_AT_ONCE if len(one.answers) > 1 else
                        f"the attack did not get exactly one whole answer on an open connection ({describe(one, two)})")
            if two.early:
                return _AT_ONCE if two.answers else (f"the connection did not stay open and quiet after the first answer "
                                                     f"({describe(one, two)})")
            if two.problem or len(two.answers) != 1:
                return (f"the request behind it did not get exactly one whole answer ({describe(one, two)}): a server that answers "
                        f"late, or a lost connection, is no smuggling")
            if not own and not hidden:
                return (f"the request behind it got neither its own answer nor that of the hidden request ({describe(one, two)})")
            answered = _now()
            why = self.outer(one) or (self.two_at_once(shifted=True) if hidden else "") or self.slow()
            # a second answer now is the late one to the request behind: then one server read them all
            extra = line.more((IDLE_MAX_S if hidden else self.idle) - (_now() - answered))
        if extra:
            return (f"after the answer to the request behind it one more came ({say(Step(split(extra)[0], '', 0))}): one server that "
                    f"answers late, no smuggling")
        return why or (None if hidden else "")

    def recover(self) -> bool:
        """Ordinary requests until the normal answers are back: an unknown path, then the ordinary one, on new connections. (Two
        different ones: a connection that is one answer behind gives the second one the first one's answer.)"""
        began = _now()
        self.recovered = False
        for i in range(self.pause, len(PAUSES)):
            self.rest(PAUSES[i] - (_now() - self.quiet_since))
            (x, name), (y, _) = self.one(self.a.unknown), self.one(self.a.ordinary)
            whole = not x.problem and not y.problem and len(x.answers) == len(y.answers) == 1
            if whole and self.is_own(y.answers[0]) and self.is_unknown(x.answers[0], name):
                self.recovered, self.pause = True, i
                break
            self.disturbed = True
            self.shifted = self.shifted or (whole and (self.is_own(x.answers[0]) or
                                                       y.answers[0].status == self.unknown.status))
        self.recovery_s = max(self.recovery_s, _now() - began)
        return self.recovered

    def rest(self, seconds: float) -> None:
        end = _now() + seconds
        while (left := end - _now()) > 0:
            self.rp.may_send()
            _sleep(min(left, 0.25))

    def room(self) -> None:
        """No attack without the time to see it through and to look after the server."""
        need = 2 * self.idle + IDLE_MAX_S + 5 + (PAUSES[self.pause] if self.attacked else sum(PAUSES))
        if self.rp.remaining() < need:
            raise Stop(f"time cap of {self.rp.cap:g} s: not enough left for another attack and for the server to recover")


_AT_ONCE = ("the hidden request was answered before anything else was asked for: the first server simply reads it as the next "
            "request on the connection, which is no smuggling")


def say(s: Step) -> str:
    got = " and ".join(str(a.status) for a in s.answers) or "no answer"
    return got + (f" ({s.problem})" if s.problem else "") + (" before the request was complete" if s.early else "")


def describe(one: Step, two: Optional[Step]) -> str:
    return f"first answer: {say(one)}" + (f"; to the request behind it: {say(two)}" if two else "; the request behind it was not sent")


def run_smuggling(proof: dict, rp: Replayer, built: Optional[Attack] = None, every: bool = False) -> dict:
    """The proof result. ``every`` (a retest): an attack round without effect does not end it, so that "gone" stands on all rounds."""
    r = Run(built or smuggling.build(proof, rp.rows), rp.rows[proof["flow_id"]], rp)
    try:
        return _run(r, rp, every)
    except Stop as exc:
        if r.attacked and not r.recovered:
            exc.args = (f"{exc}. It was not checked that the server gives its normal answers again after the last attack",)
        raise


def rounds() -> list[tuple[str, bool]]:
    """(attack or control, the other way round?) in a random order; a control comes first."""
    todo = [(kind, reverse) for kind, n in (("attack", ROUNDS), ("control", CONTROLS)) for reverse in (False, True) for _ in range(n)]
    _rng.shuffle(todo)
    todo.insert(0, todo.pop(next(i for i, (kind, _r) in enumerate(todo) if kind == "control")))
    return todo


def _run(r: Run, rp: Replayer, every: bool) -> dict:
    a = r.a
    if (why := r.calibrate()):
        return _fail(why, rp)
    base = {"ambiguity": a.form, "statuses": {"unknown_path": r.unknown.status, "followup": r.own.status}}
    hits = misses = 0

    def end(why: str) -> dict:
        return _fail(f"{warning(r)}{why}{state(r)}", rp) | base | after(r)
    todo = rounds()
    for n, (kind, reverse) in enumerate(todo, 1):
        if kind == "control":
            if (why := r.control(reverse)):
                return end(f"control round: {why}")
            continue
        for _ in range(_rng.randint(0, FILLERS)):
            if (why := r.plain()):
                return end(why)
        if (why := r.two_at_once()):
            return end(f"before attack round {hits + misses + 1}: {why}")
        r.room()
        why = r.attack(reverse)
        back = r.recover()
        why = why or (r.slow() or why)
        hits, misses = hits + (why is None), misses + (why == "")
        if why or (why == "" and not every) or (hits and misses):
            return end(f"attack round {len(r.outers)} ({a.form}): " + (why or (
                "the request behind it got its own answer" + (f", after {hits} round(s) in which it got the hidden request's: not "
                                                              f"stable" if hits else ": no hidden request was answered"))
                if why is not None else f"it had the expected effect, after {misses} round(s) without: not stable"))
        if misses and r.disturbed:                    # (a retest: more attacks would not make it "gone")
            return end(f"attack round {len(r.outers)} ({a.form}): the request behind it got its own answer, but at some time other "
                       f"requests got wrong answers. It may still be open: a front end with several connections to the back end does "
                       f"not always send the next request over the one that was attacked")
        if not back and n < len(todo):
            return end(f"attack round {hits + misses} ({a.form}) " + ("had the expected effect" if hits else "had no effect") +
                       f", but the server did not give its normal answers again within {r.recovery_s:.0f} s: nothing more was "
                       f"sent, and only the whole set of rounds is a proof")
    if misses:
        return end(f"in {misses} of {2 * ROUNDS} attack rounds the request behind the attack got its own answer, and no other request "
                   f"of the engine got a wrong one") \
            | {"outer_statuses": r.outers} | (GONE if r.recovered and not r.disturbed else {})
    return _ok(warning(r) + f"{a.form}: in {hits} of {2 * ROUNDS} rounds the request sent behind the attack got the answer of the "
               f"request hidden in the attack's body, not its own: GET {a.follow_path} that of a random path ({r.unknown.status}), a "
               f"random path that of GET {a.follow_path} ({r.own.status}), in random order. " +
               ("With no body (this form has no harmless version of the same body)" if a.form == "CL.0" else "Without the ambiguity") +
               f" it got its own in {2 * CONTROLS} of {2 * CONTROLS}. Usually this means that two servers disagree about where the "
               f"request ends; one server that keeps the rest of a body can do the same. Not shown: that a certain page can be reached, or that other users were reached" + state(r), rp) \
        | base | after(r)


def after(r: Run) -> dict:
    return {"recovered": r.recovered, "shifted_on_new_connection": r.shifted} if r.attacked else {}


def state(r: Run) -> str:
    if not r.shifted:
        return ""
    return (". Requests on new connections got each other's answers for a while (the connection behind the front end is shared)"
            + (f"; the normal answers were back after {r.recovery_s:.0f} s at most" if r.recovered else ""))


def warning(r: Run) -> str:
    """First in the text: a report may cut its end."""
    return "" if r.recovered or not r.attacked else (
        f"NOT RECOVERED: {r.recovery_s:.0f} s after the attack the server still does not give its normal answers; other visitors "
        f"may get wrong pages, tell its owner. ")
