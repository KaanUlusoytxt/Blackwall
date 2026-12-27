"""The OAST session (interactsh): its state, polling, attribution of hits, and the endpoints."""
from __future__ import annotations

import asyncio
import re
import threading
import time
from typing import Any, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from blackwall import agentpolicy, collaborator, netguard, oast, rawrequest

router = APIRouter()


def _oast_scan_evidence(rec: dict) -> "tuple[str, str]":
    """(evidence, confidence) of a scan payload's OAST hits. Any non-DNS hit (HTTP, SMTP, ...) shows
    the target made the request: certain. DNS-only hits may come from a resolver or WAF looking the
    name up: tentative. Hits without protocol information (older records) keep the old certain."""
    protos = [p for p in rec.get("protocols") or [] if p]
    known = [p for p in protos if p != "?"]
    evidence = f"{rec['hits']} interaction(s) with {rec['url']}"
    if protos:
        evidence += f" (protocols: {', '.join(protos)})"
    if known and all(p == "dns" for p in known):
        return (evidence + "\nDNS only: a resolver or WAF may have looked the name up without the target "
                "fetching it; the target making the request is not proven."), "tentative"
    return evidence, "certain"


# ---------------------------------------------------------------------------
# OAST (interactsh)
# ---------------------------------------------------------------------------
# Tek, aktif OAST oturumu bellekte tutulur.
OAST_STATE: dict[str, Any] = {
    "client": None,
    "task": None,
    "poll": None,              # the task of the running (or last) poll
    "polling": False,
    "server": None,
    "backend": "interactsh",   # "interactsh" | "collaborator"
    "normalize": None,         # the active backend's normalize_interaction fn
    "interval": 6.0,
    "interactions": [],
    "urls": [],
    "error": None,
    "started_at": None,
    "next_index": 0,           # interaction numbering survives trimming the list
    "hidden": set(),          # labels of proof payloads under verification: not shown to an agent until it is done
}
# Scan job id -> that job's payloads (its ``oast`` list), as long as the job is kept: a scan makes more payloads than
# MAX_OAST_URLS, and a hit on an early one must still be attributed.
SCAN_PAYLOADS: dict[str, list[dict]] = {}
_URLS_LOCK = threading.Lock()  # a payload is added from the event loop and from request threads
MAX_OAST_INTERACTIONS = 2000
MAX_OAST_URLS = 200            # payload URLs kept (the last ones, a scan's go first); status shows at most this many
MAX_OAST_STATUS_INTERACTIONS = 500
LAST_POLL_WAIT = 5.0           # seconds Stop waits for the last interactions


class OastStart(BaseModel):
    backend: str = "interactsh"   # "interactsh" (oast.pro …) or "collaborator" (oastify.com)
    server: str = "oast.pro"
    token: str = ""
    interval: float = 6.0


class OastGenerate(BaseModel):
    # Optional note describing the request this payload is injected into, so an
    # incoming interaction can be attributed back to it (token -> request).
    note: str = ""


def _oast_url_record(client: Any, note: str = "", secret: bool = False) -> dict:
    """Build a generated-URL record carrying the note and a hit counter. ``secret`` (a proof's fresh label): a URL
    no one can derive from the session's other labels (Collaborator: a client of its own, ``new_secret_url``;
    an interactsh label already ends in a random nonce)."""
    url = client.new_secret_url() if secret and hasattr(client, "new_secret_url") else client.new_url()
    label = url.split(".", 1)[0]            # the single DNS label that identifies the payload
    if OAST_STATE["backend"] == "collaborator":
        # Collaborator: the label is the interaction id; use a short head as token.
        nonce = label[:13]
    else:
        # interactsh: label = correlation_id + nonce; the nonce is the per-URL part.
        nonce = label[len(client.correlation_id):]
    return {
        "url": url,
        "label": label,
        "nonce": nonce,
        "note": (note or "").strip(),
        "plain": not (note or "").strip(),      # put into no request by the engine or its screen (_oast_agent_view)
        "created_at": time.time(),
        "hits": 0,
    }


def _oast_match(full_id: str, unique_id: str = "") -> Optional[dict]:
    """The payload whose label is in the interaction's id (see ``_oast_attribute``)."""
    hay = [x.lower() for x in (full_id, unique_id) if x]
    for u in [*OAST_STATE["urls"], *(o["rec"] for payloads in list(SCAN_PAYLOADS.values()) for o in payloads)]:
        label = u["label"].lower()
        if label and any(label in h for h in hay):
            return u
    return None


def _oast_attribute(full_id: str, unique_id: str = "", protocol: str = "") -> "tuple[str, str, bool]":
    """Match an interaction's full-id to a generated URL -> (token, note, matched).

    interactsh's full-id is everything left of the server domain, so it may carry a
    sub-domain prefix (``abc.<label>``, or glued ``abc<label>``); DNS is case-insensitive and
    resolvers may randomise case (0x20), so both sides are lower-cased. Labels are 26-33
    random characters, hence a containment test cannot collide in practice. The hit's protocol
    is kept per URL (``protocols``): a DNS-only hit does not prove the target fetched it."""
    u = _oast_match(full_id, unique_id)
    if u is None:
        return "", "", False
    u["hits"] += 1
    proto = str(protocol or "").lower()
    if proto and proto not in u.setdefault("protocols", []):
        u["protocols"].append(proto)
    return u["nonce"], u["note"], True


async def _oast_poll(client: Any) -> bool:
    """One poll of the session: its interactions are attributed and listed. False (and ``error``) when it failed."""
    normalize = OAST_STATE["normalize"] or oast.normalize_interaction
    try:
        raws = await asyncio.to_thread(client.poll)
        if OAST_STATE["client"] is not client:       # answered after its session had ended
            return False
        for item in raws:
            n = normalize(item)
            n["index"] = OAST_STATE["next_index"]
            OAST_STATE["next_index"] += 1
            n["received_at"] = time.time()
            token, note, matched = _oast_attribute(n["full_id"], n.get("unique_id", ""), n.get("protocol", ""))
            n["token"] = token
            n["note"] = note
            n["matched"] = matched
            # by the whole label, here: the token is a display id that two Collaborator payloads can share
            n["plain"] = bool((_oast_match(n["full_id"], n.get("unique_id", "")) or {}).get("plain"))
            OAST_STATE["interactions"].append(n)
        if len(OAST_STATE["interactions"]) > MAX_OAST_INTERACTIONS:      # bounded: oldest drop out
            del OAST_STATE["interactions"][:len(OAST_STATE["interactions"]) - MAX_OAST_INTERACTIONS]
        OAST_STATE["error"] = None
        OAST_STATE["last_ok"] = time.time()          # a retest needs a successful poll after its replay
        return True
    except (oast.InteractshError, collaborator.CollaboratorError) as exc:
        OAST_STATE["error"] = str(exc)
    except Exception as exc:  # keep the loop alive
        OAST_STATE["error"] = f"{type(exc).__name__}: {exc}"
    return False


async def _oast_loop() -> None:
    client = OAST_STATE["client"]
    while OAST_STATE["polling"] and OAST_STATE["client"] is client:      # never past its own session
        # a task of its own: Stop ends this loop, but not a poll whose answer the server gives only once
        OAST_STATE["poll"] = asyncio.create_task(_oast_poll(client))
        await asyncio.shield(OAST_STATE["poll"])
        await asyncio.sleep(OAST_STATE["interval"])


async def _oast_poll_now() -> None:
    """Fetch what has arrived by now, next to the running session's own polls (none of them is cut off)."""
    client, poll = OAST_STATE["client"], OAST_STATE.get("poll")
    if client is None or not OAST_STATE["polling"]:
        return
    if poll and not poll.done():
        await asyncio.wait({poll}, timeout=LAST_POLL_WAIT)
    poll = OAST_STATE["poll"] = asyncio.create_task(_oast_poll(client))
    await asyncio.wait({poll}, timeout=LAST_POLL_WAIT)


async def _oast_last_poll(client: Any) -> bool:
    """Fetch what arrived since the last poll, before the session ends. False when that failed or took too long."""
    deadline = time.monotonic() + LAST_POLL_WAIT
    poll = OAST_STATE.get("poll")
    if poll and not poll.done():                     # one at a time: the running one first
        await asyncio.wait({poll}, timeout=LAST_POLL_WAIT)
    if not poll or poll.done():
        poll = OAST_STATE["poll"] = asyncio.create_task(_oast_poll(client))
        await asyncio.wait({poll}, timeout=max(0.0, deadline - time.monotonic()))
        if poll.done():
            return poll.result()
    poll.cancel()
    return False


async def _oast_stop_current() -> bool:
    """End the session. False when interactions of its last seconds may be missing."""
    OAST_STATE["polling"] = False
    task = OAST_STATE["task"]
    if task:
        task.cancel()
    client = OAST_STATE["client"]
    complete = True
    if client:
        complete = await _oast_last_poll(client)
        await asyncio.to_thread(client.deregister)
    OAST_STATE["task"] = None
    return complete


def _oast_add_url(rec: dict, scan: bool = False) -> None:
    """Keep a payload URL. Over the limit a scan's own payloads (``scan``) drop out first: SCAN_PAYLOADS still attributes
    them, while a hit on a dropped manual or proof payload would be lost."""
    if scan:
        rec["scan"] = True
    with _URLS_LOCK:
        urls = OAST_STATE["urls"]
        urls.append(rec)
        while len(urls) > MAX_OAST_URLS:
            del urls[next((i for i, u in enumerate(urls) if u.get("scan")), 0)]


def _oast_hidden_for_caller() -> set:
    """Labels an agent must not see yet (the fresh payload label of a proof being verified)."""
    return set(OAST_STATE.get("hidden") or ()) if netguard.agent_ctx.get() else set()


def _oast_is_hidden(hidden: set, *texts: str) -> bool:
    return bool(hidden) and any(h in str(t or "").lower() for h in hidden for t in texts)


def forget_project() -> None:
    """The project was changed: the hits and the notes on the payloads (requests of the old one) go. The session and its
    payloads stay, as a payload that is out can still call back."""
    with _URLS_LOCK:
        OAST_STATE["interactions"] = []
        for u in [*OAST_STATE["urls"], *(o["rec"] for payloads in list(SCAN_PAYLOADS.values()) for o in payloads)]:
            u["note"], u["hits"] = "", 0


def _oast_note(rec: dict) -> str:
    """A payload's note as the caller may read it. It names the request a human's or a scan's payload went into: any
    host, the query as it was sent. An agent gets none."""
    return "" if netguard.agent_ctx.get() else rec.get("note", "")


def _oast_dechunked(text: str) -> str:
    """A raw request with its chunked body put together, so that no field is split by the framing. As it came when it is
    not well formed."""
    m = re.search(r"\r?\n\r?\n", text)
    if not m or not re.search(r"(?im)^transfer-encoding[ \t]*:[ \t]*chunked[ \t]*\r?$", text[:m.start()]):
        return text
    data = rawrequest.dechunk(text[m.end():].encode("utf-8", "surrogatepass"))
    return text if data is None else text[:m.end()] + data[0].decode("utf-8", "replace")


def _oast_agent_view(it: dict) -> dict:
    """One interaction with the request that came in, as an agent may read it: password values masked, no note. Only
    for a payload made without a note: one with a note went into a request of the human's or a scan's, to any host,
    and what comes back may carry the cookies and tokens of a site outside the scope (see ``_oast_note``). Refused
    while a proof is being verified: a target may repeat the proof's fresh label, in any encoding, in a request to an
    older payload, and its interaction would then give the label away."""
    if not it.get("plain"):
        raise HTTPException(403, "The content is shown to an agent only for a payload made with \"Generate new subdomain\" in "
                                 "the OAST tab, not for one put into a request by the user, a scan or a proof")
    if OAST_STATE.get("hidden"):
        raise HTTPException(409, "A proof is being verified with this OAST session; read the request again in up to a minute")
    request, masked = agentpolicy.mask_raw_request(_oast_dechunked(it.get("raw_request") or ""))
    keys = ("index", "protocol", "q_type", "remote_address", "timestamp", "full_id", "token", "matched", "received_at")
    return {k: it.get(k) for k in keys} | {"raw_request": request, "masked_fields": masked}


def _oast_status() -> dict:
    client = OAST_STATE["client"]
    # the labels are read last: a proof that starts meanwhile hides its own before it adds the URL
    interactions, payloads = OAST_STATE["interactions"][-MAX_OAST_STATUS_INTERACTIONS:], list(OAST_STATE["urls"])
    hidden = _oast_hidden_for_caller()
    if hidden:      # what arrived since the proof began may repeat its label in another encoding (a name looked up): not yet
        since = min((u["created_at"] for u in payloads if _oast_is_hidden(hidden, u["label"])), default=float("inf"))
        interactions = [i for i in interactions if i["received_at"] < since]
    summary = [
        {
            "index": i["index"],
            "protocol": i["protocol"],
            "q_type": i["q_type"],
            "remote_address": i["remote_address"],
            "timestamp": i["timestamp"],
            "full_id": i["full_id"],
            "token": i.get("token", ""),
            "note": _oast_note(i),
            "matched": i.get("matched", False),
            "received_at": i["received_at"],
        }
        for i in interactions
        if not _oast_is_hidden(hidden, i.get("full_id"), i.get("unique_id"))
    ]
    urls = [
        {"url": u["url"], "note": _oast_note(u), "hits": u["hits"], "readable": bool(u.get("plain"))}
        for u in payloads
        if not _oast_is_hidden(hidden, u["label"])
    ]
    return {
        "active": client is not None,
        "polling": OAST_STATE["polling"],
        "server": OAST_STATE["server"],
        "backend": OAST_STATE["backend"],
        "correlation_id": client.correlation_id if client else None,
        "urls": urls,
        "interactions": summary,
        "count": len(summary),
        "error": OAST_STATE["error"],
    }


@router.post("/api/oast/start")
async def api_oast_start(cfg: OastStart):
    """Start a session. One that still ran is ended first and returned as ``replaced``: the server gave its last
    interactions only once, and the new session's list starts empty."""
    running = OAST_STATE["client"] is not None
    complete = await _oast_stop_current()
    replaced = None
    if running:
        old = _oast_status()
        replaced = {k: old[k] for k in ("server", "backend", "urls", "interactions", "count", "error")}
        replaced["last_poll"] = complete
    backend = cfg.backend if cfg.backend in ("interactsh", "collaborator") else "interactsh"
    OAST_STATE.update(      # the old lists stay until the new session is there: registering it may fail
        client=None, polling=False, error=None, server=cfg.server, backend=backend, interval=max(2.0, cfg.interval),
    )
    if backend == "collaborator":
        client = collaborator.CollaboratorClient(server=cfg.server, token=cfg.token)
        OAST_STATE["normalize"] = collaborator.normalize_interaction
    else:
        client = oast.InteractshClient(server=cfg.server, token=cfg.token)
        OAST_STATE["normalize"] = oast.normalize_interaction
    try:
        await asyncio.to_thread(client.register)
    except (oast.InteractshError, collaborator.CollaboratorError) as exc:
        raise HTTPException(400, str(exc))
    OAST_STATE.update(client=client, interactions=[], urls=[], next_index=0)
    OAST_STATE["started_at"] = time.time()
    _oast_add_url(_oast_url_record(client))
    OAST_STATE["polling"] = True
    OAST_STATE["task"] = asyncio.create_task(_oast_loop())
    return _oast_status() | {"replaced": replaced}


@router.post("/api/oast/generate")
def api_oast_generate(cfg: OastGenerate = OastGenerate()):
    client = OAST_STATE["client"]
    if client is None:
        raise HTTPException(400, "Aktif OAST oturumu yok")
    rec = _oast_url_record(client, cfg.note)
    _oast_add_url(rec)
    return {"url": rec["url"], "note": rec["note"]}


@router.post("/api/oast/pause")
def api_oast_pause():
    if OAST_STATE["client"] is None:
        raise HTTPException(400, "Aktif OAST oturumu yok")
    OAST_STATE["polling"] = False
    return _oast_status()


@router.post("/api/oast/resume")
async def api_oast_resume():
    if OAST_STATE["client"] is None:
        raise HTTPException(400, "Aktif OAST oturumu yok")
    OAST_STATE["polling"] = True
    # Pause only clears the flag: the loop may still be asleep or in a poll. It then simply goes on; a second
    # one next to it would poll the server twice as often, and Stop knows only the newest.
    task = OAST_STATE["task"]
    if task is None or task.done():
        OAST_STATE["task"] = asyncio.create_task(_oast_loop())
    return _oast_status()


@router.post("/api/oast/stop")
async def api_oast_stop():
    client = OAST_STATE["client"]
    complete = await _oast_stop_current()
    if OAST_STATE["client"] is client:      # not when a new session was started meanwhile
        OAST_STATE.update(client=None, polling=False, server=None, started_at=None)
    return {"ok": True, "last_poll": complete}


@router.get("/api/oast/status")
def api_oast_status():
    return _oast_status()


@router.get("/api/oast/interaction/{index}")
def api_oast_interaction(index: int):
    hidden = _oast_hidden_for_caller()
    for it in OAST_STATE["interactions"]:
        if it.get("index") == index and not _oast_is_hidden(hidden, it.get("full_id"), it.get("unique_id")):
            return _oast_agent_view(it) if netguard.agent_ctx.get() else it
    raise HTTPException(404, "Etkileşim bulunamadı")
