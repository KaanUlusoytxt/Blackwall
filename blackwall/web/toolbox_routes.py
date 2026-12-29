"""One-shot helpers without a job: MCP discovery, PoC generators, payload lists, comparer, decoder, serialized data, JWT."""
from __future__ import annotations

import asyncio
import binascii
import json
from typing import Any, Literal, Optional

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from blackwall import agentpolicy, compare, config, db, mcpclient, netguard, payloads, pocgen, project, serialized, tools
from blackwall.web import oast_routes
from blackwall.web.common import TwoLanguageError, _require_scope

router = APIRouter()


class McpDiscover(BaseModel):
    endpoint: str                          # e.g. https://lab.example/mcp
    headers: list[tuple[str, str]] = Field(default_factory=list)   # e.g. Authorization
    verify_tls: bool = False
    timeout: float = 20.0


@router.post("/api/mcp/discover")
def api_mcp_discover(body: McpDiscover):
    url = httpx.URL(body.endpoint.strip())
    if url.scheme not in ("http", "https") or not url.host:
        raise HTTPException(400, "endpoint must be an http(s) URL, e.g. https://target/mcp")
    _require_scope(url.host)
    with project.bound():
        return mcpclient.discover(str(url), [(k, v) for k, v in body.headers if k.strip()],
                                  verify_tls=body.verify_tls, timeout=body.timeout)


# ---------------------------------------------------------------------------
# PoC generators: CSRF, clickjacking, exploit server
# ---------------------------------------------------------------------------
class CsrfPocIn(BaseModel):
    flow_id: int
    fields: Optional[list[tuple[str, str]]] = None   # None: parsed from the request
    method: str = "auto"
    encoding: str = "auto"
    delivery: str = "form"
    auto_submit: bool = True
    action: str = ""
    prestep_url: str = ""
    referrer: str = ""
    referrer_query: str = ""


@router.post("/api/poc/csrf")
def api_poc_csrf(body: CsrfPocIn):
    conn = db.connect()
    try:
        r = db.get_flow_raw(conn, body.flow_id)
    finally:
        conn.close()
    if r is None:
        raise HTTPException(404, "Akış bulunamadı")
    headers = json.loads(r["req_headers"]) if r["req_headers"] else []
    req = pocgen.parse_request(r["method"], r["url"], [(k, v) for k, v in headers], r["req_body"])
    try:
        out = pocgen.csrf_poc(req, fields=[list(f) for f in body.fields] if body.fields is not None else None,
                              method=body.method, encoding=body.encoding, delivery=body.delivery,
                              auto_submit=body.auto_submit, action=body.action,
                              prestep_url=body.prestep_url.strip(), referrer=body.referrer,
                              referrer_query=body.referrer_query)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    out["url"] = req["url"]
    return out


class ClickjackIn(BaseModel):
    url: str
    decoys: list[dict] = Field(default_factory=lambda: [{"text": "Click me", "top": 300, "left": 60}])
    width: int = 1000
    height: int = 700
    opacity: float = 0.1
    sandbox: bool = False


@router.post("/api/poc/clickjacking")
def api_poc_clickjacking(body: ClickjackIn):
    try:
        return pocgen.clickjacking_poc(body.url.strip(), decoys=body.decoys, width=body.width,
                                       height=body.height, opacity=body.opacity, sandbox=body.sandbox)
    except (ValueError, TypeError) as exc:
        raise HTTPException(400, str(exc))


class ExploitIn(BaseModel):
    server: str                       # https://exploit-....exploit-server.net
    html: str
    head: str = pocgen.DEFAULT_HEAD
    path: str = "/exploit"
    action: str = "STORE"
    verify_tls: bool = False


@router.post("/api/poc/exploit-server")
def api_poc_exploit_server(body: ExploitIn):
    try:
        u = httpx.URL(body.server.strip())
    except Exception:  # noqa: BLE001
        raise HTTPException(400, "exploit server must be an http(s) URL")
    if u.scheme not in ("http", "https") or not u.host:
        raise HTTPException(400, "exploit server must be an http(s) URL")
    _require_scope(u.host)
    try:
        with project.bound():
            out = pocgen.send_to_exploit_server(body.server, html_body=body.html, head=body.head,
                                                path=body.path, action=body.action, verify_tls=body.verify_tls)
        if netguard.agent_ctx.get():
            out["location"], names = agentpolicy.mask_url_fields(out.get("location"))
            if names:
                out["masked_fields"] = names
        return out
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except config.OutOfScope as exc:
        raise HTTPException(403, str(exc))
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"{type(exc).__name__}: {exc}")


@router.get("/api/payload-lists")
def api_payload_lists():
    return {"lists": payloads.builtin_lists()}


@router.get("/api/payload-lists/{name}")
def api_payload_list(name: str, collab: str = "", domain: str = ""):
    """``collab`` / ``domain`` fill the ``{{collab}}`` / ``{{domain}}`` placeholders of a list."""
    try:
        items = payloads.builtin_list(name)
        if collab or domain:
            items = [i.replace("{{collab}}", collab or "{{collab}}").replace("{{domain}}", domain or "{{domain}}")
                     for i in items]
        return {"name": name, "items": items}
    except ValueError as exc:
        raise HTTPException(404, str(exc))


# ---------------------------------------------------------------------------
# Comparer
# ---------------------------------------------------------------------------
class CompareIn(BaseModel):
    a: str = ""
    b: str = ""
    mode: str = "words"


@router.post("/api/compare")
async def api_compare(body: CompareIn):
    try:
        return await asyncio.to_thread(compare.diff, body.a, body.b, body.mode)
    except compare.TooDifferent as exc:
        raise TwoLanguageError(400, "metinler karşılaştırılamayacak kadar büyük ve farklı", str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


# ---------------------------------------------------------------------------
# Decoder
# ---------------------------------------------------------------------------
class DecoderRequest(BaseModel):
    input: str = ""
    ops: list[str] = Field(default_factory=list)


@router.post("/api/decoder/run")
def api_decoder_run(reqdata: DecoderRequest):
    steps = tools.run_pipeline(reqdata.input, reqdata.ops)
    result = steps[-1]["output"] if steps and steps[-1]["error"] is None else None
    return {"steps": steps, "result": result}


# ---------------------------------------------------------------------------
# Serialized data: read and built as text, never loaded (``blackwall.serialized``)
# ---------------------------------------------------------------------------
class SerialEdit(BaseModel):
    path: list[str] = Field(default_factory=list)     # as a row of the reading shows it; [] is the outermost value
    type: Literal["", "string", "int", "float", "bool", "null", "json"] = ""     # "": as ``value`` is in JSON
    value: Any = None
    visibility: Optional[Literal["public", "protected", "private"]] = None
    class_name: str = ""                              # rename the object's class instead
    remove: bool = False


class SerialRead(BaseModel):
    input: str
    edits: list[SerialEdit] = Field(default_factory=list, max_length=200)


class SerialBuild(BaseModel):
    format: str
    class_name: str = ""
    fields: Optional[dict[str, Any]] = None
    proof: str = "delay"
    seconds: int = 5
    callback: str = ""                                # "" = the newest address of the running OAST session
    command: str = ""


@router.post("/api/serialized/read")
def api_serialized_read(body: SerialRead):
    try:
        return serialized.read(body.input, [e.model_dump() for e in body.edits])
    except serialized.SerialError as exc:
        raise TwoLanguageError(400, exc.tr, str(exc))


def _callback(given: str) -> str:
    """The OAST host a payload calls. An agent may name only one that the running session issued: no other host learns of
    the target."""
    urls = [u["url"] for u in oast_routes._oast_status()["urls"]] if oast_routes.OAST_STATE["client"] else []
    if not given.strip():
        if not urls:
            raise TwoLanguageError(400, "Çalışan bir OAST oturumu yok: OAST ekranından başlat ya da delay kullan",
                                   "No OAST session is running: a human starts one in the OAST tab; or use proof=delay")
        return urls[-1]
    host = serialized.callback_host(given)
    if netguard.agent_ctx.get() and host.lower() not in {serialized.callback_host(u).lower() for u in urls}:
        raise HTTPException(400, "callback must be one of the subdomains check_oast lists")
    return host


@router.post("/api/serialized/build")
def api_serialized_build(body: SerialBuild):
    try:
        callback = _callback(body.callback) if body.proof == "callback" and body.format != "php" else ""
        return serialized.build(body.format, class_name=body.class_name, fields=body.fields, proof=body.proof, seconds=body.seconds,
                                callback=callback, command=body.command) | ({"callback": callback} if callback else {})
    except serialized.SerialError as exc:
        raise TwoLanguageError(400, exc.tr, str(exc))


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------
class JwtDecodeRequest(BaseModel):
    token: str


class JwtSignRequest(BaseModel):
    payload: object
    payload_text: Optional[str] = None   # the payload as JSON text: signed exactly as given, instead of payload
    alg: str = "HS256"           # "none" | "HS256" | "RS256"
    secret: str = ""
    header: Optional[dict] = None   # optional extra header fields
    private_key_pem: str = ""       # RS256: reuse an RSA private key (PEM); empty = generate
    jku: str = ""                   # RS256: if set, use jku header injection (no embedded jwk)


class JwtCrackRequest(BaseModel):
    token: str
    wordlist: list[str] = Field(default_factory=list)   # extra candidates (one per line in the UI)
    builtin: bool = True                                 # also try the built-in weak-secret list


@router.post("/api/jwt/crack")
def api_jwt_crack(reqdata: JwtCrackRequest):
    """Offline HMAC secret search (Burp: hashcat -m 16500). Runs in a worker thread."""
    cands = list(dict.fromkeys(([""] + payloads.builtin_list("jwt-secrets") if reqdata.builtin else [])
                               + [w for w in reqdata.wordlist if w != ""]))
    try:
        return tools.jwt_crack(reqdata.token, cands)
    except (ValueError, binascii.Error, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(400, f"{type(exc).__name__}: {exc}")


class Jwk2PemRequest(BaseModel):
    jwk: str   # a JWK or JWK Set, as pasted (JSON text)


class ModulusRecoverRequest(BaseModel):
    token1: str
    token2: str
    payload: object = None          # payload for the demo HS256 test tokens
    payload_text: Optional[str] = None   # the same as JSON text, signed exactly as given
    header: Optional[dict] = None   # header for the demo HS256 test tokens


@router.post("/api/jwt/decode")
def api_jwt_decode(reqdata: JwtDecodeRequest):
    try:
        return tools.jwt_decode(reqdata.token)
    except Exception as exc:
        raise HTTPException(400, f"JWT çözülemedi: {exc}")


@router.post("/api/jwt/sign")
def api_jwt_sign(reqdata: JwtSignRequest):
    try:
        return tools.jwt_sign(
            reqdata.payload,
            alg=reqdata.alg,
            secret=reqdata.secret,
            extra_header=reqdata.header,
            private_key_pem=reqdata.private_key_pem,
            jku=reqdata.jku,
            payload_text=reqdata.payload_text,
        )
    except Exception as exc:
        raise HTTPException(400, f"İmzalama başarısız: {exc}")


@router.post("/api/jwt/jwk2pem")
def api_jwt_jwk2pem(reqdata: Jwk2PemRequest):
    try:
        return tools.jwk_to_pem(reqdata.jwk)
    except Exception as exc:
        raise HTTPException(400, f"JWK→PEM dönüşümü başarısız: {exc}")


@router.post("/api/jwt/recover-modulus")
def api_jwt_recover_modulus(reqdata: ModulusRecoverRequest):
    try:
        return tools.recover_rsa_modulus_apart(
            reqdata.token1,
            reqdata.token2,
            payload=reqdata.payload,
            extra_header=reqdata.header,
            payload_text=reqdata.payload_text,
        )
    except Exception as exc:
        raise HTTPException(400, f"Modülüs türetme başarısız: {exc}")
