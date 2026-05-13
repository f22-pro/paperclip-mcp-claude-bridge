"""Starlette/httpx ASGI shim — the live filter proxy for paperclip-mcp.

Two listeners share this binary:

    - port 9012, `mcp-paper.f22.pro`         OAUTH_ENABLED=0 (headless path).
    - port 9013, `mcp-claude.f22.pro`  OAUTH_ENABLED=1 (claude.ai path).

When OAUTH_ENABLED=1 inbound requests are authenticated via one of two
paths and the resolved paperclipai board key is substituted before the
existing allowlist / native-dispatch / forward path runs:

    A. Connector-key path (FLA-339, primary).  `X-Paperclip-Key: <KEY>`
       or `Authorization: Bearer <KEY>` where <KEY> matches the env var
       `PAPERCLIP_MCP_CONNECTOR_KEY`.  Constant-time compared.  Used by
       claude.ai's Custom Connector when it cannot complete the OIDC
       dance against CF Access (the OAuth state machine on Anthropic's
       side does not currently complete the /authorization redirect).
       The WAF (Anthropic 160.79.104.0/21) is the primary access-control
       gate; the connector key authenticates which paperclipai identity
       the request executes as.

    B. OIDC translator path (FLA-297, fallback).  `Authorization:
       Bearer <CF-OIDC JWT>` is validated against the cached JWKS and
       the verified email is mapped to a paperclipai key via the
       identity map.  Kept as a fallback so existing AS/PR-discovery +
       JWT clients continue to work.

The discovery docs at `/.well-known/oauth-authorization-server`,
`/.well-known/openid-configuration`, and the RFC 9728 protected-resource
endpoints are served on this listener regardless of which auth path is
in use.

Run on the VDS as one of:

    uvicorn app:app --host 127.0.0.1 --port 9012 --no-access-log
    uvicorn app:app --host 127.0.0.1 --port 9013 --no-access-log

Reads:
    PAPERCLIP_MCP_UPSTREAM                       default http://127.0.0.1:9011/mcp
    PAPERCLIP_BASE_URL                           default http://127.0.0.1:3100/api
    PAPERCLIP_API_KEY                            native-handler key on the headless path
    PAPERCLIP_COMPANY_ID                         required for get_activity_log
    PAPERCLIP_MCP_SHIM_AUDIT_LOG                 default /var/log/paperclip-mcp/shim-audit.log
    PAPERCLIP_MCP_OAUTH_ENABLED                  "1" to require auth on this listener
    PAPERCLIP_MCP_OAUTH_ISSUER                   full issuer (only when OAUTH_ENABLED=1)
    PAPERCLIP_MCP_OAUTH_AUDIENCE                 AUD tag (only when OAUTH_ENABLED=1)
    PAPERCLIP_MCP_OAUTH_JWKS_URL                 derivable from issuer
    PAPERCLIP_MCP_OAUTH_IDENTITY_MAP             /etc/paperclip-mcp/identity-map.json
    PAPERCLIP_MCP_CONNECTOR_KEY                  enables the API-key auth path (FLA-339)
    PAPERCLIP_MCP_CONNECTOR_KEY_PAPERCLIPAI_REF  env-var name holding the paperclipai
                                                 key to substitute upstream
                                                 (default: PAPERCLIP_API_KEY_BOARD)
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import signal
import time
from contextlib import asynccontextmanager

from urllib.parse import urlencode

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from policy import (
    NATIVE_TOOLS,
    SHORT_CIRCUIT_EMPTY,
    empty_list_response,
    filter_and_inject_tools_list,
    is_allowed,
    is_board_only,
    is_native,
    is_upstream_http_error,
    is_valid_cc_message,
    is_valid_conversation_id,
    is_valid_document_key,
    is_valid_iso_timestamp,
    is_valid_issue_ref,
    is_valid_order,
    make_invalid_params_error,
    make_jsonrpc_error,
    make_tool_result,
    scrub_tool_call_result,
    upstream_http_error_message,
)
import db as ccdb


class InvalidParams(Exception):
    """Raised by a native handler when a path/query parameter fails its
    defense-in-depth validation. The dispatch loop converts this into a
    JSON-RPC -32602 with a generic message — the bad input is never echoed
    back to claude.ai."""

UPSTREAM_URL = os.environ.get("PAPERCLIP_MCP_UPSTREAM", "http://127.0.0.1:9011/mcp")
PAPERCLIP_BASE = os.environ.get("PAPERCLIP_BASE_URL", "http://127.0.0.1:3100/api")
PAPERCLIP_API_KEY_HEADLESS = os.environ.get("PAPERCLIP_API_KEY", "")
PAPERCLIP_COMPANY_ID = os.environ.get("PAPERCLIP_COMPANY_ID", "")
AUDIT_LOG_PATH = os.environ.get(
    "PAPERCLIP_MCP_SHIM_AUDIT_LOG", "/var/log/paperclip-mcp/shim-audit.log"
)
OAUTH_ENABLED = os.environ.get("PAPERCLIP_MCP_OAUTH_ENABLED", "0") == "1"
AUTOGRANT_ENABLED = (
    os.environ.get("PAPERCLIP_MCP_AUTOGRANT_ENABLED", "0") == "1"
)
PROTECTED_RESOURCE_URL = os.environ.get(
    "PAPERCLIP_MCP_RESOURCE", "https://mcp-claude.f22.pro/mcp"
)

_DROP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
    # FLA-339: never forward the connector secret to upstream; the shim
    # substitutes a paperclipai key into Authorization instead.
    "x-paperclip-key",
}

audit = logging.getLogger("paperclip_mcp_shim.audit")
audit.setLevel(logging.INFO)
_dir = os.path.dirname(AUDIT_LOG_PATH)
try:
    os.makedirs(_dir, exist_ok=True)
    _handler: logging.Handler = logging.FileHandler(AUDIT_LOG_PATH)
except (OSError, PermissionError):
    _handler = logging.StreamHandler()
_handler.setFormatter(logging.Formatter("%(message)s"))
audit.addHandler(_handler)


def _audit(event: dict) -> None:
    audit.info(json.dumps({"ts": time.time(), **event}, separators=(",", ":")))


# ---- OAuth wiring (only loaded when OAUTH_ENABLED=1) ----------------------

_oauth = None
_discovery_body_bytes: bytes = b""
_protected_resource_body_bytes: bytes = b""

# FLA-339 connector-key auth path. Both populated together at boot when
# `PAPERCLIP_MCP_CONNECTOR_KEY` is set; both None means the path is off
# and only the OIDC translator authenticates inbound requests.
_CONNECTOR_KEY_VALUE: str | None = None
_CONNECTOR_PAPERCLIPAI_KEY: str | None = None

_autogrant = None  # type: ignore[var-annotated]

if OAUTH_ENABLED:
    from oauth import (  # noqa: E402  — late import is intentional.
        AutoGrantOAuth,
        OAuthFailure,
        OAuthTranslator,
        FAIL_UNSUPPORTED_ENDPOINT,
        is_oauth_surface_path,
    )

    _oauth = OAuthTranslator.from_env()

    _connector_key_raw = os.environ.get("PAPERCLIP_MCP_CONNECTOR_KEY", "")
    if _connector_key_raw:
        _connector_ref = os.environ.get(
            "PAPERCLIP_MCP_CONNECTOR_KEY_PAPERCLIPAI_REF", "PAPERCLIP_API_KEY_BOARD"
        )
        _resolved_paperclipai = os.environ.get(_connector_ref, "")
        if not _resolved_paperclipai:
            raise SystemExit(
                f"PAPERCLIP_MCP_CONNECTOR_KEY is set but {_connector_ref} is empty; "
                "set the paperclipai key env var or unset PAPERCLIP_MCP_CONNECTOR_KEY"
            )
        _CONNECTOR_KEY_VALUE = _connector_key_raw
        _CONNECTOR_PAPERCLIPAI_KEY = _resolved_paperclipai

    if AUTOGRANT_ENABLED:
        if _CONNECTOR_KEY_VALUE is None:
            raise SystemExit(
                "PAPERCLIP_MCP_AUTOGRANT_ENABLED=1 requires "
                "PAPERCLIP_MCP_CONNECTOR_KEY (issued as the /token "
                "access_token); both must be set together"
            )
        _autogrant = AutoGrantOAuth.from_env(access_token=_CONNECTOR_KEY_VALUE)

    # Discovery + protected-resource bodies are byte-stable across the
    # process lifetime. When AUTOGRANT_ENABLED=1 they describe the
    # shim's own /oauth endpoints; otherwise they describe the upstream
    # CF Access OIDC issuer.
    if _autogrant is not None:
        _discovery_dict = _autogrant.discovery_document()
        _protected_resource_dict = _autogrant.protected_resource_document(
            PROTECTED_RESOURCE_URL
        )
    else:
        _discovery_dict = _oauth.discovery_document()
        _protected_resource_dict = _oauth.protected_resource_document()
    _discovery_body_bytes = json.dumps(
        _discovery_dict, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    _protected_resource_body_bytes = json.dumps(
        _protected_resource_dict, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")

    def _sighup_reload(_signum, _frame):  # pragma: no cover — signal path.
        try:
            _oauth.reload_identity_map()
            _audit({"event": "oauth_map_reloaded"})
        except Exception as exc:  # noqa: BLE001
            _audit({"event": "oauth_map_reload_failed", "detail": str(exc)})

    try:
        signal.signal(signal.SIGHUP, _sighup_reload)
    except (ValueError, OSError):  # not main thread / unsupported
        pass


def _try_connector_key(request: Request) -> tuple[str, str] | None:
    """Resolve the connector-key auth path (FLA-339).

    Returns `(paperclipai_key, source)` when the inbound request presents
    a value matching `PAPERCLIP_MCP_CONNECTOR_KEY`, where `source` is
    either `"x-paperclip-key"` or `"bearer"`. Returns `None` when the
    path is disabled, when no candidate header is present, or when a
    presented value does not match.

    `X-Paperclip-Key` takes precedence over `Authorization: Bearer` so a
    client that explicitly opts in to the API-key path is unambiguous.
    Both compares are constant-time.
    """
    if _CONNECTOR_KEY_VALUE is None or _CONNECTOR_PAPERCLIPAI_KEY is None:
        return None

    header_key = request.headers.get("x-paperclip-key", "")
    if header_key:
        if hmac.compare_digest(header_key, _CONNECTOR_KEY_VALUE):
            return _CONNECTOR_PAPERCLIPAI_KEY, "x-paperclip-key"
        return None  # explicit X-Paperclip-Key but mismatch → caller audits

    auth = request.headers.get("authorization", "")
    if auth[:7].lower() == "bearer ":
        token = auth[7:].strip()
        if token and hmac.compare_digest(token, _CONNECTOR_KEY_VALUE):
            return _CONNECTOR_PAPERCLIPAI_KEY, "bearer"

    return None


# ---- Native tool handlers -------------------------------------------------


async def _paperclip_get(
    client: httpx.AsyncClient,
    path: str,
    *,
    api_key: str,
    params: dict | None = None,
):
    """GET against the local Paperclip API with a per-request bearer token."""
    headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}
    return await client.get(f"{PAPERCLIP_BASE}{path}", params=params, headers=headers)


async def _native_get_heartbeat_context(
    client: httpx.AsyncClient, args: dict, *, api_key: str
) -> tuple[str, bool]:
    issue_id = args.get("issue_id")
    if not is_valid_issue_ref(issue_id):
        raise InvalidParams
    r = await _paperclip_get(client, f"/issues/{issue_id}/heartbeat-context", api_key=api_key)
    if is_upstream_http_error(r.status_code):
        return (upstream_http_error_message(r.status_code), True)
    return (r.text, False)


async def _native_list_comments(
    client: httpx.AsyncClient, args: dict, *, api_key: str
) -> tuple[str, bool]:
    issue_id = args.get("issue_id")
    if not is_valid_issue_ref(issue_id):
        raise InvalidParams
    params: dict[str, str] = {}
    after = args.get("after")
    if after is not None:
        from policy import is_valid_uuid  # local import to avoid cycle in tests

        if not is_valid_uuid(after):
            raise InvalidParams
        params["after"] = after
    order = args.get("order")
    if order is not None:
        if not is_valid_order(order):
            raise InvalidParams
        params["order"] = order
    r = await _paperclip_get(
        client, f"/issues/{issue_id}/comments", params=params, api_key=api_key
    )
    if is_upstream_http_error(r.status_code):
        return (upstream_http_error_message(r.status_code), True)
    return (r.text, False)


async def _native_get_document(
    client: httpx.AsyncClient, args: dict, *, api_key: str
) -> tuple[str, bool]:
    issue_id = args.get("issue_id")
    key = args.get("key")
    if not is_valid_issue_ref(issue_id):
        raise InvalidParams
    if not is_valid_document_key(key):
        raise InvalidParams
    r = await _paperclip_get(client, f"/issues/{issue_id}/documents/{key}", api_key=api_key)
    if is_upstream_http_error(r.status_code):
        return (upstream_http_error_message(r.status_code), True)
    return (r.text, False)


async def _native_get_activity_log(
    client: httpx.AsyncClient, args: dict, *, api_key: str
) -> tuple[str, bool]:
    if not PAPERCLIP_COMPANY_ID:
        return ("shim misconfigured: PAPERCLIP_COMPANY_ID missing", True)
    params: dict[str, str] = {}
    limit = args.get("limit")
    if limit is not None:
        if not (isinstance(limit, int) and not isinstance(limit, bool) and 1 <= limit <= 200):
            raise InvalidParams
        params["limit"] = str(limit)
    since = args.get("since")
    if since is not None:
        if not is_valid_iso_timestamp(since):
            raise InvalidParams
        params["since"] = since
    r = await _paperclip_get(
        client,
        f"/companies/{PAPERCLIP_COMPANY_ID}/activity",
        params=params,
        api_key=api_key,
    )
    if is_upstream_http_error(r.status_code):
        return (upstream_http_error_message(r.status_code), True)
    return (r.text, False)


async def _native_cc_send(
    client: httpx.AsyncClient, args: dict, *, api_key: str
) -> tuple[str, bool]:
    """FLA-460 — enqueue a board→CC message for the desktop bridge."""
    message = args.get("message")
    if not is_valid_cc_message(message):
        raise InvalidParams
    conversation_id = args.get("conversation_id", "default")
    if not is_valid_conversation_id(conversation_id):
        raise InvalidParams
    try:
        message_id = await ccdb.insert_message(
            role="board",
            content=message,
            conversation_id=conversation_id,
        )
    except ccdb.CCBridgeUnavailable as exc:
        _audit({"event": "cc_send_unavailable", "detail": str(exc)})
        return ("cc_bridge unavailable", True)
    return (json.dumps({"message_id": message_id}), False)


async def _native_cc_poll(
    client: httpx.AsyncClient, args: dict, *, api_key: str
) -> tuple[str, bool]:
    """FLA-460 — read messages from the board↔CC queue."""
    since = args.get("since")
    if since is not None and not is_valid_iso_timestamp(since):
        raise InvalidParams
    conversation_id = args.get("conversation_id", "default")
    if not is_valid_conversation_id(conversation_id):
        raise InvalidParams
    try:
        rows = await ccdb.poll_messages(
            conversation_id=conversation_id,
            since=since,
        )
    except ccdb.CCBridgeUnavailable as exc:
        _audit({"event": "cc_poll_unavailable", "detail": str(exc)})
        return ("cc_bridge unavailable", True)
    return (json.dumps(rows), False)


_NATIVE_DISPATCH = {
    "get_heartbeat_context": _native_get_heartbeat_context,
    "list_comments": _native_list_comments,
    "get_document": _native_get_document,
    "get_activity_log": _native_get_activity_log,
    "cc_send": _native_cc_send,
    "cc_poll": _native_cc_poll,
}
assert set(_NATIVE_DISPATCH.keys()) == set(NATIVE_TOOLS), "native dispatch out of sync with policy.NATIVE_TOOLS"


@asynccontextmanager
async def lifespan(app: Starlette):
    app.state.client = httpx.AsyncClient(timeout=30.0)
    try:
        yield
    finally:
        await app.state.client.aclose()


# Upstream paperclip-mcp implements streamable-http MCP, which requires
# Accept: text/event-stream and a session-id from a prior `initialize` for
# any other call. Our healthz probe is intentionally protocol-light so it
# stays cheap and stateless — upstream answers it with one of:
#   400  Missing session ID  (when Accept includes text/event-stream too)
#   405  Method Not Allowed  (e.g. OPTIONS or wrong verb)
#   406  Client must accept text/event-stream
# All three mean "upstream is alive and answering, just rejecting our
# probe shape". Treat them as healthy. Only connection-level errors and
# 5xx upstream failures count as degraded.
_HEALTHZ_UPSTREAM_ALIVE_CODES = frozenset({200, 400, 405, 406})


async def healthz(request: Request) -> Response:
    client: httpx.AsyncClient = request.app.state.client
    body = {"jsonrpc": "2.0", "id": 0, "method": "tools/list", "params": {}}
    try:
        r = await client.post(
            UPSTREAM_URL,
            json=body,
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            timeout=1.0,
        )
        if r.status_code in _HEALTHZ_UPSTREAM_ALIVE_CODES:
            return JSONResponse({"status": "ok", "upstream": r.status_code})
        return JSONResponse({"status": "degraded", "upstream": r.status_code}, status_code=503)
    except httpx.RequestError:
        return JSONResponse({"status": "degraded", "upstream": "unreachable"}, status_code=503)


def _audit_oauth_failure(failure: "OAuthFailure", *, path: str, peer: str | None) -> None:
    event = {
        "event": failure.event,
        "path": path,
        "peer": peer,
    }
    if failure.detail:
        event["detail"] = failure.detail
    _audit(event)


def _oauth_failure_response(failure: "OAuthFailure", req_id) -> Response:
    return JSONResponse(
        make_jsonrpc_error(req_id, failure.jsonrpc_code, failure.jsonrpc_message),
        status_code=failure.http_status,
    )


async def discovery(request: Request) -> Response:
    """RFC 8414 / OIDC discovery doc.

    Byte-stable static body rendered at process boot. Served only on the
    OAuth listener; on the headless listener this route is not mounted.
    """
    if not OAUTH_ENABLED:
        return Response(status_code=404)
    return Response(
        content=_discovery_body_bytes,
        media_type="application/json",
        headers={"Cache-Control": "public, max-age=300"},
    )


async def protected_resource(request: Request) -> Response:
    """RFC 9728 OAuth Protected Resource Metadata.

    Byte-stable static body rendered at process boot. Both
    `/.well-known/oauth-protected-resource` and the per-path variant
    `/.well-known/oauth-protected-resource/{path}` answer with the same
    body — claude.ai's MCP client probes both. Without this endpoint the
    Anthropic-side OAuth state machine 404s before initiating the AS
    flow even though our RFC 8414 AS-discovery returns 200. Pinned by
    FLA-300.
    """
    if not OAUTH_ENABLED:
        return Response(status_code=404)
    return Response(
        content=_protected_resource_body_bytes,
        media_type="application/json",
        headers={"Cache-Control": "public, max-age=300"},
    )


def _redirect_with_error(redirect_uri: str, state: str, code: str) -> Response:
    """RFC 6749 §4.1.2.1 error redirect — preserves state, never echoes
    request bodies. Used when /authorize gets a malformed request that
    still has a valid redirect_uri to send the error back to."""
    qs = {"error": code}
    if state:
        qs["state"] = state
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(redirect_uri + sep + urlencode(qs), status_code=302)


async def authorize(request: Request) -> Response:
    """RFC 6749 §4.1.1 + RFC 7636 — auto-grant authorization endpoint.

    Validates `response_type=code`, an allowlisted `redirect_uri`, and a
    PKCE `code_challenge` with method `S256`. Issues a single-use code
    bound to (code_challenge, redirect_uri) and 302-redirects to the
    redirect_uri with `?code=<random>&state=<echoed>`. No user
    interaction; the WAF in front of this listener is the access gate.
    """
    if _autogrant is None:
        return Response(status_code=404)

    qp = request.query_params
    redirect_uri = qp.get("redirect_uri", "")
    state = qp.get("state", "")
    response_type = qp.get("response_type", "")
    code_challenge = qp.get("code_challenge", "")
    code_challenge_method = qp.get("code_challenge_method", "")

    peer = request.client.host if request.client else None

    # redirect_uri allowlist must be enforced *before* we are willing to
    # bounce errors through it — an attacker could otherwise use
    # /authorize as an open redirector.
    if not redirect_uri or not _autogrant.is_redirect_allowed(redirect_uri):
        _audit(
            {
                "event": "autogrant_authorize_invalid_redirect",
                "peer": peer,
            }
        )
        return Response(status_code=400, content=b"invalid_redirect_uri")

    if response_type != "code":
        _audit(
            {
                "event": "autogrant_authorize_invalid_request",
                "detail": "response_type",
                "peer": peer,
            }
        )
        return _redirect_with_error(redirect_uri, state, "unsupported_response_type")

    if not code_challenge or code_challenge_method != "S256":
        _audit(
            {
                "event": "autogrant_authorize_invalid_request",
                "detail": "pkce",
                "peer": peer,
            }
        )
        return _redirect_with_error(redirect_uri, state, "invalid_request")

    code = _autogrant.issue_code(code_challenge, redirect_uri)
    _audit(
        {
            "event": "autogrant_authorize_ok",
            "redirect_uri": redirect_uri,
            "peer": peer,
        }
    )
    qs = {"code": code}
    if state:
        qs["state"] = state
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(redirect_uri + sep + urlencode(qs), status_code=302)


async def token(request: Request) -> Response:
    """RFC 6749 §4.1.3 + RFC 7636 §4.6 — token endpoint.

    Form-encoded POST. Consumes the single-use code, re-checks the PKCE
    code_verifier hash against the challenge stored at /authorize time,
    and rejects if the redirect_uri does not match the bound value.
    Returns the configured connector key as the access_token; claude.ai
    sends it back as `Authorization: Bearer <token>` on /mcp, which the
    existing connector-key path resolves to the paperclipai key.
    """
    if _autogrant is None:
        return Response(status_code=404)

    peer = request.client.host if request.client else None

    try:
        form = await request.form()
    except Exception:  # noqa: BLE001
        _audit({"event": "autogrant_token_bad_form", "peer": peer})
        return JSONResponse({"error": "invalid_request"}, status_code=400)

    grant_type = form.get("grant_type", "")
    code = form.get("code", "")
    code_verifier = form.get("code_verifier", "")
    redirect_uri = form.get("redirect_uri", "")

    if grant_type != "authorization_code":
        _audit(
            {
                "event": "autogrant_token_unsupported_grant",
                "peer": peer,
            }
        )
        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    try:
        payload = _autogrant.exchange_code(
            code=code, code_verifier=code_verifier, redirect_uri=redirect_uri,
        )
    except OAuthFailure:
        _audit({"event": "autogrant_token_invalid_grant", "peer": peer})
        return JSONResponse({"error": "invalid_grant"}, status_code=400)

    _audit({"event": "autogrant_token_ok", "peer": peer})
    return JSONResponse(
        payload,
        headers={
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
        },
    )


async def oauth_unsupported(request: Request) -> Response:
    """Catch-all for OAuth-shaped paths the shim does not implement
    (`/oauth/register`, `/oauth/revoke`, `/oauth/introspect`, etc.).

    Returns an OAuth-surface 404 (no JSON-RPC envelope). Audited so a
    discovery-amplification probe is visible.
    """
    if not OAUTH_ENABLED:
        return Response(status_code=404)
    _audit(
        {
            "event": "oauth_unsupported_endpoint",
            "path": request.url.path,
            "peer": request.client.host if request.client else None,
        }
    )
    return Response(status_code=404)


async def mcp(request: Request) -> Response:
    client: httpx.AsyncClient = request.app.state.client
    started = time.monotonic()

    raw = await request.body()
    try:
        body = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        _audit({"event": "bad_request", "reason": "json_parse"})
        return JSONResponse(make_jsonrpc_error(None, -32700, "Parse error"), status_code=400)

    method = body.get("method") if isinstance(body, dict) else None
    req_id = body.get("id") if isinstance(body, dict) else None
    params = body.get("params") if isinstance(body, dict) else {}
    if not isinstance(params, dict):
        params = {}
    tool_name = params.get("name") if method == "tools/call" else None

    # 0. Auth resolution runs *before* the allowlist (design §5.7) so the
    #    deny-list semantics are unchanged: every authenticated request
    #    still has to pass `is_allowed(...)` exactly the same way the
    #    headless path does.
    #
    #    On the OAuth listener we accept either auth path (FLA-339):
    #      A. connector-key (X-Paperclip-Key or Authorization: Bearer <KEY>)
    #         resolved via constant-time compare against
    #         PAPERCLIP_MCP_CONNECTOR_KEY.
    #      B. CF Access OIDC bearer JWT translated by the identity map.
    #    Path A short-circuits when present so claude.ai's connector
    #    works without the OIDC dance.
    request_api_key = PAPERCLIP_API_KEY_HEADLESS
    if OAUTH_ENABLED:
        peer = request.client.host if request.client else None

        connector_match = _try_connector_key(request)
        if connector_match is not None:
            request_api_key, source = connector_match
            _audit(
                {
                    "event": "connector_key_ok",
                    "source": source,
                    "method": method,
                    "tool": tool_name,
                    "peer": peer,
                }
            )
        else:
            # Audit an explicit X-Paperclip-Key mismatch so a
            # wrong-key flood is visible separately from no-token.
            if (
                _CONNECTOR_KEY_VALUE is not None
                and request.headers.get("x-paperclip-key", "")
            ):
                _audit(
                    {
                        "event": "connector_key_invalid",
                        "method": method,
                        "tool": tool_name,
                        "peer": peer,
                    }
                )
                return JSONResponse(
                    make_jsonrpc_error(req_id, -32000, "invalid token"),
                    status_code=401,
                )

            try:
                request_api_key, email, sub = _oauth.translate(
                    request.headers.get("authorization")
                )
            except OAuthFailure as failure:
                _audit_oauth_failure(failure, path=request.url.path, peer=peer)
                return _oauth_failure_response(failure, req_id)
            _audit(
                {
                    "event": "oauth_ok",
                    "email": email,
                    "sub": sub,
                    "method": method,
                    "tool": tool_name,
                    "peer": peer,
                }
            )

    # 1. Default-deny short-circuit for prompts/resources.
    if method in SHORT_CIRCUIT_EMPTY:
        _audit({"event": "short_circuit_empty", "method": method})
        return JSONResponse(empty_list_response(req_id, method))

    # 2. Native tool dispatch — never touches upstream.
    if method == "tools/call" and is_native(tool_name):
        # FLA-460: board-only natives (cc_send/cc_poll) are denied on
        # the headless listener (OAUTH_ENABLED=0) before dispatch. Same
        # -32601 envelope as a generic deny — agents must not learn the
        # tool exists.
        if is_board_only(tool_name) and not OAUTH_ENABLED:
            _audit({"event": "tool_denied", "method": method, "tool": tool_name, "reason": "board_only"})
            return JSONResponse(make_jsonrpc_error(req_id, -32601, "Method not found"))
        handler = _NATIVE_DISPATCH[tool_name]
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            text, is_err = await handler(client, args, api_key=request_api_key)
        except InvalidParams:
            _audit({"event": "native_invalid_params", "tool": tool_name})
            return JSONResponse(make_invalid_params_error(req_id))
        except httpx.RequestError:
            _audit({"event": "native_unreachable", "tool": tool_name})
            text, is_err = ("paperclip api unreachable", True)
        latency_ms = int((time.monotonic() - started) * 1000)
        _audit({
            "event": "native_ok" if not is_err else "native_err",
            "tool": tool_name, "latency_ms": latency_ms,
        })
        return JSONResponse(make_tool_result(req_id, text, is_error=is_err))

    # 3. Allowlist enforcement BEFORE any upstream call.
    if method == "tools/call" and not is_allowed(tool_name, is_board=OAUTH_ENABLED):
        _audit({"event": "tool_denied", "method": method, "tool": tool_name})
        return JSONResponse(make_jsonrpc_error(req_id, -32601, "Method not found"))

    # 4. Forward to upstream. Upstream paperclip-mcp is streamable-http MCP
    # and rejects Accept that doesn't include text/event-stream with HTTP
    # 406 ("Client must accept ... text/event-stream"). Send both types so
    # upstream is happy; the response is still application/json in practice
    # for non-streamed methods (tools/list, tools/call), and the non-JSON
    # branch below pass-thrus SSE bodies untouched if upstream chooses to
    # stream. Earlier versions forced application/json only and got 502.
    fwd_headers = {
        k: v for k, v in request.headers.items() if k.lower() not in _DROP_HEADERS
    }
    fwd_headers["Accept"] = "application/json, text/event-stream"
    fwd_headers["Content-Type"] = "application/json"
    if OAUTH_ENABLED:
        # Substitute the resolved paperclipai key; never forward the OIDC JWT.
        fwd_headers["Authorization"] = f"Bearer {request_api_key}"

    try:
        upstream = await client.post(UPSTREAM_URL, content=raw, headers=fwd_headers)
    except httpx.RequestError:
        _audit({"event": "upstream_unreachable", "method": method, "tool": tool_name})
        return JSONResponse(
            make_jsonrpc_error(req_id, -32000, "upstream unreachable"), status_code=502
        )

    latency_ms = int((time.monotonic() - started) * 1000)
    content_type = upstream.headers.get("content-type", "")

    # 5. HTTP-layer upstream error — strip body, return generic.
    if is_upstream_http_error(upstream.status_code):
        _audit({
            "event": "upstream_http_error",
            "method": method, "tool": tool_name,
            "status": upstream.status_code, "latency_ms": latency_ms,
            "body": upstream.text[:2000],  # server-side only
        })
        return JSONResponse(
            make_jsonrpc_error(req_id, -32000, upstream_http_error_message(upstream.status_code)),
            status_code=502,
        )

    if "application/json" in content_type:
        if not upstream.text:
            _audit({
                "event": "ok_empty_body",
                "method": method, "tool": tool_name,
                "status": upstream.status_code, "latency_ms": latency_ms,
            })
            return Response(status_code=upstream.status_code)
        try:
            payload = json.loads(upstream.text)
        except json.JSONDecodeError:
            _audit({"event": "upstream_bad_json", "method": method})
            return JSONResponse(
                make_jsonrpc_error(req_id, -32000, "upstream bad response"), status_code=502
            )

        if method == "tools/list":
            payload = filter_and_inject_tools_list(payload, is_board=OAUTH_ENABLED)
        elif method == "tools/call":
            payload = scrub_tool_call_result(payload)

        out_headers = {}
        sid = upstream.headers.get("mcp-session-id")
        if sid:
            out_headers["mcp-session-id"] = sid

        _audit({
            "event": "ok", "method": method, "tool": tool_name,
            "status": upstream.status_code, "latency_ms": latency_ms,
        })
        return JSONResponse(payload, status_code=upstream.status_code, headers=out_headers)

    # FLA-301: SSE-aware tools/list filter. Without this, native
    # descriptors never reach claude.ai because Wizarck answers
    # tools/list as text/event-stream and the JSON branch above is
    # bypassed.
    if (
        method == "tools/list"
        and "text/event-stream" in content_type
        and not is_upstream_http_error(upstream.status_code)
    ):
        sse_payload = None
        for line in upstream.text.splitlines():
            if line.startswith("data:"):
                try:
                    sse_payload = json.loads(line[5:].strip())
                except json.JSONDecodeError:
                    continue
                else:
                    break
        if isinstance(sse_payload, dict):
            sse_payload = filter_and_inject_tools_list(
                sse_payload, is_board=OAUTH_ENABLED
            )
            out_headers = {}
            sid = upstream.headers.get("mcp-session-id")
            if sid:
                out_headers["mcp-session-id"] = sid
            _audit({
                "event": "ok_sse_tools_list_filtered",
                "method": method,
                "status": upstream.status_code,
                "latency_ms": latency_ms,
            })
            return JSONResponse(
                sse_payload,
                status_code=upstream.status_code,
                headers=out_headers,
            )

    # Non-JSON pass-through. Upstream paperclip-mcp may answer with
    # text/event-stream (streamable-http MCP) for any method, including
    # tools/list. The §5.7 allowlist gate above still applies to
    # tools/call before this point, but the JSON-side tools/list filter
    # and tool-result scrubber are bypassed here. See FLA-301 / FLA-302
    # for the SSE-aware filter follow-up.
    _audit({
        "event": "ok_passthrough_nonjson",
        "method": method, "tool": tool_name,
        "status": upstream.status_code, "latency_ms": latency_ms,
        "content_type": content_type,
    })
    out_headers = {
        k: v for k, v in upstream.headers.items() if k.lower() not in _DROP_HEADERS
    }
    return Response(
        content=upstream.content,
        status_code=upstream.status_code,
        headers=out_headers,
        media_type=content_type,
    )


_routes = [
    Route("/healthz", healthz, methods=["GET"]),
    Route("/", mcp, methods=["POST"]),
]
if OAUTH_ENABLED:
    # OAuth listener exposes the discovery endpoint plus an explicit catch-all
    # for the unsupported OAuth-shaped paths (design §3.5 last row).
    _routes += [
        Route("/.well-known/oauth-authorization-server", discovery, methods=["GET"]),
        Route("/.well-known/openid-configuration", discovery, methods=["GET"]),
        # RFC 9728 Protected Resource Metadata. Both the bare and per-path
        # variants return the same body — claude.ai probes both.
        Route(
            "/.well-known/oauth-protected-resource",
            protected_resource,
            methods=["GET"],
        ),
        Route(
            "/.well-known/oauth-protected-resource/{rest:path}",
            protected_resource,
            methods=["GET"],
        ),
    ]
    if AUTOGRANT_ENABLED:
        # FLA-339 v2: self-hosted Authorization Code + PKCE endpoints.
        # Must be registered before the /oauth/{rest:path} catch-all so
        # they match first.
        _routes += [
            Route("/oauth/authorize", authorize, methods=["GET"]),
            Route("/oauth/token", token, methods=["POST"]),
        ]
    _routes += [
        Route("/oauth/{rest:path}", oauth_unsupported, methods=["GET", "POST"]),
    ]

app = Starlette(routes=_routes, lifespan=lifespan)
