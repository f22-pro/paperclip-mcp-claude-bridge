"""OAuth-translator mode for the paperclip-mcp filter shim.

Validates a CF Access OIDC SaaS-issued bearer JWT against the cached JWKS,
maps the verified `email` claim to a paperclipai board key (read out of an
env var named in the identity-map file), and rewrites the inbound
`Authorization` header before the request hits the existing allowlist /
native-dispatch / forward path.

Also exposes the byte-stable RFC 8414 discovery document the claude.ai
Custom Connector Advanced UI uses to auto-discover the OAuth endpoints.

Wired to the shim from `app.py` only when `PAPERCLIP_MCP_OAUTH_ENABLED=1`
is set on the listener (port 9013, `mcp-claude.f22.pro`). The
headless `mcp-paper.f22.pro` listener (port 9012) does not import / run
this module.

Env vars (all required when OAUTH_ENABLED=1):

    PAPERCLIP_MCP_OAUTH_ENABLED       "1" enables this module.
    PAPERCLIP_MCP_OAUTH_ISSUER        full issuer URL incl.
                                      /cdn-cgi/access/sso/oidc/<AUD>.
    PAPERCLIP_MCP_OAUTH_AUDIENCE      same <AUD> hex tag.
    PAPERCLIP_MCP_OAUTH_JWKS_URL      derivable from issuer (issuer + /jwks);
                                      explicit override for tests.
    PAPERCLIP_MCP_OAUTH_IDENTITY_MAP  /etc/paperclip-mcp/identity-map.json
                                      (mode 0600 root:paperclip-mcp).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, field

import jwt
from jwt import PyJWKClient, PyJWKSet
from jwt.exceptions import PyJWKClientConnectionError, PyJWKClientError


# ---- Failure modes (audit event keys, JSON-RPC messages) ------------------
# Map 1:1 to design §3.5. The HTTP status / JSON-RPC code pair is fixed.

FAIL_NO_TOKEN = ("oauth_no_token", 401, -32000, "unauthenticated")
FAIL_INVALID = ("oauth_invalid", 401, -32000, "invalid token")
FAIL_EXPIRED = ("oauth_expired", 401, -32000, "token expired")
FAIL_UNVERIFIED = ("oauth_unverified_email", 403, -32000, "forbidden")
FAIL_UNMAPPED = ("oauth_unmapped", 403, -32000, "forbidden")
FAIL_JWKS_DOWN = ("oauth_jwks_unreachable", 503, -32000, "auth backend unreachable")
FAIL_MAP_UNREADABLE = ("oauth_map_unreadable", 500, -32000, "internal error")
FAIL_UNSUPPORTED_ENDPOINT = ("oauth_unsupported_endpoint", 404, None, None)


class OAuthFailure(Exception):
    """Raised on any §3.5 failure mode. Caller renders the audit event +
    HTTP/JSON-RPC envelope without echoing the offending input."""

    def __init__(self, fail_tuple: tuple, *, detail: str | None = None):
        self.event, self.http_status, self.jsonrpc_code, self.jsonrpc_message = fail_tuple
        self.detail = detail
        super().__init__(self.event)


# ---- Identity map ---------------------------------------------------------


@dataclass(frozen=True)
class IdentityEntry:
    email: str  # lowercase-normalised
    paperclipai_key_ref: str
    issued_at: str
    rotates_at: str
    active: bool


class IdentityMap:
    """In-memory mapping table loaded from a JSON file.

    File layout (design §3.3):

        {
            "_format": 1,
            "entries": [
                {"email": ..., "paperclipai_key_ref": ..., "issued_at": ...,
                 "rotates_at": ..., "active": true}
            ]
        }

    SIGHUP reloads the file. `_format` must be `1`; `email` is matched
    case-insensitively after normalisation (the load step lowercases on
    ingest, and lookup also lowercases the inbound email — defence in
    depth in case the file was hand-edited with a non-normalised value
    despite the deploy-time invariant in design §5.6).
    """

    def __init__(self, path: str):
        self._path = path
        self._lock = threading.RLock()
        self._by_email: dict[str, IdentityEntry] = {}
        self.load()

    @property
    def path(self) -> str:
        return self._path

    def load(self) -> None:
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except (OSError, json.JSONDecodeError) as exc:
            raise OAuthFailure(FAIL_MAP_UNREADABLE, detail=str(exc)) from exc

        if not isinstance(raw, dict) or raw.get("_format") != 1:
            raise OAuthFailure(FAIL_MAP_UNREADABLE, detail="bad _format")

        entries_raw = raw.get("entries")
        if not isinstance(entries_raw, list):
            raise OAuthFailure(FAIL_MAP_UNREADABLE, detail="entries not a list")

        new_map: dict[str, IdentityEntry] = {}
        for e in entries_raw:
            if not isinstance(e, dict):
                raise OAuthFailure(FAIL_MAP_UNREADABLE, detail="entry not an object")
            email = e.get("email")
            ref = e.get("paperclipai_key_ref")
            issued = e.get("issued_at", "")
            rotates = e.get("rotates_at", "")
            active = e.get("active", False)
            if not isinstance(email, str) or not email:
                raise OAuthFailure(FAIL_MAP_UNREADABLE, detail="entry missing email")
            if not isinstance(ref, str) or not ref:
                raise OAuthFailure(
                    FAIL_MAP_UNREADABLE, detail="entry missing paperclipai_key_ref"
                )
            new_map[email.lower()] = IdentityEntry(
                email=email.lower(),
                paperclipai_key_ref=ref,
                issued_at=str(issued),
                rotates_at=str(rotates),
                active=bool(active),
            )
        with self._lock:
            self._by_email = new_map

    def lookup(self, email: str) -> IdentityEntry | None:
        with self._lock:
            return self._by_email.get(email.lower())


def assert_lowercase_invariant(path: str) -> None:
    """Deploy-time invariant (design §5.6): every entry's `email` must be
    lowercase-normalised before the file is committed and the listener is
    reloaded. Run from `deploy.sh` before SIGHUP / unit start.

    Fails loudly on any case-skew so config bugs surface pre-reload, not
    at first failed login."""
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    bad = [
        e["email"]
        for e in raw.get("entries", [])
        if isinstance(e, dict)
        and isinstance(e.get("email"), str)
        and e["email"] != e["email"].lower()
    ]
    if bad:
        raise SystemExit(
            "identity-map.json: emails not lowercase-normalised: "
            + ", ".join(repr(b) for b in bad)
        )


# ---- JWKS cache -----------------------------------------------------------


class _DebouncedJWKSClient:
    """JWKS cache with a one-refresh-per-`kid`-per-minute cap.

    Design §5.4: an unknown-`kid` flood (e.g. an attacker hitting our
    endpoint with random `kid` values) must not amplify into one
    JWKS-endpoint hit per request to CF. The cap keeps the §3.2
    "force-refresh on `kid` miss" behaviour intact for the first miss in
    a minute and quietly serves the cached set thereafter — the JWT will
    still fail signature verification on the second miss because the
    `kid` is genuinely unknown.

    We manage the JWKS cache ourselves rather than relying on
    `pyjwt.PyJWKClient.get_signing_key`, which auto-refreshes on every
    `kid` miss without any debounce. We still use `PyJWKClient.fetch_data`
    for the HTTP fetch (so the request shape, SSL handling, and timeouts
    match the library defaults) and `PyJWKSet.from_dict` to parse the
    response.
    """

    def __init__(self, jwks_url: str, lifespan: int = 3600):
        self._url = jwks_url
        self._lifespan = lifespan
        # Disable both pyjwt caches — we drive caching from this class.
        self._client = PyJWKClient(
            jwks_url, cache_keys=False, cache_jwk_set=False
        )
        self._lock = threading.Lock()
        self._jwks_by_kid: dict[str, "object"] = {}
        self._cached_at = 0.0
        # kid -> monotonic-time of the last force-refresh attempt.
        self._last_kid_refresh: dict[str, float] = {}
        self._refresh_window = 60.0  # one refresh per kid per minute.

    @property
    def url(self) -> str:
        return self._url

    def _is_cache_fresh(self) -> bool:
        return bool(self._jwks_by_kid) and (
            time.monotonic() - self._cached_at < self._lifespan
        )

    def _refresh(self) -> None:
        """Fetch + parse the JWKS into the local map. Raises FAIL_JWKS_DOWN on
        any HTTP / parse error so the caller can return the §3.5 503 row."""
        try:
            data = self._client.fetch_data()
        except PyJWKClientConnectionError as exc:
            raise OAuthFailure(FAIL_JWKS_DOWN, detail=str(exc)) from exc
        except Exception as exc:  # noqa: BLE001  - network errors vary by stack.
            raise OAuthFailure(FAIL_JWKS_DOWN, detail=str(exc)) from exc
        try:
            jwks = PyJWKSet.from_dict(data)
        except PyJWKClientError as exc:
            raise OAuthFailure(FAIL_JWKS_DOWN, detail=str(exc)) from exc
        new_map = {jwk.key_id: jwk for jwk in jwks.keys if jwk.key_id}
        self._jwks_by_kid = new_map
        self._cached_at = time.monotonic()

    def get_signing_key_from_jwt(self, token: str):
        try:
            unverified = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise OAuthFailure(FAIL_INVALID, detail=str(exc)) from exc
        kid = unverified.get("kid") or ""

        with self._lock:
            # Lazy first fill / lifespan refresh.
            if not self._is_cache_fresh():
                self._refresh()

            hit = self._jwks_by_kid.get(kid)
            if hit is not None:
                return hit

            # `kid` miss: force-refresh once per kid per minute (§3.2 + §5.4).
            now = time.monotonic()
            last = self._last_kid_refresh.get(kid)
            if last is not None and (now - last) < self._refresh_window:
                raise OAuthFailure(FAIL_INVALID, detail="kid not in jwks (debounced)")
            self._last_kid_refresh[kid] = now
            self._refresh()
            hit = self._jwks_by_kid.get(kid)
            if hit is None:
                raise OAuthFailure(FAIL_INVALID, detail="kid not in jwks")
            return hit


# ---- Translator ----------------------------------------------------------


REQUIRED_CLAIMS = ["iss", "aud", "exp", "iat", "sub", "email", "email_verified"]


@dataclass
class OAuthTranslator:
    issuer: str
    audience: str
    jwks: _DebouncedJWKSClient
    identity_map: IdentityMap
    resource: str = "https://mcp-claude.f22.pro/mcp"

    @classmethod
    def from_env(cls) -> "OAuthTranslator":
        issuer = _required_env("PAPERCLIP_MCP_OAUTH_ISSUER")
        audience = _required_env("PAPERCLIP_MCP_OAUTH_AUDIENCE")
        jwks_url = os.environ.get("PAPERCLIP_MCP_OAUTH_JWKS_URL") or (
            issuer.rstrip("/") + "/jwks"
        )
        identity_map_path = os.environ.get(
            "PAPERCLIP_MCP_OAUTH_IDENTITY_MAP",
            "/etc/paperclip-mcp/identity-map.json",
        )
        resource = os.environ.get(
            "PAPERCLIP_MCP_RESOURCE",
            "https://mcp-claude.f22.pro/mcp",
        )
        return cls(
            issuer=issuer,
            audience=audience,
            jwks=_DebouncedJWKSClient(jwks_url),
            identity_map=IdentityMap(identity_map_path),
            resource=resource,
        )

    def reload_identity_map(self) -> None:
        self.identity_map.load()

    def discovery_document(self) -> dict:
        """Static-templated RFC 8414 discovery body.

        Rendered once at boot from the issuer env var; the response
        handler returns this dict byte-stable on every hit. Deliberately
        omits `registration_endpoint` (Dynamic Client Registration is
        not supported by CF Access OIDC SaaS).
        """
        base = self.issuer.rstrip("/")
        return {
            "issuer": self.issuer,
            "authorization_endpoint": base + "/authorization",
            "token_endpoint": base + "/token",
            "jwks_uri": self.jwks.url,
            "userinfo_endpoint": base + "/userinfo",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "token_endpoint_auth_methods_supported": [
                "client_secret_basic",
                "client_secret_post",
            ],
            "scopes_supported": ["openid", "email", "profile"],
            "code_challenge_methods_supported": ["S256"],
        }

    def protected_resource_document(self) -> dict:
        """Static-templated RFC 9728 OAuth Protected Resource Metadata.

        Served at `/.well-known/oauth-protected-resource` and the
        sub-path variant `/.well-known/oauth-protected-resource/{path}`
        per the MCP streamable-http authorization spec. claude.ai's
        Custom Connector reads this to discover which authorization
        server to use against this MCP server. Without it the connector
        falls back to RFC 8414 AS-discovery, which we also serve — but
        Anthropic's MCP client probes PR-discovery first and the 404
        breaks the OAuth state machine.

        Byte-stable response, rendered once at boot.
        """
        return {
            "resource": self.resource,
            "authorization_servers": [self.issuer],
            "bearer_methods_supported": ["header"],
            "resource_signing_alg_values_supported": ["RS256"],
            "scopes_supported": ["openid", "email", "profile"],
        }

    def translate(self, authorization_header: str | None) -> tuple[str, str, str]:
        """Validate the bearer JWT and return
        (paperclipai_key, email, sub).

        Raises `OAuthFailure` on any §3.5 failure row. The caller is
        responsible for substituting the returned key into the outbound
        `Authorization` header and emitting the corresponding audit
        event.
        """
        token = _extract_bearer(authorization_header)

        signing_key = self.jwks.get_signing_key_from_jwt(token)

        try:
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                audience=self.audience,
                issuer=self.issuer,
                leeway=60,
                options={"require": REQUIRED_CLAIMS},
            )
        except jwt.ExpiredSignatureError as exc:
            raise OAuthFailure(FAIL_EXPIRED, detail=str(exc)) from exc
        except jwt.ImmatureSignatureError as exc:
            raise OAuthFailure(FAIL_EXPIRED, detail=str(exc)) from exc
        except jwt.InvalidIssuerError as exc:
            raise OAuthFailure(FAIL_INVALID, detail="iss") from exc
        except jwt.InvalidAudienceError as exc:
            raise OAuthFailure(FAIL_INVALID, detail="aud") from exc
        except jwt.MissingRequiredClaimError as exc:
            raise OAuthFailure(FAIL_INVALID, detail=f"missing {exc.claim}") from exc
        except jwt.InvalidTokenError as exc:
            # Catches: signature mismatch, alg-none, alg-confusion (HS256
            # masquerading), malformed JWT.
            raise OAuthFailure(FAIL_INVALID, detail=type(exc).__name__) from exc

        if not claims.get("email_verified") is True:
            raise OAuthFailure(FAIL_UNVERIFIED)

        email = claims.get("email")
        if not isinstance(email, str) or not email:
            raise OAuthFailure(FAIL_INVALID, detail="email")

        entry = self.identity_map.lookup(email)
        if entry is None or not entry.active:
            raise OAuthFailure(FAIL_UNMAPPED)

        try:
            paperclipai_key = os.environ[entry.paperclipai_key_ref]
        except KeyError as exc:
            # Misconfiguration is an internal error, not a forbidden — the
            # token was valid and the email was mapped, the deployer just
            # forgot to set the env var on the unit. Audit it as map_unreadable
            # so the AppSec grep extensions still flag it.
            raise OAuthFailure(
                FAIL_MAP_UNREADABLE, detail=f"env var {entry.paperclipai_key_ref}"
            ) from exc

        if not paperclipai_key:
            raise OAuthFailure(
                FAIL_MAP_UNREADABLE, detail=f"env var {entry.paperclipai_key_ref} empty"
            )

        sub = claims.get("sub", "")
        return paperclipai_key, email.lower(), str(sub)


def _extract_bearer(header: str | None) -> str:
    if not header:
        raise OAuthFailure(FAIL_NO_TOKEN)
    parts = header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise OAuthFailure(FAIL_NO_TOKEN)
    token = parts[1].strip()
    if not token:
        raise OAuthFailure(FAIL_NO_TOKEN)
    return token


def _required_env(name: str) -> str:
    val = os.environ.get(name)
    if not val:
        raise SystemExit(f"OAuth listener requires {name}; not set")
    return val


# ---- FLA-339 v2 — self-hosted auto-grant OAuth ----------------------------
#
# claude.ai's MCP Custom Connector form refuses to send a static bearer
# token; it always runs the full OAuth Authorization Code flow with PKCE.
# When the upstream IdP (CF Access OIDC) cannot complete that flow, we
# stand in for the IdP entirely:
#
#   GET  /oauth/authorize?response_type=code&client_id=...&redirect_uri=...
#                        &code_challenge=...&code_challenge_method=S256
#                        &state=...&scope=...
#       → 302 to redirect_uri?code=<random>&state=<echoed>.
#       Auto-grant: no user interaction, no IdP round-trip. The shim
#       binds (code_challenge, redirect_uri) to the issued code.
#
#   POST /oauth/token
#        grant_type=authorization_code&code=...&code_verifier=...
#        &redirect_uri=...&client_id=...
#       → 200 {"access_token": <connector_key>, "token_type": "Bearer",
#               "expires_in": 31536000, "scope": "openid email profile"}
#       Single-use code; PKCE re-checked; redirect_uri must match the
#       value bound at /authorize time. Issues the configured connector
#       key as the access_token so claude.ai uses it as bearer on /mcp,
#       which is the same path the static-bearer FLA-339 v1 took.
#
# Security gate: the WAF custom rule on the zone restricts /oauth/* (and
# /mcp, /.well-known/*) to the Anthropic egress range (160.79.104.0/21).
# Without that gate /authorize is open self-grant — the WAF rule is the
# load-bearing access control, not PKCE or the connector key. PKCE is
# kept for spec compliance and to defend against intra-Anthropic code
# theft.


class AuthorizationCodeStore:
    """In-memory single-use authorization-code store.

    Codes carry a short TTL and bind the PKCE code_challenge plus the
    redirect_uri presented at /authorize time. /token consumes the
    binding once and re-checks the code_verifier hash against the stored
    challenge in constant time. Ten-thousand-entry soft cap with FIFO
    eviction so a code-issue flood can't OOM the process.
    """

    _SOFT_CAP = 10_000

    def __init__(self, ttl_seconds: int = 60):
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._codes: dict[str, tuple[str, str, float]] = {}

    def issue(self, code_challenge: str, redirect_uri: str) -> str:
        code = secrets.token_urlsafe(32)
        with self._lock:
            self._sweep_locked()
            if len(self._codes) >= self._SOFT_CAP:
                # Drop oldest (insertion-ordered dict) to keep memory bounded.
                oldest = next(iter(self._codes))
                del self._codes[oldest]
            self._codes[code] = (
                code_challenge, redirect_uri, time.monotonic() + self._ttl,
            )
        return code

    def consume(self, code: str, code_verifier: str, redirect_uri: str) -> bool:
        if not code or not code_verifier or not redirect_uri:
            return False
        try:
            digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        except UnicodeEncodeError:
            return False
        expected_challenge = (
            base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        )
        with self._lock:
            self._sweep_locked()
            entry = self._codes.pop(code, None)
            if entry is None:
                return False
            stored_challenge, stored_redirect, _exp = entry
            ok_redirect = hmac.compare_digest(stored_redirect, redirect_uri)
            ok_challenge = hmac.compare_digest(stored_challenge, expected_challenge)
            return ok_redirect and ok_challenge

    def _sweep_locked(self) -> None:
        now = time.monotonic()
        # Iterate a snapshot so we can mutate during the loop.
        for k, (_chal, _uri, exp) in list(self._codes.items()):
            if exp < now:
                del self._codes[k]


@dataclass
class AutoGrantOAuth:
    """Self-hosted OAuth Authorization Code + PKCE flow that auto-grants
    every /authorize hit and issues the configured connector key as the
    /token access_token.

    The class is deliberately unaware of the connector secret value; it
    receives an `access_token` to issue verbatim and never logs it. The
    WAF in front of the listener is the access-control gate; this class
    just speaks RFC 6749 §4.1 + RFC 7636 well enough for claude.ai's
    Custom Connector to complete its flow.
    """

    self_issuer: str
    access_token: str
    redirect_uri_allowlist: tuple[str, ...]
    code_store: AuthorizationCodeStore = field(
        default_factory=AuthorizationCodeStore
    )
    access_token_ttl_seconds: int = 31_536_000  # 1y; the secret is static.

    @classmethod
    def from_env(cls, *, access_token: str) -> "AutoGrantOAuth":
        self_issuer = _required_env("PAPERCLIP_MCP_AUTOGRANT_SELF_ISSUER")
        raw_allowlist = os.environ.get(
            "PAPERCLIP_MCP_AUTOGRANT_REDIRECT_ALLOWLIST",
            "https://claude.ai/api/mcp/auth_callback",
        )
        allowlist = tuple(
            x.strip() for x in raw_allowlist.split(",") if x.strip()
        )
        if not allowlist:
            raise SystemExit(
                "PAPERCLIP_MCP_AUTOGRANT_REDIRECT_ALLOWLIST must contain at "
                "least one redirect_uri"
            )
        return cls(
            self_issuer=self_issuer.rstrip("/"),
            access_token=access_token,
            redirect_uri_allowlist=allowlist,
        )

    def is_redirect_allowed(self, redirect_uri: str) -> bool:
        return any(
            hmac.compare_digest(redirect_uri, allowed)
            for allowed in self.redirect_uri_allowlist
        )

    def issue_code(self, code_challenge: str, redirect_uri: str) -> str:
        return self.code_store.issue(code_challenge, redirect_uri)

    def exchange_code(
        self, *, code: str, code_verifier: str, redirect_uri: str
    ) -> dict:
        if not self.code_store.consume(code, code_verifier, redirect_uri):
            raise OAuthFailure(
                ("autogrant_token_invalid_grant", 400, None, None)
            )
        return {
            "access_token": self.access_token,
            "token_type": "Bearer",
            "expires_in": self.access_token_ttl_seconds,
            "scope": "openid email profile",
        }

    def discovery_document(self) -> dict:
        """RFC 8414 discovery doc that points at this shim, not the
        upstream IdP. claude.ai's MCP client redirects the user to
        `authorization_endpoint`, then exchanges the code at
        `token_endpoint`. PKCE S256 is mandated; client_secret is
        ignored (`token_endpoint_auth_methods_supported` advertises
        public-client `none` plus tolerated form-post for connectors
        that insist on sending one)."""
        base = self.self_issuer.rstrip("/")
        return {
            "issuer": self.self_issuer,
            "authorization_endpoint": base + "/oauth/authorize",
            "token_endpoint": base + "/oauth/token",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "scopes_supported": ["openid", "email", "profile"],
            "token_endpoint_auth_methods_supported": [
                "none",
                "client_secret_post",
            ],
            "code_challenge_methods_supported": ["S256"],
        }

    def protected_resource_document(
        self, resource: str
    ) -> dict:
        """RFC 9728 PR-discovery doc whose `authorization_servers` points
        at this shim's self-issuer. Replaces the FLA-300 v6 doc that
        pointed at the CF Access issuer."""
        return {
            "resource": resource,
            "authorization_servers": [self.self_issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["openid", "email", "profile"],
        }


# ---- OAuth-surface 404 ----------------------------------------------------
#
# Design §3.5: requests to OAuth-shaped paths the shim does not implement
# (e.g. /oauth/register, /oauth/revoke, /oauth/introspect) get an
# OAuth-surface 404 (not a JSON-RPC envelope). The audit event includes
# the path so `oauth_unsupported_endpoint` floods become visible without
# also leaking a token: the request body / header is *not* logged here,
# only the path string.

OAUTH_SURFACE_PATHS = (
    "/oauth/",
    "/.well-known/",
)


def is_oauth_surface_path(path: str) -> bool:
    return any(path.startswith(p) for p in OAUTH_SURFACE_PATHS)
