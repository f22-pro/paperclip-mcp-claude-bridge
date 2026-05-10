"""Pure-stdlib policy decisions for the paperclip-mcp filter shim.

Kept dependency-free so the deny/allowlist, native-tool routing, and the
upstream-error-pattern strip can be unit-tested without httpx/starlette
installed. Imported by `app.py` for the live ASGI shim and by
`tests/test_policy.py` for verification against AppSec gates 1 and 4.
"""

from __future__ import annotations

import re

# ---- Capability boundary --------------------------------------------------

# Tier 1: read-only — always safe to expose to a chief-of-staff session.
_UPSTREAM_READ: frozenset[str] = frozenset({
    "list_issues",
    "get_issue",
    "list_agents",
    "get_agent",
    "get_dashboard",
    "list_approvals",
    "list_goals",
    "get_cost_summary",
})

# Tier 2: writes that the chief-of-staff workflow actually needs —
# delegation, status updates, governance, and direct agent control.
# All reversible (no permanent data loss).
_UPSTREAM_WRITE: frozenset[str] = frozenset({
    "create_issue",
    "update_issue",
    "comment_on_issue",
    "checkout_issue",
    "release_issue",
    "create_goal",
    "update_goal",
    "approve",
    "reject",
    "request_approval_revision",
    "invoke_agent_heartbeat",
})

# Tier 3: destructive / irreversible. Default-denied. Adding any of these
# from a chat session is a one-way door — LLMs love to "tidy up duplicates"
# at the worst possible moment. Cancel via update_issue(status="cancelled")
# is reversible; delete is not.
_UPSTREAM_DESTRUCTIVE: frozenset[str] = frozenset({
    "delete_issue",
})

# Tools the shim forwards to the Wizarck upstream MCP. Names match the
# upstream's @mcp.tool() registrations at pinned commit 6fea8345 — verified
# by `test_upstream_allow_subset_of_registered_upstream`.
UPSTREAM_ALLOW: frozenset[str] = _UPSTREAM_READ | _UPSTREAM_WRITE

# Tools the shim implements natively (because the Wizarck upstream does not
# register them). Dispatched without ever calling upstream.
NATIVE_TOOLS: frozenset[str] = frozenset({
    "get_heartbeat_context",
    "list_comments",
    "get_document",
    "get_activity_log",
})

# The full capability scope claude.ai sees in tools/list. Any tool name not
# in this set is denied with JSON-RPC -32601 before any work happens.
ALLOW: frozenset[str] = UPSTREAM_ALLOW | NATIVE_TOOLS

# Documentation-only — the deny list is implicit (default-deny on anything
# not in ALLOW). Default-deny still covers anything new upstream adds and
# any spec-label / alternative-upstream names.
EXPLICIT_DENY: frozenset[str] = _UPSTREAM_DESTRUCTIVE


def is_upstream_allowed(tool_name: str | None) -> bool:
    return isinstance(tool_name, str) and tool_name in UPSTREAM_ALLOW


def is_native(tool_name: str | None) -> bool:
    return isinstance(tool_name, str) and tool_name in NATIVE_TOOLS


def is_allowed(tool_name: str | None) -> bool:
    return is_upstream_allowed(tool_name) or is_native(tool_name)


# ---- tools/list shaping ---------------------------------------------------

# Native tool descriptions the shim adds to tools/list responses. These are
# what claude.ai's chat sees and uses to decide when to call them.
NATIVE_TOOL_DESCRIPTORS: list[dict] = [
    {
        "name": "get_heartbeat_context",
        "description": (
            "Return the compact issue context Paperclip agents use at heartbeat: "
            "issue summary, ancestor titles, project/goal info, and comment cursor."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "issue_id": {
                    "type": "string",
                    "description": "Issue UUID or identifier such as FLA-103.",
                }
            },
            "required": ["issue_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_comments",
        "description": "List comments on an issue, newest-last by default.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "issue_id": {"type": "string"},
                "after": {
                    "type": "string",
                    "description": "Optional comment id; only return comments after it.",
                },
                "order": {"type": "string", "enum": ["asc", "desc"]},
            },
            "required": ["issue_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_document",
        "description": "Fetch a named issue document (e.g. plan, runbook) by key.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "issue_id": {"type": "string"},
                "key": {
                    "type": "string",
                    "description": "Document key, e.g. 'plan', 'runbook'.",
                },
            },
            "required": ["issue_id", "key"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_activity_log",
        "description": (
            "Return recent company activity (who did what, including MCP tool "
            "invocations attributed to the board user). Use this to review your "
            "own access patterns through the connector."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
                "since": {
                    "type": "string",
                    "description": "ISO 8601 timestamp; only return entries after it.",
                },
            },
            "additionalProperties": False,
        },
    },
]


def filter_and_inject_tools_list(payload: dict) -> dict:
    """Trim upstream tools to UPSTREAM_ALLOW, then inject native descriptors.

    Defense in depth: claude.ai's tool catalogue ends up exactly equal to
    ALLOW. Allowlist enforcement on tools/call is still the load-bearing check.
    """
    result = payload.get("result")
    if not isinstance(result, dict):
        return payload
    tools = result.get("tools") if isinstance(result.get("tools"), list) else []
    kept = [
        t for t in tools
        if isinstance(t, dict) and is_upstream_allowed(t.get("name"))
    ]
    upstream_names = {t.get("name") for t in kept}
    for desc in NATIVE_TOOL_DESCRIPTORS:
        if desc["name"] not in upstream_names:
            kept.append(desc)
    result["tools"] = kept
    return payload


# ---- JSON-RPC helpers -----------------------------------------------------


def make_jsonrpc_error(req_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def make_tool_result(req_id, text: str, *, is_error: bool = False) -> dict:
    """fastmcp-compatible tools/call success envelope."""
    result: dict = {"content": [{"type": "text", "text": text}]}
    if is_error:
        result["isError"] = True
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


# ---- Gate 4 — strip Wizarck's leaked-body error pattern -------------------

# Wizarck's `_err()` formats every upstream HTTPStatusError as
#   f"HTTP {status} from Paperclip API: {body[:400]}"
# and embeds it in the tool result's `message` field, returned as HTTP 200
# (not as a JSON-RPC -32xxx error). The shim must rewrite ANY such string
# anywhere in a tools/call response before claude.ai sees it.

_LEAK_PATTERN = re.compile(
    r"HTTP\s+(\d{3})\s+from\s+Paperclip\s+API:.*",
    flags=re.DOTALL,
)


def is_leaky_string(text: str) -> bool:
    return isinstance(text, str) and bool(_LEAK_PATTERN.search(text))


def scrub_leaky_string(text: str) -> str:
    return _LEAK_PATTERN.sub(
        lambda m: f"upstream error {m.group(1)}",
        text,
    )


def scrub_tool_call_result(payload: dict) -> dict:
    """Walk a tools/call response and replace any Wizarck leaked-body string.

    Operates on `result.content[].text`, top-level `result.message` (the shape
    Wizarck's `_err()` returns), and `result.isError` is set to true if any
    leak was found. Mutates and returns the payload.
    """
    result = payload.get("result")
    if not isinstance(result, dict):
        return payload

    leak_found = False

    # fastmcp standard shape: result.content = [{type: text, text: ...}, ...]
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                if is_leaky_string(item["text"]):
                    item["text"] = scrub_leaky_string(item["text"])
                    leak_found = True

    # Wizarck-direct shape: tool function returned a dict with `message`.
    msg = result.get("message")
    if isinstance(msg, str) and is_leaky_string(msg):
        result["message"] = scrub_leaky_string(msg)
        leak_found = True

    if leak_found:
        result["isError"] = True

    return payload


# ---- Default-deny short-circuits for non-tool MCP methods -----------------

SHORT_CIRCUIT_EMPTY: frozenset[str] = frozenset({
    "prompts/list",
    "resources/list",
})


def empty_list_response(req_id, method: str) -> dict:
    key = "prompts" if method == "prompts/list" else "resources"
    return {"jsonrpc": "2.0", "id": req_id, "result": {key: []}}


# ---- HTTP-layer error helper (kept for non-2xx upstream HTTP failures) ----

def is_upstream_http_error(status_code: int) -> bool:
    return status_code >= 300


def upstream_http_error_message(status_code: int) -> str:
    return f"upstream error {status_code}"


# ---- Defense-in-depth path-parameter validation ---------------------------
#
# AppSec FLA-134 / FLA-133 finding 1: native handlers concatenate user-supplied
# path parameters into URL strings against the local Paperclip API. AppSec
# scoped the practical risk as low (hardcoded base URL → no SSRF; Paperclip's
# own routing rejects malformed paths) but recommended a regex check at the
# shim layer as defense-in-depth so a path-traversal-shaped input from
# claude.ai's chat is rejected before we even build the upstream URL.

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
# Paperclip identifier shape: "FLA-103". Uppercase letters then hyphen then
# digits. Bounded length to keep the rejection deterministic.
_IDENTIFIER_RE = re.compile(r"^[A-Z]{2,16}-[0-9]{1,9}$")
# Document keys: e.g. "plan", "runbook", "connector-setup". Lowercase letter
# start, then lowercase-alphanumeric-or-hyphen, no double-hyphens, bounded.
_DOC_KEY_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
# ISO 8601 timestamp, broad enough to cover what the API returns:
# YYYY-MM-DD or YYYY-MM-DDTHH:MM[:SS[.ffffff]][Z|+HH:MM].
_ISO_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}"
    r"(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$"
)
# Sort order is one of two strings.
_ORDER_VALUES: frozenset[str] = frozenset({"asc", "desc"})

# Hard cap: anything that survives the regex but is unreasonably long is also
# rejected. Identifiers and doc keys never need this much room.
_MAX_PATH_PARAM_LEN = 128


def _is_safe_string(value, *, max_len: int = _MAX_PATH_PARAM_LEN) -> bool:
    """Reject the obvious bad shapes before regex evaluation: non-strings,
    empty, oversize, control chars, slashes, NULs, percent-encoded bytes."""
    if not isinstance(value, str):
        return False
    if not value or len(value) > max_len:
        return False
    if any(ch in value for ch in ("/", "\\", "\x00", "\r", "\n", "\t", "..", "%")):
        return False
    return True


def is_valid_issue_ref(value) -> bool:
    """Accept either a UUID or a Paperclip identifier (e.g. FLA-103)."""
    if not _is_safe_string(value):
        return False
    return bool(_UUID_RE.match(value) or _IDENTIFIER_RE.match(value))


def is_valid_uuid(value) -> bool:
    if not _is_safe_string(value):
        return False
    return bool(_UUID_RE.match(value))


def is_valid_document_key(value) -> bool:
    if not _is_safe_string(value, max_len=64):
        return False
    return bool(_DOC_KEY_RE.match(value))


def is_valid_order(value) -> bool:
    return isinstance(value, str) and value in _ORDER_VALUES


def is_valid_iso_timestamp(value) -> bool:
    if not _is_safe_string(value, max_len=64):
        return False
    return bool(_ISO_TS_RE.match(value))


def make_invalid_params_error(req_id, message: str = "invalid params") -> dict:
    """JSON-RPC -32602 envelope. Generic message — never echo the bad input."""
    return make_jsonrpc_error(req_id, -32602, message)
