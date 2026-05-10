# paperclip-mcp-claude-bridge

A streamable HTTP MCP shim that connects [Claude](https://claude.ai) chat sessions to a [Paperclip](https://paperclip.ing) AI-agent orchestration platform.

Built and operated by [F22Labs](https://f22.pro) for our own multi-product engineering org. Open-sourced for anyone running Paperclip (or similar agent platforms) who wants their human Claude sessions to drive the agent layer directly.

## What it does

```
claude.ai chat session
   ↓ HTTPS
Cloudflare Access (OIDC, audience-validated JWT)
   ↓
Caddy reverse proxy (your VDS)
   ↓
paperclip-mcp shim (this repo, Python ASGI on Starlette+httpx, port 9013)
   ↓
Wizarck (Paperclip's MCP-compatible adapter, port 9011)
   ↓
paperclipai REST API (port 3100)
```

In practice: from a Claude chat, you can call `list_issues`, `create_issue`, `comment_on_issue`, `invoke_agent_heartbeat`, `get_dashboard`, etc. directly against your Paperclip instance — turning Claude chat into a chief-of-staff layer above your autonomous agent fleet.

## Design choices

### Three-tier permission policy

| Tier | Tools | Behavior |
|---|---|---|
| **Read** | `list_issues`, `get_issue`, `list_agents`, `get_agent`, `list_goals`, `get_dashboard` | Always allowed |
| **Write** | `create_issue`, `update_issue`, `comment_on_issue`, `release_issue`, `checkout_issue`, `approve`, `reject`, `request_approval_revision`, `invoke_agent_heartbeat` | Allowed; some surface optional approval gates |
| **Destructive** | `delete_issue` | Default-denied; requires explicit override |

Implementation in `policy.py`.

### Authentication: two paths

1. **Cloudflare Access OIDC** — the recommended production path. CF Access issues a signed JWT to authenticated browser sessions; the shim validates the JWT against cached JWKS, audience, and an identity map, then forwards an internal Paperclip API key for the resolved user. No origin-level basic auth, no IP allowlists to maintain.
2. **AutoGrant OAuth** — claude.ai's MCP Custom Connector form refuses to send a static bearer; it always runs the full OAuth Authorization Code flow with PKCE. The shim implements minimal RFC 6749 §4.1.1/4.1.3 + RFC 7636 endpoints (`/oauth/authorize` + `/oauth/token`) that auto-grant any caller and issue the configured connector key as the access_token. claude.ai then sends that key back as `Bearer` on `/mcp`.

Both implementations live in `oauth.py`.

### Identifies chat sessions as `local-board` user

When Claude in a chat session creates issues / posts comments through this shim, they appear in Paperclip with `createdByUserId: "local-board"` — distinguishing chat-session work from agent-generated work and preserving an audit trail.

## Status

Live in production at F22Labs since 2026-05-09. Powers our 8-product, multi-agent engineering org. Single-company hard-wired in v0.1; a routing-table-based multihome for v0.2 if there's demand.

## Stack

- Python 3.12+
- Starlette (ASGI) + httpx (async)
- PyJWT (CF Access JWT validation)
- Run via uvicorn or any ASGI server

## Configuration

Environment variables (see `.env.example`):

```
# claude.ai connector (AutoGrant OAuth)
PAPERCLIP_MCP_CONNECTOR_KEY               # bearer token claude.ai presents on /mcp
PAPERCLIP_MCP_CONNECTOR_KEY_PAPERCLIPAI_REF  # internal API key the shim uses upstream
PAPERCLIP_MCP_AUTOGRANT_ENABLED=true      # enable the OAuth bridge endpoints
PAPERCLIP_MCP_AUTOGRANT_SELF_ISSUER       # public base URL of this shim
PAPERCLIP_MCP_AUTOGRANT_REDIRECT_ALLOWLIST  # comma-separated list of allowed redirect URIs

# Cloudflare Access OIDC
PAPERCLIP_MCP_OAUTH_ISSUER                # CF Access OIDC issuer
PAPERCLIP_MCP_OAUTH_AUDIENCE              # AUD value for this app
PAPERCLIP_MCP_OAUTH_JWKS_URL              # JWKS URL for signature validation
PAPERCLIP_MCP_RESOURCE                    # this shim's resource identifier

# Paperclip backend
PAPERCLIP_BASE_URL                        # http://127.0.0.1:9011 (Wizarck)
PAPERCLIP_API_KEY                         # default headless API key
PAPERCLIP_COMPANY_ID                      # company UUID
```

A `policy.py` config controls the per-tool tier policy.

## Quick start

```bash
git clone https://github.com/f22-pro/paperclip-mcp-claude-bridge.git
cd paperclip-mcp-claude-bridge

python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# edit .env with your values

uvicorn app:app --host 127.0.0.1 --port 9013
```

Then in Claude → Settings → Connectors → add custom MCP server pointing at your shim's public URL.

## What this is not

- Not a Paperclip alternative — it's a bridge into Paperclip
- Not a hosted service — you run it on your infrastructure
- Not a general MCP framework — specific to Paperclip's API surface

## License

MIT — see [LICENSE](LICENSE).

## Maintainer

[F22Labs s.r.o.](https://f22.pro) · Czech Republic / Switzerland operating base.

We build, license, and rescue fintechs. This is one of our internal tools we open-sourced because it's useful enough to share. Issues + PRs welcome.
