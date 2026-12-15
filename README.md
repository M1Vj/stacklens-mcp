# StackLens MCP

**[Prepare a request to review a draft page’s metadata](https://m1vj.github.io/agentic-proof-web/tools/#stacklens)** in the free input builder. Copy the JSON into [StackLens on Apify](https://apify.com/m1vj/stacklens-mcp) to run it for $0.005 per AI readiness check. Confirm current pricing before starting.

Deterministic, zero-browser, zero-proxy MCP server, OpenAPI 3.0.2 REST API, Cloudflare Worker, Apify Standby Pay-Per-Event Actor, and CLI for web tech-stack detection, AI-readiness auditing, email-domain verification, and HTTP security-header grading.

Every run returns a canonical SHA-256 hashed `stacklens_receipt_v1` JSON receipt with structured audit data, sorted findings, optional baseline diffs (`new`, `open`, `resolved`), and explicit `not_tested[]` boundaries. `packages/core` uses Web-standard `fetch` and `crypto.subtle` only, running identically on Cloudflare Workers, Bun, Node 20+, and Docker.

## Receipt Format (`stacklens_receipt_v1`)

`receipt_sha256` is the SHA-256 hex digest of the lexicographically key-sorted canonical JSON payload (excluding `receipt_sha256`):

```json
{
  "schema_version": "stacklens_receipt_v1",
  "tool": "detect_tech_stack",
  "timestamp_utc": "2026-12-08T00:00:00.000Z",
  "target_hash": "<64-hex sha256>",
  "status": "pass",
  "summary": "Detected 3 technology signature(s) across 3 category(ies) on 'https://example.com'.",
  "data": {
    "mode": "fixture",
    "final_url": "https://example.com",
    "http_status": 200,
    "redirect_count": 0,
    "total_detected": 3,
    "technologies": [],
    "categories": {},
    "cookie_names": []
  },
  "findings": [],
  "diff_vs_baseline": null,
  "not_tested": [
    {
      "item": "Client-side JavaScript runtime globals and post-hydration DOM",
      "reason": "Static HTTP response inspection does not execute browser JavaScript or inspect window globals."
    }
  ],
  "receipt_sha256": "<64-hex sha256>"
}
```

Supply `baseline_finding_ids` or a prior `baseline_receipt` to populate `diff_vs_baseline` with `{ new, open, resolved }`.

## Tools and Pricing

| Tool | Apify PPE Event | Unit Price (USD) | Offline Mode | Scope |
|---|---|---:|---|---|
| `detect_tech_stack` | `tech-stack-check` | `$0.003` | `fixture` (`url`, `headers`, `html`) | 94 frameworks, CMSs, CDNs, analytics, payments, JS libraries, hosting, auth, and monitoring from headers, HTML, scripts, links, and cookie names (never cookie values) |
| `audit_ai_readiness` | `ai-readiness-check` | `$0.005` | `fixture` | `/robots.txt` rules for 8 AI bots (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `Claude-Web`, `PerplexityBot`, `Google-Extended`, `CCBot`, `Applebot-Extended`), `/llms.txt`, `/llms-full.txt`, `/sitemap.xml`, JSON-LD, OpenGraph, canonical, headings, and `0-100` score |
| `verify_email_domain` | `email-domain-check` | `$0.002` | `snapshot` (`mx`, `txt`, `dmarc`) | RFC 5321/5322 syntax, 473 disposable domains, role-account prefixes, live DNS MX/SPF/DMARC (Cloudflare DoH on Worker, `node:dns/promises` on Node/Apify, zero SMTP port-25 probing) |
| `audit_security_headers` | `security-headers-check` | `$0.003` | `fixture` | HSTS, CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP, CORP, HTTPS redirect enforcement, `Server`/`X-Powered-By` leak flags, `A+` to `F` grade, `0-100` score, and remediation headers |

## Security, SSRF Protection, and Billing Boundaries

All live fetches pass through `packages/core/src/ssrf.ts` and the runtime DNS guard:

- **URL and IP guard**: Only `http:` and `https:` schemes on standard ports (`80`/`443`) are allowed (custom `doh_endpoint` requires `https:`). URL credentials, `localhost`, `*.local`, `*.internal`, `*.localhost`, `*.home.arpa`, single-label hosts, private/loopback/link-local/CGNAT/metadata IPv4 (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `0.0.0.0/8`), IPv6 loopback/ULA/link-local/IPv4-mapped/IPv4-translated/NAT64-local/Teredo (`::1`, `fc00::/7`, `fe80::/10`, `::ffff:0:0/96`, `::ffff:0:0:0/96`, `64:ff9b:1::/48`, `2001:0000::/32`), and octal/hex/integer IP obfuscations are rejected with HTTP `403` (`SsrfBlockedError`).
- **Connection-bound IP pinning on CLI and Apify Actor (`apps/cli/src/guardedFetch.ts`)**: Resolves all A and AAAA records via `node:dns/promises` (`{ all: true, verbatim: true }`), rejects empty or non-public records, and opens TCP/TLS sockets directly to the validated IP while preserving the `Host` header and HTTPS TLS SNI `servername`.
- **DoH precheck on Cloudflare Workers (`apps/worker/src/index.ts`)**: Runs a Cloudflare DNS-over-HTTPS A/AAAA precheck within the request deadline before outbound fetches.
- **Bounded resources**: Redirects are capped at `3` hops, response bodies at `2 MiB` (`2,097,152` bytes), and timeouts at `10,000` ms across DNS, connect, redirects, and body streaming.
- **Cookie privacy**: `detect_tech_stack` strips all `Set-Cookie` values before matching or hashing; only cookie names are read.
- **Zero billing on errors**: `InvalidInputError` (`400`), `SsrfBlockedError` (`403`), and `OperationalFetchError` (`502` / `504`) never invoke Apify `Actor.charge` or x402 `/settle`. On Apify, `Actor.charge({ eventName, count: 1 })` runs only after tool completion and fails closed with `402` if the charge result is missing, non-numeric, or undercharged.

## Quick Start

### Install and Verify

```bash
bun install
bun run typecheck
bun test
```

### CLI

```bash
# Detect tech stack from an offline fixture
bun apps/cli/src/cli.ts check tech-stack \
  --json '{"fixture":{"url":"https://example.com","headers":{"x-powered-by":"Next.js","cf-ray":"8a1b2c-SJC"},"html":"<html><body><div id=\"__next\"></div></body></html>"}}' \
  --pretty

# Verify an email domain with an offline DNS snapshot
bun apps/cli/src/cli.ts check email-domain \
  --json '{"email":"founder@example.com","snapshot":{"mx":[{"exchange":"mail.example.com","priority":10}],"txt":["v=spf1 include:_spf.example.com -all"],"dmarc":["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]}}' \
  --pretty

# Run as a stdio MCP server
bun apps/cli/src/cli.ts mcp-stdio

# Print the OpenAPI 3.0.2 specification
bun apps/cli/src/cli.ts openapi
```

Exit codes: `0` on `pass`, `1` on `fail` or `partial`, `2` on input, usage, SSRF, or operational fetch error.

### HTTP Endpoints (Cloudflare Worker and Apify Standby Actor)

- `GET /` and `GET /health`: service status and pricing/event metadata
- `GET /openapi.json`: OpenAPI 3.0.2 specification (RapidAPI compatible)
- `GET /.well-known/mcp.json`: MCP discovery manifest
- `POST /mcp`: Streamable HTTP MCP `2025-03-26` JSON-RPC 2.0 endpoint (`GET /mcp` returns `405 Method Not Allowed` with `Allow: POST`; batches capped at `10` items; Worker request bodies capped at `256 KiB`)
- `POST /v1/:tool`: direct REST endpoint for `detect_tech_stack`, `audit_ai_readiness`, `verify_email_domain`, and `audit_security_headers`

### Cloudflare Worker Environment Variables

- `STACKLENS_PAYMENT_MODE`: `disabled | api_key | x402 | hybrid` (unrecognized values fail closed as `hybrid`)
- `STACKLENS_API_KEYS_SHA256`: comma-separated SHA-256 hex digests of allowed `Authorization: Bearer`, `X-API-Key`, and `X-RapidAPI-Proxy-Secret` credentials
- `STACKLENS_X402_PAY_TO`: USDC recipient address
- `STACKLENS_X402_NETWORK`: CAIP-2 network (default `eip155:8453`)
- `STACKLENS_X402_ASSET`: ERC-20 asset contract (default Base USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
- `STACKLENS_X402_ASSET_NAME`: EIP-712 token domain name (defaults to `"USD Coin"` on `eip155:8453` Base Mainnet, `"USDC"` on testnets)
- `STACKLENS_X402_FACILITATOR_URL`: x402 v2 facilitator base URL

Offline `fixture` and `snapshot` calls remain free on the Worker within demo bounds (`<= 100,000` HTML chars); live URL/DNS calls enforce the configured payment gate.

### Apify Standby Actor

Configured with `usesStandbyMode: true` in `.actor/actor.json` and `apps/apify-actor/.actor/actor.json`, pinned `apify@3.8.0`, frozen-lockfile Docker builds, and PPE events in `apps/apify-actor/.actor/pay_per_event.json`.

- Mode selection checks `STACKLENS_ACTOR_MODE` (`standby` or `single-run`), then `APIFY_META_ORIGIN === "STANDBY"`, falling back to `ACTOR_STANDBY_PORT` or `ACTOR_WEB_SERVER_PORT`.
- Port priority: `ACTOR_WEB_SERVER_PORT || ACTOR_STANDBY_PORT || APIFY_CONTAINER_PORT || 4321`.
- Local offline development without Apify billing requires `STACKLENS_APIFY_OFFLINE_DEV=1` outside Apify runtime environments.

## Repository Layout

- `packages/core/`: Pure Web-standard audit tools, SSRF guard, HTML/cookie parser, canonical SHA-256 receipts, OpenAPI 3.0.2 builder, and MCP JSON-RPC 2.0 handler
- `apps/worker/`: Cloudflare Worker HTTP/MCP/OpenAPI adapter, Cloudflare DoH SSRF resolver, and fail-closed x402 v2 / API-key payment gate
- `apps/apify-actor/`: Apify Standby and single-run Pay-Per-Event Actor wrapper and locked Dockerfile
- `apps/cli/`: Connection-bound `guardedFetch`, `node:dns/promises` resolver, executable CLI, and stdio MCP bridge
- `test/`: Unit, SSRF, MCP 2025-03-26, Apify PPE, Worker, OpenAPI, and CLI test suites

## License

MIT. Copyright (c) 2026 Vj Mabansag.
