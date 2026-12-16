# StackLens MCP

StackLens inspects a website or email domain from plain HTTP responses and DNS records. It detects the tech stack, audits how ready a site is for AI crawlers, checks whether an email address is worth sending to, and grades HTTP security headers. Each answer is a JSON receipt with structured data, sorted findings with remediation text, a `not_tested` list and a SHA-256 digest.

It suits lead enrichment, pre-launch site reviews, signup-form hygiene and security baselines. No headless browser, no proxies, no LLM. The same response always yields the same receipt.

## Tools

| Tool | What it checks | Offline option |
|---|---|---|
| `detect_tech_stack` | 94 signatures across frameworks, CMSs, CDNs, analytics, payment providers, JS libraries, hosting, auth and monitoring, matched in headers, HTML, script and link URLs, and cookie names. Each hit lists its evidence and a confidence level. | `fixture` with `url`, `html`, optional `headers` and `status_code` |
| `audit_ai_readiness` | `/robots.txt` rules for 8 AI crawlers (GPTBot, OAI-SearchBot, ClaudeBot, Claude-Web, PerplexityBot, Google-Extended, CCBot, Applebot-Extended), `/llms.txt`, `/llms-full.txt`, `/sitemap.xml`, JSON-LD, OpenGraph, canonical link and heading structure. Returns a 0 to 100 score. | `fixture` with the page plus each file's body and status |
| `verify_email_domain` | Address syntax (RFC 5321/5322), a 473-domain disposable list, role accounts such as `admin@` or `abuse@`, and live MX, SPF and DMARC records. No SMTP probing. | `snapshot` with `mx`, `txt` and `dmarc` records |
| `audit_security_headers` | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, CORP, HTTP-to-HTTPS redirect, and `Server` or `X-Powered-By` version leaks. Returns an A+ to F grade, a 0 to 100 score and suggested header values. | `fixture` with `url` and `headers` |

Pass `url` for a live check, or `fixture` / `snapshot` to audit data you already have without any network request. `verify_email_domain` takes `email` or `domain`. `audit_security_headers` also takes `check_https_redirect`.

Every tool accepts `baseline_finding_ids` or a prior `baseline_receipt` to add a `diff_vs_baseline` with `new`, `open` and `resolved` finding IDs, plus `timestamp_utc` to pin the receipt timestamp.

## Run it as an Actor

This input detects the stack from a captured response, with no network request:

```json
{
  "tool": "detect_tech_stack",
  "arguments": {
    "fixture": {
      "url": "https://example.com",
      "headers": { "x-powered-by": "Next.js", "cf-ray": "8a1b2c3d-SJC" },
      "html": "<!doctype html><html lang=\"en\"><head><title>Example</title></head><body><div id=\"__next\"></div></body></html>"
    }
  }
}
```

A live security-header audit is `{ "tool": "audit_security_headers", "arguments": { "url": "https://example.com", "check_https_redirect": true } }`.

Start it from the Apify Console, or call the Apify API and get the receipt back in the response:

```bash
curl -X POST "https://api.apify.com/v2/acts/m1vj~stacklens-mcp/run-sync-get-dataset-items" \
  -H "Authorization: Bearer <YOUR_APIFY_TOKEN>" \
  -H "Content-Type: application/json" \
  -d @input.json
```

Each run writes one receipt to the default dataset.

## Connect over MCP (Standby)

In Apify Standby mode the Actor is a Streamable HTTP MCP server (protocol `2025-03-26`):

```
https://m1vj--stacklens-mcp.apify.actor/mcp
```

```json
{
  "mcpServers": {
    "stacklens": {
      "url": "https://m1vj--stacklens-mcp.apify.actor/mcp",
      "headers": { "Authorization": "Bearer <YOUR_APIFY_TOKEN>" }
    }
  }
}
```

Standby also exposes:

- `POST /v1/{tool}` with the tool arguments as the JSON body
- `GET /openapi.json` (OpenAPI 3.0.2)
- `GET /.well-known/mcp.json` for discovery
- `GET /health`

`initialize`, `ping` and `tools/list` are free.

## Receipt

The fixture input above returns:

```json
{
  "schema_version": "stacklens_receipt_v1",
  "tool": "detect_tech_stack",
  "timestamp_utc": "2026-12-17T00:00:00.000Z",
  "target_hash": "<64-hex sha256>",
  "status": "pass",
  "summary": "Detected 2 technology signature(s) across 2 category(ies) on 'https://example.com'.",
  "data": {
    "mode": "fixture",
    "final_url": "https://example.com",
    "http_status": 200,
    "redirect_count": 0,
    "total_detected": 2,
    "technologies": [
      {
        "slug": "cloudflare",
        "name": "Cloudflare",
        "category": "cdn",
        "confidence": "high",
        "evidence": [{ "source": "header", "detail": "cf-ray: 8a1b2c3d-SJC" }]
      },
      {
        "slug": "nextjs",
        "name": "Next.js",
        "category": "framework",
        "confidence": "high",
        "evidence": [{ "source": "header", "detail": "x-powered-by: Next.js" }]
      }
    ],
    "categories": { "cdn": ["Cloudflare"], "framework": ["Next.js"] },
    "cookie_names": []
  },
  "findings": [],
  "diff_vs_baseline": null,
  "not_tested": [
    {
      "item": "Client-side JavaScript runtime globals and post-hydration DOM",
      "reason": "Static HTTP response inspection does not execute browser JavaScript or inspect window globals."
    },
    {
      "item": "Backend databases, internal microservices, and origin infrastructure behind CDNs",
      "reason": "Only technologies observable in public HTTP response headers, HTML markup, asset URLs, and Set-Cookie names can be detected."
    },
    {
      "item": "Cookie values and authenticated session payloads",
      "reason": "Only Set-Cookie names are inspected; cookie values are stripped and never stored or emitted."
    }
  ],
  "receipt_sha256": "<64-hex sha256>"
}
```

- `status` is `pass`, `fail` or `partial`.
- Each finding has `id`, `severity` (`error`, `warning`, `info`), `locator`, `message` and `remediation`.
- `receipt_sha256` is the SHA-256 of the key-sorted receipt JSON without that field. Recompute it to confirm the receipt was not edited. It is a digest, not a signature.

## Pricing

Pay-per-event. You pay once per completed receipt. There is no start fee.

| Tool | Event | Price (USD) |
|---|---|---:|
| `detect_tech_stack` | `tech-stack-check` | $0.003 |
| `audit_ai_readiness` | `ai-readiness-check` | $0.005 |
| `verify_email_domain` | `email-domain-check` | $0.002 |
| `audit_security_headers` | `security-headers-check` | $0.003 |

## Errors and billing

Invalid inputs and runtime failures are never charged. The event is charged only after a receipt is produced.

- Invalid input (missing `url` and `fixture`, malformed email, out-of-range status codes) returns `400`.
- A blocked target returns `403`. See the safety section below.
- Network failures and timeouts return `502` or `504`.
- A weak result is still a result. A site with no HSTS, a domain with no MX record or a page with no matched signatures produces a normal receipt with findings, and that receipt is charged.
- If Apify cannot confirm the charge, for instance because your spending limit is reached, the receipt is withheld and the call returns an error.

## Safety and privacy

- Only public `http` and `https` targets on ports 80 and 443 are fetched. Localhost, private, link-local, carrier-grade NAT and cloud metadata addresses are refused, including obfuscated IP forms. Hostnames are resolved first and the connection is pinned to the checked IP.
- Redirects are capped at 3 hops, bodies at 2 MiB, and each request at no more than 10 seconds across DNS, connect, redirects and download.
- Cookie values are stripped before matching or hashing. Only cookie names are read.
- Email checks never open an SMTP connection or send mail. They read DNS only.
- Fixture and snapshot modes make no network requests.

## FAQ

**Why didn't it detect a framework I know the site uses?**
StackLens reads the raw HTTP response and does not run JavaScript. Anything that only appears after hydration, or that sits behind a CDN with no public trace, is out of reach. The receipt says so in `not_tested`.

**Does `verify_email_domain` confirm the mailbox exists?**
No. It checks syntax, disposable and role-account status, and the domain's mail DNS. Mailbox existence needs SMTP probing, which StackLens does not do.

**What does the AI readiness score measure?**
Whether AI crawlers are allowed or blocked in `robots.txt`, whether `llms.txt`, `llms-full.txt` and a sitemap exist, and whether the page carries structured data, OpenGraph, a canonical link and a sane heading outline.

**Can I audit a staging site that isn't public?**
Not live, since private addresses are blocked. Capture the HTML and headers and send them as a `fixture`.
