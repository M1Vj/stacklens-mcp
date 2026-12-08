import { describe, expect, test } from "bun:test";
import {
  AI_BOT_USER_AGENTS,
  OperationalFetchError,
  SsrfBlockedError,
  auditAiReadiness,
  parseDocumentSignals,
  verifyReceiptHash,
} from "../packages/core/src/index.ts";

describe("audit_ai_readiness", () => {
  test("scores a fully AI-ready site 100/100 in offline fixture mode with deterministic receipt hash", async () => {
    const fixture = {
      url: "https://docs.example.com/guide",
      html: `<!doctype html>
<html lang="en">
  <head>
    <title>StackLens Documentation</title>
    <meta name="description" content="Complete API documentation for StackLens." />
    <meta property="og:title" content="StackLens Documentation" />
    <meta property="og:description" content="Complete API documentation for StackLens." />
    <meta property="og:url" content="https://docs.example.com/guide" />
    <meta property="og:type" content="website" />
    <link rel="canonical" href="https://docs.example.com/guide" />
    <script type="application/ld+json">
      {"@context":"https://schema.org","@type":"TechArticle","headline":"StackLens Guide"}
    </script>
  </head>
  <body>
    <main>
      <h1>StackLens Guide</h1>
      <h2>Getting Started</h2>
      <h3>Authentication</h3>
    </main>
  </body>
</html>`,
      robots_txt: `User-agent: *
Allow: /

Sitemap: https://docs.example.com/sitemap.xml
`,
      llms_txt: `# StackLens Docs

> Deterministic web and email intelligence MCP server.

## API Reference
- [Quick Start](https://docs.example.com/guide)
- [OpenAPI Spec](https://docs.example.com/openapi.json)
`,
      llms_full_txt: "# StackLens Full Documentation\n\nAll endpoints, schemas, and examples.",
      sitemap_xml: `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://docs.example.com/guide</loc></url>
</urlset>`,
    };

    const r1 = await auditAiReadiness({
      fixture,
      timestamp_utc: "2026-12-08T00:00:00.000Z",
    });
    const r2 = await auditAiReadiness({
      fixture,
      timestamp_utc: "2026-12-08T00:00:00.000Z",
    });

    expect(r1.receipt_sha256).toBe(r2.receipt_sha256);
    expect(await verifyReceiptHash(r1)).toBe(true);
    expect(r1.status).toBe("pass");
    expect(r1.data.ai_readiness_score).toBe(100);
    expect(r1.data.robots_txt.bots.length).toBe(AI_BOT_USER_AGENTS.length);
    expect(r1.data.robots_txt.bots.every((b) => b.status === "allowed")).toBe(true);
    expect(r1.data.llms_txt.present).toBe(true);
    expect(r1.data.llms_full_txt.present).toBe(true);
    expect(r1.data.sitemap.loc_count).toBe(1);
    expect(r1.data.page.json_ld_types).toEqual(["TechArticle"]);
  });

  test("correctly parses bot-specific robots.txt blocks, soft-404 HTML llms.txt, invalid JSON-LD, and heading skips", async () => {
    const receipt = await auditAiReadiness({
      timestamp_utc: "2026-12-08T00:00:00.000Z",
      fixture: {
        url: "https://closed.example.com/",
        html: `<html><head><script type="application/ld+json">{bad json</script></head><body><h1>Main</h1><h3>Skipped H2</h3></body></html>`,
        robots_txt: `User-agent: GPTBot
Disallow: /

User-agent: ClaudeBot
Disallow: /private/

User-agent: CCBot
Disallow: /

User-agent: *
Allow: /
`,
        llms_txt: "<!doctype html><html><body>Not Found</body></html>",
        llms_status: 200,
        sitemap_xml: null,
        sitemap_status: 404,
      },
    });

    expect(receipt.status).toBe("fail"); // Malformed JSON-LD triggers error
    expect(await verifyReceiptHash(receipt)).toBe(true);

    const botMap = Object.fromEntries(
      receipt.data.robots_txt.bots.map((b) => [b.bot, b.status]),
    );
    expect(botMap["GPTBot"]).toBe("blocked");
    expect(botMap["CCBot"]).toBe("blocked");
    expect(botMap["ClaudeBot"]).toBe("partial");
    expect(botMap["PerplexityBot"]).toBe("allowed");
    expect(botMap["OAI-SearchBot"]).toBe("allowed");

    expect(receipt.data.llms_txt.present).toBe(false);
    expect(receipt.data.llms_txt.looks_like_html).toBe(true);
    expect(receipt.data.page.json_ld_invalid_count).toBe(1);
    expect(receipt.data.page.heading_hierarchy_skips).toEqual(["h1->h3"]);

    const ids = receipt.findings.map((f) => f.id);
    expect(ids).toContain("AI_JSON_LD_INVALID");
    expect(ids).toContain("AI_BOT_BLOCKED:GPTBot");
    expect(ids).toContain("AI_BOT_BLOCKED:CCBot");
    expect(ids).toContain("AI_LLMS_TXT_MISSING");
    expect(ids).toContain("AI_SITEMAP_MISSING");
    expect(ids).toContain("AI_CANONICAL_MISSING");
  });

  test("live mode fetches page + origin auxiliary endpoints, blocks SSRF, and throws OperationalFetchError on 5xx", async () => {
    await expect(auditAiReadiness({ url: "http://127.0.0.1/" })).rejects.toThrow(SsrfBlockedError);

    const receipt = await auditAiReadiness(
      { url: "https://site.example.com/blog/post" },
      {
        fetchImpl: async (input) => {
          const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
          if (u === "https://site.example.com/blog/post") {
            return new Response(
              `<html lang="en"><head><title>Post</title><link rel="canonical" href="https://site.example.com/blog/post"/></head><body><h1>Post</h1></body></html>`,
              { status: 200 },
            );
          }
          if (u === "https://site.example.com/robots.txt") {
            return new Response(
              "User-agent: *\nAllow: /\nSitemap: https://site.example.com/sitemap_index.xml\n",
              { status: 200 },
            );
          }
          if (u === "https://site.example.com/sitemap_index.xml") {
            return new Response(
              `<?xml version="1.0"?><sitemapindex><sitemap><loc>https://site.example.com/s1.xml</loc></sitemap></sitemapindex>`,
              { status: 200 },
            );
          }
          return new Response("Not Found", { status: 404 });
        },
      },
    );

    expect(receipt.data.mode).toBe("live");
    expect(receipt.data.robots_txt.present).toBe(true);
    expect(receipt.data.llms_txt.present).toBe(false);
    expect(receipt.data.sitemap.present).toBe(true);
    expect(receipt.data.sitemap.url).toBe("https://site.example.com/sitemap_index.xml");
    expect(receipt.data.sitemap.kind).toBe("sitemapindex");
    expect(receipt.data.ai_readiness_score).toBeGreaterThan(0);

    await expect(
      auditAiReadiness(
        { url: "https://broken.example.com/" },
        {
          fetchImpl: async () => new Response("Bad Gateway", { status: 502 }),
        },
      ),
    ).rejects.toThrow(OperationalFetchError);
  });

  test("degrades gracefully to status 'partial' with not_tested[] when auxiliary endpoints hit 5xx/timeout/oversize, while always rethrowing SsrfBlockedError", async () => {
    const partialReceipt = await auditAiReadiness(
      { url: "https://partial.example.com/" },
      {
        fetchImpl: async (input) => {
          const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
          if (u === "https://partial.example.com/") {
            return new Response(
              `<html lang="en"><head><title>Partial</title><link rel="canonical" href="https://partial.example.com/"/></head><body><h1>Partial</h1></body></html>`,
              { status: 200 },
            );
          }
          if (u.endsWith("/robots.txt")) {
            return new Response("Service Unavailable", { status: 503 });
          }
          if (u.endsWith("/llms.txt")) {
            throw new Error("socket hang up");
          }
          if (u.endsWith("/llms-full.txt")) {
            return new Response("X".repeat(1_200_000), { status: 200 });
          }
          if (u.endsWith("/sitemap.xml")) {
            return new Response("Not Found", { status: 404 });
          }
          return new Response("Not Found", { status: 404 });
        },
      },
    );

    expect(partialReceipt.status).toBe("partial");
    expect(partialReceipt.data.page.title).toBe("Partial");
    const notTestedItems = partialReceipt.not_tested.map((n) => n.item);
    expect(notTestedItems).toContain("https://partial.example.com/robots.txt");
    expect(notTestedItems).toContain("https://partial.example.com/llms.txt");
    expect(notTestedItems).toContain("https://partial.example.com/llms-full.txt");

    // SSRF redirect on auxiliary endpoint MUST still throw SsrfBlockedError (403)
    await expect(
      auditAiReadiness(
        { url: "https://ssrf-aux.example.com/" },
        {
          fetchImpl: async (input) => {
            const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
            if (u === "https://ssrf-aux.example.com/") {
              return new Response("<html><body><h1>Hi</h1></body></html>", { status: 200 });
            }
            if (u.endsWith("/robots.txt")) {
              return new Response(null, {
                status: 302,
                headers: { Location: "http://169.254.169.254/latest/meta-data/" },
              });
            }
            return new Response("Not Found", { status: 404 });
          },
        },
      ),
    ).rejects.toThrow(SsrfBlockedError);
  });

  test("parseDocumentSignals handles 200k chars of repeated unclosed <h1> and <title> in linear O(n) time (< 50 ms)", () => {
    const unclosedHeadings = "<h1>".repeat(50_000); // 200,000 chars
    const t0 = performance.now();
    const parsedHeadings = parseDocumentSignals(unclosedHeadings);
    const elapsedHeadingsMs = performance.now() - t0;

    expect(parsedHeadings.headings.length).toBe(50_000);
    expect(elapsedHeadingsMs).toBeLessThan(50);

    const unclosedTitles = "<title>".repeat(30_000); // 210,000 chars
    const t1 = performance.now();
    const parsedTitles = parseDocumentSignals(unclosedTitles);
    const elapsedTitlesMs = performance.now() - t1;

    expect(parsedTitles.title).toBeNull();
    expect(elapsedTitlesMs).toBeLessThan(50);
  });
});
