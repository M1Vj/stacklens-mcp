import { describe, expect, test } from "bun:test";
import {
  InvalidInputError,
  OperationalFetchError,
  SsrfBlockedError,
  TECH_SIGNATURES,
  detectTechStack,
  verifyReceiptHash,
} from "../packages/core/src/index.ts";

describe("detect_tech_stack", () => {
  test("bundles 94 deterministic technology signatures across categories", () => {
    expect(TECH_SIGNATURES.length).toBe(94);
    const uniqueSlugs = new Set(TECH_SIGNATURES.map((s) => s.slug));
    expect(uniqueSlugs.size).toBe(TECH_SIGNATURES.length);
  });

  test("detects frameworks, CDN, analytics, payments, libraries, hosting, and cookies from offline fixture without leaking cookie values", async () => {
    const secretSessionValue = "SUPER_SECRET_SESSION_TOKEN_987654321";
    const receipt = await detectTechStack({
      timestamp_utc: "2026-12-08T00:00:00.000Z",
      fixture: {
        url: "https://store.example.com/",
        headers: {
          server: "Vercel",
          "x-powered-by": "Next.js",
          "x-vercel-id": "sfo1::abc123",
          "cf-ray": "8c1234567890-SJC",
          "set-cookie": [
            `__stripe_mid=${secretSessionValue}; Path=/; Secure; HttpOnly`,
            `PHPSESSID=TOP_SECRET_PHP_VAL; Path=/`,
          ],
        },
        html: `<!doctype html>
<html lang="en">
  <head>
    <meta name="generator" content="WordPress 6.6" />
    <link rel="stylesheet" href="https://cdn.example.com/tailwindcss.min.css" />
    <script src="https://store.example.com/_next/static/chunks/main.js"></script>
    <script src="https://js.stripe.com/v3/"></script>
    <script src="https://plausible.io/js/script.js"></script>
    <script src="https://browser.sentry-cdn.com/7.0.0/bundle.min.js"></script>
  </head>
  <body>
    <script id="__NEXT_DATA__" type="application/json">{}</script>
  </body>
</html>`,
      },
    });

    expect(receipt.schema_version).toBe("stacklens_receipt_v1");
    expect(receipt.tool).toBe("detect_tech_stack");
    expect(receipt.status).toBe("pass");
    expect(await verifyReceiptHash(receipt)).toBe(true);
    expect(receipt.not_tested.length).toBeGreaterThanOrEqual(2);

    const slugs = receipt.data.technologies.map((t) => t.slug);
    expect(slugs).toContain("nextjs");
    expect(slugs).toContain("vercel");
    expect(slugs).toContain("vercel-edge");
    expect(slugs).toContain("cloudflare");
    expect(slugs).toContain("stripe");
    expect(slugs).toContain("plausible");
    expect(slugs).toContain("sentry");
    expect(slugs).toContain("tailwindcss");
    expect(slugs).toContain("wordpress");
    expect(slugs).toContain("php");

    // Cookie names extracted, values NEVER leaked anywhere in serialized receipt
    expect(receipt.data.cookie_names).toEqual(["PHPSESSID", "__stripe_mid"]);
    const serialized = JSON.stringify(receipt);
    expect(serialized).not.toContain(secretSessionValue);
    expect(serialized).not.toContain("TOP_SECRET_PHP_VAL");
  });

  test("live fetch mode enforces SSRF, propagates OperationalFetchError on 5xx/network, and produces deterministic receipts", async () => {
    await expect(
      detectTechStack({ url: "http://169.254.169.254/latest/meta-data/" }),
    ).rejects.toThrow(SsrfBlockedError);

    await expect(
      detectTechStack(
        { url: "https://down.example.com/" },
        {
          fetchImpl: async () => new Response("Service Unavailable", { status: 503 }),
        },
      ),
    ).rejects.toThrow(OperationalFetchError);

    await expect(detectTechStack({})).rejects.toThrow(InvalidInputError);

    const liveReceipt = await detectTechStack(
      { url: "https://shop.example.com/", timestamp_utc: "2026-12-08T00:00:00.000Z" },
      {
        fetchImpl: async () =>
          new Response(
            `<html><head><script src="https://cdn.shopify.com/s/files/theme.js"></script><script src="https://www.googletagmanager.com/gtag/js?id=G-ABC12345"></script></head><body></body></html>`,
            {
              status: 200,
              headers: {
                "x-shopid": "12345",
                "set-cookie": "_shopify_y=secret_cookie_val; Path=/",
              },
            },
          ),
      },
    );

    expect(liveReceipt.data.mode).toBe("live");
    expect(liveReceipt.data.technologies.map((t) => t.slug)).toEqual([
      "google-analytics-4",
      "shopify",
    ]);
    expect(JSON.stringify(liveReceipt)).not.toContain("secret_cookie_val");
    expect(await verifyReceiptHash(liveReceipt)).toBe(true);
  });
});
