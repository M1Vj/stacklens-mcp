import { describe, expect, test } from "bun:test";
import { createCloudflareDohResolver, createWorkerHandler } from "../apps/worker/src/index.ts";
import {
  PRICING_CATALOG,
  buildPaymentRequiredPayload,
  type WorkerEnv,
} from "../apps/worker/src/paymentGate.ts";
import { SsrfBlockedError, sha256Hex } from "../packages/core/src/index.ts";

function toBase64(obj: unknown): string {
  return btoa(JSON.stringify(obj));
}

describe("Cloudflare Worker Adapter, DoH SSRF Guard, OpenAPI 3.0.2, and x402 v2 Payment Gate", () => {
  test("serves /health, /.well-known/mcp.json, /openapi.json, and enforces 405 on GET /mcp", async () => {
    const worker = createWorkerHandler();

    const health = await worker.fetch(new Request("https://stacklens.example/health"));
    expect(health.status).toBe(200);
    const healthBody = (await health.json()) as { service: string; openapi: string };
    expect(healthBody.service).toBe("stacklens-mcp");
    expect(healthBody.openapi).toBe("https://stacklens.example/openapi.json");

    const openapi = await worker.fetch(new Request("https://stacklens.example/openapi.json"));
    expect(openapi.status).toBe(200);
    const openapiDoc = (await openapi.json()) as {
      openapi: string;
      servers: Array<{ url: string }>;
    };
    expect(openapiDoc.openapi).toBe("3.0.2");
    expect(openapiDoc.servers[0]?.url).toBe("https://stacklens.example");

    const getMcp = await worker.fetch(new Request("https://stacklens.example/mcp", { method: "GET" }));
    expect(getMcp.status).toBe(405);
    expect(getMcp.headers.get("Allow")).toBe("POST");

    const cors = await worker.fetch(new Request("https://stacklens.example/v1/detect_tech_stack", { method: "OPTIONS" }));
    expect(cors.status).toBe(204);
    expect(cors.headers.get("Access-Control-Allow-Headers")).toContain("X-RapidAPI-Proxy-Secret");
  });

  test("Cloudflare DoH precheck blocks domains resolving to private IPs with 403", async () => {
    const dohResolver = createCloudflareDohResolver(async (input) => {
      const u = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
      if (u.searchParams.get("type") === "A") {
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 1, data: "10.0.0.42" }] }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ Status: 0, Answer: [] }), { status: 200 });
    });

    await expect(dohResolver("internal.example.com")).rejects.toThrow(SsrfBlockedError);
  });

  test("enforces hybrid x402 v2 + Bearer API key payment gate, allows free offline fixtures, and skips settle on SSRF/errors", async () => {
    const apiKey = "sk-stacklens-test-secret";
    const apiKeyHash = await sha256Hex(apiKey);
    const env: WorkerEnv = {
      STACKLENS_PAYMENT_MODE: "hybrid",
      STACKLENS_API_KEYS_SHA256: apiKeyHash,
      STACKLENS_X402_PAY_TO: "0x1111111111111111111111111111111111111111",
      STACKLENS_X402_FACILITATOR_URL: "https://facilitator.example",
    };

    const facilitatorCalls: string[] = [];
    const worker = createWorkerHandler({
      resolveHostIps: async () => ["93.184.216.34"],
      fetchImpl: async () =>
        new Response("<html><head><meta name='generator' content='Astro v4'/></head><body></body></html>", {
          status: 200,
        }),
      facilitatorFetchImpl: async (input) => {
        const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        facilitatorCalls.push(u);
        if (u.endsWith("/verify")) {
          return new Response(JSON.stringify({ isValid: true }), { status: 200 });
        }
        return new Response(
          JSON.stringify({ success: true, transaction: "0xabc123", network: "eip155:8453" }),
          { status: 200 },
        );
      },
    });

    // 1. Offline fixture -> free demo tier (200 without auth)
    const freeRes = await worker.fetch(
      new Request("https://stacklens.example/v1/detect_tech_stack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fixture: { url: "https://a.example", html: "<html></html>" },
        }),
      }),
      env,
    );
    expect(freeRes.status).toBe(200);

    // 2. Live URL without payment or API key -> 402 with PAYMENT-REQUIRED header
    const unpaidRes = await worker.fetch(
      new Request("https://stacklens.example/v1/detect_tech_stack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://live.example.com/" }),
      }),
      env,
    );
    expect(unpaidRes.status).toBe(402);
    expect(unpaidRes.headers.get("PAYMENT-REQUIRED")).toBeTruthy();

    // 3. Valid X-API-Key -> 200
    const apiKeyRes = await worker.fetch(
      new Request("https://stacklens.example/v1/detect_tech_stack", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-API-Key": apiKey },
        body: JSON.stringify({ url: "https://live.example.com/" }),
      }),
      env,
    );
    expect(apiKeyRes.status).toBe(200);

    // 4. Valid x402 v2 PAYMENT-SIGNATURE -> /verify then tool then /settle + PAYMENT-RESPONSE header
    const reqUrl = "https://stacklens.example/v1/detect_tech_stack";
    const expectedReq = buildPaymentRequiredPayload("detect_tech_stack", reqUrl, env, "pay").accepts[0];
    const sigHeader = toBase64({
      x402Version: 2,
      accepted: expectedReq,
      payload: { signature: "0xsig" },
    });

    const paidRes = await worker.fetch(
      new Request(reqUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": sigHeader },
        body: JSON.stringify({ url: "https://live.example.com/" }),
      }),
      env,
    );
    expect(paidRes.status).toBe(200);
    expect(paidRes.headers.get("PAYMENT-RESPONSE")).toBeTruthy();
    expect(facilitatorCalls).toEqual([
      "https://facilitator.example/verify",
      "https://facilitator.example/settle",
    ]);

    // 5. Paid x402 call targeting SSRF URL -> 403 and NO /settle call!
    facilitatorCalls.length = 0;
    const ssrfPaidRes = await worker.fetch(
      new Request(reqUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": sigHeader },
        body: JSON.stringify({ url: "http://127.0.0.1/" }),
      }),
      env,
    );
    expect(ssrfPaidRes.status).toBe(403);
    expect(facilitatorCalls).toEqual(["https://facilitator.example/verify"]);

    // Verify pricing catalog matches PPE unit prices
    expect(PRICING_CATALOG.detect_tech_stack.priceUsd).toBe("0.003");
    expect(PRICING_CATALOG.audit_ai_readiness.priceUsd).toBe("0.005");
    expect(PRICING_CATALOG.verify_email_domain.priceUsd).toBe("0.002");
    expect(PRICING_CATALOG.audit_security_headers.priceUsd).toBe("0.003");
  });

  test("defaults x402 EIP-712 asset name to 'USD Coin' on Base mainnet, 'USDC' on testnets, supports override, and rejects mismatched settled.network", async () => {
    const reqUrl = "https://stacklens.example/v1/detect_tech_stack";

    const mainnetPayload = buildPaymentRequiredPayload(
      "detect_tech_stack",
      reqUrl,
      { STACKLENS_X402_PAY_TO: "0x1111111111111111111111111111111111111111" },
      "pay",
    );
    expect(mainnetPayload.accepts[0].network).toBe("eip155:8453");
    expect(mainnetPayload.accepts[0].extra.name).toBe("USD Coin");

    const testnetPayload = buildPaymentRequiredPayload(
      "detect_tech_stack",
      reqUrl,
      {
        STACKLENS_X402_NETWORK: "eip155:84532",
        STACKLENS_X402_PAY_TO: "0x1111111111111111111111111111111111111111",
      },
      "pay",
    );
    expect(testnetPayload.accepts[0].extra.name).toBe("USDC");

    const overridePayload = buildPaymentRequiredPayload(
      "detect_tech_stack",
      reqUrl,
      {
        STACKLENS_X402_NETWORK: "eip155:8453",
        STACKLENS_X402_ASSET_NAME: "Custom USD Coin",
        STACKLENS_X402_PAY_TO: "0x1111111111111111111111111111111111111111",
      },
      "pay",
    );
    expect(overridePayload.accepts[0].extra.name).toBe("Custom USD Coin");

    // Settlement returning wrong network must fail closed with 402
    const env: WorkerEnv = {
      STACKLENS_PAYMENT_MODE: "x402",
      STACKLENS_X402_NETWORK: "eip155:8453",
      STACKLENS_X402_PAY_TO: "0x1111111111111111111111111111111111111111",
      STACKLENS_X402_FACILITATOR_URL: "https://facilitator.example",
    };
    const expectedReq = buildPaymentRequiredPayload("detect_tech_stack", reqUrl, env, "pay").accepts[0];
    const sigHeader = toBase64({
      x402Version: 2,
      accepted: expectedReq,
      payload: { signature: "0xsig" },
    });

    const worker = createWorkerHandler({
      resolveHostIps: async () => ["93.184.216.34"],
      fetchImpl: async () => new Response("<html></html>", { status: 200 }),
      facilitatorFetchImpl: async (input) => {
        const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        if (u.endsWith("/verify")) {
          return new Response(JSON.stringify({ isValid: true }), { status: 200 });
        }
        return new Response(
          JSON.stringify({ success: true, transaction: "0xdeadbeef", network: "eip155:84532" }),
          { status: 200 },
        );
      },
    });

    const mismatchRes = await worker.fetch(
      new Request(reqUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": sigHeader },
        body: JSON.stringify({ url: "https://live.example.com/" }),
      }),
      env,
    );
    expect(mismatchRes.status).toBe(402);
    const mismatchBody = (await mismatchRes.json()) as { error: string };
    expect(mismatchBody.error).toContain("network mismatch");
  });

  test("evaluates X-RapidAPI-Proxy-Secret without short-circuiting on consumer Authorization, validates REST input before payment gate, caps MCP batches <= 10, and caps Worker bodies <= 256 KiB", async () => {
    const rapidSecret = "rapidapi-proxy-secret-xyz";
    const env: WorkerEnv = {
      STACKLENS_PAYMENT_MODE: "api_key",
      STACKLENS_API_KEYS_SHA256: await sha256Hex(rapidSecret),
    };
    const worker = createWorkerHandler({
      resolveHostIps: async () => ["93.184.216.34"],
      fetchImpl: async () => new Response("<html></html>", { status: 200 }),
    });

    // 1. Consumer sends bogus Authorization alongside valid X-RapidAPI-Proxy-Secret -> 200 (never shadowed!)
    const rapidRes = await worker.fetch(
      new Request("https://stacklens.example/v1/detect_tech_stack", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer consumer-unrelated-token",
          "X-RapidAPI-Proxy-Secret": rapidSecret,
        },
        body: JSON.stringify({ url: "https://live.example.com/" }),
      }),
      env,
    );
    expect(rapidRes.status).toBe(200);

    // 2. Invalid REST input without auth -> 400 INVALID_INPUT BEFORE payment gate (never 401/402)
    const invalidInputRes = await worker.fetch(
      new Request("https://stacklens.example/v1/detect_tech_stack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      }),
      env,
    );
    expect(invalidInputRes.status).toBe(400);
    const invalidBody = (await invalidInputRes.json()) as { error: string };
    expect(invalidBody.error).toBe("INVALID_INPUT");

    // 3. MCP batch > 10 items -> 400; batch of 10 items -> 200
    const elevenPings = Array.from({ length: 11 }, (_, idx) => ({
      jsonrpc: "2.0",
      id: idx + 1,
      method: "ping",
    }));
    const overBatchRes = await worker.fetch(
      new Request("https://stacklens.example/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(elevenPings),
      }),
      env,
    );
    expect(overBatchRes.status).toBe(400);

    const tenPings = elevenPings.slice(0, 10);
    const okBatchRes = await worker.fetch(
      new Request("https://stacklens.example/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(tenPings),
      }),
      env,
    );
    expect(okBatchRes.status).toBe(200);

    // 4. Streaming body > 256 KiB -> 413 PAYLOAD_TOO_LARGE
    const hugeBody = JSON.stringify({
      fixture: { url: "https://a.example", html: "A".repeat(270_000) },
    });
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const bytes = new TextEncoder().encode(hugeBody);
        for (let i = 0; i < bytes.length; i += 32_768) {
          controller.enqueue(bytes.slice(i, i + 32_768));
        }
        controller.close();
      },
    });
    const tooLargeRes = await worker.fetch(
      new Request("https://stacklens.example/v1/detect_tech_stack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: stream,
      }),
      env,
    );
    expect(tooLargeRes.status).toBe(413);
  });
});
