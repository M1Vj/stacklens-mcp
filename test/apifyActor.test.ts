import { describe, expect, test } from "bun:test";
import {
  createApifyChargeEvent,
  createApifyStandbyHandler,
  detectStandbyMode,
  resolveStandbyPort,
  runSingleActorMode,
  startActorEntrypoint,
  type ApifyPpeEventName,
  type ApifySdkLike,
} from "../apps/apify-actor/src/main.ts";
import {
  InvalidInputError,
  OperationalFetchError,
  SsrfBlockedError,
  StackLensError,
  verifyReceiptHash,
  type StackLensReceiptV1,
} from "../packages/core/src/index.ts";

describe("Apify Standby & Single-Run Pay-Per-Event Actor", () => {
  test("real pinned apify@3.8.0 package exports Actor lifecycle & charge methods", async () => {
    const apifyMod = await import("apify");
    expect(apifyMod.Actor).toBeDefined();
    expect(typeof apifyMod.Actor.charge).toBe("function");
    expect(typeof apifyMod.Actor.fail).toBe("function");
    expect(typeof apifyMod.Actor.exit).toBe("function");
    expect(typeof apifyMod.Actor.init).toBe("function");
    expect(typeof apifyMod.Actor.getInput).toBe("function");
    expect(typeof apifyMod.Actor.pushData).toBe("function");
  });

  test("serves GET /openapi.json, charges exact PPE events on success, and triggers ZERO charges on errors or discovery", async () => {
    const charges: Array<{ eventName: ApifyPpeEventName; count: number }> = [];
    const handler = createApifyStandbyHandler({
      chargeEvent: (eventName, count) => {
        charges.push({ eventName, count });
      },
      fetchImpl: async (input) => {
        const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        if (u === "https://down.example/page") {
          throw new Error("ECONNREFUSED");
        }
        return new Response("ok", { status: 200 });
      },
    });

    // Readiness probe -> 200, 0 charges
    const probeRes = await handler.fetch(
      new Request("http://localhost:4321/", {
        headers: { "x-apify-container-server-readiness-probe": "1" },
      }),
    );
    expect(probeRes.status).toBe(200);
    expect(charges).toEqual([]);

    // GET /openapi.json -> 200, OpenAPI 3.0.2, 0 charges
    const openapiRes = await handler.fetch(new Request("http://localhost:4321/openapi.json"));
    expect(openapiRes.status).toBe(200);
    const openapiDoc = (await openapiRes.json()) as { openapi: string; paths: Record<string, unknown> };
    expect(openapiDoc.openapi).toBe("3.0.2");
    expect(openapiDoc.paths["/v1/detect_tech_stack"]).toBeDefined();
    expect(openapiDoc.paths["/v1/audit_ai_readiness"]).toBeDefined();
    expect(openapiDoc.paths["/v1/verify_email_domain"]).toBeDefined();
    expect(openapiDoc.paths["/v1/audit_security_headers"]).toBeDefined();
    expect(charges).toEqual([]);

    // GET /mcp -> 405 Method Not Allowed with Allow: POST
    const getMcpRes = await handler.fetch(new Request("http://localhost:4321/mcp", { method: "GET" }));
    expect(getMcpRes.status).toBe(405);
    expect(getMcpRes.headers.get("Allow")).toBe("POST");

    // ID-less ping -> 202 Accepted, 0 charges
    const notifRes = await handler.fetch(
      new Request("http://localhost:4321/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "ping" }),
      }),
    );
    expect(notifRes.status).toBe(202);
    expect(charges).toEqual([]);

    // InvalidInputError via REST -> 400, 0 charges
    const badRes = await handler.fetch(
      new Request("http://localhost:4321/v1/detect_tech_stack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      }),
    );
    expect(badRes.status).toBe(400);
    expect(charges).toEqual([]);

    // SSRF via REST -> 403, 0 charges
    const ssrfRes = await handler.fetch(
      new Request("http://localhost:4321/v1/audit_security_headers", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: "http://169.254.169.254/latest/meta-data/" }),
      }),
    );
    expect(ssrfRes.status).toBe(403);
    expect(charges).toEqual([]);

    // OperationalFetchError via REST -> 502, 0 charges
    const opRes = await handler.fetch(
      new Request("http://localhost:4321/v1/detect_tech_stack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://down.example/page" }),
      }),
    );
    expect(opRes.status).toBe(502);
    expect(charges).toEqual([]);

    // Valid MCP call -> tech-stack-check
    const mcpRes = await handler.fetch(
      new Request("http://localhost:4321/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "detect_tech_stack",
            arguments: {
              fixture: {
                url: "https://example.com",
                headers: { "cf-ray": "123-SJC" },
                html: "<html></html>",
              },
            },
          },
        }),
      }),
    );
    expect(mcpRes.status).toBe(200);
    const mcpBody = (await mcpRes.json()) as {
      result: { structuredContent: StackLensReceiptV1; isError: boolean };
    };
    expect(mcpBody.result.isError).toBe(false);
    expect(await verifyReceiptHash(mcpBody.result.structuredContent)).toBe(true);

    // Valid REST calls for remaining 3 tools
    const aiRes = await handler.fetch(
      new Request("http://localhost:4321/v1/audit_ai_readiness", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fixture: { url: "https://example.com/", html: "<html><body><h1>Hi</h1></body></html>" },
        }),
      }),
    );
    expect(aiRes.status).toBe(200);

    const emailRes = await handler.fetch(
      new Request("http://localhost:4321/v1/verify_email_domain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "founder@example.com",
          snapshot: { mx: ["10 mail.example.com"], txt: ["v=spf1 -all"], dmarc: ["v=DMARC1; p=reject"] },
        }),
      }),
    );
    expect(emailRes.status).toBe(200);

    const secRes = await handler.fetch(
      new Request("http://localhost:4321/v1/audit_security_headers", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fixture: {
            url: "https://example.com/",
            headers: { "x-content-type-options": "nosniff" },
          },
        }),
      }),
    );
    expect(secRes.status).toBe(200);

    expect(charges).toEqual([
      { eventName: "tech-stack-check", count: 1 },
      { eventName: "ai-readiness-check", count: 1 },
      { eventName: "email-domain-check", count: 1 },
      { eventName: "security-headers-check", count: 1 },
    ]);
  });

  test("fails closed with 402 on missing/undercharged/limit-reached Actor.charge and respects Standby/single-run modes", async () => {
    expect(detectStandbyMode({ ACTOR_WEB_SERVER_PORT: "4321" })).toBe(true);
    expect(
      detectStandbyMode({ APIFY_IS_AT_HOME: "1", APIFY_META_ORIGIN: "WEB", ACTOR_WEB_SERVER_PORT: "4321" }),
    ).toBe(false);
    expect(
      detectStandbyMode({ ACTOR_WEB_SERVER_PORT: "4321", STACKLENS_ACTOR_MODE: "single-run" }),
    ).toBe(false);
    expect(resolveStandbyPort({ ACTOR_WEB_SERVER_PORT: "5001", ACTOR_STANDBY_PORT: "5002" })).toBe(5001);
    expect(resolveStandbyPort({})).toBe(4321);

    // Null charge result -> 402
    const nullCharge = createApifyChargeEvent(
      {
        Actor: {
          init: async () => {},
          exit: async () => {},
          getInput: async () => null,
          pushData: async () => {},
          charge: async () => null,
        },
      },
      { APIFY_IS_AT_HOME: "1" },
    );
    await expect(nullCharge("tech-stack-check", 1)).rejects.toThrow(StackLensError);

    // Undercharged -> 402
    const undercharge = createApifyChargeEvent(
      {
        Actor: {
          init: async () => {},
          exit: async () => {},
          getInput: async () => null,
          pushData: async () => {},
          charge: async () => ({ eventChargeLimitReached: true, chargedCount: 0 }),
        },
      },
      { APIFY_IS_AT_HOME: "1" },
    );
    try {
      await undercharge("email-domain-check", 1);
      expect.unreachable("Expected 402 StackLensError");
    } catch (error) {
      expect(error).toBeInstanceOf(StackLensError);
      expect((error as StackLensError).statusCode).toBe(402);
      expect((error as StackLensError).code).toBe("APIFY_CHARGE_LIMIT_REACHED");
    }

    // Final budget unit (eventChargeLimitReached: true AND chargedCount: 1) -> succeeds
    const finalUnit = createApifyChargeEvent(
      {
        Actor: {
          init: async () => {},
          exit: async () => {},
          getInput: async () => null,
          pushData: async () => {},
          charge: async () => ({ eventChargeLimitReached: true, chargedCount: 1 }),
        },
      },
      { APIFY_IS_AT_HOME: "1" },
    );
    await expect(finalUnit("email-domain-check", 1)).resolves.toBeUndefined();

    // Missing SDK fails closed without STACKLENS_APIFY_OFFLINE_DEV=1
    await expect(
      startActorEntrypoint({ loadSdk: async () => null, env: { ACTOR_WEB_SERVER_PORT: "4321" } }),
    ).rejects.toThrow(/failing closed/i);
    await expect(
      startActorEntrypoint({ loadSdk: async () => null, env: {} }),
    ).rejects.toThrow(/STACKLENS_APIFY_OFFLINE_DEV=1/);
  });

  test("single-run mode calls Actor.fail on error without Actor.exit and triggers zero charges on SSRF/OperationalFetchError", async () => {
    let failCount = 0;
    let exitCount = 0;
    let chargeCount = 0;

    const failSdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {
          exitCount++;
        },
        fail: async () => {
          failCount++;
        },
        getInput: async () =>
          ({
            tool: "detect_tech_stack",
            arguments: {},
          }) as never,
        pushData: async () => {},
        charge: async () => {
          chargeCount++;
          return { chargedCount: 1 };
        },
      },
    };

    await expect(
      startActorEntrypoint({ loadSdk: async () => failSdk, env: { APIFY_IS_AT_HOME: "1" } }),
    ).rejects.toThrow(InvalidInputError);
    expect(failCount).toBe(1);
    expect(exitCount).toBe(0);
    expect(chargeCount).toBe(0);

    const charges: string[] = [];
    await expect(
      runSingleActorMode({
        input: { tool: "detect_tech_stack", arguments: { url: "http://127.0.0.1/" } },
        chargeEvent: (ev) => {
          charges.push(ev);
        },
        pushData: () => {},
      }),
    ).rejects.toThrow(SsrfBlockedError);

    await expect(
      runSingleActorMode({
        input: { tool: "detect_tech_stack", arguments: { url: "https://down.example/" } },
        fetchImpl: async () => {
          throw new Error("socket closed");
        },
        chargeEvent: (ev) => {
          charges.push(ev);
        },
        pushData: () => {},
      }),
    ).rejects.toThrow(OperationalFetchError);

    expect(charges).toEqual([]);
  });

  test("forwards multi-tenant Standby requestId (x-actor-request-id / apify-request-id) to Actor.charge, validates default input_schema, and validates monorepo actor.json manifests", async () => {
    const sdkChargeCalls: Array<{ eventName: string; count?: number; requestId?: string }> = [];
    const mockSdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        getInput: async () => null,
        pushData: async () => {},
        charge: async (params) => {
          sdkChargeCalls.push(params);
          return { chargedCount: params.count ?? 1 };
        },
      },
    };
    const chargeEvent = createApifyChargeEvent(mockSdk, { APIFY_IS_AT_HOME: "1" });
    const handler = createApifyStandbyHandler({ chargeEvent });

    // REST call with X-Actor-Request-ID -> forwarded as requestId
    const res1 = await handler.fetch(
      new Request("http://localhost:4321/v1/detect_tech_stack", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Actor-Request-ID": "req-tenant-1",
        },
        body: JSON.stringify({
          fixture: { url: "https://example.com", html: "<html></html>" },
        }),
      }),
    );
    expect(res1.status).toBe(200);

    // MCP call with Apify-Request-Id fallback -> forwarded as requestId
    const res2 = await handler.fetch(
      new Request("http://localhost:4321/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Apify-Request-Id": "req-tenant-2",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "audit_security_headers",
            arguments: {
              fixture: { url: "https://example.com/", headers: { "x-content-type-options": "nosniff" } },
            },
          },
        }),
      }),
    );
    expect(res2.status).toBe(200);

    expect(sdkChargeCalls).toEqual([
      { eventName: "tech-stack-check", count: 1, requestId: "req-tenant-1" },
      { eventName: "security-headers-check", count: 1, requestId: "req-tenant-2" },
    ]);

    // Batch > 10 items on Standby /mcp -> 400
    const overBatch = await handler.fetch(
      new Request("http://localhost:4321/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(
          Array.from({ length: 11 }, (_, idx) => ({ jsonrpc: "2.0", id: idx + 1, method: "ping" })),
        ),
      }),
    );
    expect(overBatch.status).toBe(400);

    // Default input from input_schema.json runs cleanly in single-run mode (no 400!)
    const schema = (await Bun.file("apps/apify-actor/.actor/input_schema.json").json()) as {
      properties: {
        tool: { default: string; prefill: string };
        arguments: { default: Record<string, unknown>; prefill: Record<string, unknown> };
      };
    };
    expect(schema.properties.tool.default).toBe("detect_tech_stack");
    expect(schema.properties.tool.prefill).toBe("detect_tech_stack");
    const pushed: StackLensReceiptV1[] = [];
    const defaultReceipt = await runSingleActorMode({
      input: {
        tool: schema.properties.tool.default,
        arguments: schema.properties.arguments.default,
      },
      chargeEvent: async () => {},
      pushData: (item) => {
        pushed.push(item);
      },
    });
    expect(defaultReceipt.status).toBe("pass");
    expect(pushed.length).toBe(1);

    // Monorepo actor.json manifests have webServerMcpPath, dockerContextDir, readme
    const rootActor = (await Bun.file(".actor/actor.json").json()) as Record<string, unknown>;
    const appActor = (await Bun.file("apps/apify-actor/.actor/actor.json").json()) as Record<string, unknown>;
    expect(rootActor["webServerMcpPath"]).toBe("/mcp");
    expect(appActor["webServerMcpPath"]).toBe("/mcp");
    expect(appActor["dockerContextDir"]).toBe("../../..");
    expect(appActor["readme"]).toBe("./README.md");
    expect(rootActor["readme"]).toBe("../apps/apify-actor/.actor/README.md");
  });
});
