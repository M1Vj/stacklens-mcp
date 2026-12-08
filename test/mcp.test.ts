import { describe, expect, test } from "bun:test";
import {
  MCP_PROTOCOL_VERSION,
  buildOpenApiSpec,
  canonicalizeJson,
  handleMcpRequest,
  sha256Hex,
  verifyReceiptHash,
  type JsonRpcResponse,
  type StackLensReceiptV1,
} from "../packages/core/src/index.ts";

describe("MCP 2025-03-26 Core Handler, OpenAPI 3.0.2, and server.json invariants", () => {
  test("handles initialize, notifications/initialized, ping, tools/list, and tools/call end-to-end", async () => {
    const init = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: "test", version: "1.0" },
      },
    });
    expect(init?.error).toBeUndefined();
    const initResult = init?.result as { protocolVersion: string; serverInfo: { name: string } };
    expect(initResult.protocolVersion).toBe(MCP_PROTOCOL_VERSION);
    expect(initResult.serverInfo.name).toBe("stacklens-mcp");

    const notif = await handleMcpRequest({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    expect(notif).toBeNull();

    const list = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
    });
    const tools = (
      list?.result as { tools: Array<{ name: string; inputSchema: Record<string, unknown> }> }
    ).tools;
    expect(tools.map((t) => t.name)).toEqual([
      "detect_tech_stack",
      "audit_ai_readiness",
      "verify_email_domain",
      "audit_security_headers",
    ]);
    for (const tool of tools) {
      expect(tool.inputSchema["type"]).toBe("object");
    }

    const call = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "detect_tech_stack",
        arguments: {
          fixture: {
            url: "https://example.com",
            headers: { "x-powered-by": "Next.js" },
            html: "<html><body></body></html>",
          },
        },
      },
    });
    const callResult = call?.result as {
      isError: boolean;
      content: Array<{ type: string; text: string }>;
      structuredContent: StackLensReceiptV1;
    };
    expect(callResult.isError).toBe(false);
    expect(callResult.structuredContent.schema_version).toBe("stacklens_receipt_v1");
    expect(callResult.structuredContent.status).toBe("pass");
    expect(await verifyReceiptHash(callResult.structuredContent)).toBe(true);
    expect(JSON.parse(callResult.content[0]!.text).receipt_sha256).toBe(
      callResult.structuredContent.receipt_sha256,
    );

    const unknown = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "nonexistent_tool", arguments: {} },
    });
    expect(unknown?.error?.code).toBe(-32602);
  });

  test("canonicalizeJson preserves __proto__ own property verbatim and sorts lexicographically", async () => {
    const parsed = JSON.parse('{"__proto__":{"polluted":true},"2":"two","10":"ten","a":1}');
    const canonical = canonicalizeJson(parsed);
    expect(canonical).toBe('{"10":"ten","2":"two","__proto__":{"polluted":true},"a":1}');

    const withoutProto = JSON.parse('{"2":"two","10":"ten","a":1}');
    expect(await sha256Hex(canonical)).not.toBe(await sha256Hex(canonicalizeJson(withoutProto)));
  });

  test("MCP 2025-03-26 returns null for ID-less requests and supports JSON-RPC 2.0 batch arrays", async () => {
    expect(await handleMcpRequest({ jsonrpc: "2.0", method: "ping" })).toBeNull();
    expect(await handleMcpRequest({ jsonrpc: "2.0", method: "tools/list" })).toBeNull();

    const emptyBatch = (await handleMcpRequest([])) as JsonRpcResponse;
    expect(emptyBatch.error?.code).toBe(-32600);
    expect(emptyBatch.id).toBeNull();

    const mixedBatch = (await handleMcpRequest([
      { jsonrpc: "2.0", id: 10, method: "ping" },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 11, method: "tools/list" },
    ])) as JsonRpcResponse[];
    expect(Array.isArray(mixedBatch)).toBe(true);
    expect(mixedBatch.length).toBe(2);
    expect(mixedBatch[0]!.id).toBe(10);
    expect(mixedBatch[1]!.id).toBe(11);

    const allNotifs = await handleMcpRequest([
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", method: "ping" },
    ]);
    expect(allNotifs).toBeNull();
  });

  test("server.json and root openapi.json conform to registry and OpenAPI 3.0.2 contracts", async () => {
    const serverJson = (await Bun.file("server.json").json()) as {
      name: string;
      description: string;
      version: string;
    };
    expect(serverJson.name).toBe("io.github.M1Vj/stacklens-mcp");
    expect(serverJson.description.length).toBeLessThanOrEqual(100);

    const diskOpenApi = (await Bun.file("openapi.json").json()) as Record<string, unknown>;
    const generated = buildOpenApiSpec();
    expect(diskOpenApi["openapi"]).toBe("3.0.2");
    expect(canonicalizeJson(diskOpenApi)).toBe(canonicalizeJson(generated));

    const serialized = JSON.stringify(diskOpenApi);
    expect(serialized).not.toContain('"const"');
    expect(/"type":\[/.test(serialized)).toBe(false);
    expect(serialized).not.toContain('"type":"null"');

    const paths = diskOpenApi["paths"] as Record<string, { post?: { responses?: Record<string, unknown> } }>;
    const toolResponses = paths["/v1/detect_tech_stack"]?.post?.responses ?? {};
    expect(toolResponses["401"]).toBeDefined();
    expect(toolResponses["403"]).toBeDefined();
    expect(toolResponses["404"]).toBeDefined();

    const components = diskOpenApi["components"] as { securitySchemes?: Record<string, unknown> };
    expect(components.securitySchemes?.["RapidApiProxySecret"]).toBeDefined();
  });
});
