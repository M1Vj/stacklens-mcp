import { STACKLENS_SERVER_INFO, TOOL_DEFINITIONS } from "./mcp.ts";

function toOpenApi30Schema(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => toOpenApi30Schema(item));
  }
  if (!value || typeof value !== "object") {
    return value;
  }

  const input = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};

  for (const [key, entry] of Object.entries(input)) {
    if (key === "type" && Array.isArray(entry)) {
      const nonNull = entry.filter((t) => t !== "null");
      if (nonNull.length === 1 && typeof nonNull[0] === "string") {
        out["type"] = nonNull[0];
        if (entry.includes("null")) {
          out["nullable"] = true;
        }
        continue;
      }
    }
    if (key === "const") {
      out["enum"] = [entry];
      continue;
    }
    out[key] = toOpenApi30Schema(entry);
  }

  return out;
}

export function buildOpenApiSpec(
  serverUrl = "https://stacklens-mcp.bjmabansag22.workers.dev",
): Record<string, unknown> {
  const toolPaths: Record<string, unknown> = {};

  for (const tool of TOOL_DEFINITIONS) {
    toolPaths[`/v1/${tool.name}`] = {
      post: {
        operationId: tool.name,
        summary: tool.title,
        description: tool.description,
        tags: ["Audits"],
        security: [
          { BearerAuth: [] },
          { ApiKeyAuth: [] },
          { RapidApiProxySecret: [] },
          { x402PaymentSignature: [] },
        ],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: toOpenApi30Schema(tool.inputSchema),
            },
          },
        },
        responses: {
          "200": {
            description: "Deterministic SHA-256 hashed stacklens_receipt_v1 audit receipt.",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/StackLensReceiptV1" },
              },
            },
          },
          "400": {
            description: "Invalid input payload (zero billing).",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ErrorResponse" },
              },
            },
          },
          "401": {
            description: "Missing or invalid API key / RapidAPI proxy secret.",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ErrorResponse" },
              },
            },
          },
          "402": {
            description: "Payment required (x402 v2 or Apify pay-per-event limit).",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ErrorResponse" },
              },
            },
          },
          "403": {
            description: "Target blocked by SSRF guard (zero billing).",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ErrorResponse" },
              },
            },
          },
          "404": {
            description: "Unknown tool or route not found (zero billing).",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ErrorResponse" },
              },
            },
          },
          "413": {
            description: "Request body exceeded the 256 KiB payload limit (zero billing).",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ErrorResponse" },
              },
            },
          },
          "502": {
            description: "Upstream network, DNS, or HTTP 5xx operational fetch error (zero billing).",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ErrorResponse" },
              },
            },
          },
          "504": {
            description: "Upstream timeout operational fetch error (zero billing).",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ErrorResponse" },
              },
            },
          },
        },
      },
    };
  }

  return {
    openapi: "3.0.2",
    info: {
      title: "StackLens MCP API",
      version: STACKLENS_SERVER_INFO.version,
      description:
        "Zero-browser, zero-proxy deterministic tech-stack detection, AI-readiness auditing, email-domain verification, and security-header grading API emitting SHA-256 stacklens_receipt_v1 receipts.",
      license: {
        name: "MIT",
        url: "https://opensource.org/licenses/MIT",
      },
    },
    servers: [
      {
        url: serverUrl,
        description: "StackLens MCP Streamable HTTP & REST API",
      },
    ],
    tags: [
      { name: "Audits", description: "Deterministic verification and intelligence endpoints" },
      { name: "MCP", description: "Model Context Protocol (2025-03-26) Streamable HTTP transport" },
      { name: "Discovery", description: "Health, OpenAPI, and MCP discovery endpoints" },
    ],
    paths: {
      "/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and pricing metadata",
          tags: ["Discovery"],
          responses: {
            "200": {
              description: "Service status payload.",
              content: {
                "application/json": {
                  schema: { type: "object" },
                },
              },
            },
          },
        },
      },
      "/openapi.json": {
        get: {
          operationId: "getOpenApiSpec",
          summary: "OpenAPI 3.0.2 specification document",
          tags: ["Discovery"],
          responses: {
            "200": {
              description: "OpenAPI 3.0.2 JSON specification.",
              content: {
                "application/json": {
                  schema: { type: "object" },
                },
              },
            },
          },
        },
      },
      "/.well-known/mcp.json": {
        get: {
          operationId: "getMcpDiscovery",
          summary: "MCP discovery manifest",
          tags: ["Discovery"],
          responses: {
            "200": {
              description: "MCP discovery metadata and tool schemas.",
              content: {
                "application/json": {
                  schema: { type: "object" },
                },
              },
            },
          },
        },
      },
      "/mcp": {
        post: {
          operationId: "invokeMcpJsonRpc",
          summary: "Streamable HTTP MCP (2025-03-26) JSON-RPC 2.0 endpoint",
          tags: ["MCP"],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  oneOf: [
                    { type: "object" },
                    { type: "array", maxItems: 10, items: { type: "object" } },
                  ],
                },
              },
            },
          },
          responses: {
            "200": {
              description: "JSON-RPC 2.0 response object or batch response array.",
              content: {
                "application/json": {
                  schema: {
                    oneOf: [
                      { type: "object" },
                      { type: "array", items: { type: "object" } },
                    ],
                  },
                },
              },
            },
            "202": {
              description: "Accepted notification (no response body).",
            },
            "400": {
              description: "Malformed JSON, invalid batch (>10 items), or batch paid call limit.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "401": {
              description: "Missing or invalid API key / RapidAPI proxy secret.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "402": {
              description: "Payment required (x402 v2 or Apify pay-per-event limit).",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "403": {
              description: "Target blocked by SSRF guard (zero billing).",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "404": {
              description: "Unknown route.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
            "413": {
              description: "Request body exceeded the 256 KiB payload limit.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ErrorResponse" },
                },
              },
            },
          },
        },
      },
      ...toolPaths,
    },
    components: {
      securitySchemes: {
        BearerAuth: {
          type: "http",
          scheme: "bearer",
          description: "Bearer API key validated against SHA-256 key digests.",
        },
        ApiKeyAuth: {
          type: "apiKey",
          in: "header",
          name: "X-API-Key",
          description: "API key header compatible with direct REST clients.",
        },
        RapidApiProxySecret: {
          type: "apiKey",
          in: "header",
          name: "X-RapidAPI-Proxy-Secret",
          description: "RapidAPI gateway proxy secret validated against SHA-256 key digests.",
        },
        x402PaymentSignature: {
          type: "apiKey",
          in: "header",
          name: "PAYMENT-SIGNATURE",
          description: "Base64-encoded x402 v2 payment authorization payload.",
        },
      },
      schemas: {
        Finding: {
          type: "object",
          required: ["id", "severity", "locator", "message", "remediation"],
          properties: {
            id: { type: "string" },
            severity: { type: "string", enum: ["error", "warning", "info"] },
            locator: { type: "string" },
            message: { type: "string" },
            remediation: { type: "string" },
          },
        },
        NotTestedItem: {
          type: "object",
          required: ["item", "reason"],
          properties: {
            item: { type: "string" },
            reason: { type: "string" },
          },
        },
        BaselineDiff: {
          type: "object",
          required: ["new", "open", "resolved"],
          properties: {
            new: { type: "array", items: { type: "string" } },
            open: { type: "array", items: { type: "string" } },
            resolved: { type: "array", items: { type: "string" } },
          },
        },
        StackLensReceiptV1: {
          type: "object",
          required: [
            "schema_version",
            "tool",
            "timestamp_utc",
            "target_hash",
            "status",
            "summary",
            "data",
            "findings",
            "diff_vs_baseline",
            "not_tested",
            "receipt_sha256",
          ],
          properties: {
            schema_version: { type: "string", enum: ["stacklens_receipt_v1"] },
            tool: {
              type: "string",
              enum: [
                "detect_tech_stack",
                "audit_ai_readiness",
                "verify_email_domain",
                "audit_security_headers",
              ],
            },
            timestamp_utc: { type: "string", format: "date-time" },
            target_hash: { type: "string", pattern: "^[a-f0-9]{64}$" },
            status: { type: "string", enum: ["pass", "fail", "partial"] },
            summary: { type: "string" },
            data: { type: "object" },
            findings: {
              type: "array",
              items: { $ref: "#/components/schemas/Finding" },
            },
            diff_vs_baseline: {
              allOf: [{ $ref: "#/components/schemas/BaselineDiff" }],
              nullable: true,
            },
            not_tested: {
              type: "array",
              items: { $ref: "#/components/schemas/NotTestedItem" },
            },
            receipt_sha256: { type: "string", pattern: "^[a-f0-9]{64}$" },
          },
        },
        ErrorResponse: {
          type: "object",
          required: ["error", "message"],
          properties: {
            error: { type: "string" },
            message: { type: "string" },
          },
        },
      },
    },
  };
}
