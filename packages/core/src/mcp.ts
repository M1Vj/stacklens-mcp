import { canonicalizeJson } from "./receipt.ts";
import { auditAiReadiness } from "./tools/auditAiReadiness.ts";
import { auditSecurityHeaders } from "./tools/auditSecurityHeaders.ts";
import { detectTechStack } from "./tools/detectTechStack.ts";
import { verifyEmailDomain } from "./tools/verifyEmailDomain.ts";
import { validateToolInput } from "./validation.ts";
import {
  InvalidInputError,
  StackLensError,
  type AuditAiReadinessInput,
  type AuditSecurityHeadersInput,
  type DetectTechStackInput,
  type StackLensReceiptV1,
  type StackLensToolName,
  type ToolExecutionOptions,
  type VerifyEmailDomainInput,
} from "./types.ts";

export const STACKLENS_SERVER_INFO = {
  name: "stacklens-mcp",
  version: "1.0.0",
} as const;

export const MCP_PROTOCOL_VERSION = "2025-03-26" as const;

export interface McpToolDefinition {
  name: StackLensToolName;
  title: string;
  description: string;
  annotations: {
    readOnlyHint: true;
    destructiveHint: false;
    idempotentHint: true;
    openWorldHint: boolean;
  };
  inputSchema: Record<string, unknown>;
}

const BASELINE_SCHEMA_PROPERTIES = {
  baseline_finding_ids: {
    type: "array",
    items: { type: "string" },
    description: "Optional array of finding IDs from a prior receipt to compute new/open/resolved diff.",
  },
  baseline_receipt: {
    type: "object",
    properties: {
      findings: {
        type: "array",
        items: {
          type: "object",
          properties: { id: { type: "string" } },
          required: ["id"],
        },
      },
    },
    description: "Optional prior stacklens_receipt_v1 object for baseline diffing.",
  },
  timestamp_utc: {
    type: "string",
    description: "Optional ISO-8601 UTC timestamp override for reproducible receipts.",
  },
};

export const TOOL_DEFINITIONS: readonly McpToolDefinition[] = [
  {
    name: "detect_tech_stack",
    title: "Detect Tech Stack",
    description:
      "Deterministic zero-browser detector identifying 94 frameworks, CMSs, CDNs, analytics, payments, JS libraries, and hosting providers from HTTP headers, HTML, scripts, links, and cookie names (never cookie values). Supports live URLs and offline fixtures.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        url: {
          type: "string",
          description: "Public http/https URL to fetch with strict SSRF protection.",
        },
        fixture: {
          type: "object",
          additionalProperties: false,
          required: ["url", "html"],
          description: "Offline fixture payload for zero-network deterministic detection.",
          properties: {
            url: { type: "string" },
            status_code: { type: "integer", minimum: 100, maximum: 599 },
            headers: {
              type: "object",
              additionalProperties: {
                oneOf: [{ type: "string" }, { type: "array", items: { type: "string" } }],
              },
            },
            html: { type: "string" },
          },
        },
        ...BASELINE_SCHEMA_PROPERTIES,
      },
    },
  },
  {
    name: "audit_ai_readiness",
    title: "Audit AI Readiness",
    description:
      "Deterministic AI-readiness auditor inspecting /robots.txt rules for 8 major AI bots (GPTBot, OAI-SearchBot, ClaudeBot, Claude-Web, PerplexityBot, Google-Extended, CCBot, Applebot-Extended), /llms.txt, /llms-full.txt, /sitemap.xml, JSON-LD, OpenGraph, canonical, and semantic headings, returning a 0-100 ai_readiness_score.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        url: {
          type: "string",
          description: "Public http/https page URL to audit alongside origin /robots.txt, /llms.txt, /llms-full.txt, and /sitemap.xml.",
        },
        fixture: {
          type: "object",
          additionalProperties: false,
          required: ["url", "html"],
          description: "Offline fixture payload for zero-network AI-readiness auditing.",
          properties: {
            url: { type: "string" },
            html: { type: "string" },
            status_code: { type: "integer", minimum: 100, maximum: 599 },
            headers: { type: "object", additionalProperties: { type: "string" } },
            robots_txt: { type: ["string", "null"] },
            robots_status: { type: "integer", minimum: 100, maximum: 599 },
            llms_txt: { type: ["string", "null"] },
            llms_status: { type: "integer", minimum: 100, maximum: 599 },
            llms_full_txt: { type: ["string", "null"] },
            llms_full_status: { type: "integer", minimum: 100, maximum: 599 },
            sitemap_xml: { type: ["string", "null"] },
            sitemap_status: { type: "integer", minimum: 100, maximum: 599 },
          },
        },
        ...BASELINE_SCHEMA_PROPERTIES,
      },
    },
  },
  {
    name: "verify_email_domain",
    title: "Verify Email Domain",
    description:
      "Deterministic zero-SMTP email and domain verifier checking RFC syntax, 473 bundled disposable domains, role accounts, and live DNS MX/SPF/DMARC records (or offline DNS snapshots) with zero SMTP port-25 probing.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        email: {
          type: "string",
          description: "Email address to validate (e.g. founder@example.com).",
        },
        domain: {
          type: "string",
          description: "Domain name to verify directly (e.g. example.com).",
        },
        snapshot: {
          type: "object",
          additionalProperties: false,
          description: "Offline DNS snapshot for zero-network deterministic verification.",
          properties: {
            mx: {
              type: "array",
              items: {
                oneOf: [
                  { type: "string" },
                  {
                    type: "object",
                    required: ["exchange", "priority"],
                    properties: {
                      exchange: { type: "string" },
                      priority: { type: "number", minimum: 0 },
                    },
                  },
                ],
              },
            },
            txt: { type: "array", items: { type: "string" } },
            dmarc: { type: "array", items: { type: "string" } },
          },
        },
        doh_endpoint: {
          type: "string",
          description: "Optional DNS-over-HTTPS JSON endpoint override.",
        },
        ...BASELINE_SCHEMA_PROPERTIES,
      },
    },
  },
  {
    name: "audit_security_headers",
    title: "Audit Security Headers",
    description:
      "Deterministic HTTP security header auditor checking HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, CORP, HTTPS redirect enforcement, and Server/X-Powered-By info leaks, emitting A+ through F grades, 0-100 score, and remediation headers.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        url: {
          type: "string",
          description: "Public http/https URL to fetch and audit.",
        },
        check_https_redirect: {
          type: "boolean",
          default: true,
          description: "When auditing an https:// URL, optionally probe http:// on port 80 to verify redirect enforcement.",
        },
        fixture: {
          type: "object",
          additionalProperties: false,
          required: ["url", "headers"],
          description: "Offline fixture payload for zero-network security-header auditing.",
          properties: {
            url: { type: "string" },
            status_code: { type: "integer", minimum: 100, maximum: 599 },
            headers: {
              type: "object",
              additionalProperties: {
                oneOf: [{ type: "string" }, { type: "array", items: { type: "string" } }],
              },
            },
            https_redirect_enforced: { type: "boolean" },
            http_redirect_status: { type: "integer", minimum: 100, maximum: 599 },
            http_redirect_location: { type: "string" },
          },
        },
        ...BASELINE_SCHEMA_PROPERTIES,
      },
    },
  },
];

export const TOOL_NAMES: readonly StackLensToolName[] = TOOL_DEFINITIONS.map((t) => t.name);

export function isStackLensToolName(value: string): value is StackLensToolName {
  return (TOOL_NAMES as readonly string[]).includes(value);
}

export async function runTool(
  name: StackLensToolName,
  args: unknown,
  options: ToolExecutionOptions = {},
): Promise<StackLensReceiptV1> {
  validateToolInput(name, args);
  switch (name) {
    case "detect_tech_stack":
      return detectTechStack(args as DetectTechStackInput, options);
    case "audit_ai_readiness":
      return auditAiReadiness(args as AuditAiReadinessInput, options);
    case "verify_email_domain":
      return verifyEmailDomain(args as VerifyEmailDomainInput, options);
    case "audit_security_headers":
      return auditSecurityHeaders(args as AuditSecurityHeadersInput, options);
    default: {
      const exhaustive: never = name;
      throw new InvalidInputError(`Unknown tool: ${String(exhaustive)}`);
    }
  }
}

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface McpHandlerOptions extends ToolExecutionOptions {
  onToolSucceeded?: (
    tool: StackLensToolName,
    receipt: StackLensReceiptV1,
    meta?: { batchIndex: number; id: string | number | null },
  ) => Promise<void> | void;
}

async function handleSingleMcpRequest(
  payload: unknown,
  options: McpHandlerOptions = {},
  batchIndex = 0,
): Promise<JsonRpcResponse | null> {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid JSON-RPC request object" },
    };
  }

  const req = payload as Partial<JsonRpcRequest>;
  const hasId =
    Object.prototype.hasOwnProperty.call(payload, "id") &&
    (payload as Record<string, unknown>)["id"] !== undefined;
  const id = hasId ? (req.id ?? null) : null;

  if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32600, message: "Request must specify jsonrpc: '2.0' and string method" },
    };
  }

  // Per JSON-RPC 2.0 & MCP 2025-03-26: any object without "id" is a notification -> no response (null)
  if (!hasId) {
    return null;
  }

  if (req.method === "notifications/initialized" || req.method.startsWith("notifications/")) {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (req.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: STACKLENS_SERVER_INFO,
      },
    };
  }

  if (req.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        tools: TOOL_DEFINITIONS,
      },
    };
  }

  if (req.method === "tools/call") {
    const params = req.params;
    if (!params || typeof params !== "object" || typeof params["name"] !== "string") {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: "tools/call requires params.name string" },
      };
    }

    const toolName = params["name"];
    if (!isStackLensToolName(toolName)) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown tool: '${toolName}'` },
      };
    }

    const toolArgs = params["arguments"] ?? {};
    try {
      validateToolInput(toolName, toolArgs);
      const receipt = await runTool(toolName, toolArgs, {
        fetchImpl: options.fetchImpl,
        resolveHostIps: options.resolveHostIps,
        dnsResolver: options.dnsResolver,
      });
      if (options.onToolSucceeded) {
        await options.onToolSucceeded(toolName, receipt, { batchIndex, id });
      }
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: canonicalizeJson(receipt),
            },
          ],
          structuredContent: receipt,
          isError: false,
        },
      };
    } catch (error) {
      if (error instanceof StackLensError) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify({ error: error.code, message: error.message }),
              },
            ],
            isError: true,
          },
        };
      }
      const message = error instanceof Error ? error.message : String(error);
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32603, message },
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: '${req.method}'` },
  };
}

export function handleMcpRequest(
  payload: unknown[],
  options?: McpHandlerOptions,
): Promise<JsonRpcResponse | JsonRpcResponse[] | null>;
export function handleMcpRequest(
  payload: Record<string, unknown>,
  options?: McpHandlerOptions,
): Promise<JsonRpcResponse | null>;
export function handleMcpRequest(
  payload: unknown,
  options?: McpHandlerOptions,
): Promise<JsonRpcResponse | JsonRpcResponse[] | null>;
export async function handleMcpRequest(
  payload: unknown,
  options: McpHandlerOptions = {},
): Promise<JsonRpcResponse | JsonRpcResponse[] | null> {
  if (Array.isArray(payload)) {
    if (payload.length === 0) {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid Request: empty JSON-RPC batch array" },
      };
    }
    const responses: JsonRpcResponse[] = [];
    for (let i = 0; i < payload.length; i++) {
      const res = await handleSingleMcpRequest(payload[i], options, i);
      if (res !== null) {
        responses.push(res);
      }
    }
    return responses.length > 0 ? responses : null;
  }
  return handleSingleMcpRequest(payload, options, 0);
}
