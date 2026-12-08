import {
  InvalidInputError,
  MCP_PROTOCOL_VERSION,
  STACKLENS_SERVER_INFO,
  StackLensError,
  TOOL_DEFINITIONS,
  buildOpenApiSpec,
  handleMcpRequest,
  isStackLensToolName,
  runTool,
  type DnsLookupAdapter,
  type FetchLike,
  type ResolveHostIpsFn,
  type StackLensReceiptV1,
  type StackLensToolName,
} from "../../../packages/core/src/index.ts";
import { createGuardedFetch } from "../../cli/src/guardedFetch.ts";
import { createNodeDnsResolver } from "../../cli/src/nodeDns.ts";

export type ApifyPpeEventName =
  | "tech-stack-check"
  | "ai-readiness-check"
  | "email-domain-check"
  | "security-headers-check";

export const TOOL_TO_APIFY_EVENT: Record<StackLensToolName, ApifyPpeEventName> = {
  detect_tech_stack: "tech-stack-check",
  audit_ai_readiness: "ai-readiness-check",
  verify_email_domain: "email-domain-check",
  audit_security_headers: "security-headers-check",
};

export interface ChargeEventOptions {
  requestId?: string;
}

export type ChargeEventFn = (
  eventName: ApifyPpeEventName,
  count: number,
  options?: ChargeEventOptions,
) => Promise<void> | void;

const MAX_MCP_BATCH_SIZE = 10;

function extractApifyRequestId(headers: Headers): string | undefined {
  const id =
    headers.get("x-actor-request-id")?.trim() ||
    headers.get("apify-request-id")?.trim();
  return id || undefined;
}

export interface ApifyStandbyHandlerOptions {
  chargeEvent: ChargeEventFn;
  fetchImpl?: FetchLike;
  resolveHostIps?: ResolveHostIpsFn;
  dnsResolver?: DnsLookupAdapter;
}

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version",
};

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

export function createApifyStandbyHandler(options: ApifyStandbyHandlerOptions) {
  const fetchImpl = options.fetchImpl ?? createGuardedFetch();
  const dnsResolver = options.dnsResolver ?? createNodeDnsResolver();

  return {
    async fetch(request: Request): Promise<Response> {
      const url = new URL(request.url);
      const path = url.pathname;

      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: CORS_HEADERS });
      }

      if (request.headers.get("x-apify-container-server-readiness-probe")) {
        return new Response("ok", { status: 200 });
      }

      if (request.method === "GET" && (path === "/" || path === "/health")) {
        return jsonResponse({
          service: STACKLENS_SERVER_INFO.name,
          version: STACKLENS_SERVER_INFO.version,
          runtime: "apify-standby",
          status: "ok",
          mcp_endpoint: `${url.origin}/mcp`,
          openapi: `${url.origin}/openapi.json`,
          events: TOOL_TO_APIFY_EVENT,
        });
      }

      if (request.method === "GET" && path === "/openapi.json") {
        return jsonResponse(buildOpenApiSpec(url.origin));
      }

      if (request.method === "GET" && path === "/.well-known/mcp.json") {
        return jsonResponse({
          name: STACKLENS_SERVER_INFO.name,
          version: STACKLENS_SERVER_INFO.version,
          protocolVersion: MCP_PROTOCOL_VERSION,
          transport: "streamable-http",
          endpoints: {
            mcp: `${url.origin}/mcp`,
            rest: `${url.origin}/v1/{tool}`,
            openapi: `${url.origin}/openapi.json`,
          },
          tools: TOOL_DEFINITIONS,
        });
      }

      if (path === "/mcp" && request.method !== "POST") {
        return jsonResponse(
          { error: "METHOD_NOT_ALLOWED", message: "Streamable HTTP MCP endpoint requires POST /mcp." },
          405,
          { Allow: "POST" },
        );
      }

      if (request.method === "POST" && path.startsWith("/v1/")) {
        const toolName = path.slice("/v1/".length);
        if (!isStackLensToolName(toolName)) {
          return jsonResponse({ error: "UNKNOWN_TOOL", message: `Unknown tool '${toolName}'.` }, 404);
        }

        let body: unknown;
        try {
          body = await request.json();
        } catch {
          return jsonResponse({ error: "INVALID_JSON", message: "Request body must be valid JSON." }, 400);
        }

        try {
          const requestId = extractApifyRequestId(request.headers);
          const receipt = await runTool(toolName, body, {
            fetchImpl,
            resolveHostIps: options.resolveHostIps,
            dnsResolver,
          });
          await options.chargeEvent(
            TOOL_TO_APIFY_EVENT[toolName],
            1,
            requestId ? { requestId } : undefined,
          );
          return jsonResponse(receipt, 200);
        } catch (error) {
          if (error instanceof StackLensError) {
            return jsonResponse({ error: error.code, message: error.message }, error.statusCode);
          }
          const message = error instanceof Error ? error.message : String(error);
          return jsonResponse({ error: "INTERNAL_ERROR", message }, 500);
        }
      }

      if (request.method === "POST" && path === "/mcp") {
        let payload: unknown;
        try {
          payload = await request.json();
        } catch {
          return jsonResponse(
            {
              jsonrpc: "2.0",
              id: null,
              error: { code: -32700, message: "Parse error: request body must be valid JSON." },
            },
            400,
          );
        }

        if (Array.isArray(payload) && payload.length > MAX_MCP_BATCH_SIZE) {
          return jsonResponse(
            {
              jsonrpc: "2.0",
              id: null,
              error: {
                code: -32600,
                message: `Invalid Request: JSON-RPC batch exceeds maximum of ${MAX_MCP_BATCH_SIZE} items.`,
              },
            },
            400,
          );
        }

        const requestId = extractApifyRequestId(request.headers);
        const rpcResponse = await handleMcpRequest(payload, {
          fetchImpl,
          resolveHostIps: options.resolveHostIps,
          dnsResolver,
          onToolSucceeded: async (toolName) => {
            await options.chargeEvent(
              TOOL_TO_APIFY_EVENT[toolName],
              1,
              requestId ? { requestId } : undefined,
            );
          },
        });

        if (rpcResponse === null) {
          return new Response(null, { status: 202, headers: CORS_HEADERS });
        }
        return jsonResponse(rpcResponse, 200);
      }

      return jsonResponse({ error: "NOT_FOUND", message: `Route not found: ${request.method} ${path}` }, 404);
    },
  };
}

export interface SingleActorRunInput {
  tool: string;
  arguments: Record<string, unknown>;
}

export interface RunSingleActorOptions {
  input: SingleActorRunInput | null;
  chargeEvent: ChargeEventFn;
  pushData: (item: StackLensReceiptV1) => Promise<void> | void;
  fetchImpl?: FetchLike;
  resolveHostIps?: ResolveHostIpsFn;
  dnsResolver?: DnsLookupAdapter;
}

export async function runSingleActorMode(
  options: RunSingleActorOptions,
): Promise<StackLensReceiptV1> {
  const input = options.input;
  if (!input || typeof input !== "object" || typeof input.tool !== "string") {
    throw new InvalidInputError("Actor input must specify 'tool' and 'arguments'");
  }
  if (!isStackLensToolName(input.tool)) {
    throw new InvalidInputError(`Unsupported tool: '${input.tool}'`);
  }

  const fetchImpl = options.fetchImpl ?? createGuardedFetch();
  const dnsResolver = options.dnsResolver ?? createNodeDnsResolver();
  const receipt = await runTool(input.tool, input.arguments ?? {}, {
    fetchImpl,
    resolveHostIps: options.resolveHostIps,
    dnsResolver,
  });
  await options.chargeEvent(TOOL_TO_APIFY_EVENT[input.tool], 1);
  await options.pushData(receipt);
  return receipt;
}

export interface ApifyChargeResult {
  eventChargeLimitReached?: boolean;
  chargedCount?: number;
  chargeableWithinLimit?: Record<string, number>;
  [key: string]: unknown;
}

export interface ApifySdkLike {
  Actor: {
    init: () => Promise<void>;
    exit: (message?: string) => Promise<void>;
    fail?: (message?: string) => Promise<void>;
    getInput: <T>() => Promise<T | null>;
    pushData: (data: unknown) => Promise<unknown>;
    charge: (params: {
      eventName: string;
      count?: number;
      requestId?: string;
    }) => Promise<ApifyChargeResult | null | undefined | void>;
  };
}

export function isApifyProductionRuntime(
  env: Record<string, string | undefined> = process.env,
): boolean {
  return (
    env["APIFY_IS_AT_HOME"] === "1" ||
    env["APIFY_META_ORIGIN"] === "STANDBY" ||
    Boolean(env["ACTOR_STANDBY_PORT"]) ||
    Boolean(env["ACTOR_WEB_SERVER_PORT"]) ||
    Boolean(env["APIFY_CONTAINER_PORT"])
  );
}

export function detectStandbyMode(
  env: Record<string, string | undefined> = process.env,
): boolean {
  if (env["STACKLENS_ACTOR_MODE"] === "standby") {
    return true;
  }
  if (env["STACKLENS_ACTOR_MODE"] === "single-run") {
    return false;
  }
  if (env["APIFY_META_ORIGIN"]) {
    return env["APIFY_META_ORIGIN"] === "STANDBY";
  }
  return Boolean(env["ACTOR_STANDBY_PORT"] || env["ACTOR_WEB_SERVER_PORT"]);
}

export function resolveStandbyPort(
  env: Record<string, string | undefined> = process.env,
): number {
  return Number(
    env["ACTOR_WEB_SERVER_PORT"] ||
      env["ACTOR_STANDBY_PORT"] ||
      env["APIFY_CONTAINER_PORT"] ||
      4321,
  );
}

export function createApifyChargeEvent(
  sdk: ApifySdkLike | null,
  env: Record<string, string | undefined> = process.env,
): ChargeEventFn {
  if (!sdk) {
    if (isApifyProductionRuntime(env)) {
      throw new Error(
        "Apify SDK ('apify') could not be loaded in Apify runtime; failing closed to prevent unbilled execution.",
      );
    }
    if (env["STACKLENS_APIFY_OFFLINE_DEV"] !== "1") {
      throw new Error(
        "Apify SDK ('apify') is unavailable; set STACKLENS_APIFY_OFFLINE_DEV=1 explicitly for offline dev no-op mode.",
      );
    }
    return async () => {};
  }

  if (!sdk.Actor || typeof sdk.Actor.charge !== "function") {
    throw new Error(
      "Loaded Apify SDK does not expose Actor.charge(); failing closed to prevent unbilled execution.",
    );
  }

  return async (eventName, count, chargeOptions) => {
    const requestId = chargeOptions?.requestId?.trim();
    const chargeRes = await sdk.Actor.charge(
      requestId ? { eventName, count, requestId } : { eventName, count },
    );
    if (chargeRes == null || typeof chargeRes !== "object") {
      throw new StackLensError(
        "APIFY_CHARGE_UNCONFIRMED",
        `Apify pay-per-event charge returned an empty result for event '${eventName}' (count=${count}).`,
        402,
      );
    }
    if (typeof chargeRes.chargedCount !== "number" || !Number.isFinite(chargeRes.chargedCount)) {
      throw new StackLensError(
        "APIFY_CHARGE_UNCONFIRMED",
        `Apify pay-per-event charge omitted finite numeric chargedCount for event '${eventName}' (count=${count}).`,
        402,
      );
    }
    if (chargeRes.chargedCount < count) {
      if (chargeRes.eventChargeLimitReached === true) {
        throw new StackLensError(
          "APIFY_CHARGE_LIMIT_REACHED",
          `Apify pay-per-event charge limit reached for event '${eventName}' (charged=${chargeRes.chargedCount}, requested=${count}).`,
          402,
        );
      }
      throw new StackLensError(
        "APIFY_CHARGE_UNDERCHARGED",
        `Apify pay-per-event charged ${chargeRes.chargedCount} of ${count} requested event(s) for '${eventName}'.`,
        402,
      );
    }
  };
}

async function loadApifySdk(): Promise<ApifySdkLike | null> {
  try {
    const modName = "apify";
    return (await import(modName)) as unknown as ApifySdkLike;
  } catch {
    return null;
  }
}

export interface StartActorEntrypointOptions {
  loadSdk?: () => Promise<ApifySdkLike | null>;
  env?: Record<string, string | undefined>;
  fetchImpl?: FetchLike;
  resolveHostIps?: ResolveHostIpsFn;
  dnsResolver?: DnsLookupAdapter;
  offlineInput?: SingleActorRunInput | null;
  serve?: (port: number, fetch: (request: Request) => Promise<Response>) => void;
}

export async function startActorEntrypoint(
  options: StartActorEntrypointOptions = {},
): Promise<void> {
  const env = options.env ?? process.env;
  const loadSdk = options.loadSdk ?? loadApifySdk;
  const sdk = await loadSdk();
  const chargeEvent = createApifyChargeEvent(sdk, env);
  const fetchImpl = options.fetchImpl ?? createGuardedFetch();
  const dnsResolver = options.dnsResolver ?? createNodeDnsResolver();

  if (sdk) {
    await sdk.Actor.init();
  }

  if (detectStandbyMode(env)) {
    const port = resolveStandbyPort(env);
    const handler = createApifyStandbyHandler({
      chargeEvent,
      fetchImpl,
      resolveHostIps: options.resolveHostIps,
      dnsResolver,
    });
    if (options.serve) {
      options.serve(port, (request) => handler.fetch(request));
    } else {
      Bun.serve({
        port,
        fetch: (request) => handler.fetch(request),
      });
    }
    console.log(`StackLens MCP Standby server listening on port ${port}`);
    return;
  }

  try {
    const input = sdk ? await sdk.Actor.getInput<SingleActorRunInput>() : (options.offlineInput ?? null);
    await runSingleActorMode({
      input,
      chargeEvent,
      fetchImpl,
      resolveHostIps: options.resolveHostIps,
      dnsResolver,
      pushData: async (receipt) => {
        if (sdk) {
          await sdk.Actor.pushData(receipt);
        } else {
          console.log(JSON.stringify(receipt, null, 2));
        }
      },
    });
  } catch (error) {
    if (sdk && typeof sdk.Actor.fail === "function") {
      const message = error instanceof Error ? error.message : String(error);
      await sdk.Actor.fail(message);
    }
    throw error;
  }

  if (sdk) {
    await sdk.Actor.exit();
  }
}

if (import.meta.main) {
  startActorEntrypoint().catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  });
}
