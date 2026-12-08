import {
  constantTimeEqual,
  sha256Hex,
  type FetchLike,
  type StackLensToolName,
} from "../../../packages/core/src/index.ts";

export type PaymentMode = "disabled" | "api_key" | "x402" | "hybrid";

export interface WorkerEnv {
  STACKLENS_PAYMENT_MODE?: string;
  STACKLENS_X402_PAY_TO?: string;
  STACKLENS_X402_NETWORK?: string;
  STACKLENS_X402_ASSET?: string;
  STACKLENS_X402_ASSET_NAME?: string;
  STACKLENS_X402_FACILITATOR_URL?: string;
  STACKLENS_API_KEYS_SHA256?: string;
}

export interface ToolPricingEntry {
  tool: StackLensToolName;
  apifyEvent: string;
  priceUsd: string;
  /** Atomic USDC units (6 decimals). */
  usdcAtomicAmount: string;
  freeDemoSummary: string;
}

export const PRICING_CATALOG: Record<StackLensToolName, ToolPricingEntry> = {
  detect_tech_stack: {
    tool: "detect_tech_stack",
    apifyEvent: "tech-stack-check",
    priceUsd: "0.003",
    usdcAtomicAmount: "3000",
    freeDemoSummary: "Free for offline fixture mode (<= 100,000 HTML chars); $0.003 for live URL checks.",
  },
  audit_ai_readiness: {
    tool: "audit_ai_readiness",
    apifyEvent: "ai-readiness-check",
    priceUsd: "0.005",
    usdcAtomicAmount: "5000",
    freeDemoSummary: "Free for offline fixture mode (<= 100,000 HTML chars); $0.005 for live URL audits.",
  },
  verify_email_domain: {
    tool: "verify_email_domain",
    apifyEvent: "email-domain-check",
    priceUsd: "0.002",
    usdcAtomicAmount: "2000",
    freeDemoSummary: "Free for offline snapshot mode; $0.002 for live DNS checks.",
  },
  audit_security_headers: {
    tool: "audit_security_headers",
    apifyEvent: "security-headers-check",
    priceUsd: "0.003",
    usdcAtomicAmount: "3000",
    freeDemoSummary: "Free for offline fixture mode; $0.003 for live URL header audits.",
  },
};

const DEFAULT_X402_NETWORK = "eip155:8453";
const DEFAULT_BASE_USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const FREE_DEMO_MAX_HTML_CHARS = 100_000;

export function resolvePaymentMode(env: WorkerEnv): PaymentMode {
  const raw = (env.STACKLENS_PAYMENT_MODE ?? "disabled").trim().toLowerCase();
  if (raw === "disabled" || raw === "api_key" || raw === "x402" || raw === "hybrid") {
    return raw;
  }
  return "hybrid";
}

export function isWithinFreeDemoBounds(tool: StackLensToolName, args: unknown): boolean {
  if (!args || typeof args !== "object" || Array.isArray(args)) {
    return false;
  }
  const obj = args as Record<string, unknown>;

  if (tool === "verify_email_domain") {
    return obj["snapshot"] !== undefined && typeof obj["snapshot"] === "object" && obj["snapshot"] !== null;
  }

  if (tool === "detect_tech_stack" || tool === "audit_ai_readiness") {
    const fix = obj["fixture"];
    if (!fix || typeof fix !== "object" || Array.isArray(fix)) return false;
    const html = (fix as Record<string, unknown>)["html"];
    return typeof html === "string" && html.length <= FREE_DEMO_MAX_HTML_CHARS;
  }

  if (tool === "audit_security_headers") {
    const fix = obj["fixture"];
    return Boolean(fix) && typeof fix === "object" && !Array.isArray(fix);
  }

  return false;
}

export interface X402ResourceInfo {
  url: string;
  description: string;
  mimeType: "application/json";
}

export interface X402PaymentRequirement {
  scheme: "exact";
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
  extra: {
    name: string;
    version: "2";
  };
}

export interface PaymentRequiredPayload {
  x402Version: 2;
  error: string;
  resource: X402ResourceInfo;
  accepts: [X402PaymentRequirement];
  extensions: Record<string, unknown>;
}

export interface X402PaymentPayload {
  x402Version: 2;
  resource?: X402ResourceInfo;
  accepted: {
    scheme: string;
    network: string;
    amount: string;
    asset: string;
    payTo: string;
    maxTimeoutSeconds?: number;
    extra?: Record<string, unknown>;
  };
  payload: Record<string, unknown>;
  extensions?: Record<string, unknown>;
}

function encodeBase64Utf8(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

function decodeBase64Utf8(encoded: string): string {
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

export function decodeAndValidatePaymentSignature(
  rawHeader: string,
  expected: X402PaymentRequirement,
): { ok: true; paymentPayload: X402PaymentPayload } | { ok: false; error: string } {
  let decodedText: string;
  try {
    decodedText = decodeBase64Utf8(rawHeader);
  } catch {
    return { ok: false, error: "PAYMENT-SIGNATURE header is not valid base64 UTF-8." };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(decodedText);
  } catch {
    return { ok: false, error: "PAYMENT-SIGNATURE header does not decode to valid JSON." };
  }

  if (!isPlainObject(parsed)) {
    return { ok: false, error: "PAYMENT-SIGNATURE payload must be a JSON object." };
  }

  if (parsed["x402Version"] !== 2) {
    return { ok: false, error: "PAYMENT-SIGNATURE must specify x402Version: 2." };
  }

  if (!isPlainObject(parsed["payload"])) {
    return { ok: false, error: "PAYMENT-SIGNATURE must include a non-null payload object." };
  }

  const accepted = parsed["accepted"];
  if (!isPlainObject(accepted)) {
    return { ok: false, error: "PAYMENT-SIGNATURE must include an accepted payment requirements object." };
  }

  if (
    accepted["scheme"] !== expected.scheme ||
    accepted["network"] !== expected.network ||
    accepted["amount"] !== expected.amount ||
    accepted["asset"] !== expected.asset ||
    accepted["payTo"] !== expected.payTo
  ) {
    return {
      ok: false,
      error: "PAYMENT-SIGNATURE accepted requirements do not match server paymentRequirements.",
    };
  }

  return { ok: true, paymentPayload: parsed as unknown as X402PaymentPayload };
}

export function buildPaymentRequiredPayload(
  tool: StackLensToolName,
  resourceUrl: string,
  env: WorkerEnv,
  errorMessage: string,
): PaymentRequiredPayload {
  const pricing = PRICING_CATALOG[tool];
  const network = (env.STACKLENS_X402_NETWORK ?? DEFAULT_X402_NETWORK).trim() || DEFAULT_X402_NETWORK;
  const asset = (env.STACKLENS_X402_ASSET ?? DEFAULT_BASE_USDC_ASSET).trim() || DEFAULT_BASE_USDC_ASSET;
  const defaultAssetName = network === DEFAULT_X402_NETWORK ? "USD Coin" : "USDC";
  const assetName = (env.STACKLENS_X402_ASSET_NAME ?? "").trim() || defaultAssetName;
  const payTo = (env.STACKLENS_X402_PAY_TO ?? "").trim();

  return {
    x402Version: 2,
    error: errorMessage,
    resource: {
      url: resourceUrl,
      description: `StackLens MCP audit (${tool}): $${pricing.priceUsd} USD`,
      mimeType: "application/json",
    },
    accepts: [
      {
        scheme: "exact",
        network,
        amount: pricing.usdcAtomicAmount,
        asset,
        payTo,
        maxTimeoutSeconds: 60,
        extra: {
          name: assetName,
          version: "2",
        },
      },
    ],
    extensions: {},
  };
}

export function build402Response(
  tool: StackLensToolName,
  resourceUrl: string,
  env: WorkerEnv,
  _reason: string,
  errorMessage: string,
): Response {
  const payload = buildPaymentRequiredPayload(tool, resourceUrl, env, errorMessage);
  const encodedHeader = encodeBase64Utf8(JSON.stringify(payload));

  return new Response(JSON.stringify(payload), {
    status: 402,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "PAYMENT-REQUIRED": encodedHeader,
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Expose-Headers": "PAYMENT-REQUIRED",
    },
  });
}

function extractPresentedApiKeys(headers: Headers): string[] {
  const keys: string[] = [];
  const seen = new Set<string>();
  const add = (candidate: string | null | undefined) => {
    const trimmed = candidate?.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      keys.push(trimmed);
    }
  };

  const auth = headers.get("authorization");
  if (auth) {
    const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
    if (match && match[1]) {
      add(match[1]);
    }
  }
  add(headers.get("x-api-key"));
  add(headers.get("x-rapidapi-proxy-secret"));

  return keys;
}

export async function verifyBearerApiKey(presentedKey: string, env: WorkerEnv): Promise<boolean> {
  const rawList = env.STACKLENS_API_KEYS_SHA256 ?? "";
  const allowedHashes = rawList
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter((h) => /^[a-f0-9]{64}$/.test(h));
  if (allowedHashes.length === 0) {
    return false;
  }
  const presentedHash = await sha256Hex(presentedKey);
  let matched = false;
  for (const allowed of allowedHashes) {
    if (constantTimeEqual(presentedHash, allowed)) {
      matched = true;
    }
  }
  return matched;
}

export async function hasValidApiKeyHeader(headers: Headers, env: WorkerEnv): Promise<boolean> {
  const apiKeys = extractPresentedApiKeys(headers);
  if (apiKeys.length === 0) return false;
  let matched = false;
  for (const apiKey of apiKeys) {
    if (await verifyBearerApiKey(apiKey, env)) {
      matched = true;
    }
  }
  return matched;
}

function extractPaymentHeader(headers: Headers): string | null {
  const v2 = headers.get("payment-signature");
  if (v2 && v2.trim()) return v2.trim();
  return null;
}

export interface X402SettlementContext {
  facilitatorUrl: string;
  paymentPayload: X402PaymentPayload;
  paymentRequirements: X402PaymentRequirement;
  tool: StackLensToolName;
  resourceUrl: string;
  env: WorkerEnv;
  facilitatorFetchImpl?: FetchLike;
}

export interface PaymentGateResult {
  allowed: boolean;
  reason: string;
  response?: Response;
  settlement?: X402SettlementContext;
}

export interface SettlementResult {
  settled: boolean;
  reason: string;
  paymentResponseHeader?: string;
  response?: Response;
}

export async function settleX402Payment(
  ctx: X402SettlementContext,
): Promise<SettlementResult> {
  const fetchImpl = ctx.facilitatorFetchImpl ?? globalThis.fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8_000);

  try {
    const settleResponse = await fetchImpl(`${ctx.facilitatorUrl}/settle`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({
        x402Version: 2,
        paymentPayload: ctx.paymentPayload,
        paymentRequirements: ctx.paymentRequirements,
      }),
      signal: controller.signal,
    });

    if (!settleResponse.ok) {
      return {
        settled: false,
        reason: "settlement_rejected",
        response: build402Response(
          ctx.tool,
          ctx.resourceUrl,
          ctx.env,
          "settlement_rejected",
          `Payment facilitator rejected settlement with HTTP ${settleResponse.status}; failing closed.`,
        ),
      };
    }

    const settleData = (await settleResponse.json()) as {
      success?: boolean;
      transaction?: string;
      network?: string;
      payer?: string;
      errorReason?: string;
    };

    if (
      settleData?.success !== true ||
      typeof settleData?.transaction !== "string" ||
      settleData.transaction.length === 0
    ) {
      return {
        settled: false,
        reason: "settlement_failed",
        response: build402Response(
          ctx.tool,
          ctx.resourceUrl,
          ctx.env,
          "settlement_failed",
          settleData?.errorReason
            ? `Payment settlement failed: ${settleData.errorReason}`
            : "Payment settlement was not confirmed with a valid transaction hash; failing closed.",
        ),
      };
    }

    if (
      settleData.network !== undefined &&
      settleData.network !== ctx.paymentRequirements.network
    ) {
      return {
        settled: false,
        reason: "settlement_network_mismatch",
        response: build402Response(
          ctx.tool,
          ctx.resourceUrl,
          ctx.env,
          "settlement_network_mismatch",
          `Payment settlement network mismatch: expected '${ctx.paymentRequirements.network}', got '${settleData.network}'; failing closed.`,
        ),
      };
    }

    return {
      settled: true,
      reason: "x402_settled",
      paymentResponseHeader: encodeBase64Utf8(JSON.stringify(settleData)),
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      settled: false,
      reason: "settlement_unreachable",
      response: build402Response(
        ctx.tool,
        ctx.resourceUrl,
        ctx.env,
        "settlement_unreachable",
        `Payment facilitator settlement unreachable (${message}); failing closed.`,
      ),
    };
  } finally {
    clearTimeout(timer);
  }
}

export interface EvaluatePaymentGateOptions {
  request: Request;
  tool: StackLensToolName;
  args: unknown;
  env: WorkerEnv;
  facilitatorFetchImpl?: FetchLike;
}

export async function evaluatePaymentGate(
  options: EvaluatePaymentGateOptions,
): Promise<PaymentGateResult> {
  const { request, tool, args, env } = options;
  const mode = resolvePaymentMode(env);

  if (mode === "disabled") {
    return { allowed: true, reason: "payment_disabled" };
  }

  if (isWithinFreeDemoBounds(tool, args)) {
    return { allowed: true, reason: "free_demo_tier" };
  }

  if (mode === "api_key" || mode === "hybrid") {
    const apiKeys = extractPresentedApiKeys(request.headers);
    if (apiKeys.length > 0) {
      let ok = false;
      for (const apiKey of apiKeys) {
        if (await verifyBearerApiKey(apiKey, env)) {
          ok = true;
        }
      }
      if (ok) {
        return { allowed: true, reason: "api_key_verified" };
      }
      if (mode === "api_key") {
        return {
          allowed: false,
          reason: "invalid_api_key",
          response: new Response(
            JSON.stringify({
              error: "INVALID_API_KEY",
              reason: "invalid_api_key",
              message: "Invalid API key or RapidAPI proxy secret.",
            }),
            {
              status: 401,
              headers: {
                "Content-Type": "application/json; charset=utf-8",
                "WWW-Authenticate": 'Bearer realm="stacklens-mcp"',
                "Cache-Control": "no-store",
                "Access-Control-Allow-Origin": "*",
              },
            },
          ),
        };
      }
    } else if (mode === "api_key") {
      return {
        allowed: false,
        reason: "missing_api_key",
        response: new Response(
          JSON.stringify({
            error: "MISSING_API_KEY",
            reason: "missing_api_key",
            message: "Valid Bearer API key, X-API-Key, or X-RapidAPI-Proxy-Secret required for live network audits.",
          }),
          {
            status: 401,
            headers: {
              "Content-Type": "application/json; charset=utf-8",
              "WWW-Authenticate": 'Bearer realm="stacklens-mcp"',
              "Cache-Control": "no-store",
              "Access-Control-Allow-Origin": "*",
            },
          },
        ),
      };
    }
  }

  if (mode === "x402" || mode === "hybrid") {
    const paymentHeader = extractPaymentHeader(request.headers);
    if (!paymentHeader) {
      return {
        allowed: false,
        reason: "payment_header_missing",
        response: build402Response(
          tool,
          request.url,
          env,
          "payment_header_missing",
          `Payment required ($${PRICING_CATALOG[tool].priceUsd} USD) or valid API key.`,
        ),
      };
    }

    const facilitatorUrl = (env.STACKLENS_X402_FACILITATOR_URL ?? "").trim().replace(/\/$/, "");
    const payTo = (env.STACKLENS_X402_PAY_TO ?? "").trim();
    if (!facilitatorUrl || !payTo) {
      return {
        allowed: false,
        reason: "x402_misconfigured",
        response: build402Response(
          tool,
          request.url,
          env,
          "x402_misconfigured",
          "x402 facilitator or payTo address is not configured; failing closed.",
        ),
      };
    }

    const paymentRequirements = buildPaymentRequiredPayload(
      tool,
      request.url,
      env,
      "Payment verification",
    ).accepts[0];

    const decoded = decodeAndValidatePaymentSignature(paymentHeader, paymentRequirements);
    if (!decoded.ok) {
      return {
        allowed: false,
        reason: "payment_header_invalid",
        response: build402Response(
          tool,
          request.url,
          env,
          "payment_header_invalid",
          decoded.error,
        ),
      };
    }

    const paymentPayload = decoded.paymentPayload;
    const fetchImpl = options.facilitatorFetchImpl ?? globalThis.fetch;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8_000);

    try {
      const verifyResponse = await fetchImpl(`${facilitatorUrl}/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          x402Version: 2,
          paymentPayload,
          paymentRequirements,
        }),
        signal: controller.signal,
      });

      if (!verifyResponse.ok) {
        return {
          allowed: false,
          reason: "facilitator_rejected",
          response: build402Response(
            tool,
            request.url,
            env,
            "facilitator_rejected",
            `Payment facilitator rejected verification with HTTP ${verifyResponse.status}.`,
          ),
        };
      }

      const verifyData = (await verifyResponse.json()) as {
        isValid?: boolean;
        invalidReason?: string;
      };

      if (verifyData?.isValid !== true) {
        return {
          allowed: false,
          reason: "payment_invalid",
          response: build402Response(
            tool,
            request.url,
            env,
            "payment_invalid",
            verifyData?.invalidReason
              ? `Payment verification failed: ${verifyData.invalidReason}`
              : "Payment signature could not be verified by facilitator.",
          ),
        };
      }

      return {
        allowed: true,
        reason: "x402_verified",
        settlement: {
          facilitatorUrl,
          paymentPayload,
          paymentRequirements,
          tool,
          resourceUrl: request.url,
          env,
          facilitatorFetchImpl: options.facilitatorFetchImpl,
        },
      };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      return {
        allowed: false,
        reason: "facilitator_unreachable",
        response: build402Response(
          tool,
          request.url,
          env,
          "facilitator_unreachable",
          `Payment facilitator unreachable (${message}); failing closed.`,
        ),
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    allowed: false,
    reason: "unauthorized",
    response: build402Response(
      tool,
      request.url,
      env,
      "unauthorized",
      "Payment or valid credentials required.",
    ),
  };
}
