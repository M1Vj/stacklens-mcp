import { normalizeHeadersMap } from "../html.ts";
import { buildReceipt } from "../receipt.ts";
import { safeFetch, validatePublicUrl } from "../ssrf.ts";
import { validateAuditSecurityHeadersInput } from "../validation.ts";
import {
  FetchLimitError,
  OperationalFetchError,
  SsrfBlockedError,
  type AuditSecurityHeadersInput,
  type NotTestedItem,
  type StackLensFinding,
  type StackLensReceiptV1,
  type ToolExecutionOptions,
} from "../types.ts";

export type SecurityGrade =
  | "A+"
  | "A"
  | "A-"
  | "B+"
  | "B"
  | "B-"
  | "C+"
  | "C"
  | "C-"
  | "D"
  | "F";

export interface HeaderCheckResult {
  present: boolean;
  value: string | null;
  status: "pass" | "weak" | "missing";
  score: number;
  max_score: number;
}

export interface AuditSecurityHeadersData extends Record<string, unknown> {
  mode: "live" | "fixture";
  final_url: string;
  http_status: number;
  security_score: number;
  grade: SecurityGrade;
  https_enforced: boolean;
  https_redirect_status: "enforced" | "temporary_redirect" | "missing" | "not_tested";
  headers_audited: {
    "strict-transport-security": HeaderCheckResult;
    "content-security-policy": HeaderCheckResult;
    "x-frame-options": HeaderCheckResult;
    "x-content-type-options": HeaderCheckResult;
    "referrer-policy": HeaderCheckResult;
    "permissions-policy": HeaderCheckResult;
    "cross-origin-opener-policy": HeaderCheckResult;
    "cross-origin-resource-policy": HeaderCheckResult;
  };
  info_leaks: Array<{ header: string; value: string; severity: "warning" | "info" }>;
  remediation_headers: Record<string, string>;
  headers_to_remove: string[];
}

const STRONG_REFERRER_POLICIES = new Set([
  "no-referrer",
  "same-origin",
  "strict-origin",
  "strict-origin-when-cross-origin",
  "origin-when-cross-origin",
]);

const WEAK_REFERRER_POLICIES = new Set([
  "unsafe-url",
  "no-referrer-when-downgrade",
  "origin",
]);

function rethrowAsOperationalError(error: unknown, context: string): never {
  if (error instanceof SsrfBlockedError || error instanceof OperationalFetchError) {
    throw error;
  }
  if (error instanceof FetchLimitError) {
    if (error.code === "FETCH_TIMEOUT") {
      throw new OperationalFetchError(`${context}: ${error.message}`, 504);
    }
    throw error;
  }
  const message = error instanceof Error ? error.message : String(error);
  throw new OperationalFetchError(`${context}: ${message}`, 502);
}

export function computeSecurityGrade(score: number): SecurityGrade {
  if (score >= 95) return "A+";
  if (score >= 90) return "A";
  if (score >= 85) return "A-";
  if (score >= 80) return "B+";
  if (score >= 75) return "B";
  if (score >= 70) return "B-";
  if (score >= 65) return "C+";
  if (score >= 60) return "C";
  if (score >= 55) return "C-";
  if (score >= 45) return "D";
  return "F";
}

function parseCspDirectives(csp: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  const parts = csp.split(";");
  for (const part of parts) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0]!.toLowerCase();
    if (!map.has(name)) {
      map.set(name, tokens.slice(1));
    }
  }
  return map;
}

export async function auditSecurityHeaders(
  input: AuditSecurityHeadersInput,
  options: ToolExecutionOptions = {},
): Promise<StackLensReceiptV1<AuditSecurityHeadersData>> {
  validateAuditSecurityHeadersInput(input);

  const isFixture = input.fixture !== undefined;
  let finalUrl: string;
  let statusCode: number;
  let headersMap: Map<string, string>;
  let httpsRedirectStatus: AuditSecurityHeadersData["https_redirect_status"] = "not_tested";
  const findings: StackLensFinding[] = [];
  const notTested: NotTestedItem[] = [];

  if (isFixture) {
    const fix = input.fixture!;
    finalUrl = fix.url;
    statusCode = fix.status_code ?? 200;
    headersMap = normalizeHeadersMap(fix.headers);
    const parsedUrl = new URL(finalUrl);

    if (fix.https_redirect_enforced === true) {
      httpsRedirectStatus =
        fix.http_redirect_status === 302 || fix.http_redirect_status === 307
          ? "temporary_redirect"
          : "enforced";
    } else if (fix.https_redirect_enforced === false) {
      httpsRedirectStatus = "missing";
    } else if (parsedUrl.protocol === "http:") {
      httpsRedirectStatus = "missing";
    } else {
      httpsRedirectStatus = "not_tested";
      notTested.push({
        item: "HTTP-to-HTTPS redirect enforcement",
        reason: "Offline fixture omitted https_redirect_enforced; port-80 redirect behavior was not tested.",
      });
    }
  } else {
    const initialParsed = validatePublicUrl(input.url!);
    let fetched;
    try {
      fetched = await safeFetch(input.url!, {
        fetchImpl: options.fetchImpl,
        resolveHostIps: options.resolveHostIps,
        headers: {
          Accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
          "User-Agent": "StackLens-MCP/1.0 (+https://github.com/M1Vj/stacklens-mcp)",
        },
        maxBytes: 2_097_152,
        timeoutMs: 10_000,
        maxRedirects: 3,
      });
    } catch (error) {
      rethrowAsOperationalError(error, `Failed to fetch '${input.url!}'`);
    }
    if (fetched.status >= 500) {
      throw new OperationalFetchError(
        `Upstream server error HTTP ${fetched.status} fetching '${input.url!}'`,
        502,
      );
    }

    finalUrl = fetched.url;
    statusCode = fetched.status;
    headersMap = normalizeHeadersMap(fetched.headers);
    const finalParsed = new URL(finalUrl);

    if (initialParsed.protocol === "http:") {
      if (finalParsed.protocol === "https:") {
        const upgradeHop = fetched.redirectChain.find((hop) => {
          try {
            return new URL(hop.url).protocol === "http:" && new URL(hop.location).protocol === "https:";
          } catch {
            return false;
          }
        });
        httpsRedirectStatus =
          upgradeHop && (upgradeHop.status === 302 || upgradeHop.status === 307)
            ? "temporary_redirect"
            : "enforced";
      } else {
        httpsRedirectStatus = "missing";
      }
    } else if (input.check_https_redirect !== false && (!finalParsed.port || finalParsed.port === "443")) {
      const httpProbeUrl = `http://${finalParsed.hostname}${finalParsed.pathname}${finalParsed.search}`;
      try {
        const probe = await safeFetch(httpProbeUrl, {
          fetchImpl: options.fetchImpl,
          resolveHostIps: options.resolveHostIps,
          method: "HEAD",
          followRedirects: false,
          maxRedirects: 0,
          timeoutMs: 4_000,
          maxBytes: 65_536,
        });
        const loc = probe.headers.get("location");
        if ([301, 302, 303, 307, 308].includes(probe.status) && loc) {
          const resolvedLoc = new URL(loc, httpProbeUrl);
          if (resolvedLoc.protocol === "https:") {
            httpsRedirectStatus =
              probe.status === 301 || probe.status === 308 ? "enforced" : "temporary_redirect";
          } else {
            httpsRedirectStatus = "missing";
          }
        } else {
          httpsRedirectStatus = "missing";
        }
      } catch (error) {
        if (error instanceof SsrfBlockedError) {
          throw error;
        }
        httpsRedirectStatus = "not_tested";
        notTested.push({
          item: "HTTP-to-HTTPS redirect enforcement (port 80 probe)",
          reason: `Port-80 probe to '${httpProbeUrl}' did not respond (${error instanceof Error ? error.message : String(error)}).`,
        });
      }
    } else {
      notTested.push({
        item: "HTTP-to-HTTPS redirect enforcement",
        reason:
          input.check_https_redirect === false
            ? "Disabled via check_https_redirect: false."
            : "Skipped for non-default custom port.",
      });
    }
  }

  const finalIsHttps = new URL(finalUrl).protocol === "https:";
  const remediationHeaders: Record<string, string> = {};
  const headersToRemove: string[] = [];

  // 1. Strict-Transport-Security (18 pts)
  const hstsRaw = headersMap.get("strict-transport-security") ?? null;
  let hstsCheck: HeaderCheckResult;
  if (!hstsRaw) {
    hstsCheck = { present: false, value: null, status: "missing", score: 0, max_score: 18 };
    remediationHeaders["Strict-Transport-Security"] =
      "max-age=31536000; includeSubDomains; preload";
    findings.push({
      id: "SEC_HEADER_MISSING_HSTS",
      severity: "error",
      locator: `${finalUrl}#header:strict-transport-security`,
      message: "Missing Strict-Transport-Security (HSTS) response header.",
      remediation:
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' on all HTTPS responses.",
    });
  } else {
    const maxAgeMatch = /\bmax-age\s*=\s*(\d+)/i.exec(hstsRaw);
    const maxAge = maxAgeMatch ? Number.parseInt(maxAgeMatch[1]!, 10) : 0;
    const hasSubDomains = /\bincludesubdomains\b/i.test(hstsRaw);
    const hasPreload = /\bpreload\b/i.test(hstsRaw);
    let score = 0;
    if (maxAge >= 31_536_000) score += 12;
    else if (maxAge >= 15_768_000) score += 9;
    else if (maxAge > 0) score += 4;
    if (hasSubDomains) score += 3;
    if (hasPreload) score += 3;

    const status: HeaderCheckResult["status"] = score >= 15 ? "pass" : "weak";
    hstsCheck = { present: true, value: hstsRaw, status, score, max_score: 18 };

    if (maxAge < 15_768_000) {
      remediationHeaders["Strict-Transport-Security"] =
        "max-age=31536000; includeSubDomains; preload";
      findings.push({
        id: "SEC_HEADER_WEAK_HSTS_MAX_AGE",
        severity: "warning",
        locator: `${finalUrl}#header:strict-transport-security`,
        message: `HSTS max-age is ${maxAge}s, below the recommended 1-year minimum (31536000s).`,
        remediation: "Increase HSTS max-age to at least 31536000 and add includeSubDomains.",
      });
    } else if (!hasSubDomains) {
      findings.push({
        id: "SEC_HEADER_HSTS_NO_SUBDOMAINS",
        severity: "info",
        locator: `${finalUrl}#header:strict-transport-security`,
        message: "HSTS header omits 'includeSubDomains'.",
        remediation: "Add 'includeSubDomains' once all subdomains serve valid HTTPS.",
      });
    }
  }

  // 2. Content-Security-Policy (22 pts)
  const cspRaw = headersMap.get("content-security-policy") ?? null;
  const cspDirectives = cspRaw ? parseCspDirectives(cspRaw) : new Map<string, string[]>();
  const hasCspFrameAncestors = cspDirectives.has("frame-ancestors");
  let cspCheck: HeaderCheckResult;

  if (!cspRaw) {
    cspCheck = { present: false, value: null, status: "missing", score: 0, max_score: 22 };
    remediationHeaders["Content-Security-Policy"] =
      "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";
    findings.push({
      id: "SEC_HEADER_MISSING_CSP",
      severity: "error",
      locator: `${finalUrl}#header:content-security-policy`,
      message: "Missing Content-Security-Policy (CSP) response header.",
      remediation:
        "Publish a Content-Security-Policy restricting default-src, script-src, object-src 'none', and frame-ancestors.",
    });
  } else {
    const scriptTokens = cspDirectives.get("script-src") ?? cspDirectives.get("default-src") ?? [];
    const hasScriptPolicy = scriptTokens.length > 0;
    const objectTokens = (cspDirectives.get("object-src") ?? []).map((t) => t.toLowerCase());
    const hasHardeningDirective = objectTokens.includes("'none'") || hasCspFrameAncestors;

    if (!hasScriptPolicy) {
      const score = hasHardeningDirective ? 8 : 5;
      cspCheck = { present: true, value: cspRaw, status: "weak", score, max_score: 22 };
      remediationHeaders["Content-Security-Policy"] =
        "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";
      findings.push({
        id: "SEC_HEADER_CSP_MISSING_SCRIPT_POLICY",
        severity: "warning",
        locator: `${finalUrl}#header:content-security-policy`,
        message:
          "Content-Security-Policy omits both 'script-src' and 'default-src', leaving script execution unrestricted.",
        remediation:
          "Add explicit 'default-src' and 'script-src' directives (e.g., default-src 'self'; script-src 'self' or nonce/'strict-dynamic').",
      });
    } else {
      const lowerScript = scriptTokens.map((t) => t.toLowerCase());
      const hasNonce = lowerScript.some((t) => /^'nonce-[^']+'$/.test(t));
      const hasHash = lowerScript.some((t) => /^'sha(?:256|384|512)-[^']+'$/.test(t));
      const hasStrictDynamic = lowerScript.includes("'strict-dynamic'");
      const unsafeInlineIgnored = hasNonce || hasHash || hasStrictDynamic;
      const hasUnsafeInline = lowerScript.includes("'unsafe-inline'") && !unsafeInlineIgnored;
      const hasUnsafeEval = lowerScript.includes("'unsafe-eval'");
      const hasWildcardScript = lowerScript.includes("*");

      let score = 12;
      if (!hasUnsafeInline && !hasWildcardScript) score += 4;
      if (!hasUnsafeEval) score += 3;
      if (hasHardeningDirective) score += 3;

      const status: HeaderCheckResult["status"] = score >= 18 ? "pass" : "weak";
      cspCheck = { present: true, value: cspRaw, status, score, max_score: 22 };

      if (hasUnsafeInline || hasUnsafeEval || hasWildcardScript) {
        const reasons: string[] = [];
        if (hasUnsafeInline) reasons.push("'unsafe-inline'");
        if (hasUnsafeEval) reasons.push("'unsafe-eval'");
        if (hasWildcardScript) reasons.push("wildcard '*'");
        remediationHeaders["Content-Security-Policy"] =
          "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";
        findings.push({
          id: "SEC_HEADER_WEAK_CSP",
          severity: "warning",
          locator: `${finalUrl}#header:content-security-policy`,
          message: `CSP script policy allows ${reasons.join(", ")}, weakening XSS protection.`,
          remediation:
            "Replace 'unsafe-inline'/'unsafe-eval'/wildcards with cryptographic nonces or hashes in script-src.",
        });
      }
    }
  }

  // 3. X-Frame-Options (10 pts; CSP frame-ancestors also satisfies clickjacking protection)
  const xfoRaw = headersMap.get("x-frame-options") ?? null;
  let xfoCheck: HeaderCheckResult;
  if (xfoRaw) {
    const upper = xfoRaw.trim().toUpperCase();
    if (upper === "DENY" || upper === "SAMEORIGIN") {
      xfoCheck = { present: true, value: xfoRaw, status: "pass", score: 10, max_score: 10 };
    } else {
      xfoCheck = { present: true, value: xfoRaw, status: "weak", score: 3, max_score: 10 };
      remediationHeaders["X-Frame-Options"] = "DENY";
      findings.push({
        id: "SEC_HEADER_INVALID_XFO",
        severity: "warning",
        locator: `${finalUrl}#header:x-frame-options`,
        message: `X-Frame-Options value '${xfoRaw}' is deprecated or invalid.`,
        remediation: "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' alongside CSP frame-ancestors.",
      });
    }
  } else if (hasCspFrameAncestors) {
    xfoCheck = { present: false, value: null, status: "pass", score: 10, max_score: 10 };
    findings.push({
      id: "SEC_HEADER_XFO_COVERED_BY_CSP",
      severity: "info",
      locator: `${finalUrl}#header:x-frame-options`,
      message: "X-Frame-Options is absent, but clickjacking is mitigated via CSP frame-ancestors.",
      remediation: "Optionally also send 'X-Frame-Options: DENY' for legacy user-agent compatibility.",
    });
  } else {
    xfoCheck = { present: false, value: null, status: "missing", score: 0, max_score: 10 };
    remediationHeaders["X-Frame-Options"] = "DENY";
    findings.push({
      id: "SEC_HEADER_MISSING_XFO",
      severity: "warning",
      locator: `${finalUrl}#header:x-frame-options`,
      message: "Missing X-Frame-Options header and no CSP frame-ancestors directive.",
      remediation: "Add 'X-Frame-Options: DENY' (or 'SAMEORIGIN') and CSP 'frame-ancestors'.",
    });
  }

  // 4. X-Content-Type-Options (10 pts)
  const xctoRaw = headersMap.get("x-content-type-options") ?? null;
  let xctoCheck: HeaderCheckResult;
  if (!xctoRaw) {
    xctoCheck = { present: false, value: null, status: "missing", score: 0, max_score: 10 };
    remediationHeaders["X-Content-Type-Options"] = "nosniff";
    findings.push({
      id: "SEC_HEADER_MISSING_XCTO",
      severity: "warning",
      locator: `${finalUrl}#header:x-content-type-options`,
      message: "Missing X-Content-Type-Options response header.",
      remediation: "Add 'X-Content-Type-Options: nosniff' to prevent MIME-sniffing attacks.",
    });
  } else if (xctoRaw.trim().toLowerCase() === "nosniff") {
    xctoCheck = { present: true, value: xctoRaw, status: "pass", score: 10, max_score: 10 };
  } else {
    xctoCheck = { present: true, value: xctoRaw, status: "weak", score: 0, max_score: 10 };
    remediationHeaders["X-Content-Type-Options"] = "nosniff";
    findings.push({
      id: "SEC_HEADER_INVALID_XCTO",
      severity: "warning",
      locator: `${finalUrl}#header:x-content-type-options`,
      message: `X-Content-Type-Options is '${xctoRaw}' instead of 'nosniff'.`,
      remediation: "Set 'X-Content-Type-Options: nosniff'.",
    });
  }

  // 5. Referrer-Policy (10 pts)
  const refRaw = headersMap.get("referrer-policy") ?? null;
  let refCheck: HeaderCheckResult;
  if (!refRaw) {
    refCheck = { present: false, value: null, status: "missing", score: 0, max_score: 10 };
    remediationHeaders["Referrer-Policy"] = "strict-origin-when-cross-origin";
    findings.push({
      id: "SEC_HEADER_MISSING_REFERRER_POLICY",
      severity: "warning",
      locator: `${finalUrl}#header:referrer-policy`,
      message: "Missing Referrer-Policy response header.",
      remediation: "Add 'Referrer-Policy: strict-origin-when-cross-origin' (or 'no-referrer').",
    });
  } else {
    const tokens = refRaw
      .split(",")
      .map((t) => t.trim().toLowerCase())
      .filter(Boolean);
    const effective = tokens[tokens.length - 1] ?? "";
    if (STRONG_REFERRER_POLICIES.has(effective)) {
      refCheck = { present: true, value: refRaw, status: "pass", score: 10, max_score: 10 };
    } else if (WEAK_REFERRER_POLICIES.has(effective)) {
      refCheck = { present: true, value: refRaw, status: "weak", score: 3, max_score: 10 };
      remediationHeaders["Referrer-Policy"] = "strict-origin-when-cross-origin";
      findings.push({
        id: "SEC_HEADER_WEAK_REFERRER_POLICY",
        severity: "warning",
        locator: `${finalUrl}#header:referrer-policy`,
        message: `Referrer-Policy '${effective}' may leak full URLs or paths cross-origin.`,
        remediation: "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
      });
    } else {
      refCheck = { present: true, value: refRaw, status: "weak", score: 2, max_score: 10 };
      remediationHeaders["Referrer-Policy"] = "strict-origin-when-cross-origin";
      findings.push({
        id: "SEC_HEADER_INVALID_REFERRER_POLICY",
        severity: "warning",
        locator: `${finalUrl}#header:referrer-policy`,
        message: `Unrecognized Referrer-Policy token '${effective}'.`,
        remediation: "Set 'Referrer-Policy: strict-origin-when-cross-origin'.",
      });
    }
  }

  // 6. Permissions-Policy (8 pts)
  const permRaw = headersMap.get("permissions-policy") ?? null;
  let permCheck: HeaderCheckResult;
  if (!permRaw || permRaw.trim().length === 0) {
    permCheck = { present: false, value: null, status: "missing", score: 0, max_score: 8 };
    remediationHeaders["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
    findings.push({
      id: "SEC_HEADER_MISSING_PERMISSIONS_POLICY",
      severity: "warning",
      locator: `${finalUrl}#header:permissions-policy`,
      message: "Missing Permissions-Policy response header.",
      remediation: "Add 'Permissions-Policy: camera=(), microphone=(), geolocation=()' to disable unused browser APIs.",
    });
  } else {
    permCheck = { present: true, value: permRaw, status: "pass", score: 8, max_score: 8 };
  }

  // 7. Cross-Origin-Opener-Policy (6 pts)
  const coopRaw = headersMap.get("cross-origin-opener-policy") ?? null;
  let coopCheck: HeaderCheckResult;
  if (!coopRaw) {
    coopCheck = { present: false, value: null, status: "missing", score: 0, max_score: 6 };
    remediationHeaders["Cross-Origin-Opener-Policy"] = "same-origin";
    findings.push({
      id: "SEC_HEADER_MISSING_COOP",
      severity: "info",
      locator: `${finalUrl}#header:cross-origin-opener-policy`,
      message: "Missing Cross-Origin-Opener-Policy (COOP) response header.",
      remediation: "Add 'Cross-Origin-Opener-Policy: same-origin' (or 'same-origin-allow-popups' if OAuth popups are needed).",
    });
  } else {
    const val = coopRaw.trim().toLowerCase();
    if (val === "same-origin" || val === "same-origin-allow-popups") {
      coopCheck = { present: true, value: coopRaw, status: "pass", score: 6, max_score: 6 };
    } else {
      coopCheck = { present: true, value: coopRaw, status: "weak", score: 2, max_score: 6 };
      remediationHeaders["Cross-Origin-Opener-Policy"] = "same-origin";
      findings.push({
        id: "SEC_HEADER_WEAK_COOP",
        severity: "info",
        locator: `${finalUrl}#header:cross-origin-opener-policy`,
        message: `Cross-Origin-Opener-Policy '${coopRaw}' does not isolate browsing context groups.`,
        remediation: "Set 'Cross-Origin-Opener-Policy: same-origin'.",
      });
    }
  }

  // 8. Cross-Origin-Resource-Policy (6 pts)
  const corpRaw = headersMap.get("cross-origin-resource-policy") ?? null;
  let corpCheck: HeaderCheckResult;
  if (!corpRaw) {
    corpCheck = { present: false, value: null, status: "missing", score: 0, max_score: 6 };
    remediationHeaders["Cross-Origin-Resource-Policy"] = "same-origin";
    findings.push({
      id: "SEC_HEADER_MISSING_CORP",
      severity: "info",
      locator: `${finalUrl}#header:cross-origin-resource-policy`,
      message: "Missing Cross-Origin-Resource-Policy (CORP) response header.",
      remediation: "Add 'Cross-Origin-Resource-Policy: same-origin' or 'same-site'.",
    });
  } else {
    const val = corpRaw.trim().toLowerCase();
    if (val === "same-origin" || val === "same-site") {
      corpCheck = { present: true, value: corpRaw, status: "pass", score: 6, max_score: 6 };
    } else if (val === "cross-origin") {
      corpCheck = { present: true, value: corpRaw, status: "weak", score: 3, max_score: 6 };
      findings.push({
        id: "SEC_HEADER_CORP_CROSS_ORIGIN",
        severity: "info",
        locator: `${finalUrl}#header:cross-origin-resource-policy`,
        message: "Cross-Origin-Resource-Policy is set to 'cross-origin'.",
        remediation: "Restrict CORP to 'same-site' or 'same-origin' unless public cross-origin embedding is required.",
      });
    } else {
      corpCheck = { present: true, value: corpRaw, status: "weak", score: 0, max_score: 6 };
      remediationHeaders["Cross-Origin-Resource-Policy"] = "same-origin";
    }
  }

  // 9. HTTPS & redirect enforcement (10 pts)
  let httpsScore = finalIsHttps ? 5 : 0;
  if (!finalIsHttps) {
    findings.push({
      id: "SEC_HTTPS_NOT_ENFORCED",
      severity: "error",
      locator: finalUrl,
      message: `Target served over plaintext HTTP ('${finalUrl}') without upgrading to HTTPS.`,
      remediation: "Serve all production traffic over HTTPS and issue a 301/308 redirect from HTTP to HTTPS.",
    });
  }

  if (httpsRedirectStatus === "enforced") {
    httpsScore += 5;
  } else if (httpsRedirectStatus === "temporary_redirect") {
    httpsScore += 3;
    findings.push({
      id: "SEC_HTTPS_REDIRECT_TEMPORARY",
      severity: "info",
      locator: finalUrl,
      message: "HTTP redirects to HTTPS using a temporary redirect (302/307) rather than permanent (301/308).",
      remediation: "Use HTTP 301 or 308 permanent redirects from HTTP to HTTPS.",
    });
  } else if (httpsRedirectStatus === "missing" && finalIsHttps) {
    findings.push({
      id: "SEC_HTTPS_REDIRECT_MISSING",
      severity: "error",
      locator: finalUrl,
      message: "Plaintext HTTP endpoint did not redirect to HTTPS.",
      remediation: "Configure port 80 to issue a 301/308 redirect to the equivalent HTTPS URL.",
    });
  } else if (httpsRedirectStatus === "not_tested" && finalIsHttps) {
    // Do not penalize an HTTPS-only origin whose port 80 is closed or offline fixture without redirect data
    httpsScore += 5;
  }

  // 10. Info-leak penalties (Server version, X-Powered-By, X-AspNet-Version)
  const infoLeaks: AuditSecurityHeadersData["info_leaks"] = [];
  let leakPenalty = 0;

  const serverHeader = headersMap.get("server");
  if (serverHeader) {
    if (/\/\d+(?:\.\d+)*/.test(serverHeader)) {
      infoLeaks.push({ header: "server", value: serverHeader, severity: "warning" });
      headersToRemove.push("Server");
      leakPenalty += 5;
      findings.push({
        id: "SEC_INFO_LEAK_SERVER_VERSION",
        severity: "warning",
        locator: `${finalUrl}#header:server`,
        message: `Server header discloses software version ('${serverHeader}').`,
        remediation: "Strip version numbers from the Server header (e.g. 'server_tokens off' in nginx).",
      });
    } else {
      infoLeaks.push({ header: "server", value: serverHeader, severity: "info" });
    }
  }

  const poweredBy = headersMap.get("x-powered-by");
  if (poweredBy) {
    infoLeaks.push({ header: "x-powered-by", value: poweredBy, severity: "warning" });
    headersToRemove.push("X-Powered-By");
    leakPenalty += 5;
    findings.push({
      id: "SEC_INFO_LEAK_X_POWERED_BY",
      severity: "warning",
      locator: `${finalUrl}#header:x-powered-by`,
      message: `X-Powered-By header leaks runtime/framework stack ('${poweredBy}').`,
      remediation: "Disable the X-Powered-By response header (e.g. app.disable('x-powered-by') or poweredByHeader: false).",
    });
  }

  for (const aspHeader of ["x-aspnet-version", "x-aspnetmvc-version"] as const) {
    const val = headersMap.get(aspHeader);
    if (val) {
      infoLeaks.push({ header: aspHeader, value: val, severity: "warning" });
      headersToRemove.push(aspHeader);
      leakPenalty += 3;
      findings.push({
        id: `SEC_INFO_LEAK_${aspHeader.toUpperCase().replace(/-/g, "_")}`,
        severity: "warning",
        locator: `${finalUrl}#header:${aspHeader}`,
        message: `${aspHeader} discloses backend version ('${val}').`,
        remediation: `Remove the ${aspHeader} response header in server configuration.`,
      });
    }
  }

  const rawScore =
    hstsCheck.score +
    cspCheck.score +
    xfoCheck.score +
    xctoCheck.score +
    refCheck.score +
    permCheck.score +
    coopCheck.score +
    corpCheck.score +
    httpsScore -
    leakPenalty;
  const securityScore = Math.max(0, Math.min(100, rawScore));
  const grade = computeSecurityGrade(securityScore);

  notTested.push(
    {
      item: "TLS certificate chain, cipher suites, and OCSP stapling",
      reason: "HTTP header audit does not inspect raw TLS handshake parameters or certificate expiry.",
    },
    {
      item: "Runtime CSP violation telemetry and application-layer auth/CSRF controls",
      reason: "Static header evaluation cannot verify application session handling or runtime script execution.",
    },
  );

  const sortedHeaders = Object.fromEntries(
    [...headersMap.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  );

  const data: AuditSecurityHeadersData = {
    mode: isFixture ? "fixture" : "live",
    final_url: finalUrl,
    http_status: statusCode,
    security_score: securityScore,
    grade,
    https_enforced:
      finalIsHttps &&
      (httpsRedirectStatus === "enforced" || httpsRedirectStatus === "temporary_redirect"),
    https_redirect_status: httpsRedirectStatus,
    headers_audited: {
      "strict-transport-security": hstsCheck,
      "content-security-policy": cspCheck,
      "x-frame-options": xfoCheck,
      "x-content-type-options": xctoCheck,
      "referrer-policy": refCheck,
      "permissions-policy": permCheck,
      "cross-origin-opener-policy": coopCheck,
      "cross-origin-resource-policy": corpCheck,
    },
    info_leaks: infoLeaks,
    remediation_headers: remediationHeaders,
    headers_to_remove: [...new Set(headersToRemove)].sort(),
  };

  const summary = `Security headers audit for '${finalUrl}' earned grade ${grade} (${securityScore}/100, ${Object.keys(remediationHeaders).length} remediation header(s) recommended).`;

  return buildReceipt({
    tool: "audit_security_headers",
    target: {
      mode: isFixture ? "fixture" : "live",
      url: finalUrl,
      status_code: statusCode,
      headers: sortedHeaders,
      https_redirect_status: httpsRedirectStatus,
    },
    summary,
    data,
    findings,
    notTested,
    baselineInput: input,
  });
}
