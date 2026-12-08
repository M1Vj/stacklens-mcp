import { describe, expect, test } from "bun:test";
import {
  OperationalFetchError,
  SsrfBlockedError,
  auditSecurityHeaders,
  computeSecurityGrade,
  verifyReceiptHash,
} from "../packages/core/src/index.ts";

describe("audit_security_headers", () => {
  test("awards A+ (100/100) for hardened HTTPS response with all 8 security headers and zero info leaks", async () => {
    const receipt = await auditSecurityHeaders({
      timestamp_utc: "2026-12-08T00:00:00.000Z",
      fixture: {
        url: "https://secure.example.com/",
        https_redirect_enforced: true,
        http_redirect_status: 301,
        headers: {
          "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
          "content-security-policy":
            "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
          "x-frame-options": "DENY",
          "x-content-type-options": "nosniff",
          "referrer-policy": "strict-origin-when-cross-origin",
          "permissions-policy": "camera=(), microphone=(), geolocation=()",
          "cross-origin-opener-policy": "same-origin",
          "cross-origin-resource-policy": "same-origin",
        },
      },
    });

    expect(receipt.status).toBe("pass");
    expect(receipt.data.security_score).toBe(100);
    expect(receipt.data.grade).toBe("A+");
    expect(receipt.data.https_enforced).toBe(true);
    expect(Object.keys(receipt.data.remediation_headers)).toEqual([]);
    expect(receipt.data.headers_to_remove).toEqual([]);
    expect(await verifyReceiptHash(receipt)).toBe(true);
  });

  test("grades F with concrete remediation headers and flags Server/X-Powered-By leaks on insecure HTTP fixture", async () => {
    const receipt = await auditSecurityHeaders({
      fixture: {
        url: "http://legacy.example.com/",
        headers: {
          server: "nginx/1.18.0",
          "x-powered-by": "Express",
        },
      },
    });

    expect(receipt.status).toBe("fail");
    expect(receipt.data.security_score).toBe(0);
    expect(receipt.data.grade).toBe("F");
    expect(receipt.data.https_enforced).toBe(false);
    expect(receipt.data.headers_to_remove).toEqual(["Server", "X-Powered-By"]);
    expect(receipt.data.remediation_headers["Strict-Transport-Security"]).toContain("max-age=31536000");
    expect(receipt.data.remediation_headers["Content-Security-Policy"]).toContain("default-src 'self'");
    expect(receipt.data.remediation_headers["X-Frame-Options"]).toBe("DENY");
    expect(receipt.data.remediation_headers["X-Content-Type-Options"]).toBe("nosniff");
    expect(receipt.data.remediation_headers["Referrer-Policy"]).toBe("strict-origin-when-cross-origin");
    expect(receipt.data.remediation_headers["Permissions-Policy"]).toBeDefined();
    expect(receipt.data.remediation_headers["Cross-Origin-Opener-Policy"]).toBe("same-origin");
    expect(receipt.data.remediation_headers["Cross-Origin-Resource-Policy"]).toBe("same-origin");

    const ids = receipt.findings.map((f) => f.id);
    expect(ids).toContain("SEC_INFO_LEAK_SERVER_VERSION");
    expect(ids).toContain("SEC_INFO_LEAK_X_POWERED_BY");
    expect(ids).toContain("SEC_HTTPS_NOT_ENFORCED");
  });

  test("verifies live HTTP->HTTPS redirect enforcement, blocks SSRF, and throws OperationalFetchError on 5xx", async () => {
    await expect(
      auditSecurityHeaders({ url: "http://10.0.0.1/" }),
    ).rejects.toThrow(SsrfBlockedError);

    await expect(
      auditSecurityHeaders(
        { url: "https://err.example.com/" },
        { fetchImpl: async () => new Response("error", { status: 500 }) },
      ),
    ).rejects.toThrow(OperationalFetchError);

    const liveReceipt = await auditSecurityHeaders(
      { url: "https://app.example.com/" },
      {
        fetchImpl: async (input) => {
          const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
          if (u.startsWith("http://")) {
            return new Response(null, {
              status: 301,
              headers: { Location: "https://app.example.com/" },
            });
          }
          return new Response("ok", {
            status: 200,
            headers: {
              "strict-transport-security": "max-age=31536000; includeSubDomains",
              "content-security-policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
              "x-content-type-options": "nosniff",
              "referrer-policy": "no-referrer",
            },
          });
        },
      },
    );

    expect(liveReceipt.data.mode).toBe("live");
    expect(liveReceipt.data.https_redirect_status).toBe("enforced");
    expect(liveReceipt.data.https_enforced).toBe(true);
    expect(liveReceipt.data.security_score).toBeGreaterThanOrEqual(70);
    expect(computeSecurityGrade(96)).toBe("A+");
    expect(computeSecurityGrade(82)).toBe("B+");
    expect(computeSecurityGrade(40)).toBe("F");
  });

  test("CSP missing both script-src and default-src is scored weak with finding, nonce/strict-dynamic neutralizes unsafe-inline, and unverified HTTPS redirect sets https_enforced=false", async () => {
    // 1. frame-ancestors 'self' alone -> weak CSP + SEC_HEADER_CSP_MISSING_SCRIPT_POLICY + unverified redirect -> https_enforced: false
    const frameOnly = await auditSecurityHeaders({
      fixture: {
        url: "https://frameonly.example.com/",
        headers: {
          "content-security-policy": "frame-ancestors 'self'",
        },
      },
    });
    expect(frameOnly.data.headers_audited["content-security-policy"].status).toBe("weak");
    expect(frameOnly.data.headers_audited["content-security-policy"].score).toBeLessThan(18);
    expect(frameOnly.findings.map((f) => f.id)).toContain("SEC_HEADER_CSP_MISSING_SCRIPT_POLICY");
    expect(frameOnly.data.https_redirect_status).toBe("not_tested");
    expect(frameOnly.data.https_enforced).toBe(false);

    // 2. script-src with 'nonce-...' + 'unsafe-inline' -> NOT penalized, 22/22 pass
    const nonceCsp = await auditSecurityHeaders({
      fixture: {
        url: "https://nonce.example.com/",
        https_redirect_enforced: true,
        headers: {
          "content-security-policy":
            "default-src 'self'; script-src 'nonce-rAnd0m123' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'",
        },
      },
    });
    expect(nonceCsp.data.headers_audited["content-security-policy"].status).toBe("pass");
    expect(nonceCsp.data.headers_audited["content-security-policy"].score).toBe(22);
    expect(nonceCsp.findings.map((f) => f.id)).not.toContain("SEC_HEADER_WEAK_CSP");

    // 3. script-src with 'strict-dynamic' + 'unsafe-inline' -> NOT penalized, 22/22 pass
    const strictDynamicCsp = await auditSecurityHeaders({
      fixture: {
        url: "https://strict.example.com/",
        https_redirect_enforced: true,
        headers: {
          "content-security-policy":
            "default-src 'self'; script-src 'strict-dynamic' 'unsafe-inline' https:; object-src 'none'",
        },
      },
    });
    expect(strictDynamicCsp.data.headers_audited["content-security-policy"].status).toBe("pass");
    expect(strictDynamicCsp.data.headers_audited["content-security-policy"].score).toBe(22);
    expect(strictDynamicCsp.findings.map((f) => f.id)).not.toContain("SEC_HEADER_WEAK_CSP");
  });
});
