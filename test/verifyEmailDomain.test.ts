import { describe, expect, test } from "bun:test";
import { createNodeDnsResolver } from "../apps/cli/src/nodeDns.ts";
import {
  DISPOSABLE_EMAIL_DOMAINS,
  InvalidInputError,
  OperationalFetchError,
  SsrfBlockedError,
  isDisposableDomain,
  verifyEmailDomain,
  verifyReceiptHash,
} from "../packages/core/src/index.ts";

describe("verify_email_domain", () => {
  test("bundles 473 real disposable email domains including subdomain matching", () => {
    expect(DISPOSABLE_EMAIL_DOMAINS.size).toBe(473);
    expect(isDisposableDomain("mailinator.com")).toBe(true);
    expect(isDisposableDomain("sub.mailinator.com")).toBe(true);
    expect(isDisposableDomain("guerrillamail.com")).toBe(true);
    expect(isDisposableDomain("10minutemail.com")).toBe(true);
    expect(isDisposableDomain("yopmail.com")).toBe(true);
    expect(isDisposableDomain("example.com")).toBe(false);
  });

  test("validates RFC syntax, disposable domains, role accounts, Null MX, SPF, and DMARC in snapshot mode", async () => {
    // 1. Clean deliverable personal work email
    const clean = await verifyEmailDomain({
      email: "founder@acme.example",
      timestamp_utc: "2026-12-08T00:00:00.000Z",
      snapshot: {
        mx: [{ exchange: "aspmx.l.google.com", priority: 10 }],
        txt: ["v=spf1 include:_spf.google.com -all"],
        dmarc: ["v=DMARC1; p=reject; rua=mailto:dmarc@acme.example"],
      },
    });
    expect(clean.status).toBe("pass");
    expect(clean.data.syntax_valid).toBe(true);
    expect(clean.data.is_disposable).toBe(false);
    expect(clean.data.is_role_account).toBe(false);
    expect(clean.data.has_mx).toBe(true);
    expect(clean.data.spf.all_qualifier).toBe("-all");
    expect(clean.data.dmarc.policy).toBe("reject");
    expect(clean.data.deliverability_assessment).toBe("likely_deliverable");
    expect(await verifyReceiptHash(clean)).toBe(true);

    // 2. Role account with +tag subaddressing
    const role = await verifyEmailDomain({
      email: "support+vip@acme.example",
      snapshot: {
        mx: ["10 mail.acme.example"],
        txt: ["v=spf1 ~all"],
        dmarc: ["v=DMARC1; p=quarantine; rua=mailto:dmarc@acme.example"],
      },
    });
    expect(role.data.is_role_account).toBe(true);
    expect(role.data.role_prefix).toBe("support");
    expect(role.data.deliverability_assessment).toBe("risky");
    expect(role.findings.map((f) => f.id)).toContain("EMAIL_ROLE_ACCOUNT");

    // 3. Disposable domain
    const disposable = await verifyEmailDomain({
      email: "throwaway@mailinator.com",
      snapshot: {
        mx: ["10 mail.mailinator.com"],
        txt: ["v=spf1 -all"],
        dmarc: ["v=DMARC1; p=reject"],
      },
    });
    expect(disposable.status).toBe("fail");
    expect(disposable.data.is_disposable).toBe(true);
    expect(disposable.data.deliverability_assessment).toBe("risky");
    expect(disposable.findings.map((f) => f.id)).toContain("EMAIL_DISPOSABLE_DOMAIN");

    // 4. RFC 7505 Null MX
    const nullMx = await verifyEmailDomain({
      domain: "nomail.example",
      snapshot: {
        mx: [{ exchange: ".", priority: 0 }],
        txt: ["v=spf1 -all"],
        dmarc: ["v=DMARC1; p=reject"],
      },
    });
    expect(nullMx.status).toBe("fail");
    expect(nullMx.data.is_null_mx).toBe(true);
    expect(nullMx.data.has_mx).toBe(false);
    expect(nullMx.data.deliverability_assessment).toBe("undeliverable");

    // 5. Invalid RFC syntax returns deterministic receipt without DNS calls
    const badSyntax = await verifyEmailDomain({
      email: "not..valid@@example",
    });
    expect(badSyntax.status).toBe("fail");
    expect(badSyntax.data.syntax_valid).toBe(false);
    expect(badSyntax.data.deliverability_assessment).toBe("invalid_syntax");
    expect(badSyntax.findings.map((f) => f.id)).toContain("EMAIL_SYNTAX_INVALID");

    // 6. Conflicting email & domain -> InvalidInputError (400)
    await expect(
      verifyEmailDomain({ email: "a@one.example", domain: "two.example" }),
    ).rejects.toThrow(InvalidInputError);
  });

  test("supports Cloudflare DoH live lookups and node:dns/promises adapter with operational error propagation", async () => {
    // Cloudflare DoH path
    const dohReceipt = await verifyEmailDomain(
      { email: "alice@doh.example" },
      {
        fetchImpl: async (input) => {
          const u = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
          const name = u.searchParams.get("name");
          const type = u.searchParams.get("type");
          if (type === "MX" && name === "doh.example") {
            return new Response(
              JSON.stringify({ Status: 0, Answer: [{ type: 15, data: "10 mx1.doh.example." }] }),
              { status: 200 },
            );
          }
          if (type === "TXT" && name === "doh.example") {
            return new Response(
              JSON.stringify({ Status: 0, Answer: [{ type: 16, data: '"v=spf1 -all"' }] }),
              { status: 200 },
            );
          }
          if (type === "TXT" && name === "_dmarc.doh.example") {
            return new Response(
              JSON.stringify({
                Status: 0,
                Answer: [{ type: 16, data: '"v=DMARC1; p=reject; rua=mailto:d@doh.example"' }],
              }),
              { status: 200 },
            );
          }
          return new Response(JSON.stringify({ Status: 3 }), { status: 200 });
        },
      },
    );
    expect(dohReceipt.data.mode).toBe("live_doh");
    expect(dohReceipt.data.has_mx).toBe(true);
    expect(dohReceipt.data.mx_records).toEqual([{ exchange: "mx1.doh.example", priority: 10 }]);
    expect(dohReceipt.status).toBe("pass");

    // node:dns/promises adapter path (ENODATA handled as empty, ESERVFAIL -> OperationalFetchError 502)
    const nodeResolver = createNodeDnsResolver({
      resolveMxFn: async () => [{ exchange: "mx.node.example.", priority: 5 }],
      resolveTxtFn: async (name) => {
        if (name === "node.example") return [["v=spf1 ", "-all"]];
        const err = new Error("ENODATA") as NodeJS.ErrnoException;
        err.code = "ENODATA";
        throw err;
      },
    });
    const nodeReceipt = await verifyEmailDomain(
      { domain: "node.example" },
      { dnsResolver: nodeResolver },
    );
    expect(nodeReceipt.data.mode).toBe("live_dns");
    expect(nodeReceipt.data.has_mx).toBe(true);
    expect(nodeReceipt.data.spf.present).toBe(true);
    expect(nodeReceipt.data.dmarc.present).toBe(false);

    const failingResolver = createNodeDnsResolver({
      resolveMxFn: async () => {
        const err = new Error("SERVFAIL") as NodeJS.ErrnoException;
        err.code = "ESERVFAIL";
        throw err;
      },
      resolveTxtFn: async () => [],
    });
    await expect(
      verifyEmailDomain({ domain: "servfail.example" }, { dnsResolver: failingResolver }),
    ).rejects.toThrow(OperationalFetchError);

    // Custom doh_endpoint must enforce https:-only
    await expect(
      verifyEmailDomain({ domain: "acme.example", doh_endpoint: "http://dns.google/resolve" }),
    ).rejects.toThrow(SsrfBlockedError);
  });
});
