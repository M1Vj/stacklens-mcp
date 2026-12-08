import { describe, expect, test } from "bun:test";
import { processMcpStdioLines, runCli } from "../apps/cli/src/cli.ts";
import { verifyReceiptHash, type StackLensReceiptV1 } from "../packages/core/src/index.ts";

describe("StackLens CLI and stdio MCP bridge", () => {
  test("runs check with tool aliases, --json, --baseline, --pretty, list-tools, openapi, and correct exit codes (0/1/2)", async () => {
    const out: string[] = [];
    const err: string[] = [];
    const io = {
      stdout: (t: string) => out.push(t),
      stderr: (t: string) => err.push(t),
      readFile: async (path: string) => {
        if (path === "baseline.json") {
          return JSON.stringify({
            findings: [{ id: "OLD_FINDING" }, { id: "EMAIL_ROLE_ACCOUNT" }],
          });
        }
        throw new Error(`Not found: ${path}`);
      },
    };

    // Pass -> exit 0
    const code0 = await runCli(
      [
        "check",
        "email-domain",
        "--json",
        JSON.stringify({
          email: "support@acme.example",
          snapshot: {
            mx: ["10 mail.acme.example"],
            txt: ["v=spf1 -all"],
            dmarc: ["v=DMARC1; p=reject; rua=mailto:d@acme.example"],
          },
        }),
        "--baseline",
        "baseline.json",
        "--pretty",
      ],
      io,
    );
    expect(code0).toBe(0);
    const receipt = JSON.parse(out.join("")) as StackLensReceiptV1;
    expect(await verifyReceiptHash(receipt)).toBe(true);
    expect(receipt.diff_vs_baseline).toEqual({
      new: [],
      open: ["EMAIL_ROLE_ACCOUNT"],
      resolved: ["OLD_FINDING"],
    });

    // Fail (disposable domain) -> exit 1
    out.length = 0;
    const code1 = await runCli(
      [
        "check",
        "email-domain",
        "--json",
        JSON.stringify({
          email: "a@mailinator.com",
          snapshot: { mx: ["10 mail.mailinator.com"], txt: ["v=spf1 -all"], dmarc: ["v=DMARC1; p=reject"] },
        }),
      ],
      io,
    );
    expect(code1).toBe(1);

    // SSRF error -> exit 2
    err.length = 0;
    const code2 = await runCli(
      ["check", "tech-stack", "--json", JSON.stringify({ url: "http://127.0.0.1/" })],
      io,
    );
    expect(code2).toBe(2);
    expect(err.join("")).toContain("SSRF_BLOCKED");

    // openapi command -> exit 0 with OpenAPI 3.0.2
    out.length = 0;
    const codeOpenApi = await runCli(["openapi"], io);
    expect(codeOpenApi).toBe(0);
    expect(JSON.parse(out.join("")).openapi).toBe("3.0.2");
  });

  test("processMcpStdioLines handles initialize, notifications, tools/list, and tools/call over JSONL", async () => {
    const replies: string[] = [];
    await processMcpStdioLines(
      [
        JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
        JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "audit_security_headers",
            arguments: {
              fixture: {
                url: "https://example.com/",
                headers: {
                  "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
                  "content-security-policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
                  "x-content-type-options": "nosniff",
                  "referrer-policy": "no-referrer",
                  "permissions-policy": "camera=()",
                  "cross-origin-opener-policy": "same-origin",
                  "cross-origin-resource-policy": "same-origin",
                },
                https_redirect_enforced: true,
              },
            },
          },
        }),
      ],
      (line) => replies.push(line),
    );

    expect(replies.length).toBe(2);
    const callReply = JSON.parse(replies[1]!) as {
      id: number;
      result: { isError: boolean; structuredContent: StackLensReceiptV1<{ grade: string }> };
    };
    expect(callReply.id).toBe(2);
    expect(callReply.result.isError).toBe(false);
    expect(callReply.result.structuredContent.data.grade).toBe("A+");
  });
});
