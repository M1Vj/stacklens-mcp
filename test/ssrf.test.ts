import { describe, expect, test } from "bun:test";
import { EventEmitter } from "node:events";
import type http from "node:http";
import type https from "node:https";
import { createGuardedFetch } from "../apps/cli/src/guardedFetch.ts";
import {
  FetchLimitError,
  SsrfBlockedError,
  isPrivateOrReservedIp,
  safeFetch,
  validatePublicUrl,
} from "../packages/core/src/index.ts";

describe("SSRF Guard & Connection-Bound IP Pinning", () => {
  test("blocks private, loopback, link-local, CGNAT, metadata, IPv6-mapped, and obfuscated numeric IPs", () => {
    const blockedUrls = [
      "file:///etc/passwd",
      "ftp://example.com/file",
      "http://user:pass@example.com/",
      "http://localhost/admin",
      "http://foo.localhost/",
      "http://service.internal/metrics",
      "http://printer.local/",
      "http://router.home.arpa/",
      "http://metadata.google.internal/computeMetadata/v1/",
      "http://intranet/secret",
      "http://127.0.0.1/",
      "http://127.0.0.53/",
      "http://0.0.0.0/",
      "http://10.0.0.1/",
      "http://172.16.0.1/",
      "http://172.31.255.254/",
      "http://192.168.1.1/",
      "http://169.254.169.254/latest/meta-data/",
      "http://100.64.0.1/",
      "http://224.0.0.1/",
      "http://[::1]/",
      "http://[::]/",
      "http://[fc00::1]/",
      "http://[fd12:3456::1]/",
      "http://[fe80::1]/",
      "http://[::ffff:127.0.0.1]/",
      "http://[::ffff:169.254.169.254]/",
      "http://[::ffff:0:127.0.0.1]/",
      "http://[0:0:0:0:ffff:0:7f00:1]/",
      "http://[64:ff9b::169.254.169.254]/",
      "http://[64:ff9b:1::1]/",
      "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/",
      "http://example.com:22/",
      "https://example.com:8443/",
      "http://93.184.216.34:6379/",
      "http://2130706433/", // decimal integer 127.0.0.1
      "http://0x7f000001/", // hex integer
      "http://0177.0.0.1/", // octal
      "http://127.1/", // short dotted
      "http://0x7f.0.0.1/",
      "http://example.com\r\nX-Injected: 1",
    ];

    for (const bad of blockedUrls) {
      expect(() => validatePublicUrl(bad)).toThrow(SsrfBlockedError);
    }

    expect(validatePublicUrl("https://example.com/path?q=1").hostname).toBe("example.com");
    expect(validatePublicUrl("http://example.com:80/").hostname).toBe("example.com");
    expect(validatePublicUrl("https://example.com:443/").hostname).toBe("example.com");
    expect(validatePublicUrl("http://93.184.216.34/").hostname).toBe("93.184.216.34");
    expect(validatePublicUrl("https://[2606:2800:220:1:248:1893:25c8:1946]/").protocol).toBe("https:");
    expect(() => validatePublicUrl("http://dns.google/resolve", { requireHttps: true })).toThrow(
      SsrfBlockedError,
    );

    expect(isPrivateOrReservedIp("10.1.2.3")).toBe(true);
    expect(isPrivateOrReservedIp("169.254.169.254")).toBe(true);
    expect(isPrivateOrReservedIp("::ffff:127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("::ffff:0:127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("64:ff9b:1::1")).toBe(true);
    expect(isPrivateOrReservedIp("2001:0000:4136:e378:8000:63bf:3fff:fdd2")).toBe(true);
    expect(isPrivateOrReservedIp("93.184.216.34")).toBe(false);
    expect(isPrivateOrReservedIp("2606:4700:4700::1111")).toBe(false);
  });

  test("blocks redirects to private targets, enforces maxRedirects <= 3, and enforces maxBytes <= 2 MiB", async () => {
    // Redirect to metadata IP -> SsrfBlockedError
    await expect(
      safeFetch("https://public.example/start", {
        fetchImpl: async () =>
          new Response(null, {
            status: 302,
            headers: { Location: "http://169.254.169.254/latest/meta-data/" },
          }),
      }),
    ).rejects.toThrow(SsrfBlockedError);

    // > 3 redirects -> MAX_REDIRECTS_EXCEEDED
    let hop = 0;
    await expect(
      safeFetch("https://public.example/hop0", {
        maxRedirects: 3,
        fetchImpl: async () => {
          hop += 1;
          return new Response(null, {
            status: 301,
            headers: { Location: `https://public.example/hop${hop}` },
          });
        },
      }),
    ).rejects.toThrow(FetchLimitError);

    // Body exceeding maxBytes -> MAX_BYTES_EXCEEDED
    await expect(
      safeFetch("https://public.example/huge", {
        maxBytes: 128,
        fetchImpl: async () => new Response("A".repeat(256), { status: 200 }),
      }),
    ).rejects.toThrow(FetchLimitError);

    // DNS resolver returning private IP -> SsrfBlockedError
    await expect(
      safeFetch("https://rebind.example/", {
        resolveHostIps: async () => ["93.184.216.34", "10.0.0.5"],
        fetchImpl: async () => new Response("ok", { status: 200 }),
      }),
    ).rejects.toThrow(SsrfBlockedError);
  });

  test("createGuardedFetch pins socket to resolved public IP, preserves Host/SNI, and blocks private DNS answers", async () => {
    const capturedOpts: https.RequestOptions[] = [];

    const mockHttpsRequest = ((
      options: https.RequestOptions,
      callback?: (res: http.IncomingMessage) => void,
    ) => {
      capturedOpts.push(options);
      const req = new EventEmitter() as http.ClientRequest;
      req.write = (() => true) as http.ClientRequest["write"];
      req.destroy = (() => req) as http.ClientRequest["destroy"];
      req.end = (() => {
        const res = new EventEmitter() as http.IncomingMessage;
        res.statusCode = 200;
        res.statusMessage = "OK";
        res.headers = { "content-type": "text/plain" };
        res.complete = true;
        res.resume = (() => res) as http.IncomingMessage["resume"];
        res.destroy = (() => res) as http.IncomingMessage["destroy"];
        callback?.(res);
        queueMicrotask(() => {
          res.emit("data", Buffer.from("pinned-ok"));
          res.emit("end");
        });
        return req;
      }) as http.ClientRequest["end"];
      return req;
    }) as typeof https.request;

    const guarded = createGuardedFetch({
      lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
      httpsRequest: mockHttpsRequest,
    });

    const res = await guarded("https://app.example.com/check?a=1");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("pinned-ok");
    expect(capturedOpts[0]?.host).toBe("93.184.216.34");
    expect(capturedOpts[0]?.servername).toBe("app.example.com");
    expect((capturedOpts[0]?.headers as Record<string, string>)["host"]).toBe("app.example.com");

    // Private IP returned by DNS lookup -> SsrfBlockedError before socket creation
    const blockedGuarded = createGuardedFetch({
      lookupFn: async () => [{ address: "127.0.0.1", family: 4 }],
      httpsRequest: mockHttpsRequest,
    });
    await expect(blockedGuarded("https://evil.example.com/")).rejects.toThrow(SsrfBlockedError);
    expect(capturedOpts.length).toBe(1);
  });
});
