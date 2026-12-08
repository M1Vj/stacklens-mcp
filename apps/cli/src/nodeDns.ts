import { resolveMx as dnsResolveMx, resolveTxt as dnsResolveTxt } from "node:dns/promises";
import {
  OperationalFetchError,
  type DnsLookupAdapter,
  type MxRecord,
} from "../../../packages/core/src/index.ts";

export interface NodeDnsResolverOptions {
  resolveMxFn?: (hostname: string) => Promise<Array<{ exchange: string; priority: number }>>;
  resolveTxtFn?: (hostname: string) => Promise<string[][]>;
  timeoutMs?: number;
}

const EMPTY_DNS_ERROR_CODES = new Set(["ENODATA", "ENOTFOUND", "ENOENT"]);

function getErrorCode(error: unknown): string | undefined {
  if (error && typeof error === "object" && "code" in error) {
    const code = (error as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

async function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  label: string,
  signal?: AbortSignal,
): Promise<T> {
  if (signal?.aborted) {
    throw new OperationalFetchError(`DNS lookup aborted for ${label}`, 504);
  }

  let timer: ReturnType<typeof setTimeout> | undefined;
  let onAbort: (() => void) | undefined;

  const guards: Promise<never>[] = [
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(new OperationalFetchError(`DNS lookup timed out after ${timeoutMs}ms for ${label}`, 504));
      }, timeoutMs);
    }),
  ];

  if (signal) {
    guards.push(
      new Promise<never>((_, reject) => {
        onAbort = () => reject(new OperationalFetchError(`DNS lookup aborted for ${label}`, 504));
        signal.addEventListener("abort", onAbort, { once: true });
      }),
    );
  }
  for (const g of guards) g.catch(() => {});

  try {
    return await Promise.race([promise, ...guards]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    if (onAbort && signal) signal.removeEventListener("abort", onAbort);
  }
}

export function createNodeDnsResolver(options: NodeDnsResolverOptions = {}): DnsLookupAdapter {
  const resolveMxFn = options.resolveMxFn ?? dnsResolveMx;
  const resolveTxtFn = options.resolveTxtFn ?? dnsResolveTxt;
  const timeoutMs = options.timeoutMs ?? 8_000;

  return {
    async resolveMx(domain: string, signal?: AbortSignal): Promise<MxRecord[]> {
      try {
        const records = await withTimeout(resolveMxFn(domain), timeoutMs, `MX ${domain}`, signal);
        return records.map((r) => ({
          exchange: r.exchange === "." ? "." : r.exchange.replace(/\.$/, "").toLowerCase(),
          priority: r.priority,
        }));
      } catch (error) {
        if (error instanceof OperationalFetchError) throw error;
        const code = getErrorCode(error);
        if (code && EMPTY_DNS_ERROR_CODES.has(code)) {
          return [];
        }
        if (code === "ETIMEOUT") {
          throw new OperationalFetchError(`DNS MX lookup timed out for ${domain}`, 504);
        }
        const message = error instanceof Error ? error.message : String(error);
        throw new OperationalFetchError(`DNS MX lookup failed for ${domain}: ${message}`, 502);
      }
    },

    async resolveTxt(name: string, signal?: AbortSignal): Promise<string[]> {
      try {
        const records = await withTimeout(resolveTxtFn(name), timeoutMs, `TXT ${name}`, signal);
        return records.map((chunks) => chunks.join(""));
      } catch (error) {
        if (error instanceof OperationalFetchError) throw error;
        const code = getErrorCode(error);
        if (code && EMPTY_DNS_ERROR_CODES.has(code)) {
          return [];
        }
        if (code === "ETIMEOUT") {
          throw new OperationalFetchError(`DNS TXT lookup timed out for ${name}`, 504);
        }
        const message = error instanceof Error ? error.message : String(error);
        throw new OperationalFetchError(`DNS TXT lookup failed for ${name}: ${message}`, 502);
      }
    },
  };
}
