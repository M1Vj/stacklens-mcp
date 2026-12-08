import {
  FREE_WEBMAIL_DOMAINS,
  ROLE_ACCOUNT_PREFIXES,
  isDisposableDomain,
} from "../data/disposableDomains.ts";
import { buildReceipt } from "../receipt.ts";
import { safeFetch, validatePublicUrl } from "../ssrf.ts";
import { validateVerifyEmailDomainInput } from "../validation.ts";
import {
  FetchLimitError,
  InvalidInputError,
  OperationalFetchError,
  SsrfBlockedError,
  type DnsLookupAdapter,
  type FetchLike,
  type MxRecord,
  type NotTestedItem,
  type ResolveHostIpsFn,
  type StackLensFinding,
  type StackLensReceiptV1,
  type ToolExecutionOptions,
  type VerifyEmailDomainInput,
} from "../types.ts";

const DEFAULT_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";
const LOCAL_PART_RE = /^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/i;
const DOMAIN_PART_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export interface VerifyEmailDomainData extends Record<string, unknown> {
  mode: "snapshot" | "live_dns" | "live_doh";
  email: string | null;
  local_part: string | null;
  domain: string | null;
  syntax_valid: boolean;
  syntax_error: string | null;
  is_disposable: boolean;
  is_role_account: boolean;
  role_prefix: string | null;
  is_free_provider: boolean;
  has_mx: boolean;
  is_null_mx: boolean;
  mx_records: MxRecord[];
  spf: {
    present: boolean;
    record: string | null;
    record_count: number;
    all_qualifier: "-all" | "~all" | "?all" | "+all" | "none" | null;
  };
  dmarc: {
    present: boolean;
    record: string | null;
    record_count: number;
    policy: string | null;
    has_rua: boolean;
  };
  deliverability_assessment:
    | "likely_deliverable"
    | "risky"
    | "undeliverable"
    | "invalid_syntax";
}

interface DohAnswer {
  type?: number;
  data?: string;
}

interface DohResponse {
  Status?: number;
  Answer?: DohAnswer[];
}

function unquoteTxtRecord(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.includes('"')) {
    return trimmed;
  }
  const chunks: string[] = [];
  let i = 0;
  while (i < trimmed.length) {
    if (trimmed[i] === '"') {
      i++;
      let chunk = "";
      while (i < trimmed.length && trimmed[i] !== '"') {
        if (trimmed[i] === "\\" && i + 1 < trimmed.length) {
          chunk += trimmed[i + 1];
          i += 2;
        } else {
          chunk += trimmed[i];
          i++;
        }
      }
      chunks.push(chunk);
      if (i < trimmed.length && trimmed[i] === '"') i++;
    } else {
      i++;
    }
  }
  return chunks.length > 0 ? chunks.join("") : trimmed;
}

function parseMxDataString(raw: string): MxRecord | null {
  const trimmed = raw.trim();
  const match = /^(\d+)\s+(\S+)$/.exec(trimmed);
  if (!match || !match[1] || !match[2]) return null;
  const priority = Number.parseInt(match[1], 10);
  if (!Number.isFinite(priority) || priority < 0) return null;
  const rawExchange = match[2].toLowerCase();
  const exchange = rawExchange === "." ? "." : rawExchange.replace(/\.$/, "");
  return { priority, exchange };
}

function createDohDnsAdapter(
  dohEndpoint: string,
  fetchImpl?: FetchLike,
  resolveHostIps?: ResolveHostIpsFn,
): DnsLookupAdapter {
  const queryDoh = async (name: string, rrType: "MX" | "TXT"): Promise<DohAnswer[]> => {
    const url = new URL(dohEndpoint);
    url.searchParams.set("name", name);
    url.searchParams.set("type", rrType);

    try {
      const res = await safeFetch(url.toString(), {
        fetchImpl,
        resolveHostIps,
        headers: { Accept: "application/dns-json" },
        maxBytes: 262_144,
        timeoutMs: 8_000,
        maxRedirects: 2,
        requireHttps: true,
      });
      if (res.status < 200 || res.status >= 300) {
        throw new OperationalFetchError(`DoH ${rrType} returned HTTP ${res.status} for ${name}`, 502);
      }
      let parsed: DohResponse;
      try {
        parsed = JSON.parse(res.bodyText) as DohResponse;
      } catch {
        throw new OperationalFetchError(`DoH ${rrType} returned malformed JSON for ${name}`, 502);
      }
      // Status 0 = NOERROR, Status 3 = NXDOMAIN (valid empty record set)
      if (parsed.Status !== undefined && parsed.Status !== 0 && parsed.Status !== 3) {
        throw new OperationalFetchError(`DoH ${rrType} DNS RCODE ${parsed.Status} for ${name}`, 502);
      }
      return Array.isArray(parsed.Answer) ? parsed.Answer : [];
    } catch (error) {
      if (error instanceof SsrfBlockedError || error instanceof OperationalFetchError) {
        throw error;
      }
      if (error instanceof FetchLimitError) {
        if (error.code === "FETCH_TIMEOUT") {
          throw new OperationalFetchError(
            `DoH ${rrType} lookup timed out for ${name}: ${error.message}`,
            504,
          );
        }
        throw new OperationalFetchError(`DoH ${rrType} lookup failed for ${name}: ${error.message}`, 502);
      }
      const message = error instanceof Error ? error.message : String(error);
      throw new OperationalFetchError(`DoH ${rrType} lookup failed for ${name}: ${message}`, 502);
    }
  };

  return {
    async resolveMx(domain: string): Promise<MxRecord[]> {
      const answers = await queryDoh(domain, "MX");
      const out: MxRecord[] = [];
      for (const ans of answers) {
        if (ans.type === 15 && typeof ans.data === "string") {
          const parsed = parseMxDataString(ans.data);
          if (parsed) out.push(parsed);
        }
      }
      return out;
    },
    async resolveTxt(name: string): Promise<string[]> {
      const answers = await queryDoh(name, "TXT");
      return answers
        .filter((ans) => ans.type === 16 && typeof ans.data === "string")
        .map((ans) => unquoteTxtRecord(ans.data!));
    },
  };
}

export function validateEmailSyntax(rawEmail: string): {
  valid: boolean;
  localPart: string | null;
  domain: string | null;
  error: string | null;
} {
  const email = rawEmail.trim();
  if (email.length === 0 || email.length > 254) {
    return {
      valid: false,
      localPart: null,
      domain: null,
      error: "Email address must be between 1 and 254 characters (RFC 5321).",
    };
  }
  if (/\s/.test(email)) {
    return {
      valid: false,
      localPart: null,
      domain: null,
      error: "Email address must not contain whitespace.",
    };
  }

  const atIdx = email.indexOf("@");
  if (atIdx === -1 || email.indexOf("@", atIdx + 1) !== -1) {
    return {
      valid: false,
      localPart: null,
      domain: null,
      error: "Email address must contain exactly one '@' separator.",
    };
  }

  const localPart = email.slice(0, atIdx);
  const domainPart = email.slice(atIdx + 1).toLowerCase().replace(/\.$/, "");

  if (localPart.length === 0 || localPart.length > 64) {
    return {
      valid: false,
      localPart: null,
      domain: null,
      error: "Email local-part must be between 1 and 64 characters (RFC 5321).",
    };
  }

  if (!LOCAL_PART_RE.test(localPart)) {
    return {
      valid: false,
      localPart,
      domain: domainPart || null,
      error: "Email local-part contains invalid characters or misplaced dots.",
    };
  }

  if (domainPart.length === 0 || domainPart.length > 253 || !DOMAIN_PART_RE.test(domainPart)) {
    return {
      valid: false,
      localPart,
      domain: domainPart || null,
      error: `Email domain '${domainPart}' is not a valid FQDN.`,
    };
  }

  return { valid: true, localPart, domain: domainPart, error: null };
}

function normalizeMxRecords(records: readonly (MxRecord | string)[]): MxRecord[] {
  const normalized: MxRecord[] = [];
  for (const item of records) {
    if (typeof item === "string") {
      const parsed = parseMxDataString(item);
      if (parsed) {
        normalized.push(parsed);
      } else {
        const clean = item.trim().toLowerCase();
        normalized.push({
          priority: 10,
          exchange: clean === "." ? "." : clean.replace(/\.$/, ""),
        });
      }
    } else {
      const clean = item.exchange.trim().toLowerCase();
      normalized.push({
        priority: item.priority,
        exchange: clean === "." ? "." : clean.replace(/\.$/, ""),
      });
    }
  }
  return normalized.sort((a, b) => {
    if (a.priority !== b.priority) return a.priority - b.priority;
    return a.exchange < b.exchange ? -1 : a.exchange > b.exchange ? 1 : 0;
  });
}

function parseSpfQualifier(spfRecord: string): "-all" | "~all" | "?all" | "+all" | "none" {
  const terms = spfRecord.trim().toLowerCase().split(/\s+/).slice(1);
  if (terms.some((t) => t === "+all" || t === "all")) return "+all";
  if (terms.some((t) => t === "-all")) return "-all";
  if (terms.some((t) => t === "~all")) return "~all";
  if (terms.some((t) => t === "?all")) return "?all";
  return "none";
}

export async function verifyEmailDomain(
  input: VerifyEmailDomainInput,
  options: ToolExecutionOptions = {},
): Promise<StackLensReceiptV1<VerifyEmailDomainData>> {
  validateVerifyEmailDomainInput(input);

  const findings: StackLensFinding[] = [];
  const notTested: NotTestedItem[] = [];

  let normalizedEmail: string | null = null;
  let localPart: string | null = null;
  let targetDomain: string | null = null;
  let syntaxValid = true;
  let syntaxError: string | null = null;

  if (input.email !== undefined) {
    normalizedEmail = input.email.trim();
    const check = validateEmailSyntax(normalizedEmail);
    syntaxValid = check.valid;
    syntaxError = check.error;
    localPart = check.localPart;
    targetDomain = check.domain;

    if (input.domain !== undefined && syntaxValid && targetDomain) {
      const explicitDomain = input.domain.trim().toLowerCase().replace(/\.$/, "");
      if (explicitDomain !== targetDomain) {
        throw new InvalidInputError(
          `Supplied domain '${explicitDomain}' does not match email domain '${targetDomain}'`,
        );
      }
    }
  } else {
    targetDomain = input.domain!.trim().toLowerCase().replace(/\.$/, "");
  }

  const isSnapshot = input.snapshot !== undefined;
  const mode: VerifyEmailDomainData["mode"] = isSnapshot
    ? "snapshot"
    : !input.doh_endpoint && options.dnsResolver
      ? "live_dns"
      : "live_doh";

  // Early deterministic return for invalid email syntax (no DNS lookup wasted)
  if (!syntaxValid || !targetDomain) {
    findings.push({
      id: "EMAIL_SYNTAX_INVALID",
      severity: "error",
      locator: `email:${normalizedEmail ?? ""}`,
      message: syntaxError ?? "Email address failed RFC 5321/5322 syntax validation.",
      remediation: "Supply a valid email address in 'local@domain.tld' format.",
    });

    notTested.push(
      {
        item: "DNS MX, SPF, and DMARC lookups",
        reason: "Skipped because email syntax validation failed.",
      },
      {
        item: "SMTP port-25 RCPT TO mailbox probing",
        reason: "Intentionally not performed to eliminate SMTP block risk and false negatives.",
      },
    );

    const data: VerifyEmailDomainData = {
      mode,
      email: normalizedEmail,
      local_part: localPart,
      domain: targetDomain,
      syntax_valid: false,
      syntax_error: syntaxError,
      is_disposable: false,
      is_role_account: false,
      role_prefix: null,
      is_free_provider: false,
      has_mx: false,
      is_null_mx: false,
      mx_records: [],
      spf: { present: false, record: null, record_count: 0, all_qualifier: null },
      dmarc: { present: false, record: null, record_count: 0, policy: null, has_rua: false },
      deliverability_assessment: "invalid_syntax",
    };

    return buildReceipt({
      tool: "verify_email_domain",
      target: { mode, email: normalizedEmail, domain: targetDomain },
      summary: `Email '${normalizedEmail ?? ""}' failed RFC syntax validation.`,
      data,
      findings,
      notTested,
      baselineInput: input,
    });
  }

  // Role-account detection (strip +tag subaddressing)
  let isRoleAccount = false;
  let rolePrefix: string | null = null;
  if (localPart) {
    const baseLocal = localPart.split("+")[0]!.toLowerCase();
    if (ROLE_ACCOUNT_PREFIXES.has(baseLocal)) {
      isRoleAccount = true;
      rolePrefix = baseLocal;
      findings.push({
        id: "EMAIL_ROLE_ACCOUNT",
        severity: "warning",
        locator: `email:${normalizedEmail}`,
        message: `Local-part '${localPart}' matches role-based inbox prefix '${baseLocal}'.`,
        remediation: "Route role-based addresses carefully; consider requiring personal work emails for user signups.",
      });
    }
  }

  // Disposable domain check
  const disposable = isDisposableDomain(targetDomain);
  if (disposable) {
    findings.push({
      id: "EMAIL_DISPOSABLE_DOMAIN",
      severity: "error",
      locator: `domain:${targetDomain}`,
      message: `Domain '${targetDomain}' is listed as a disposable/temporary email provider.`,
      remediation: "Block or flag disposable domains during signup or lead enrichment.",
    });
  }

  const isFreeProvider = FREE_WEBMAIL_DOMAINS.has(targetDomain);

  // DNS resolution (MX, TXT for SPF, _dmarc TXT)
  let mxRecords: MxRecord[];
  let rootTxtRecords: string[];
  let dmarcTxtRecords: string[];

  if (isSnapshot) {
    const snap = input.snapshot!;
    mxRecords = normalizeMxRecords(snap.mx ?? []);
    rootTxtRecords = [...(snap.txt ?? [])];
    dmarcTxtRecords = [...(snap.dmarc ?? [])];
  } else {
    const dohEndpoint = input.doh_endpoint ?? DEFAULT_DOH_ENDPOINT;
    let adapter: DnsLookupAdapter;
    if (!input.doh_endpoint && options.dnsResolver) {
      adapter = options.dnsResolver;
    } else {
      validatePublicUrl(dohEndpoint, { requireHttps: true });
      adapter = createDohDnsAdapter(dohEndpoint, options.fetchImpl, options.resolveHostIps);
    }

    const [rawMx, rawRootTxt, rawDmarcTxt] = await Promise.all([
      adapter.resolveMx(targetDomain),
      adapter.resolveTxt(targetDomain),
      adapter.resolveTxt(`_dmarc.${targetDomain}`),
    ]);
    mxRecords = normalizeMxRecords(rawMx);
    rootTxtRecords = rawRootTxt;
    dmarcTxtRecords = rawDmarcTxt;
  }

  // Evaluate MX
  const isNullMx =
    mxRecords.length === 1 && mxRecords[0]!.priority === 0 && mxRecords[0]!.exchange === ".";
  const hasMx = mxRecords.length > 0 && !isNullMx;

  if (isNullMx) {
    findings.push({
      id: "EMAIL_NULL_MX",
      severity: "error",
      locator: `dns:MX:${targetDomain}`,
      message: `Domain '${targetDomain}' publishes RFC 7505 Null MX ('0 .'), declaring it does not accept email.`,
      remediation: "Do not attempt email delivery to domains advertising a Null MX record.",
    });
  } else if (!hasMx) {
    findings.push({
      id: "EMAIL_MX_MISSING",
      severity: "error",
      locator: `dns:MX:${targetDomain}`,
      message: `No MX records found for domain '${targetDomain}'.`,
      remediation: `Verify the domain spelling or publish valid MX records for '${targetDomain}'.`,
    });
  }

  // Evaluate SPF
  const spfRecords = rootTxtRecords.filter((r) => /^v=spf1(?:\s|$)/i.test(r.trim()));
  let spfQualifier: VerifyEmailDomainData["spf"]["all_qualifier"] = null;
  if (spfRecords.length === 0) {
    findings.push({
      id: "EMAIL_SPF_MISSING",
      severity: "warning",
      locator: `dns:TXT:${targetDomain}`,
      message: `No v=spf1 TXT record found for '${targetDomain}'.`,
      remediation: `Publish a single v=spf1 TXT record at '${targetDomain}' ending with '~all' or '-all'.`,
    });
  } else if (spfRecords.length > 1) {
    findings.push({
      id: "EMAIL_SPF_MULTIPLE",
      severity: "error",
      locator: `dns:TXT:${targetDomain}`,
      message: `Found ${spfRecords.length} v=spf1 TXT records at '${targetDomain}'; RFC 7208 allows at most one.`,
      remediation: "Consolidate duplicate SPF records into a single v=spf1 TXT entry.",
    });
  } else {
    spfQualifier = parseSpfQualifier(spfRecords[0]!);
    if (spfQualifier === "+all") {
      findings.push({
        id: "EMAIL_SPF_PERMISSIVE_ALL",
        severity: "error",
        locator: `dns:TXT:${targetDomain}`,
        message: `SPF record for '${targetDomain}' uses '+all', permitting any host to spoof mail.`,
        remediation: "Replace '+all' with '-all' or '~all'.",
      });
    } else if (spfQualifier === "?all") {
      findings.push({
        id: "EMAIL_SPF_NEUTRAL_ALL",
        severity: "warning",
        locator: `dns:TXT:${targetDomain}`,
        message: `SPF record for '${targetDomain}' uses '?all' (neutral).`,
        remediation: "Tighten '?all' to '~all' or '-all'.",
      });
    }
  }

  // Evaluate DMARC
  const dmarcQname = `_dmarc.${targetDomain}`;
  const dmarcRecords = dmarcTxtRecords.filter((r) => /^v=dmarc1(?:\s*;|\s|$)/i.test(r.trim()));
  let dmarcPolicy: string | null = null;
  let dmarcHasRua = false;

  if (dmarcRecords.length === 0) {
    findings.push({
      id: "EMAIL_DMARC_MISSING",
      severity: "warning",
      locator: `dns:TXT:${dmarcQname}`,
      message: `No v=DMARC1 TXT record found at '${dmarcQname}'.`,
      remediation: `Publish a DMARC record at '${dmarcQname}', e.g. 'v=DMARC1; p=quarantine; rua=mailto:dmarc@${targetDomain}'.`,
    });
  } else if (dmarcRecords.length > 1) {
    findings.push({
      id: "EMAIL_DMARC_MULTIPLE",
      severity: "error",
      locator: `dns:TXT:${dmarcQname}`,
      message: `Found ${dmarcRecords.length} v=DMARC1 TXT records at '${dmarcQname}'; RFC 7489 requires exactly one.`,
      remediation: "Remove duplicate DMARC TXT records so one policy is authoritative.",
    });
  } else {
    const tags = dmarcRecords[0]!
      .split(";")
      .map((t) => t.trim())
      .filter(Boolean);
    for (const tag of tags) {
      const eq = tag.indexOf("=");
      if (eq === -1) continue;
      const key = tag.slice(0, eq).trim().toLowerCase();
      const val = tag.slice(eq + 1).trim();
      if (key === "p") dmarcPolicy = val.toLowerCase();
      if (key === "rua" && val.length > 0) dmarcHasRua = true;
    }

    if (!dmarcPolicy || !["none", "quarantine", "reject"].includes(dmarcPolicy)) {
      findings.push({
        id: "EMAIL_DMARC_INVALID_POLICY",
        severity: "error",
        locator: `dns:TXT:${dmarcQname}`,
        message: `DMARC record at '${dmarcQname}' lacks a valid 'p=' policy (none, quarantine, or reject).`,
        remediation: "Set a valid 'p=none', 'p=quarantine', or 'p=reject' tag in the DMARC TXT record.",
      });
    } else if (dmarcPolicy === "none") {
      findings.push({
        id: "EMAIL_DMARC_POLICY_NONE",
        severity: "info",
        locator: `dns:TXT:${dmarcQname}`,
        message: `DMARC policy at '${dmarcQname}' is 'p=none' (monitoring only).`,
        remediation: "Graduate DMARC policy to 'p=quarantine' or 'p=reject' once legitimate senders align.",
      });
    }
  }

  let assessment: VerifyEmailDomainData["deliverability_assessment"];
  if (!hasMx || isNullMx) {
    assessment = "undeliverable";
  } else if (disposable || isRoleAccount) {
    assessment = "risky";
  } else {
    assessment = "likely_deliverable";
  }

  notTested.push(
    {
      item: "SMTP port-25 RCPT TO mailbox existence and catch-all probing",
      reason: "DNS-only verification avoids SMTP port-25 probing, preventing IP blocklisting and greylisting false negatives.",
    },
    {
      item: "DKIM selector keys and inbox placement reputation",
      reason: "DKIM selectors cannot be enumerated from DNS and mail server reputation requires live delivery telemetry.",
    },
  );

  const data: VerifyEmailDomainData = {
    mode,
    email: normalizedEmail,
    local_part: localPart,
    domain: targetDomain,
    syntax_valid: true,
    syntax_error: null,
    is_disposable: disposable,
    is_role_account: isRoleAccount,
    role_prefix: rolePrefix,
    is_free_provider: isFreeProvider,
    has_mx: hasMx,
    is_null_mx: isNullMx,
    mx_records: mxRecords,
    spf: {
      present: spfRecords.length > 0,
      record: spfRecords[0] ?? null,
      record_count: spfRecords.length,
      all_qualifier: spfQualifier,
    },
    dmarc: {
      present: dmarcRecords.length > 0,
      record: dmarcRecords[0] ?? null,
      record_count: dmarcRecords.length,
      policy: dmarcPolicy,
      has_rua: dmarcHasRua,
    },
    deliverability_assessment: assessment,
  };

  const label = normalizedEmail ?? targetDomain;
  const summary = `Email domain verification (${mode}) for '${label}': ${assessment} (MX=${mxRecords.length}, disposable=${disposable}, role=${isRoleAccount}).`;

  return buildReceipt({
    tool: "verify_email_domain",
    target: {
      mode,
      email: normalizedEmail,
      domain: targetDomain,
      ...(isSnapshot ? { snapshot: input.snapshot } : {}),
    },
    summary,
    data,
    findings,
    notTested,
    baselineInput: input,
  });
}
