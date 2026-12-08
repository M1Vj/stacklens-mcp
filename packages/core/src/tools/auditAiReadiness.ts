import { normalizeHeadersMap, parseDocumentSignals } from "../html.ts";
import { buildReceipt } from "../receipt.ts";
import { safeFetch, validatePublicUrl } from "../ssrf.ts";
import { validateAuditAiReadinessInput } from "../validation.ts";
import {
  FetchLimitError,
  OperationalFetchError,
  SsrfBlockedError,
  type AuditAiReadinessInput,
  type NotTestedItem,
  type StackLensFinding,
  type StackLensReceiptV1,
  type ToolExecutionOptions,
} from "../types.ts";

export const AI_BOT_USER_AGENTS = [
  "GPTBot",
  "OAI-SearchBot",
  "ClaudeBot",
  "Claude-Web",
  "PerplexityBot",
  "Google-Extended",
  "CCBot",
  "Applebot-Extended",
] as const;

export type AiBotName = (typeof AI_BOT_USER_AGENTS)[number];

export interface AiBotAccessStatus {
  bot: AiBotName;
  status: "allowed" | "blocked" | "partial";
  matched_agent: string;
  rules: string[];
}

export interface LlmsTxtAudit {
  present: boolean;
  status_code: number | null;
  looks_like_html: boolean;
  has_h1_title: boolean;
  has_summary_blockquote: boolean;
  section_count: number;
  link_count: number;
  byte_length: number;
}

export interface LlmsFullTxtAudit {
  present: boolean;
  status_code: number | null;
  looks_like_html: boolean;
  byte_length: number;
  word_count: number;
}

export interface SitemapAudit {
  present: boolean;
  url: string;
  status_code: number | null;
  declared_in_robots: boolean;
  robots_sitemaps: string[];
  valid_xml: boolean;
  kind: "urlset" | "sitemapindex" | "unknown";
  loc_count: number;
}

export interface PageAiSignals {
  http_status: number;
  title: string | null;
  meta_description: string | null;
  html_lang: string | null;
  canonical_url: string | null;
  json_ld_count: number;
  json_ld_types: string[];
  json_ld_invalid_count: number;
  open_graph: Record<string, string>;
  heading_counts: Record<string, number>;
  heading_hierarchy_skips: string[];
  has_main_landmark: boolean;
  has_article_landmark: boolean;
}

export interface AuditAiReadinessData extends Record<string, unknown> {
  mode: "live" | "fixture";
  final_url: string;
  origin: string;
  ai_readiness_score: number;
  score_breakdown: {
    robots_ai_access: number;
    llms_txt: number;
    sitemap: number;
    structured_data: number;
    semantic_html: number;
  };
  robots_txt: {
    present: boolean;
    status_code: number | null;
    bots: AiBotAccessStatus[];
    sitemaps: string[];
  };
  llms_txt: LlmsTxtAudit;
  llms_full_txt: LlmsFullTxtAudit;
  sitemap: SitemapAudit;
  page: PageAiSignals;
}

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

interface RobotsGroup {
  agents: string[];
  rules: Array<{ type: "allow" | "disallow"; path: string }>;
}

function parseRobotsTxt(content: string): { groups: RobotsGroup[]; sitemaps: string[] } {
  const groups: RobotsGroup[] = [];
  const sitemaps: string[] = [];
  let currentGroup: RobotsGroup | null = null;
  let seenRuleInGroup = false;

  const lines = content.split(/\r?\n/);
  for (const rawLine of lines) {
    const clean = rawLine.replace(/#.*$/, "").trim();
    if (!clean) continue;
    const colon = clean.indexOf(":");
    if (colon === -1) continue;
    const directive = clean.slice(0, colon).trim().toLowerCase();
    const value = clean.slice(colon + 1).trim();

    if (directive === "sitemap") {
      if (value) sitemaps.push(value);
      continue;
    }

    if (directive === "user-agent") {
      if (!value) continue;
      if (!currentGroup || seenRuleInGroup) {
        currentGroup = { agents: [value.toLowerCase()], rules: [] };
        groups.push(currentGroup);
        seenRuleInGroup = false;
      } else {
        currentGroup.agents.push(value.toLowerCase());
      }
    } else if (directive === "disallow" || directive === "allow") {
      if (!currentGroup) continue;
      seenRuleInGroup = true;
      currentGroup.rules.push({ type: directive, path: value });
    }
  }

  return { groups, sitemaps: [...new Set(sitemaps)] };
}

function evaluateBotInRobots(bot: AiBotName, groups: readonly RobotsGroup[]): AiBotAccessStatus {
  const botLower = bot.toLowerCase();
  const specificRules: Array<{ type: "allow" | "disallow"; path: string }> = [];
  const wildcardRules: Array<{ type: "allow" | "disallow"; path: string }> = [];

  for (const group of groups) {
    if (group.agents.some((a) => a === botLower)) {
      specificRules.push(...group.rules);
    } else if (group.agents.includes("*")) {
      wildcardRules.push(...group.rules);
    }
  }

  const matchedAgent = specificRules.length > 0 ? bot : wildcardRules.length > 0 ? "*" : "none";
  const effectiveRules = specificRules.length > 0 ? specificRules : wildcardRules;

  const formattedRules = effectiveRules.map(
    (r) => `${r.type === "allow" ? "Allow" : "Disallow"}: ${r.path}`,
  );

  if (effectiveRules.length === 0) {
    return { bot, status: "allowed", matched_agent: matchedAgent, rules: [] };
  }

  // Evaluate root "/" access per RFC 9309 longest-match precedence (ties favor Allow)
  let rootBlocked = false;
  let bestLen = -1;
  let bestType: "allow" | "disallow" = "allow";
  let hasSubpathDisallow = false;

  for (const rule of effectiveRules) {
    if (rule.type === "disallow" && rule.path === "") {
      // Empty Disallow means allow all
      continue;
    }
    if (rule.path === "/" || rule.path === "/*") {
      const len = 1;
      if (len > bestLen || (len === bestLen && rule.type === "allow")) {
        bestLen = len;
        bestType = rule.type;
      }
    } else if (rule.type === "disallow" && rule.path.startsWith("/")) {
      hasSubpathDisallow = true;
    }
  }

  if (bestLen >= 0 && bestType === "disallow") {
    rootBlocked = true;
  }

  // Check if any explicit subpath Allow overrides a root Disallow -> partial
  const hasExplicitAllow = effectiveRules.some(
    (r) => r.type === "allow" && r.path.length > 1 && r.path.startsWith("/"),
  );

  if (rootBlocked) {
    return {
      bot,
      status: hasExplicitAllow ? "partial" : "blocked",
      matched_agent: matchedAgent,
      rules: formattedRules,
    };
  }

  return {
    bot,
    status: hasSubpathDisallow ? "partial" : "allowed",
    matched_agent: matchedAgent,
    rules: formattedRules,
  };
}

function looksLikeHtmlDocument(body: string): boolean {
  const sample = body.trim().slice(0, 300).toLowerCase();
  return (
    sample.startsWith("<!doctype html") ||
    sample.startsWith("<html") ||
    /<head\b/i.test(sample) ||
    /<body\b/i.test(sample)
  );
}

function analyzeLlmsTxt(body: string | null, statusCode: number | null): LlmsTxtAudit {
  if (body === null || statusCode === null || statusCode < 200 || statusCode >= 300) {
    return {
      present: false,
      status_code: statusCode,
      looks_like_html: false,
      has_h1_title: false,
      has_summary_blockquote: false,
      section_count: 0,
      link_count: 0,
      byte_length: 0,
    };
  }
  const trimmed = body.trim();
  const isHtml = looksLikeHtmlDocument(trimmed);
  const byteLength = new TextEncoder().encode(body).byteLength;
  if (trimmed.length === 0 || isHtml) {
    return {
      present: false,
      status_code: statusCode,
      looks_like_html: isHtml,
      has_h1_title: false,
      has_summary_blockquote: false,
      section_count: 0,
      link_count: 0,
      byte_length: byteLength,
    };
  }
  const lines = trimmed.split(/\r?\n/);
  const hasH1Title = lines.some((l) => /^#\s+\S/.test(l.trim()));
  const hasSummaryBlockquote = lines.some((l) => /^>\s+\S/.test(l.trim()));
  const sectionCount = lines.filter((l) => /^##\s+\S/.test(l.trim())).length;
  const linkMatches = trimmed.match(/\[[^\]]+\]\(https?:\/\/[^)\s]+\)|\[[^\]]+\]\(\/[^)\s]*\)/g);
  return {
    present: true,
    status_code: statusCode,
    looks_like_html: false,
    has_h1_title: hasH1Title,
    has_summary_blockquote: hasSummaryBlockquote,
    section_count: sectionCount,
    link_count: linkMatches ? linkMatches.length : 0,
    byte_length: byteLength,
  };
}

function analyzeLlmsFullTxt(body: string | null, statusCode: number | null): LlmsFullTxtAudit {
  if (body === null || statusCode === null || statusCode < 200 || statusCode >= 300) {
    return {
      present: false,
      status_code: statusCode,
      looks_like_html: false,
      byte_length: 0,
      word_count: 0,
    };
  }
  const trimmed = body.trim();
  const isHtml = looksLikeHtmlDocument(trimmed);
  const byteLength = new TextEncoder().encode(body).byteLength;
  if (trimmed.length === 0 || isHtml) {
    return {
      present: false,
      status_code: statusCode,
      looks_like_html: isHtml,
      byte_length: byteLength,
      word_count: 0,
    };
  }
  const wordCount = trimmed.split(/\s+/).filter(Boolean).length;
  return {
    present: true,
    status_code: statusCode,
    looks_like_html: false,
    byte_length: byteLength,
    word_count: wordCount,
  };
}

function analyzeSitemapXml(
  url: string,
  body: string | null,
  statusCode: number | null,
  robotsSitemaps: string[],
): SitemapAudit {
  const declaredInRobots = robotsSitemaps.length > 0;
  if (body === null || statusCode === null || statusCode < 200 || statusCode >= 300) {
    return {
      present: false,
      url,
      status_code: statusCode,
      declared_in_robots: declaredInRobots,
      robots_sitemaps: robotsSitemaps,
      valid_xml: false,
      kind: "unknown",
      loc_count: 0,
    };
  }
  const trimmed = body.trim();
  const hasUrlset = /<(?:\w+:)?urlset\b/i.test(trimmed);
  const hasSitemapIndex = /<(?:\w+:)?sitemapindex\b/i.test(trimmed);
  const validXml = (hasUrlset || hasSitemapIndex) && !looksLikeHtmlDocument(trimmed);
  const kind: SitemapAudit["kind"] = hasUrlset
    ? "urlset"
    : hasSitemapIndex
      ? "sitemapindex"
      : "unknown";
  const locMatches = validXml ? trimmed.match(/<(?:\w+:)?loc\b[^>]*>[^<]+<\/(?:\w+:)?loc>/gi) : null;
  return {
    present: validXml,
    url,
    status_code: statusCode,
    declared_in_robots: declaredInRobots,
    robots_sitemaps: robotsSitemaps,
    valid_xml: validXml,
    kind,
    loc_count: locMatches ? locMatches.length : 0,
  };
}

function collectJsonLdTypes(value: unknown, out: Set<string>): void {
  if (!value || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) collectJsonLdTypes(item, out);
    return;
  }
  const obj = value as Record<string, unknown>;
  const t = obj["@type"];
  if (typeof t === "string" && t.trim()) {
    out.add(t.trim());
  } else if (Array.isArray(t)) {
    for (const entry of t) {
      if (typeof entry === "string" && entry.trim()) out.add(entry.trim());
    }
  }
  if (Array.isArray(obj["@graph"])) {
    for (const item of obj["@graph"]) collectJsonLdTypes(item, out);
  }
}

interface AuxiliaryFetchResult {
  body: string | null;
  status: number | null;
  failedReason?: string;
}

async function fetchAuxiliaryResource(
  resourceUrl: string,
  options: ToolExecutionOptions,
): Promise<AuxiliaryFetchResult> {
  let res;
  try {
    res = await safeFetch(resourceUrl, {
      fetchImpl: options.fetchImpl,
      resolveHostIps: options.resolveHostIps,
      headers: {
        Accept: "text/plain,text/markdown,application/xml,text/xml;q=0.9,*/*;q=0.8",
        "User-Agent": "StackLens-MCP/1.0 (+https://github.com/M1Vj/stacklens-mcp)",
      },
      maxBytes: 1_048_576,
      timeoutMs: 8_000,
      maxRedirects: 3,
    });
  } catch (error) {
    if (error instanceof SsrfBlockedError) {
      throw error;
    }
    const reason = error instanceof Error ? error.message : String(error);
    return { body: null, status: null, failedReason: reason };
  }
  if (res.status >= 500) {
    return {
      body: null,
      status: res.status,
      failedReason: `Upstream server error HTTP ${res.status}`,
    };
  }
  if (res.status >= 200 && res.status < 300) {
    return { body: res.bodyText, status: res.status };
  }
  return { body: null, status: res.status };
}

export async function auditAiReadiness(
  input: AuditAiReadinessInput,
  options: ToolExecutionOptions = {},
): Promise<StackLensReceiptV1<AuditAiReadinessData>> {
  validateAuditAiReadinessInput(input);

  const isFixture = input.fixture !== undefined;
  let finalUrl: string;
  let origin: string;
  let pageStatus: number;
  let pageHtml: string;
  let pageHeaders: Map<string, string>;

  let robotsBody: string | null = null;
  let robotsStatus: number | null = null;
  let robotsFailedReason: string | undefined;
  let llmsBody: string | null = null;
  let llmsStatus: number | null = null;
  let llmsFailedReason: string | undefined;
  let llmsFullBody: string | null = null;
  let llmsFullStatus: number | null = null;
  let llmsFullFailedReason: string | undefined;
  let sitemapBody: string | null = null;
  let sitemapStatus: number | null = null;
  let sitemapFailedReason: string | undefined;
  let sitemapUrl: string;

  if (isFixture) {
    const fix = input.fixture!;
    finalUrl = fix.url;
    origin = new URL(fix.url).origin;
    pageStatus = fix.status_code ?? 200;
    pageHtml = fix.html;
    pageHeaders = normalizeHeadersMap(fix.headers);

    robotsBody = fix.robots_txt ?? null;
    robotsStatus = fix.robots_status ?? (robotsBody !== null ? 200 : 404);
    llmsBody = fix.llms_txt ?? null;
    llmsStatus = fix.llms_status ?? (llmsBody !== null ? 200 : 404);
    llmsFullBody = fix.llms_full_txt ?? null;
    llmsFullStatus = fix.llms_full_status ?? (llmsFullBody !== null ? 200 : 404);
    sitemapUrl = `${origin}/sitemap.xml`;
    sitemapBody = fix.sitemap_xml ?? null;
    sitemapStatus = fix.sitemap_status ?? (sitemapBody !== null ? 200 : 404);
  } else {
    validatePublicUrl(input.url!);
    let pageRes;
    try {
      pageRes = await safeFetch(input.url!, {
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
    if (pageRes.status >= 500) {
      throw new OperationalFetchError(
        `Upstream server error HTTP ${pageRes.status} fetching '${input.url!}'`,
        502,
      );
    }

    finalUrl = pageRes.url;
    origin = new URL(finalUrl).origin;
    pageStatus = pageRes.status;
    pageHtml = pageRes.bodyText;
    pageHeaders = normalizeHeadersMap(pageRes.headers);
    sitemapUrl = `${origin}/sitemap.xml`;

    const [robotsRes, llmsRes, llmsFullRes, sitemapRes] = await Promise.all([
      fetchAuxiliaryResource(`${origin}/robots.txt`, options),
      fetchAuxiliaryResource(`${origin}/llms.txt`, options),
      fetchAuxiliaryResource(`${origin}/llms-full.txt`, options),
      fetchAuxiliaryResource(sitemapUrl, options),
    ]);

    robotsBody = robotsRes.body;
    robotsStatus = robotsRes.status;
    robotsFailedReason = robotsRes.failedReason;
    llmsBody = llmsRes.body;
    llmsStatus = llmsRes.status;
    llmsFailedReason = llmsRes.failedReason;
    llmsFullBody = llmsFullRes.body;
    llmsFullStatus = llmsFullRes.status;
    llmsFullFailedReason = llmsFullRes.failedReason;
    sitemapBody = sitemapRes.body;
    sitemapStatus = sitemapRes.status;
    sitemapFailedReason = sitemapRes.failedReason;

    // Fallback: if /sitemap.xml was absent, try first same-origin Sitemap: declared in robots.txt
    if (sitemapBody === null && robotsBody !== null && !looksLikeHtmlDocument(robotsBody)) {
      const declaredSitemaps = parseRobotsTxt(robotsBody).sitemaps;
      for (const candidate of declaredSitemaps) {
        let parsedCandidate: URL;
        try {
          parsedCandidate = validatePublicUrl(candidate);
        } catch {
          // Ignore malformed or blocked external sitemap URLs declared in robots.txt
          continue;
        }
        if (parsedCandidate.origin === origin && parsedCandidate.toString() !== sitemapUrl) {
          const fallbackRes = await fetchAuxiliaryResource(parsedCandidate.toString(), options);
          sitemapUrl = parsedCandidate.toString();
          sitemapBody = fallbackRes.body;
          sitemapStatus = fallbackRes.status;
          sitemapFailedReason = fallbackRes.failedReason;
          break;
        }
      }
    }
  }

  const findings: StackLensFinding[] = [];
  const notTested: NotTestedItem[] = [];
  let hasPartialFailure = false;

  if (robotsFailedReason) {
    hasPartialFailure = true;
    notTested.push({
      item: `${origin}/robots.txt`,
      reason: `Auxiliary endpoint unavailable: ${robotsFailedReason}`,
    });
  }
  if (llmsFailedReason) {
    hasPartialFailure = true;
    notTested.push({
      item: `${origin}/llms.txt`,
      reason: `Auxiliary endpoint unavailable: ${llmsFailedReason}`,
    });
  }
  if (llmsFullFailedReason) {
    hasPartialFailure = true;
    notTested.push({
      item: `${origin}/llms-full.txt`,
      reason: `Auxiliary endpoint unavailable: ${llmsFullFailedReason}`,
    });
  }
  if (sitemapFailedReason) {
    hasPartialFailure = true;
    notTested.push({
      item: sitemapUrl,
      reason: `Auxiliary endpoint unavailable: ${sitemapFailedReason}`,
    });
  }

  if (pageStatus < 200 || pageStatus >= 400) {
    findings.push({
      id: "AI_PAGE_HTTP_ERROR",
      severity: "error",
      locator: finalUrl,
      message: `Target page returned non-success HTTP status ${pageStatus}.`,
      remediation: "Serve the target page with HTTP 200 so AI crawlers and agents can retrieve content.",
    });
  }

  // 1. robots.txt AI crawler audit (25 pts)
  const robotsPresent =
    robotsBody !== null &&
    robotsStatus !== null &&
    robotsStatus >= 200 &&
    robotsStatus < 300 &&
    !looksLikeHtmlDocument(robotsBody);
  const parsedRobots = robotsPresent ? parseRobotsTxt(robotsBody!) : { groups: [], sitemaps: [] };
  const botStatuses: AiBotAccessStatus[] = AI_BOT_USER_AGENTS.map((bot) =>
    evaluateBotInRobots(bot, parsedRobots.groups),
  );

  if (!robotsPresent && !robotsFailedReason) {
    findings.push({
      id: "AI_ROBOTS_TXT_MISSING",
      severity: "warning",
      locator: `${origin}/robots.txt`,
      message: `No valid /robots.txt found at '${origin}/robots.txt' (HTTP ${robotsStatus ?? "none"}).`,
      remediation: "Publish a plain-text /robots.txt explicitly stating crawler policy and Sitemap location.",
    });
  }

  const blockedBots = botStatuses.filter((b) => b.status === "blocked");
  const partialBots = botStatuses.filter((b) => b.status === "partial");
  const allowedBots = botStatuses.filter((b) => b.status === "allowed");

  for (const bot of blockedBots) {
    findings.push({
      id: `AI_BOT_BLOCKED:${bot.bot}`,
      severity: "warning",
      locator: `${origin}/robots.txt`,
      message: `AI crawler '${bot.bot}' is blocked at root via User-agent '${bot.matched_agent}'.`,
      remediation: `Add an explicit 'User-agent: ${bot.bot}' with 'Allow: /' if you want this AI crawler to index your content.`,
    });
  }

  if (blockedBots.length === AI_BOT_USER_AGENTS.length) {
    findings.push({
      id: "AI_ALL_BOTS_BLOCKED",
      severity: "error",
      locator: `${origin}/robots.txt`,
      message: "All 8 tracked AI crawlers are blocked from crawling the site root in /robots.txt.",
      remediation: "Allow retrieval/search bots (such as OAI-SearchBot, ClaudeBot, PerplexityBot) in /robots.txt.",
    });
  }

  const xRobotsTag = pageHeaders.get("x-robots-tag") ?? "";
  if (/\b(?:noindex|noai|noimageai|none)\b/i.test(xRobotsTag)) {
    findings.push({
      id: "AI_X_ROBOTS_RESTRICTED",
      severity: "warning",
      locator: `${finalUrl}#header:x-robots-tag`,
      message: `X-Robots-Tag header contains restrictive directive ('${xRobotsTag}').`,
      remediation: "Verify whether noindex/noai directives are intentional for AI search discoverability.",
    });
  }

  const robotsScore = Math.min(
    25,
    (robotsPresent ? 5 : 0) +
      Math.round(
        ((allowedBots.length * 1.0 + partialBots.length * 0.5) / AI_BOT_USER_AGENTS.length) * 20,
      ),
  );

  // 2. /llms.txt and /llms-full.txt (25 pts)
  const llmsAudit = analyzeLlmsTxt(llmsBody, llmsStatus);
  const llmsFullAudit = analyzeLlmsFullTxt(llmsFullBody, llmsFullStatus);

  let llmsScore = 0;
  if (!llmsAudit.present) {
    if (!llmsFailedReason) {
      findings.push({
        id: "AI_LLMS_TXT_MISSING",
        severity: "warning",
        locator: `${origin}/llms.txt`,
        message: llmsAudit.looks_like_html
          ? `/llms.txt returned HTML instead of plain Markdown (HTTP ${llmsAudit.status_code}).`
          : `No valid /llms.txt found at '${origin}/llms.txt' (HTTP ${llmsAudit.status_code ?? "none"}).`,
        remediation:
          "Publish a Markdown /llms.txt with an '# Site Title', '> Short summary', '## Docs' sections, and canonical links.",
      });
    }
  } else {
    llmsScore += 10;
    if (llmsAudit.has_h1_title) llmsScore += 4;
    else {
      findings.push({
        id: "AI_LLMS_TXT_MISSING_H1",
        severity: "info",
        locator: `${origin}/llms.txt`,
        message: "/llms.txt does not contain a top-level '# Title' H1 heading.",
        remediation: "Start /llms.txt with a '# <Project Name>' heading per the llmstxt.org convention.",
      });
    }
    if (llmsAudit.section_count > 0 && llmsAudit.link_count > 0) {
      llmsScore += 6;
    } else {
      if (llmsAudit.link_count > 0 || llmsAudit.section_count > 0) llmsScore += 3;
      findings.push({
        id: "AI_LLMS_TXT_INCOMPLETE_STRUCTURE",
        severity: "info",
        locator: `${origin}/llms.txt`,
        message: `/llms.txt has ${llmsAudit.section_count} section(s) and ${llmsAudit.link_count} Markdown link(s).`,
        remediation: "Organize /llms.txt with '## Section' headings and '[Title](url)' links to key documentation.",
      });
    }
  }

  if (llmsFullAudit.present) {
    llmsScore += 5;
  } else if (!llmsFullFailedReason) {
    findings.push({
      id: "AI_LLMS_FULL_TXT_MISSING",
      severity: "info",
      locator: `${origin}/llms-full.txt`,
      message: `Optional /llms-full.txt was not found at '${origin}/llms-full.txt'.`,
      remediation: "Publish /llms-full.txt containing consolidated plain-text documentation for full-context LLM ingestion.",
    });
  }

  // 3. Sitemap discovery (15 pts)
  const sitemapAudit = analyzeSitemapXml(sitemapUrl, sitemapBody, sitemapStatus, parsedRobots.sitemaps);
  let sitemapScore = 0;
  if (sitemapAudit.present) {
    sitemapScore += 10;
  } else if (!sitemapFailedReason) {
    findings.push({
      id: "AI_SITEMAP_MISSING",
      severity: "warning",
      locator: sitemapUrl,
      message: `No valid XML sitemap found at '${sitemapUrl}' (HTTP ${sitemapAudit.status_code ?? "none"}).`,
      remediation: "Serve a valid XML sitemap (<urlset> or <sitemapindex>) at /sitemap.xml.",
    });
  }
  if (sitemapAudit.declared_in_robots) {
    sitemapScore += 5;
  } else {
    findings.push({
      id: "AI_SITEMAP_UNDECLARED_IN_ROBOTS",
      severity: "info",
      locator: `${origin}/robots.txt`,
      message: "No 'Sitemap:' directive declared in /robots.txt.",
      remediation: `Add 'Sitemap: ${origin}/sitemap.xml' to /robots.txt.`,
    });
  }

  // 4. Page-level JSON-LD & OpenGraph (20 pts)
  const doc = parseDocumentSignals(pageHtml);
  const jsonLdScripts = doc.scripts.filter(
    (s) => (s.type ?? "").trim().toLowerCase().split(";")[0]?.trim() === "application/ld+json",
  );
  const jsonLdTypes = new Set<string>();
  let jsonLdValidCount = 0;
  let jsonLdInvalidCount = 0;

  for (const script of jsonLdScripts) {
    const raw = script.inlineContent.trim();
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw);
      jsonLdValidCount += 1;
      collectJsonLdTypes(parsed, jsonLdTypes);
    } catch {
      jsonLdInvalidCount += 1;
    }
  }

  if (jsonLdInvalidCount > 0) {
    findings.push({
      id: "AI_JSON_LD_INVALID",
      severity: "error",
      locator: `${finalUrl}#script:ld+json`,
      message: `Found ${jsonLdInvalidCount} malformed JSON-LD <script type="application/ld+json"> block(s).`,
      remediation: "Fix invalid JSON syntax inside <script type=\"application/ld+json\"> blocks.",
    });
  } else if (jsonLdValidCount === 0) {
    findings.push({
      id: "AI_JSON_LD_MISSING",
      severity: "warning",
      locator: `${finalUrl}#head`,
      message: "No JSON-LD structured data (<script type=\"application/ld+json\">) found on the page.",
      remediation: "Add schema.org JSON-LD markup (e.g., Organization, WebSite, SoftwareApplication, Article).",
    });
  }

  const openGraph: Record<string, string> = {};
  let metaDescription: string | null = null;
  for (const meta of doc.metaTags) {
    const prop = (meta.attrs["property"]?.[0] ?? "").trim().toLowerCase();
    const name = (meta.attrs["name"]?.[0] ?? "").trim().toLowerCase();
    const content = (meta.attrs["content"]?.[0] ?? "").trim();
    if (!content) continue;
    if (prop.startsWith("og:")) {
      openGraph[prop] = content;
    }
    if (name === "description" && metaDescription === null) {
      metaDescription = content;
    }
  }

  const coreOgKeys = ["og:title", "og:description", "og:url"] as const;
  const presentCoreOg = coreOgKeys.filter((k) => Boolean(openGraph[k]));
  if (presentCoreOg.length < coreOgKeys.length) {
    const missingOg = coreOgKeys.filter((k) => !openGraph[k]);
    findings.push({
      id: "AI_OPENGRAPH_INCOMPLETE",
      severity: "warning",
      locator: `${finalUrl}#head`,
      message: `Missing core OpenGraph meta tag(s): ${missingOg.join(", ")}.`,
      remediation: "Add og:title, og:description, og:url, and og:type meta tags inside <head>.",
    });
  }

  const structuredDataScore =
    (jsonLdValidCount > 0 ? 12 : 0) +
    Math.round((presentCoreOg.length / coreOgKeys.length) * 8);

  // 5. Semantic HTML: canonical, headings, title, meta description, lang (15 pts)
  const canonicalLink = doc.linkTags.find((l) => {
    const rels = (l.attrs["rel"] ?? [])
      .flatMap((v) => v.split(/\s+/))
      .map((t) => t.toLowerCase());
    return rels.includes("canonical");
  });
  const canonicalUrl = canonicalLink?.attrs["href"]?.[0]?.trim() || null;

  if (!canonicalUrl) {
    findings.push({
      id: "AI_CANONICAL_MISSING",
      severity: "warning",
      locator: `${finalUrl}#head`,
      message: "Missing <link rel=\"canonical\"> tag.",
      remediation: `Add <link rel="canonical" href="${finalUrl}"> inside <head>.`,
    });
  }

  const headingCounts: Record<string, number> = { h1: 0, h2: 0, h3: 0, h4: 0, h5: 0, h6: 0 };
  const headingSkips: string[] = [];
  let prevLevel = 0;
  for (const heading of doc.headings) {
    const key = `h${heading.level}`;
    headingCounts[key] = (headingCounts[key] ?? 0) + 1;
    if (prevLevel > 0 && heading.level > prevLevel + 1) {
      headingSkips.push(`h${prevLevel}->h${heading.level}`);
    }
    prevLevel = heading.level;
  }

  const h1Count = headingCounts["h1"] ?? 0;
  if (h1Count === 0) {
    findings.push({
      id: "AI_HEADING_H1_MISSING",
      severity: "warning",
      locator: `${finalUrl}#body`,
      message: "No <h1> heading element found in the static HTML document.",
      remediation: "Include a single descriptive <h1> heading summarizing the page topic.",
    });
  } else if (h1Count > 1) {
    findings.push({
      id: "AI_HEADING_MULTIPLE_H1",
      severity: "info",
      locator: `${finalUrl}#body`,
      message: `Found ${h1Count} <h1> elements; a single primary <h1> produces cleaner document outlines.`,
      remediation: "Keep one primary <h1> and demote secondary headings to <h2>/<h3>.",
    });
  }

  if (headingSkips.length > 0) {
    findings.push({
      id: "AI_HEADING_HIERARCHY_SKIP",
      severity: "info",
      locator: `${finalUrl}#body`,
      message: `Heading outline skips level(s): ${[...new Set(headingSkips)].join(", ")}.`,
      remediation: "Maintain sequential heading hierarchy (h1 -> h2 -> h3) without skipping levels.",
    });
  }

  if (!doc.title) {
    findings.push({
      id: "AI_TITLE_MISSING",
      severity: "warning",
      locator: `${finalUrl}#head`,
      message: "Missing or empty <title> element.",
      remediation: "Add a concise, unique <title> inside <head>.",
    });
  }
  if (!metaDescription) {
    findings.push({
      id: "AI_META_DESCRIPTION_MISSING",
      severity: "info",
      locator: `${finalUrl}#head`,
      message: "Missing <meta name=\"description\"> tag.",
      remediation: "Add a clear <meta name=\"description\" content=\"...\"> summarizing the page.",
    });
  }

  let semanticScore = 0;
  if (canonicalUrl) semanticScore += 5;
  if (h1Count === 1 && headingSkips.length === 0) semanticScore += 6;
  else if (h1Count >= 1) semanticScore += 3;
  if (doc.title) semanticScore += 2;
  if (metaDescription) semanticScore += 1;
  if (doc.htmlLang) semanticScore += 1;

  const aiReadinessScore = Math.max(
    0,
    Math.min(100, robotsScore + llmsScore + sitemapScore + structuredDataScore + semanticScore),
  );

  notTested.push(
    {
      item: "JavaScript-rendered client-side content and SPAs",
      reason: "Static HTTP fetch inspects server-rendered HTML only; JS-only DOM hydration is not executed.",
    },
    {
      item: "Actual AI search engine indexing, citation ranking, and live bot WAF challenges",
      reason: "Audits public crawl policy and markup signals without running third-party crawler IPs or querying AI search indexes.",
    },
  );

  const data: AuditAiReadinessData = {
    mode: isFixture ? "fixture" : "live",
    final_url: finalUrl,
    origin,
    ai_readiness_score: aiReadinessScore,
    score_breakdown: {
      robots_ai_access: robotsScore,
      llms_txt: llmsScore,
      sitemap: sitemapScore,
      structured_data: structuredDataScore,
      semantic_html: semanticScore,
    },
    robots_txt: {
      present: robotsPresent,
      status_code: robotsStatus,
      bots: botStatuses,
      sitemaps: parsedRobots.sitemaps,
    },
    llms_txt: llmsAudit,
    llms_full_txt: llmsFullAudit,
    sitemap: sitemapAudit,
    page: {
      http_status: pageStatus,
      title: doc.title,
      meta_description: metaDescription,
      html_lang: doc.htmlLang,
      canonical_url: canonicalUrl,
      json_ld_count: jsonLdValidCount,
      json_ld_types: [...jsonLdTypes].sort(),
      json_ld_invalid_count: jsonLdInvalidCount,
      open_graph: Object.fromEntries(
        Object.entries(openGraph).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
      ),
      heading_counts: headingCounts,
      heading_hierarchy_skips: [...new Set(headingSkips)].sort(),
      has_main_landmark: doc.hasMainLandmark,
      has_article_landmark: doc.hasArticleLandmark,
    },
  };

  const summary = `AI readiness audit for '${finalUrl}' scored ${aiReadinessScore}/100 (${allowedBots.length}/${AI_BOT_USER_AGENTS.length} AI bots allowed, llms.txt ${llmsAudit.present ? "present" : "missing"}, sitemap ${sitemapAudit.present ? "valid" : "missing"}).`;

  return buildReceipt({
    tool: "audit_ai_readiness",
    hasPartialFailure,
    target: {
      mode: isFixture ? "fixture" : "live",
      url: finalUrl,
      status_code: pageStatus,
      html: pageHtml,
      robots_txt: robotsBody,
      llms_txt: llmsBody,
      llms_full_txt: llmsFullBody,
      sitemap_xml: sitemapBody,
    },
    summary,
    data,
    findings,
    notTested,
    baselineInput: input,
  });
}
