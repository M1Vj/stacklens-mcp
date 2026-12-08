export interface ParsedHtmlTag {
  name: string;
  attrs: Record<string, string[]>;
  selfClosing: boolean;
}

export interface ParsedScriptTag {
  attrs: Record<string, string[]>;
  src?: string;
  type?: string;
  inlineContent: string;
}

export interface ParsedHeading {
  level: number;
  text: string;
}

export interface ParsedDocumentSignals {
  htmlLang: string | null;
  title: string | null;
  metaTags: ParsedHtmlTag[];
  linkTags: ParsedHtmlTag[];
  scripts: ParsedScriptTag[];
  headings: ParsedHeading[];
  hasMainLandmark: boolean;
  hasArticleLandmark: boolean;
  hasNavLandmark: boolean;
}

export function decodeHtmlEntities(input: string): string {
  return input.replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos|#39|nbsp);/g, (full, entity: string) => {
    const lower = entity.toLowerCase();
    if (lower === "amp") return "&";
    if (lower === "lt") return "<";
    if (lower === "gt") return ">";
    if (lower === "quot") return '"';
    if (lower === "apos" || lower === "#39") return "'";
    if (lower === "nbsp") return " ";
    if (lower.startsWith("#x")) {
      const code = Number.parseInt(lower.slice(2), 16);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full;
    }
    if (lower.startsWith("#")) {
      const code = Number.parseInt(lower.slice(1), 10);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full;
    }
    return full;
  });
}

function parseAttributes(rawAttrs: string): Record<string, string[]> {
  const attrs: Record<string, string[]> = {};
  let i = 0;
  const len = rawAttrs.length;

  while (i < len) {
    while (i < len && /\s/.test(rawAttrs[i]!)) i++;
    if (i >= len || rawAttrs[i] === "/") break;

    const nameStart = i;
    while (i < len && !/[\s=/>]/.test(rawAttrs[i]!)) i++;
    const attrName = rawAttrs.slice(nameStart, i).toLowerCase();
    if (!attrName) {
      i++;
      continue;
    }

    while (i < len && /\s/.test(rawAttrs[i]!)) i++;

    let attrValue = "";
    if (i < len && rawAttrs[i] === "=") {
      i++;
      while (i < len && /\s/.test(rawAttrs[i]!)) i++;
      if (i < len && (rawAttrs[i] === '"' || rawAttrs[i] === "'")) {
        const quote = rawAttrs[i]!;
        i++;
        const valStart = i;
        while (i < len && rawAttrs[i] !== quote) i++;
        attrValue = decodeHtmlEntities(rawAttrs.slice(valStart, i));
        if (i < len && rawAttrs[i] === quote) i++;
      } else {
        const valStart = i;
        while (i < len && !/[\s>]/.test(rawAttrs[i]!)) i++;
        attrValue = decodeHtmlEntities(rawAttrs.slice(valStart, i));
      }
    }

    const existing = attrs[attrName];
    if (existing) {
      existing.push(attrValue);
    } else {
      attrs[attrName] = [attrValue];
    }
  }

  return attrs;
}

function stripTagsToText(fragment: string): string {
  return decodeHtmlEntities(fragment.replace(/<[^>]*>/g, " "))
    .replace(/\s+/g, " ")
    .trim();
}

const SCRIPT_CLOSE_RE = /<\/script\s*>/gi;
const STYLE_CLOSE_RE = /<\/style\s*>/gi;
const TITLE_CLOSE_RE = /<\/title\s*>/gi;
const MAX_CAPTURE_TEXT_CHARS = 8_192;

export function parseDocumentSignals(html: string): ParsedDocumentSignals {
  let htmlLang: string | null = null;
  let title: string | null = null;
  let titleCloseMissing = false;
  let activeHeading: { level: number; start: number } | null = null;
  const metaTags: ParsedHtmlTag[] = [];
  const linkTags: ParsedHtmlTag[] = [];
  const scripts: ParsedScriptTag[] = [];
  const headings: ParsedHeading[] = [];
  let hasMainLandmark = false;
  let hasArticleLandmark = false;
  let hasNavLandmark = false;

  const flushActiveHeading = (endIdx: number): void => {
    if (activeHeading === null) return;
    const text =
      endIdx > activeHeading.start
        ? stripTagsToText(
            html.slice(activeHeading.start, Math.min(endIdx, activeHeading.start + MAX_CAPTURE_TEXT_CHARS)),
          )
        : "";
    headings.push({ level: activeHeading.level, text });
    activeHeading = null;
  };

  let i = 0;
  const len = html.length;
  let templateDepth = 0;

  while (i < len) {
    const lt = html.indexOf("<", i);
    if (lt === -1) break;

    if (html.startsWith("<!--", lt)) {
      const endComment = html.indexOf("-->", lt + 4);
      i = endComment === -1 ? len : endComment + 3;
      continue;
    }

    if (html[lt + 1] === "!" || html[lt + 1] === "?") {
      const gt = html.indexOf(">", lt + 2);
      i = gt === -1 ? len : gt + 1;
      continue;
    }

    let pos = lt + 1;
    let quote: string | null = null;
    while (pos < len) {
      const ch = html[pos]!;
      if (quote !== null) {
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === ">") {
        break;
      }
      pos++;
    }
    if (pos >= len) break;

    const inside = html.slice(lt + 1, pos).trim();
    i = pos + 1;
    if (!inside) continue;

    if (inside.startsWith("/")) {
      const endName = inside.slice(1).trim().split(/\s+/)[0]?.toLowerCase() ?? "";
      if (endName === "template" && templateDepth > 0) {
        templateDepth--;
      } else if (
        templateDepth === 0 &&
        activeHeading !== null &&
        endName === `h${activeHeading.level}`
      ) {
        flushActiveHeading(lt);
      }
      continue;
    }

    const selfClosing = inside.endsWith("/");
    const cleanInside = selfClosing ? inside.slice(0, -1).trim() : inside;
    const match = /^([a-zA-Z][a-zA-Z0-9:-]*)(?:\s+([\s\S]*))?$/.exec(cleanInside);
    if (!match || !match[1]) continue;

    const name = match[1].toLowerCase();
    const attrs = match[2] ? parseAttributes(match[2]) : {};

    if (name === "template" && !selfClosing) {
      templateDepth++;
      continue;
    }

    if (name === "script") {
      let inlineContent = "";
      if (!selfClosing) {
        SCRIPT_CLOSE_RE.lastIndex = i;
        const closeMatch = SCRIPT_CLOSE_RE.exec(html);
        if (closeMatch) {
          inlineContent = html.slice(i, closeMatch.index);
          i = closeMatch.index + closeMatch[0].length;
        } else {
          inlineContent = html.slice(i);
          i = len;
        }
      }
      if (templateDepth === 0) {
        scripts.push({
          attrs,
          src: attrs["src"]?.[0],
          type: attrs["type"]?.[0],
          inlineContent,
        });
      }
      continue;
    }

    if (name === "style" && !selfClosing) {
      STYLE_CLOSE_RE.lastIndex = i;
      const closeMatch = STYLE_CLOSE_RE.exec(html);
      i = closeMatch ? closeMatch.index + closeMatch[0].length : len;
      continue;
    }

    if (templateDepth > 0) continue;

    if (name === "html" && htmlLang === null) {
      const langVal = attrs["lang"]?.[0]?.trim();
      if (langVal) htmlLang = langVal;
    } else if (name === "title" && !selfClosing && title === null && !titleCloseMissing) {
      TITLE_CLOSE_RE.lastIndex = i;
      const closeMatch = TITLE_CLOSE_RE.exec(html);
      if (closeMatch) {
        title = stripTagsToText(
          html.slice(i, Math.min(closeMatch.index, i + MAX_CAPTURE_TEXT_CHARS)),
        );
        i = closeMatch.index + closeMatch[0].length;
      } else {
        titleCloseMissing = true;
      }
    } else if (name === "meta") {
      metaTags.push({ name: "meta", attrs, selfClosing });
    } else if (name === "link") {
      linkTags.push({ name: "link", attrs, selfClosing });
    } else if (/^h[1-6]$/.test(name) && !selfClosing) {
      flushActiveHeading(lt);
      activeHeading = { level: Number(name[1]), start: i };
    } else if (name === "main" || attrs["role"]?.[0]?.toLowerCase() === "main") {
      hasMainLandmark = true;
    } else if (name === "article") {
      hasArticleLandmark = true;
    } else if (name === "nav") {
      hasNavLandmark = true;
    }
  }

  flushActiveHeading(len);

  return {
    htmlLang,
    title,
    metaTags,
    linkTags,
    scripts,
    headings,
    hasMainLandmark,
    hasArticleLandmark,
    hasNavLandmark,
  };
}

/**
 * Extracts cookie NAMES ONLY from Set-Cookie header value(s).
 * Never returns or retains cookie values, preventing credential/session leaks.
 */
export function extractCookieNamesOnly(setCookieValues: readonly string[]): string[] {
  const names = new Set<string>();
  const cookieAttrs = new Set([
    "path",
    "domain",
    "expires",
    "max-age",
    "secure",
    "httponly",
    "samesite",
    "priority",
    "partitioned",
  ]);

  for (const raw of setCookieValues) {
    if (!raw || typeof raw !== "string") continue;
    // Handle comma-joined Set-Cookie headers safely (ignore commas inside Expires=Day, DD Mon YYYY)
    const parts = raw.split(/,(?=\s*[!#$%&'*+\-.^_`|~0-9a-zA-Z]+=)/);
    for (const part of parts) {
      const firstSegment = part.split(";")[0]?.trim() ?? "";
      const eqIdx = firstSegment.indexOf("=");
      if (eqIdx <= 0) continue;
      const cookieName = firstSegment.slice(0, eqIdx).trim();
      if (!cookieName) continue;
      if (cookieAttrs.has(cookieName.toLowerCase())) continue;
      if (/^[!#$%&'*+\-.^_`|~0-9a-zA-Z]+$/.test(cookieName)) {
        names.add(cookieName);
      }
    }
  }

  return [...names].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

export function extractSetCookieHeaders(
  input: Headers | Record<string, string | string[]> | undefined,
): string[] {
  if (!input) return [];
  if (input instanceof Headers) {
    const anyHeaders = input as Headers & { getSetCookie?: () => string[] };
    if (typeof anyHeaders.getSetCookie === "function") {
      const list = anyHeaders.getSetCookie();
      if (list.length > 0) return list;
    }
    const single = input.get("set-cookie");
    return single ? [single] : [];
  }

  const out: string[] = [];
  for (const [key, val] of Object.entries(input)) {
    if (key.toLowerCase() !== "set-cookie") continue;
    if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === "string") out.push(item);
      }
    } else if (typeof val === "string") {
      out.push(val);
    }
  }
  return out;
}

export function normalizeHeadersMap(
  input?: Headers | Record<string, string | string[]>,
): Map<string, string> {
  const map = new Map<string, string>();
  if (!input) return map;
  if (input instanceof Headers) {
    input.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (lower === "set-cookie") return; // Handled separately as names-only
      const prev = map.get(lower);
      map.set(lower, prev ? `${prev}, ${value}` : value);
    });
    return map;
  }
  for (const [key, value] of Object.entries(input)) {
    const lower = key.toLowerCase();
    if (lower === "set-cookie") continue;
    if (Array.isArray(value)) {
      map.set(lower, value.filter((v) => typeof v === "string").join(", "));
    } else if (typeof value === "string") {
      map.set(lower, value);
    }
  }
  return map;
}
