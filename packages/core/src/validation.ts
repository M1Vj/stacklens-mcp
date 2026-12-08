import { InvalidInputError, type StackLensToolName } from "./types.ts";

const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const BASELINE_KEYS = ["baseline_finding_ids", "baseline_receipt", "timestamp_utc"] as const;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function assertAllowedKeys(
  obj: Record<string, unknown>,
  allowed: readonly string[],
  context: string,
): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(obj)) {
    if (!allowedSet.has(key)) {
      throw new InvalidInputError(`${context} contains unsupported property '${key}'`);
    }
  }
}

function validateBaselineFields(obj: Record<string, unknown>): void {
  if (obj["baseline_finding_ids"] !== undefined) {
    if (
      !Array.isArray(obj["baseline_finding_ids"]) ||
      !obj["baseline_finding_ids"].every((id) => typeof id === "string")
    ) {
      throw new InvalidInputError("baseline_finding_ids must be an array of strings");
    }
  }

  if (obj["baseline_receipt"] !== undefined) {
    if (!isPlainObject(obj["baseline_receipt"])) {
      throw new InvalidInputError("baseline_receipt must be an object");
    }
    const findings = obj["baseline_receipt"]["findings"];
    if (findings !== undefined) {
      if (
        !Array.isArray(findings) ||
        !findings.every((item) => isPlainObject(item) && typeof item["id"] === "string")
      ) {
        throw new InvalidInputError("baseline_receipt.findings must be an array of objects with string id");
      }
    }
  }

  if (obj["timestamp_utc"] !== undefined) {
    if (typeof obj["timestamp_utc"] !== "string" || obj["timestamp_utc"].trim().length === 0) {
      throw new InvalidInputError("timestamp_utc must be a non-empty ISO-8601 string");
    }
  }
}

function validateHeaderMap(value: unknown, fieldName: string, allowArrayValues = true): void {
  if (!isPlainObject(value)) {
    throw new InvalidInputError(`${fieldName} must be an object mapping header names to strings`);
  }
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry === "string") continue;
    if (allowArrayValues && Array.isArray(entry) && entry.every((item) => typeof item === "string")) {
      continue;
    }
    throw new InvalidInputError(
      allowArrayValues
        ? `${fieldName}['${key}'] must be a string or array of strings`
        : `${fieldName}['${key}'] must be a string`,
    );
  }
}

function validateHttpStatusCode(value: unknown, fieldName: string): void {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 100 || value > 599) {
    throw new InvalidInputError(`${fieldName} must be an HTTP integer between 100 and 599`);
  }
}

function validateFixtureUrlSyntax(value: unknown, fieldName: string): void {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new InvalidInputError(`${fieldName} must be a non-empty http/https URL string`);
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new InvalidInputError(`${fieldName} is not a valid URL: '${value}'`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new InvalidInputError(`${fieldName} must use http: or https: scheme`);
  }
}

export function validateDetectTechStackInput(args: unknown): void {
  if (!isPlainObject(args)) {
    throw new InvalidInputError("Input must be a JSON object");
  }
  assertAllowedKeys(args, ["url", "fixture", ...BASELINE_KEYS], "detect_tech_stack");
  validateBaselineFields(args);

  const hasUrl = args["url"] !== undefined;
  const hasFixture = args["fixture"] !== undefined;
  if (!hasUrl && !hasFixture) {
    throw new InvalidInputError("Either 'url' or 'fixture' must be supplied");
  }
  if (hasUrl && hasFixture) {
    throw new InvalidInputError("Supply either 'url' or 'fixture', not both simultaneously");
  }

  if (hasUrl) {
    if (typeof args["url"] !== "string" || args["url"].trim().length === 0) {
      throw new InvalidInputError("url must be a non-empty string");
    }
  }

  if (hasFixture) {
    const fix = args["fixture"];
    if (!isPlainObject(fix)) {
      throw new InvalidInputError("fixture must be an object with { url, html, headers? }");
    }
    assertAllowedKeys(fix, ["url", "headers", "html", "status_code"], "detect_tech_stack.fixture");
    validateFixtureUrlSyntax(fix["url"], "fixture.url");
    if (typeof fix["html"] !== "string") {
      throw new InvalidInputError("fixture.html must be a string");
    }
    if (fix["headers"] !== undefined) {
      validateHeaderMap(fix["headers"], "fixture.headers", true);
    }
    if (fix["status_code"] !== undefined) {
      validateHttpStatusCode(fix["status_code"], "fixture.status_code");
    }
  }
}

export function validateAuditAiReadinessInput(args: unknown): void {
  if (!isPlainObject(args)) {
    throw new InvalidInputError("Input must be a JSON object");
  }
  assertAllowedKeys(args, ["url", "fixture", ...BASELINE_KEYS], "audit_ai_readiness");
  validateBaselineFields(args);

  const hasUrl = args["url"] !== undefined;
  const hasFixture = args["fixture"] !== undefined;
  if (!hasUrl && !hasFixture) {
    throw new InvalidInputError("Either 'url' or 'fixture' must be supplied");
  }
  if (hasUrl && hasFixture) {
    throw new InvalidInputError("Supply either 'url' or 'fixture', not both simultaneously");
  }

  if (hasUrl) {
    if (typeof args["url"] !== "string" || args["url"].trim().length === 0) {
      throw new InvalidInputError("url must be a non-empty string");
    }
  }

  if (hasFixture) {
    const fix = args["fixture"];
    if (!isPlainObject(fix)) {
      throw new InvalidInputError("fixture must be an object");
    }
    assertAllowedKeys(
      fix,
      [
        "url",
        "html",
        "headers",
        "status_code",
        "robots_txt",
        "robots_status",
        "llms_txt",
        "llms_status",
        "llms_full_txt",
        "llms_full_status",
        "sitemap_xml",
        "sitemap_status",
      ],
      "audit_ai_readiness.fixture",
    );
    validateFixtureUrlSyntax(fix["url"], "fixture.url");
    if (typeof fix["html"] !== "string") {
      throw new InvalidInputError("fixture.html must be a string");
    }
    if (fix["headers"] !== undefined) {
      validateHeaderMap(fix["headers"], "fixture.headers", false);
    }
    if (fix["status_code"] !== undefined) {
      validateHttpStatusCode(fix["status_code"], "fixture.status_code");
    }
    for (const key of ["robots_txt", "llms_txt", "llms_full_txt", "sitemap_xml"] as const) {
      const val = fix[key];
      if (val !== undefined && val !== null && typeof val !== "string") {
        throw new InvalidInputError(`fixture.${key} must be a string or null`);
      }
    }
    for (const key of ["robots_status", "llms_status", "llms_full_status", "sitemap_status"] as const) {
      if (fix[key] !== undefined) {
        validateHttpStatusCode(fix[key], `fixture.${key}`);
      }
    }
  }
}

export function validateVerifyEmailDomainInput(args: unknown): void {
  if (!isPlainObject(args)) {
    throw new InvalidInputError("Input must be a JSON object");
  }
  assertAllowedKeys(
    args,
    ["email", "domain", "snapshot", "doh_endpoint", ...BASELINE_KEYS],
    "verify_email_domain",
  );
  validateBaselineFields(args);

  const hasEmail = args["email"] !== undefined;
  const hasDomain = args["domain"] !== undefined;
  if (!hasEmail && !hasDomain) {
    throw new InvalidInputError("Either 'email' or 'domain' must be supplied");
  }

  if (hasEmail) {
    if (typeof args["email"] !== "string" || args["email"].trim().length === 0) {
      throw new InvalidInputError("email must be a non-empty string");
    }
    if (args["email"].length > 320) {
      throw new InvalidInputError("email exceeds maximum length of 320 characters");
    }
  }

  if (hasDomain) {
    if (typeof args["domain"] !== "string" || !DOMAIN_RE.test(args["domain"].trim().replace(/\.$/, ""))) {
      throw new InvalidInputError(`Invalid domain name: '${String(args["domain"] ?? "")}'`);
    }
  }

  if (args["doh_endpoint"] !== undefined) {
    if (typeof args["doh_endpoint"] !== "string" || args["doh_endpoint"].trim().length === 0) {
      throw new InvalidInputError("doh_endpoint must be a non-empty string");
    }
  }

  if (args["snapshot"] !== undefined) {
    const snap = args["snapshot"];
    if (!isPlainObject(snap)) {
      throw new InvalidInputError("snapshot must be an object");
    }
    assertAllowedKeys(snap, ["mx", "txt", "dmarc"], "verify_email_domain.snapshot");

    if (snap["mx"] !== undefined) {
      if (!Array.isArray(snap["mx"])) {
        throw new InvalidInputError("snapshot.mx must be an array of MX records");
      }
      for (let i = 0; i < snap["mx"].length; i++) {
        const entry = snap["mx"][i];
        if (typeof entry === "string") continue;
        if (
          isPlainObject(entry) &&
          typeof entry["exchange"] === "string" &&
          typeof entry["priority"] === "number" &&
          Number.isFinite(entry["priority"]) &&
          entry["priority"] >= 0
        ) {
          continue;
        }
        throw new InvalidInputError(
          `snapshot.mx[${i}] must be a hostname string or { exchange: string, priority: number }`,
        );
      }
    }

    if (
      snap["txt"] !== undefined &&
      (!Array.isArray(snap["txt"]) || !snap["txt"].every((r) => typeof r === "string"))
    ) {
      throw new InvalidInputError("snapshot.txt must be an array of strings");
    }

    if (
      snap["dmarc"] !== undefined &&
      (!Array.isArray(snap["dmarc"]) || !snap["dmarc"].every((r) => typeof r === "string"))
    ) {
      throw new InvalidInputError("snapshot.dmarc must be an array of strings");
    }
  }
}

export function validateAuditSecurityHeadersInput(args: unknown): void {
  if (!isPlainObject(args)) {
    throw new InvalidInputError("Input must be a JSON object");
  }
  assertAllowedKeys(
    args,
    ["url", "check_https_redirect", "fixture", ...BASELINE_KEYS],
    "audit_security_headers",
  );
  validateBaselineFields(args);

  const hasUrl = args["url"] !== undefined;
  const hasFixture = args["fixture"] !== undefined;
  if (!hasUrl && !hasFixture) {
    throw new InvalidInputError("Either 'url' or 'fixture' must be supplied");
  }
  if (hasUrl && hasFixture) {
    throw new InvalidInputError("Supply either 'url' or 'fixture', not both simultaneously");
  }

  if (hasUrl) {
    if (typeof args["url"] !== "string" || args["url"].trim().length === 0) {
      throw new InvalidInputError("url must be a non-empty string");
    }
  }

  if (
    args["check_https_redirect"] !== undefined &&
    typeof args["check_https_redirect"] !== "boolean"
  ) {
    throw new InvalidInputError("check_https_redirect must be a boolean");
  }

  if (hasFixture) {
    const fix = args["fixture"];
    if (!isPlainObject(fix)) {
      throw new InvalidInputError("fixture must be an object with { url, headers }");
    }
    assertAllowedKeys(
      fix,
      [
        "url",
        "headers",
        "status_code",
        "https_redirect_enforced",
        "http_redirect_status",
        "http_redirect_location",
      ],
      "audit_security_headers.fixture",
    );
    validateFixtureUrlSyntax(fix["url"], "fixture.url");
    if (fix["headers"] === undefined) {
      throw new InvalidInputError("fixture.headers is required");
    }
    validateHeaderMap(fix["headers"], "fixture.headers", true);
    if (fix["status_code"] !== undefined) {
      validateHttpStatusCode(fix["status_code"], "fixture.status_code");
    }
    if (
      fix["https_redirect_enforced"] !== undefined &&
      typeof fix["https_redirect_enforced"] !== "boolean"
    ) {
      throw new InvalidInputError("fixture.https_redirect_enforced must be a boolean");
    }
    if (fix["http_redirect_status"] !== undefined) {
      validateHttpStatusCode(fix["http_redirect_status"], "fixture.http_redirect_status");
    }
    if (
      fix["http_redirect_location"] !== undefined &&
      typeof fix["http_redirect_location"] !== "string"
    ) {
      throw new InvalidInputError("fixture.http_redirect_location must be a string");
    }
  }
}

export function validateToolInput(name: StackLensToolName, args: unknown): void {
  switch (name) {
    case "detect_tech_stack":
      validateDetectTechStackInput(args);
      return;
    case "audit_ai_readiness":
      validateAuditAiReadinessInput(args);
      return;
    case "verify_email_domain":
      validateVerifyEmailDomainInput(args);
      return;
    case "audit_security_headers":
      validateAuditSecurityHeadersInput(args);
      return;
    default: {
      const exhaustive: never = name;
      throw new InvalidInputError(`Unknown tool: ${String(exhaustive)}`);
    }
  }
}
