export type FindingSeverity = "error" | "warning" | "info";

export type StackLensStatus = "pass" | "fail" | "partial";

export type StackLensToolName =
  | "detect_tech_stack"
  | "audit_ai_readiness"
  | "verify_email_domain"
  | "audit_security_headers";

export interface StackLensFinding {
  id: string;
  severity: FindingSeverity;
  locator: string;
  message: string;
  remediation: string;
}

export interface BaselineDiff {
  new: string[];
  open: string[];
  resolved: string[];
}

export interface NotTestedItem {
  item: string;
  reason: string;
}

export interface StackLensReceiptV1<
  TData extends Record<string, unknown> = Record<string, unknown>,
> {
  schema_version: "stacklens_receipt_v1";
  tool: StackLensToolName;
  timestamp_utc: string;
  target_hash: string;
  status: StackLensStatus;
  summary: string;
  data: TData;
  findings: StackLensFinding[];
  diff_vs_baseline: BaselineDiff | null;
  not_tested: NotTestedItem[];
  receipt_sha256: string;
}

export interface BaselineInput {
  baseline_finding_ids?: string[];
  baseline_receipt?: {
    findings?: Array<{ id: string }>;
  };
  timestamp_utc?: string;
}

export type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export type ResolveHostIpsFn = (hostname: string, signal?: AbortSignal) => Promise<string[]>;

export interface MxRecord {
  exchange: string;
  priority: number;
}

export interface DnsLookupAdapter {
  resolveMx: (domain: string, signal?: AbortSignal) => Promise<MxRecord[]>;
  resolveTxt: (name: string, signal?: AbortSignal) => Promise<string[]>;
}

export interface ToolExecutionOptions {
  fetchImpl?: FetchLike;
  resolveHostIps?: ResolveHostIpsFn;
  dnsResolver?: DnsLookupAdapter;
}

export class StackLensError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "StackLensError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export class InvalidInputError extends StackLensError {
  constructor(message: string, code = "INVALID_INPUT") {
    super(code, message, 400);
    this.name = "InvalidInputError";
  }
}

export const InputValidationError = InvalidInputError;
export type InputValidationError = InvalidInputError;

export class SsrfBlockedError extends StackLensError {
  constructor(message: string, code = "SSRF_BLOCKED") {
    super(code, message, 403);
    this.name = "SsrfBlockedError";
  }
}

export class OperationalFetchError extends StackLensError {
  constructor(
    message: string,
    statusCode: 502 | 504 = 502,
    code: "OPERATIONAL_FETCH_ERROR" | "OPERATIONAL_FETCH_TIMEOUT" = statusCode === 504
      ? "OPERATIONAL_FETCH_TIMEOUT"
      : "OPERATIONAL_FETCH_ERROR",
  ) {
    super(code, message, statusCode);
    this.name = "OperationalFetchError";
  }
}

export class FetchLimitError extends StackLensError {
  constructor(
    code: "MAX_BYTES_EXCEEDED" | "MAX_REDIRECTS_EXCEEDED" | "FETCH_TIMEOUT",
    message: string,
  ) {
    super(code, message, 422);
    this.name = "FetchLimitError";
  }
}

// Tool 1: detect_tech_stack

export interface TechStackFixture {
  url: string;
  headers?: Record<string, string | string[]>;
  html: string;
  status_code?: number;
}

export interface DetectTechStackInput extends BaselineInput {
  url?: string;
  fixture?: TechStackFixture;
}

// Tool 2: audit_ai_readiness

export interface AiReadinessFixture {
  url: string;
  html: string;
  headers?: Record<string, string>;
  status_code?: number;
  robots_txt?: string | null;
  robots_status?: number;
  llms_txt?: string | null;
  llms_status?: number;
  llms_full_txt?: string | null;
  llms_full_status?: number;
  sitemap_xml?: string | null;
  sitemap_status?: number;
}

export interface AuditAiReadinessInput extends BaselineInput {
  url?: string;
  fixture?: AiReadinessFixture;
}

// Tool 3: verify_email_domain

export interface EmailDomainSnapshot {
  mx?: Array<MxRecord | string>;
  txt?: string[];
  dmarc?: string[];
}

export interface VerifyEmailDomainInput extends BaselineInput {
  email?: string;
  domain?: string;
  snapshot?: EmailDomainSnapshot;
  doh_endpoint?: string;
}

// Tool 4: audit_security_headers

export interface SecurityHeadersFixture {
  url: string;
  headers: Record<string, string | string[]>;
  status_code?: number;
  https_redirect_enforced?: boolean;
  http_redirect_status?: number;
  http_redirect_location?: string;
}

export interface AuditSecurityHeadersInput extends BaselineInput {
  url?: string;
  check_https_redirect?: boolean;
  fixture?: SecurityHeadersFixture;
}
