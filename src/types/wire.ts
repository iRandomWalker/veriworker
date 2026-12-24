/**
 * Shared Wire Contract & Branded Privacy Types for VeriWorker OSS (`@veriworker/core`).
 *
 * `ScrubbedText` is a compile-time branded type: passing an un-scrubbed raw string
 * to any network/API dispatch function fails TypeScript compilation (`tsc --noEmit`).
 */

export type ScrubbedText = string & { readonly __brand: "ScrubbedText" };

export type WorkerId =
  | "invoice_po_auditor"
  | "contract_sow_redliner"
  | "statement_reconciler";

export type RunVerdict =
  | "SETTLED_VERIFIED"
  | "QUARANTINED_INJECTION"
  | "ABSTAINED_NEEDS_HUMAN";

export type DerivationMode = "SPAN_QUOTE" | "DECIMAL_FORMULA";

export type SeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type TokenCategory =
  | "PERSON"
  | "EMAIL"
  | "PHONE"
  | "TAXID"
  | "IBAN"
  | "GOVID"
  | "CARD"
  | "ACCT"
  | "ADDR"
  | "DATE"
  | "IP"
  | "URL";

export interface VaultRuleSpec {
  readonly name: string;
  readonly category: TokenCategory;
  readonly pattern: string;
  readonly flags: string;
  readonly prefix_group: 0 | 1;
}

export interface VaultPatternFile {
  readonly version: number;
  readonly description: string;
  readonly patterns: readonly VaultRuleSpec[];
}

export interface TokenVaultSession {
  readonly scrubbedText: ScrubbedText;
  /** Held strictly in browser/client RAM — NEVER serialized into network payloads */
  readonly reverseMap: ReadonlyMap<string, string>;
  readonly countsByCategory: Readonly<Record<string, number>>;
  readonly totalTokenized: number;
  readonly uniqueEntities: number;
}

export interface WorkerFinding {
  readonly code: string;
  readonly severity: SeverityLevel;
  readonly title: string;
  readonly detail: string;
  readonly delta_amount: string | null;
  readonly currency: string;
  readonly evidence_quote: string;
  readonly start_char: number;
  readonly end_char: number;
  readonly recommended_fix: string;
}

export interface VerifiedClaimDTO {
  readonly field_name: string;
  readonly extracted_value: string;
  readonly derivation_mode: DerivationMode;
  readonly numeric_value: string | null;
  readonly currency_or_unit: string;
  readonly evidence_quote: string;
  readonly start_char: number;
  readonly end_char: number;
  readonly decimal_formula: string;
}

export interface WorkerRunRequestDTO {
  readonly worker_id: WorkerId;
  readonly scrubbed_input: ScrubbedText;
  readonly secondary_scrubbed_input?: ScrubbedText;
  readonly currency_hint?: string;
  readonly provider_mode?: string;
}

export interface WorkerRunResultDTO {
  readonly worker_id: WorkerId;
  readonly verdict: RunVerdict;
  readonly headline: string;
  readonly summary: string;
  readonly rung_used: number;
  readonly provider_used: string;
  readonly p_calibrated: number;
  readonly verified_claims_count: number;
  readonly rejected_claims_count: number;
  readonly total_delta_amount: string;
  readonly currency: string;
  readonly injection_flags: readonly string[];
  readonly findings: readonly WorkerFinding[];
  readonly verified_claims: readonly VerifiedClaimDTO[];
  readonly action_draft: string;
  readonly csv_export: string;
  readonly abstention_reasons: readonly string[];
  readonly latency_ms: number;
  readonly zero_raw_pii_verified: boolean;
}
