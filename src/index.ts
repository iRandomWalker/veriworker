/**
 * Public TypeScript SDK Barrel Export (`@veriworker/core`).
 */

export type {
  DerivationMode,
  RunVerdict,
  ScrubbedText,
  SeverityLevel,
  TokenCategory,
  TokenVaultSession,
  VaultPatternFile,
  VaultRuleSpec,
  VerifiedClaimDTO,
  WorkerFinding,
  WorkerId,
  WorkerRunRequestDTO,
  WorkerRunResultDTO,
} from "./types/wire.js";

export {
  rehydrateResultFromVault,
  rehydrateTextFromVault,
  tokenizeToVault,
} from "./vault/tokenVault.js";

export { scanClientInput } from "./firewall/scan.js";
export type { ClientFirewallReport } from "./firewall/scan.js";

export {
  extractLocaleNumbers,
  FixedDecimal,
  parseLocaleCurrency,
} from "./math/fixedDecimal.js";
export type {
  ExtractedLocaleSpan,
  ParsedLocaleCurrency,
} from "./math/fixedDecimal.js";

export { verifyClaimSpanClient } from "./verifier/spanVerifier.js";
export type { ClientSpanVerificationResult } from "./verifier/spanVerifier.js";
