/**
 * Client-Side Fail-Closed Character-Span & `FixedDecimal` Claim Grounding Verifier (`@veriworker/core`).
 *
 * Mirrors `veriworker/byte_verifier.py` in pure zero-dependency Strict TypeScript.
 */

import { extractLocaleNumbers, FixedDecimal } from "../math/fixedDecimal.js";
import type { VerifiedClaimDTO } from "../types/wire.js";

export interface ClientSpanVerificationResult {
  readonly isVerified: boolean;
  readonly status: "VERIFIED" | "REJECTED_UNGROUNDED";
  readonly rejectionReason: string | null;
}

const DEFAULT_TOLERANCE = FixedDecimal.fromString("0.01");

export function verifyClaimSpanClient(
  sourceText: string,
  claim: Pick<
    VerifiedClaimDTO,
    | "derivation_mode"
    | "numeric_value"
    | "currency_or_unit"
    | "evidence_quote"
    | "start_char"
    | "end_char"
  >,
  tolerance: FixedDecimal = DEFAULT_TOLERANCE,
  minQuoteChars = 2
): ClientSpanVerificationResult {
  let targetNum: FixedDecimal | null = null;
  if (claim.numeric_value !== null && claim.numeric_value !== "") {
    try {
      targetNum = FixedDecimal.fromString(claim.numeric_value);
    } catch {
      return {
        isVerified: false,
        status: "REJECTED_UNGROUNDED",
        rejectionReason: "non_finite_numeric_target",
      };
    }
  }

  if (claim.derivation_mode !== "SPAN_QUOTE") {
    return {
      isVerified: false,
      status: "REJECTED_UNGROUNDED",
      rejectionReason: `unsupported_client_derivation_mode:${claim.derivation_mode}`,
    };
  }

  if (!sourceText) {
    return {
      isVerified: false,
      status: "REJECTED_UNGROUNDED",
      rejectionReason: "empty_source_text",
    };
  }

  const start = claim.start_char;
  const end = claim.end_char;
  if (!Number.isInteger(start) || !Number.isInteger(end)) {
    return {
      isVerified: false,
      status: "REJECTED_UNGROUNDED",
      rejectionReason: "non_integer_offsets",
    };
  }
  if (start < 0 || end <= start || end > sourceText.length) {
    return {
      isVerified: false,
      status: "REJECTED_UNGROUNDED",
      rejectionReason: `out_of_bounds_offsets:${start}:${end}:len=${sourceText.length}`,
    };
  }

  const quote = claim.evidence_quote;
  if (!quote || quote.trim().length < minQuoteChars) {
    return {
      isVerified: false,
      status: "REJECTED_UNGROUNDED",
      rejectionReason: "quote_too_short",
    };
  }

  if (sourceText.slice(start, end) !== quote) {
    return {
      isVerified: false,
      status: "REJECTED_UNGROUNDED",
      rejectionReason: "slice_mismatch_against_source_text",
    };
  }

  if (targetNum !== null) {
    const parsedNums = extractLocaleNumbers(quote, claim.currency_or_unit);
    const matched = parsedNums.some((item) =>
      item.value.withinTolerance(targetNum, tolerance)
    );
    if (!matched) {
      return {
        isVerified: false,
        status: "REJECTED_UNGROUNDED",
        rejectionReason: `numeric_value_not_in_quote:claimed=${claim.numeric_value}`,
      };
    }
  }

  return {
    isVerified: true,
    status: "VERIFIED",
    rejectionReason: null,
  };
}
