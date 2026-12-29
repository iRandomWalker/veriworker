/**
 * Exact Base-10 `BigInt` Fixed-Point Financial Arithmetic & Multi-Locale Currency Parser (`@veriworker/core`).
 *
 * Pure Strict TypeScript (`0` runtime dependencies, `0` IEEE-754 floating-point drift):
 *  - Represents decimals at fixed `10^-6` micro-unit scale using ECMAScript `BigInt`.
 *  - Parses US (`$14,820.50`), EU/LatAm (`€1.240,50`, `1 240,50 €`, `R$ 3.450,00`),
 *    Swiss (`CHF 1'240.50`), Indian Lakh/Crore (`₹1,25,000.50`), and accounting negatives (`($149.00)`).
 */

const SCALE_DIGITS = 6;
const SCALE_FACTOR = 1_000_000n;

const SYMBOL_TO_CURRENCY: Readonly<Record<string, string>> = {
  "$": "USD",
  "US$": "USD",
  "CA$": "CAD",
  "C$": "CAD",
  "A$": "AUD",
  "AU$": "AUD",
  "S$": "SGD",
  "MX$": "MXN",
  "€": "EUR",
  "£": "GBP",
  "₹": "INR",
  "R$": "BRL",
  "₦": "NGN",
  "₱": "PHP",
  "¥": "JPY",
  "₩": "KRW",
  "CHF": "CHF",
  "KES": "KES",
  "MXN": "MXN",
  "CAD": "CAD",
  "AUD": "AUD",
  "SGD": "SGD",
  "KRW": "KRW",
  "USD": "USD",
  "EUR": "EUR",
  "GBP": "GBP",
  "INR": "INR",
  "BRL": "BRL",
  "NGN": "NGN",
  "PHP": "PHP",
  "JPY": "JPY",
};

const CURRENCY_PREFIX_RE =
  /^\s*(\()?\s*([-+])?\s*(US\$|CA\$|AU\$|MX\$|R\$|A\$|S\$|C\$|CHF|USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|KES|MXN|CAD|AUD|SGD|KRW|[$€£₹₦₱¥₩])?\s*([-+])?\s*([0-9][0-9.,' \u00A0]*[0-9]|[0-9]+)\s*(USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|CHF|KES|MXN|CAD|AUD|SGD|KRW|[$€£₹₦₱¥₩])?\s*(\))?\s*$/;

const SPAN_NUM_RE =
  /(?:(?<![\w\d])[-+]\s*)?(?:(?:US\$|CA\$|AU\$|MX\$|R\$|A\$|S\$|C\$|CHF|USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|KES|MXN|CAD|AUD|SGD|KRW|[$€£₹₦₱¥₩])\s*)?[-+]?(?:\d{1,3}(?:,\d{2})*,\d{3}(?:\.\d+)?|\d{1,3}(?:[.,' \u00A0]\d{3})+(?:[.,]\d+)?|\d+(?:[.,]\d+)?)(?:\s*(?:USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|CHF|KES|MXN|CAD|AUD|SGD|KRW|[$€£₹₦₱¥₩]))?/g;

export interface ParsedLocaleCurrency {
  readonly value: FixedDecimal;
  readonly currency: string;
  readonly rawToken: string;
}

export interface ExtractedLocaleSpan {
  readonly value: FixedDecimal;
  readonly currency: string;
  readonly startChar: number;
  readonly endChar: number;
}

function pow10BigInt(exp: number): bigint {
  let out = 1n;
  for (let i = 0; i < exp; i += 1) {
    out *= 10n;
  }
  return out;
}

function divRoundHalfUp(numerator: bigint, denominator: bigint): bigint {
  if (denominator === 0n) {
    throw new RangeError("Division by zero in FixedDecimal");
  }
  const neg = (numerator < 0n) !== (denominator < 0n);
  const absNum = numerator < 0n ? -numerator : numerator;
  const absDen = denominator < 0n ? -denominator : denominator;
  const q = absNum / absDen;
  const r = absNum % absDen;
  const rounded = r * 2n >= absDen ? q + 1n : q;
  return neg ? -rounded : rounded;
}

export class FixedDecimal {
  readonly micros: bigint;

  private constructor(micros: bigint) {
    this.micros = micros;
  }

  static fromMicros(micros: bigint): FixedDecimal {
    return new FixedDecimal(micros);
  }

  static fromString(raw: string): FixedDecimal {
    const trimmed = raw.trim();
    if (!/^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$/.test(trimmed)) {
      throw new SyntaxError(`Invalid decimal literal: ${raw}`);
    }
    const neg = trimmed.startsWith("-");
    const unsigned =
      trimmed.startsWith("-") || trimmed.startsWith("+")
        ? trimmed.slice(1)
        : trimmed;
    const dotIdx = unsigned.indexOf(".");
    const intStr = dotIdx >= 0 ? unsigned.slice(0, dotIdx) || "0" : unsigned;
    const fracRaw = dotIdx >= 0 ? unsigned.slice(dotIdx + 1) : "";

    let scaledFrac = 0n;
    if (fracRaw.length <= SCALE_DIGITS) {
      const padded = fracRaw.padEnd(SCALE_DIGITS, "0");
      scaledFrac = BigInt(padded);
    } else {
      const head = BigInt(fracRaw.slice(0, SCALE_DIGITS));
      const nextDigit = fracRaw.charCodeAt(SCALE_DIGITS) - 48;
      scaledFrac = nextDigit >= 5 ? head + 1n : head;
    }

    const total = BigInt(intStr) * SCALE_FACTOR + scaledFrac;
    return new FixedDecimal(neg && total !== 0n ? -total : total);
  }

  add(other: FixedDecimal): FixedDecimal {
    return new FixedDecimal(this.micros + other.micros);
  }

  sub(other: FixedDecimal): FixedDecimal {
    return new FixedDecimal(this.micros - other.micros);
  }

  mul(other: FixedDecimal): FixedDecimal {
    return new FixedDecimal(
      divRoundHalfUp(this.micros * other.micros, SCALE_FACTOR)
    );
  }

  div(other: FixedDecimal): FixedDecimal {
    return new FixedDecimal(
      divRoundHalfUp(this.micros * SCALE_FACTOR, other.micros)
    );
  }

  abs(): FixedDecimal {
    return new FixedDecimal(this.micros < 0n ? -this.micros : this.micros);
  }

  negate(): FixedDecimal {
    return new FixedDecimal(-this.micros);
  }

  round(places = 2): FixedDecimal {
    if (!Number.isInteger(places) || places < 0 || places > SCALE_DIGITS) {
      throw new RangeError("round() places must be an integer between 0 and 6");
    }
    const factor = pow10BigInt(SCALE_DIGITS - places);
    return new FixedDecimal(divRoundHalfUp(this.micros, factor) * factor);
  }

  equals(other: FixedDecimal): boolean {
    return this.micros === other.micros;
  }

  withinTolerance(other: FixedDecimal, tolerance: FixedDecimal): boolean {
    return this.sub(other).abs().micros <= tolerance.abs().micros;
  }

  toFixed(places = 2): string {
    const rounded = this.round(places);
    const neg = rounded.micros < 0n;
    const absVal = neg ? -rounded.micros : rounded.micros;
    const intPart = absVal / SCALE_FACTOR;
    if (places === 0) {
      return `${neg ? "-" : ""}${intPart.toString()}`;
    }
    const fracFull = (absVal % SCALE_FACTOR).toString().padStart(SCALE_DIGITS, "0");
    return `${neg ? "-" : ""}${intPart.toString()}.${fracFull.slice(0, places)}`;
  }

  toString(): string {
    const neg = this.micros < 0n;
    const absVal = neg ? -this.micros : this.micros;
    const intPart = absVal / SCALE_FACTOR;
    const rem = absVal % SCALE_FACTOR;
    if (rem === 0n) {
      return `${neg ? "-" : ""}${intPart.toString()}`;
    }
    const fracTrimmed = rem
      .toString()
      .padStart(SCALE_DIGITS, "0")
      .replace(/0+$/, "");
    const minTwo =
      fracTrimmed.length === 1 && rem % 10_000n === 0n
        ? `${fracTrimmed}0`
        : fracTrimmed;
    return `${neg ? "-" : ""}${intPart.toString()}.${minTwo}`;
  }
}

function normalizeNumericBody(rawDigits: string): FixedDecimal {
  const cleaned = rawDigits
    .replace(/\u00A0/g, " ")
    .replace(/'/g, "")
    .trim()
    .replace(/ /g, "");
  const hasDot = cleaned.includes(".");
  const hasComma = cleaned.includes(",");

  let normalized = cleaned;
  if (hasDot && hasComma) {
    const lastDot = cleaned.lastIndexOf(".");
    const lastComma = cleaned.lastIndexOf(",");
    normalized =
      lastComma > lastDot
        ? cleaned.replace(/\./g, "").replace(/,/g, ".")
        : cleaned.replace(/,/g, "");
  } else if (hasComma && !hasDot) {
    const parts = cleaned.split(",");
    const p0 = parts[0] ?? "";
    const p1 = parts[1] ?? "";
    if (parts.length === 2 && p0 === "0") {
      normalized = `0.${p1}`;
    } else if (parts.length === 2 && p1.length !== 3) {
      normalized = cleaned.replace(/,/g, ".");
    } else {
      normalized = cleaned.replace(/,/g, "");
    }
  } else if (hasDot && !hasComma) {
    const parts = cleaned.split(".");
    if (parts.length > 2) {
      normalized = cleaned.replace(/\./g, "");
    }
  }
  return FixedDecimal.fromString(normalized);
}

export function parseLocaleCurrency(
  raw: string,
  defaultCurrency = "USD"
): ParsedLocaleCurrency | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const m = CURRENCY_PREFIX_RE.exec(trimmed);
  if (!m) return null;

  const openParen = m[1];
  const signCh = m[2];
  const preSym = m[3];
  const innerSignCh = m[4];
  const body = m[5];
  const postSym = m[6];
  const closeParen = m[7];

  if (Boolean(openParen) !== Boolean(closeParen)) return null;
  if (signCh && innerSignCh) return null;
  if (!body) return null;

  let val: FixedDecimal;
  try {
    val = normalizeNumericBody(body);
  } catch {
    return null;
  }

  const effSign = signCh ?? innerSignCh;
  const isNeg = effSign === "-" || Boolean(openParen && closeParen);
  if (isNeg && val.micros !== 0n) {
    val = val.abs().negate();
  }

  const sym = (preSym ?? postSym ?? "").trim();
  const fallback = defaultCurrency !== "AUTO" ? defaultCurrency : "USD";
  const currency = SYMBOL_TO_CURRENCY[sym] ?? fallback;

  return { value: val, currency, rawToken: trimmed };
}

export function extractLocaleNumbers(
  text: string,
  defaultCurrency = "USD"
): readonly ExtractedLocaleSpan[] {
  if (!text) return [];
  const out: ExtractedLocaleSpan[] = [];
  const rx = new RegExp(SPAN_NUM_RE.source, SPAN_NUM_RE.flags);
  let match: RegExpExecArray | null = rx.exec(text);

  while (match !== null) {
    let tok = match[0] ?? "";
    let start = match.index;
    let end = start + tok.length;

    const before = text.slice(Math.max(0, start - 8), start);
    const after = text.slice(end, Math.min(text.length, end + 2));
    if (!(before.includes("[") && after.includes("]"))) {
      if (
        start > 0 &&
        end < text.length &&
        text[start - 1] === "(" &&
        text[end] === ")"
      ) {
        tok = `(${tok})`;
        start -= 1;
        end += 1;
      }
      const parsed = parseLocaleCurrency(tok, defaultCurrency);
      if (parsed !== null) {
        out.push({
          value: parsed.value,
          currency: parsed.currency,
          startChar: start,
          endChar: end,
        });
      }
    }
    match = rx.exec(text);
  }
  return out;
}
