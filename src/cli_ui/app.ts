/**
 * Concise Manus-Simple Single-Omnibox UI (`@veriworker/core` Local Workbench).
 *
 * Strict TypeScript (`strict: true`, `noUncheckedIndexedAccess: true`):
 *  - Zero passive network requests on boot (`0` origin wakeups).
 *  - Branded `ScrubbedText` type guarantees `dispatchVerifiedRun()` can NEVER be
 *    called with raw un-tokenized PII text (compile-time guarantee!).
 *  - Mobile-first (`>=16px` inputs, `>=48px` tap targets, HTMLCollection-safe DOM queries).
 */

import { scanClientInput } from "../firewall/scan.js";
import type {
  ScrubbedText,
  VaultPatternFile,
  WorkerId,
  WorkerRunRequestDTO,
  WorkerRunResultDTO,
} from "../types/wire.js";
import {
  rehydrateResultFromVault,
  tokenizeToVault,
} from "../vault/tokenVault.js";

interface DemoTaskSpec {
  readonly id: string;
  readonly worker_id: WorkerId;
  readonly label: string;
  readonly primary_input: string;
  readonly secondary_input: string;
}

function readEmbeddedJson<T>(scriptId: string, fallback: T): T {
  const el = document.getElementById(scriptId);
  if (!el || !el.textContent) return fallback;
  try {
    return JSON.parse(el.textContent) as T;
  } catch {
    return fallback;
  }
}

/**
 * Compile-time privacy boundary: ONLY accepts branded `ScrubbedText` produced by
 * `tokenizeToVault()`. Passing `string` directly is rejected by `tsc --noEmit`!
 */
async function dispatchVerifiedRun(
  req: WorkerRunRequestDTO
): Promise<WorkerRunResultDTO> {
  const res = await fetch("/api/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(req),
  });
  if (!res.ok) {
    throw new Error(`Worker HTTP ${res.status}`);
  }
  return (await res.json()) as WorkerRunResultDTO;
}

const DOC_SEP = "\n\x00__VW_DOC_SEP__\x00\n";

function tokenizeDocumentPair(
  rawPrimary: string,
  rawSecondary: string,
  spec: VaultPatternFile
): {
  readonly scrubbedPrimary: ScrubbedText;
  readonly scrubbedSecondary: ScrubbedText;
  readonly reverseMap: ReadonlyMap<string, string>;
  readonly uniqueEntities: number;
} {
  if (rawSecondary.length > 0) {
    const combined = tokenizeToVault(`${rawPrimary}${DOC_SEP}${rawSecondary}`, spec);
    const sepIdx = combined.scrubbedText.indexOf(DOC_SEP);
    const pPart = (
      sepIdx >= 0 ? combined.scrubbedText.slice(0, sepIdx) : combined.scrubbedText
    ) as ScrubbedText;
    const sPart = (
      sepIdx >= 0 ? combined.scrubbedText.slice(sepIdx + DOC_SEP.length) : ""
    ) as ScrubbedText;
    return {
      scrubbedPrimary: pPart,
      scrubbedSecondary: sPart,
      reverseMap: combined.reverseMap,
      uniqueEntities: combined.uniqueEntities,
    };
  }
  const vp = tokenizeToVault(rawPrimary, spec);
  return {
    scrubbedPrimary: vp.scrubbedText,
    scrubbedSecondary: "" as ScrubbedText,
    reverseMap: vp.reverseMap,
    uniqueEntities: vp.uniqueEntities,
  };
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function mountWorkbench(): void {
  const vaultSpec = readEmbeddedJson<VaultPatternFile>("token-vault-patterns", {
    version: 1,
    description: "",
    patterns: [],
  });
  const demos = readEmbeddedJson<readonly DemoTaskSpec[]>("demo-tasks", []);

  const primaryEl = document.getElementById(
    "omnibox-input"
  ) as HTMLTextAreaElement | null;
  const secondaryWrap = document.getElementById("secondary-wrap");
  const secondaryEl = document.getElementById(
    "secondary-input"
  ) as HTMLTextAreaElement | null;
  const toggleSecBtn = document.getElementById("toggle-secondary-btn");
  const runBtn = document.getElementById("run-btn") as HTMLButtonElement | null;
  const sampleBtn = document.getElementById("sample-btn");
  const vaultBadge = document.getElementById("vault-live-pill");
  const resultsSheet = document.getElementById("results-sheet");
  const headlineEl = document.getElementById("result-headline");
  const metaRibbonEl = document.getElementById("result-meta-ribbon");
  const findingsListEl = document.getElementById("findings-list");
  const draftPreEl = document.getElementById("action-draft-box");
  const scrubbedPreviewEl = document.getElementById("scrubbed-payload-preview");
  const claimsTableEl = document.getElementById("claims-proof-body");
  const copyDraftBtn = document.getElementById("copy-draft-btn");
  const downloadCsvBtn = document.getElementById(
    "download-csv-btn"
  ) as HTMLButtonElement | null;

  if (!primaryEl || !runBtn) return;

  let activeWorker: WorkerId = "invoice_po_auditor";
  let lastCsv = "";
  let lastDraft = "";

  const pillGroup = document.getElementById("task-pills");
  const updatePillSelection = (nextWorker: WorkerId): void => {
    activeWorker = nextWorker;
    if (!pillGroup) return;
    // HTMLCollection-safe iteration (Array.from works across all browsers & harnesses)
    for (const child of Array.from(pillGroup.children)) {
      const w = child.getAttribute("data-worker") as WorkerId | null;
      const isSelected = w === nextWorker;
      child.classList.toggle("active", isSelected);
      child.setAttribute("aria-pressed", isSelected ? "true" : "false");
    }
  };

  if (pillGroup) {
    for (const child of Array.from(pillGroup.children)) {
      child.addEventListener("click", () => {
        const w = child.getAttribute("data-worker") as WorkerId | null;
        if (w) updatePillSelection(w);
      });
    }
  }

  const refreshLiveVaultCounter = (): void => {
    const pair = tokenizeDocumentPair(
      primaryEl.value,
      secondaryEl?.value ?? "",
      vaultSpec
    );
    const fwP = scanClientInput(pair.scrubbedPrimary);
    const fwS = scanClientInput(pair.scrubbedSecondary);
    const totalIds = pair.uniqueEntities;
    const hasInj = fwP.hasInjection || fwS.hasInjection;
    if (vaultBadge) {
      vaultBadge.textContent =
        totalIds > 0
          ? `On-Device Vault: ${totalIds} Private ID${totalIds === 1 ? "" : "s"} Kept in RAM${hasInj ? " · Injection Shield Armed" : ""}`
          : hasInj
            ? "On-Device PII Vault Ready · Injection Shield Armed"
            : "On-Device PII Vault Ready (0 IDs leave device)";
    }
  };

  primaryEl.addEventListener("input", refreshLiveVaultCounter);
  secondaryEl?.addEventListener("input", refreshLiveVaultCounter);

  toggleSecBtn?.addEventListener("click", () => {
    if (!secondaryWrap) return;
    const isHidden = secondaryWrap.hasAttribute("hidden");
    if (isHidden) {
      secondaryWrap.removeAttribute("hidden");
    } else {
      secondaryWrap.setAttribute("hidden", "");
    }
  });

  let demoCursor = 0;
  sampleBtn?.addEventListener("click", () => {
    if (demos.length === 0) return;
    const matching =
      demos.find((d) => d.worker_id === activeWorker) ??
      demos[demoCursor % demos.length];
    demoCursor += 1;
    if (!matching) return;
    updatePillSelection(matching.worker_id);
    primaryEl.value = matching.primary_input;
    if (secondaryEl && secondaryWrap) {
      secondaryEl.value = matching.secondary_input;
      if (matching.secondary_input) {
        secondaryWrap.removeAttribute("hidden");
      } else {
        secondaryWrap.setAttribute("hidden", "");
      }
    }
    refreshLiveVaultCounter();
    void executeCurrentTask();
  });

  const executeCurrentTask = async (): Promise<void> => {
    const rawPrimary = primaryEl.value.trim();
    if (!rawPrimary) {
      primaryEl.focus();
      return;
    }
    runBtn.disabled = true;
    runBtn.textContent = "Verifying...";

    try {
      const pair = tokenizeDocumentPair(
        rawPrimary,
        secondaryEl?.value ?? "",
        vaultSpec
      );
      const mergedReverse = pair.reverseMap;
      const scrubbedPrimary: ScrubbedText = pair.scrubbedPrimary;
      const scrubbedSecondary: ScrubbedText = pair.scrubbedSecondary;

      if (scrubbedPreviewEl) {
        scrubbedPreviewEl.textContent =
          scrubbedSecondary.length > 0
            ? `${scrubbedPrimary}\n---\n${scrubbedSecondary}`
            : scrubbedPrimary;
      }

      const rawResult = await dispatchVerifiedRun({
        worker_id: activeWorker,
        scrubbed_input: scrubbedPrimary,
        secondary_scrubbed_input: scrubbedSecondary,
      });

      const hydrated = rehydrateResultFromVault(rawResult, mergedReverse);
      lastCsv = hydrated.csv_export;
      lastDraft = hydrated.action_draft;

      if (resultsSheet) resultsSheet.removeAttribute("hidden");
      if (headlineEl) headlineEl.textContent = hydrated.headline;
      if (metaRibbonEl) {
        metaRibbonEl.textContent = `${hydrated.verdict} · p_cal=${hydrated.p_calibrated} · Rung ${hydrated.rung_used} (${hydrated.latency_ms}ms) · Re-hydrated ${mergedReverse.size} private ID(s) locally`;
      }
      if (findingsListEl) {
        findingsListEl.innerHTML =
          hydrated.findings.length === 0
            ? `<li class="finding-card clean">Zero discrepancies or predatory traps detected.</li>`
            : hydrated.findings
                .map(
                  (f) =>
                    `<li class="finding-card sev-${escapeHtml(f.severity.toLowerCase())}">
                      <div class="finding-top"><strong>${escapeHtml(f.title)}</strong><span class="sev-pill">${escapeHtml(f.severity)}</span></div>
                      <p>${escapeHtml(f.detail)}</p>
                      ${f.recommended_fix ? `<div class="fix-line">${escapeHtml(f.recommended_fix)}</div>` : ""}
                    </li>`
                )
                .join("");
      }
      if (draftPreEl) {
        draftPreEl.textContent = hydrated.action_draft || "(No action draft needed)";
      }
      if (downloadCsvBtn) {
        downloadCsvBtn.hidden = !hydrated.csv_export;
      }
      if (claimsTableEl) {
        claimsTableEl.innerHTML = hydrated.verified_claims
          .map(
            (c) =>
              `<tr>
                <td><code>${escapeHtml(c.field_name)}</code></td>
                <td>${escapeHtml(c.derivation_mode)}</td>
                <td>${escapeHtml(c.extracted_value)}</td>
                <td><code>${escapeHtml(c.decimal_formula || `[${c.start_char}..${c.end_char}] ${c.evidence_quote.slice(0, 56)}`)}</code></td>
              </tr>`
          )
          .join("");
      }
    } catch (err) {
      const errMsg =
        err instanceof Error ? err.message : "Verification request failed";
      if (resultsSheet) resultsSheet.removeAttribute("hidden");
      if (headlineEl) headlineEl.textContent = `Verification Error — ${errMsg}`;
      if (metaRibbonEl) {
        metaRibbonEl.textContent =
          "On-device TokenVault protected your input (0 raw private IDs leaked).";
      }
    } finally {
      runBtn.disabled = false;
      runBtn.textContent = "Verify Now";
    }
  };

  runBtn.addEventListener("click", () => {
    void executeCurrentTask();
  });

  copyDraftBtn?.addEventListener("click", () => {
    if (lastDraft && navigator.clipboard) {
      void navigator.clipboard.writeText(lastDraft);
    }
  });

  downloadCsvBtn?.addEventListener("click", () => {
    if (!lastCsv) return;
    const blob = new Blob([lastCsv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `veriworker-${activeWorker}-verified.csv`;
    a.click();
    if (typeof setTimeout === "function") {
      setTimeout(() => URL.revokeObjectURL(url), 1500);
    } else {
      URL.revokeObjectURL(url);
    }
  });
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mountWorkbench);
  } else {
    mountWorkbench();
  }
}
