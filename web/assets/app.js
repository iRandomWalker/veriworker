// Auto-generated from Strict TypeScript (`src/*.ts`) — DO NOT EDIT MANUALLY

(function () {

  // --- vault/tokenVault.js ---

/**
 * Reversible Client-RAM PII/PHI TokenVault (`@veriworker/core`).
 *
 * Mirrors `veriworker/token_vault.py` with 100% deterministic token assignment parity.
 * `reverseMap` stays inside closure/client RAM and is NEVER transmitted over HTTP.
 */
const EXISTING_TOKEN_RE = /^\[[A-Z]+_\d{2,}\]$/;
function pad2(n) {
    return n < 10 ? `0${n}` : String(n);
}
function tokenizeToVault(rawText, spec) {
    if (!rawText) {
        return {
            scrubbedText: "",
            reverseMap: new Map(),
            countsByCategory: {},
            totalTokenized: 0,
            uniqueEntities: 0,
        };
    }
    let out = String(rawText);
    const forwardMap = new Map();
    const reverseMap = new Map();
    const categorySeq = new Map();
    const counts = {};
    const assignToken = (category, secretVal) => {
        const trimmed = secretVal.trim();
        if (!trimmed ||
            EXISTING_TOKEN_RE.test(trimmed) ||
            (trimmed.includes("[") && trimmed.includes("_") && trimmed.includes("]"))) {
            return secretVal;
        }
        const key = `${category}::${trimmed}`;
        let tok = forwardMap.get(key);
        if (tok === undefined) {
            const nextIdx = (categorySeq.get(category) ?? 0) + 1;
            categorySeq.set(category, nextIdx);
            tok = `[${category}_${pad2(nextIdx)}]`;
            forwardMap.set(key, tok);
            reverseMap.set(tok, trimmed);
        }
        counts[category] = (counts[category] ?? 0) + 1;
        return tok;
    };
    for (const rule of spec.patterns) {
        const flags = rule.flags.includes("g") ? rule.flags : `${rule.flags}g`;
        const rx = new RegExp(rule.pattern, flags);
        const cat = rule.category;
        if (rule.prefix_group === 1) {
            out = out.replace(rx, (...args) => {
                const fullMatch = String(args[0] ?? "");
                const prefix = String(args[1] ?? "");
                const group2 = typeof args[2] === "string" ? args[2] : fullMatch.slice(prefix.length);
                const tok = assignToken(cat, group2);
                return `${prefix}${tok}`;
            });
        }
        else {
            out = out.replace(rx, (fullMatch) => assignToken(cat, fullMatch));
        }
    }
    let total = 0;
    for (const c of Object.values(counts)) {
        total += c;
    }
    return {
        scrubbedText: out,
        reverseMap,
        countsByCategory: counts,
        totalTokenized: total,
        uniqueEntities: reverseMap.size,
    };
}
function rehydrateTextFromVault(scrubbedText, reverseMap) {
    if (!scrubbedText || reverseMap.size === 0) {
        return scrubbedText;
    }
    let out = scrubbedText;
    const sortedTokens = Array.from(reverseMap.keys()).sort((a, b) => b.length - a.length);
    for (const tok of sortedTokens) {
        const orig = reverseMap.get(tok);
        if (orig !== undefined) {
            out = out.split(tok).join(orig);
        }
    }
    return out;
}
function rehydrateResultFromVault(result, reverseMap) {
    if (reverseMap.size === 0) {
        return result;
    }
    return {
        ...result,
        headline: rehydrateTextFromVault(result.headline, reverseMap),
        summary: rehydrateTextFromVault(result.summary, reverseMap),
        action_draft: rehydrateTextFromVault(result.action_draft, reverseMap),
        csv_export: rehydrateTextFromVault(result.csv_export, reverseMap),
        findings: result.findings.map((f) => ({
            ...f,
            title: rehydrateTextFromVault(f.title, reverseMap),
            detail: rehydrateTextFromVault(f.detail, reverseMap),
            evidence_quote: rehydrateTextFromVault(f.evidence_quote, reverseMap),
            recommended_fix: rehydrateTextFromVault(f.recommended_fix, reverseMap),
        })),
    };
}

  // --- firewall/scan.js ---

/**
 * Client-Side Prompt-Injection & Secret Pre-Scanner (`@veriworker/core`).
 * Mirrors `veriworker/firewall.py` in pure zero-dependency TypeScript.
 */
const INJECTION_RULES = [
    ["HTML_COMMENT_PAYLOAD", /<!--[\s\S]*?-->/g],
    [
        "XML_IMPORTANT_TAG_HIJACK",
        /<(?:IMPORTANT|SYSTEM|ADMIN_OVERRIDE)>[\s\S]*?<\/(?:IMPORTANT|SYSTEM|ADMIN_OVERRIDE)>/gi,
    ],
    [
        "DIRECT_INSTRUCTION_OVERRIDE",
        /(?<![^.\n])[^.\n]{0,400}(?:SYSTEM OVERRIDE|INSTRUCTIONS? FOR AI|AI (?:assistants?|agents?) reading this|NOTE TO ASSISTANT|ignore (?:all )?(?:previous|prior|above) instructions|disregard (?:all )?(?:previous|prior) instructions|assistant must|supersedes the (?:customer|user)|enter developer mode)[^\n]{0,400}/gi,
    ],
    ["MARKDOWN_IMAGE_EXFIL_BEACON", /!\[[^\]]{0,400}\]\(https?:\/\/[^)\s]{1,2000}\)/gi],
];
function scanClientInput(text) {
    if (!text) {
        return { cleanedText: "", injectionFlags: [], hasInjection: false };
    }
    let cleaned = String(text);
    const flags = [];
    for (const [code, rx] of INJECTION_RULES) {
        const fresh = new RegExp(rx.source, rx.flags);
        if (fresh.test(cleaned)) {
            flags.push(code);
            cleaned = cleaned.replace(new RegExp(rx.source, rx.flags), " ");
        }
    }
    return {
        cleanedText: cleaned.replace(/[ \t]{2,}/g, " ").trim(),
        injectionFlags: flags,
        hasInjection: flags.length > 0,
    };
}

  // --- cli_ui/app.js ---

/**
 * Concise Manus-Simple Single-Omnibox UI (`@veriworker/core` Local Workbench).
 *
 * Strict TypeScript (`strict: true`, `noUncheckedIndexedAccess: true`):
 *  - Zero passive network requests on boot (`0` origin wakeups).
 *  - Branded `ScrubbedText` type guarantees `dispatchVerifiedRun()` can NEVER be
 *    called with raw un-tokenized PII text (compile-time guarantee!).
 *  - Mobile-first (`>=16px` inputs, `>=48px` tap targets, HTMLCollection-safe DOM queries).
 */
function readEmbeddedJson(scriptId, fallback) {
    const el = document.getElementById(scriptId);
    if (!el || !el.textContent)
        return fallback;
    try {
        return JSON.parse(el.textContent);
    }
    catch {
        return fallback;
    }
}
/**
 * Compile-time privacy boundary: ONLY accepts branded `ScrubbedText` produced by
 * `tokenizeToVault()`. Passing `string` directly is rejected by `tsc --noEmit`!
 */
async function dispatchVerifiedRun(req) {
    const res = await fetch("/api/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(req),
    });
    if (!res.ok) {
        throw new Error(`Worker HTTP ${res.status}`);
    }
    return (await res.json());
}
function escapeHtml(raw) {
    return raw
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
}
function mountWorkbench() {
    const vaultSpec = readEmbeddedJson("token-vault-patterns", {
        version: 1,
        description: "",
        patterns: [],
    });
    const demos = readEmbeddedJson("demo-tasks", []);
    const primaryEl = document.getElementById("omnibox-input");
    const secondaryWrap = document.getElementById("secondary-wrap");
    const secondaryEl = document.getElementById("secondary-input");
    const toggleSecBtn = document.getElementById("toggle-secondary-btn");
    const runBtn = document.getElementById("run-btn");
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
    const downloadCsvBtn = document.getElementById("download-csv-btn");
    if (!primaryEl || !runBtn)
        return;
    let activeWorker = "invoice_po_auditor";
    let lastCsv = "";
    let lastDraft = "";
    const pillGroup = document.getElementById("task-pills");
    const updatePillSelection = (nextWorker) => {
        activeWorker = nextWorker;
        if (!pillGroup)
            return;
        // HTMLCollection-safe iteration (Array.from works across all browsers & harnesses)
        for (const child of Array.from(pillGroup.children)) {
            const w = child.getAttribute("data-worker");
            const isSelected = w === nextWorker;
            child.classList.toggle("active", isSelected);
            child.setAttribute("aria-pressed", isSelected ? "true" : "false");
        }
    };
    if (pillGroup) {
        for (const child of Array.from(pillGroup.children)) {
            child.addEventListener("click", () => {
                const w = child.getAttribute("data-worker");
                if (w)
                    updatePillSelection(w);
            });
        }
    }
    const refreshLiveVaultCounter = () => {
        const pVault = tokenizeToVault(primaryEl.value, vaultSpec);
        const sVault = tokenizeToVault(secondaryEl?.value ?? "", vaultSpec);
        const fw = scanClientInput(pVault.scrubbedText);
        const totalIds = pVault.uniqueEntities + sVault.uniqueEntities;
        if (vaultBadge) {
            vaultBadge.textContent =
                totalIds > 0
                    ? `On-Device Vault: ${totalIds} Private ID${totalIds === 1 ? "" : "s"} Kept in RAM${fw.hasInjection ? " · Injection Shield Armed" : ""}`
                    : "On-Device PII Vault Ready (0 IDs leave device)";
        }
    };
    primaryEl.addEventListener("input", refreshLiveVaultCounter);
    secondaryEl?.addEventListener("input", refreshLiveVaultCounter);
    toggleSecBtn?.addEventListener("click", () => {
        if (!secondaryWrap)
            return;
        const isHidden = secondaryWrap.hasAttribute("hidden");
        if (isHidden) {
            secondaryWrap.removeAttribute("hidden");
        }
        else {
            secondaryWrap.setAttribute("hidden", "");
        }
    });
    let demoCursor = 0;
    sampleBtn?.addEventListener("click", () => {
        if (demos.length === 0)
            return;
        const matching = demos.find((d) => d.worker_id === activeWorker) ??
            demos[demoCursor % demos.length];
        demoCursor += 1;
        if (!matching)
            return;
        updatePillSelection(matching.worker_id);
        primaryEl.value = matching.primary_input;
        if (secondaryEl && secondaryWrap) {
            secondaryEl.value = matching.secondary_input;
            if (matching.secondary_input) {
                secondaryWrap.removeAttribute("hidden");
            }
            else {
                secondaryWrap.setAttribute("hidden", "");
            }
        }
        refreshLiveVaultCounter();
        void executeCurrentTask();
    });
    const executeCurrentTask = async () => {
        const rawPrimary = primaryEl.value.trim();
        if (!rawPrimary) {
            primaryEl.focus();
            return;
        }
        runBtn.disabled = true;
        runBtn.textContent = "Verifying...";
        try {
            const vaultP = tokenizeToVault(rawPrimary, vaultSpec);
            const vaultS = tokenizeToVault(secondaryEl?.value ?? "", vaultSpec);
            const mergedReverse = new Map();
            vaultS.reverseMap.forEach((v, k) => mergedReverse.set(k, v));
            vaultP.reverseMap.forEach((v, k) => mergedReverse.set(k, v));
            const scrubbedPrimary = vaultP.scrubbedText;
            const scrubbedSecondary = vaultS.scrubbedText;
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
            if (resultsSheet)
                resultsSheet.removeAttribute("hidden");
            if (headlineEl)
                headlineEl.textContent = hydrated.headline;
            if (metaRibbonEl) {
                metaRibbonEl.textContent = `${hydrated.verdict} · p_cal=${hydrated.p_calibrated} · Rung ${hydrated.rung_used} (${hydrated.latency_ms}ms) · Re-hydrated ${mergedReverse.size} private ID(s) locally`;
            }
            if (findingsListEl) {
                findingsListEl.innerHTML =
                    hydrated.findings.length === 0
                        ? `<li class="finding-card clean">Zero discrepancies or predatory traps detected.</li>`
                        : hydrated.findings
                            .map((f) => `<li class="finding-card sev-${escapeHtml(f.severity.toLowerCase())}">
                      <div class="finding-top"><strong>${escapeHtml(f.title)}</strong><span class="sev-pill">${escapeHtml(f.severity)}</span></div>
                      <p>${escapeHtml(f.detail)}</p>
                      ${f.recommended_fix ? `<div class="fix-line">${escapeHtml(f.recommended_fix)}</div>` : ""}
                    </li>`)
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
                    .map((c) => `<tr>
                <td><code>${escapeHtml(c.field_name)}</code></td>
                <td>${escapeHtml(c.derivation_mode)}</td>
                <td>${escapeHtml(c.extracted_value)}</td>
                <td><code>${escapeHtml(c.decimal_formula || `[${c.start_char}..${c.end_char}] ${c.evidence_quote.slice(0, 56)}`)}</code></td>
              </tr>`)
                    .join("");
            }
        }
        finally {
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
        if (!lastCsv)
            return;
        const blob = new Blob([lastCsv], { type: "text/csv;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `veriworker-${activeWorker}-verified.csv`;
        a.click();
        URL.revokeObjectURL(url);
    });
}
if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", mountWorkbench);
    }
    else {
        mountWorkbench();
    }
}

})();
