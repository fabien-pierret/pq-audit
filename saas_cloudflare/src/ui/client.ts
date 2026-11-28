/**
 * Strict-CSP Client Controller for pq.wallstreetdebug.com (/app.js)
 * - Local fail-closed private-key / seed-phrase guard (runs BEFORE any fetch!)
 * - Live single-target & multi-asset minimax stack scanning
 * - Zero-dependency pure-JS PDF 1.4 SME Compliance Report generator
 * - Zero-dependency Canvas 1200x630 shareable X survival card generator
 */

import { assertNotSecretMaterial } from "../math/pqaudit.ts";
import type { SurfaceAuditResult } from "../math/pqaudit.ts";

interface PortfolioAuditResponse {
  surface_count: number;
  active_surface_count: number;
  minimax_risk: number;
  minimax_grade: string;
  minimax_survival_score: number;
  max_exposure_label: string;
  worst_surface: { target: string; target_type: string; grade: string; risk: number; headline: string };
  exposed_value_ratio_rho: number;
  naive_dashboard_comparison: {
    threshold_tau: number;
    l1_mean_risk: number;
    l1_grade: string;
    l1_silently_missed_breach: boolean;
    l2_rms_risk: number;
    l2_grade: string;
    l2_silently_missed_breach: boolean;
    minimax_veto_triggered: boolean;
  };
  surfaces: SurfaceAuditResult[];
  receipt_sha256: string;
}

let lastSingle: SurfaceAuditResult | null = null;
let lastPortfolio: PortfolioAuditResponse | null = null;

function $(id: string): HTMLElement {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing DOM element #${id}`);
  return el;
}

function showError(msg: string): void {
  const box = $("error-box");
  box.textContent = msg;
  box.classList.remove("hidden");
}

function clearError(): void {
  const box = $("error-box");
  box.textContent = "";
  box.classList.add("hidden");
}

function setGradeBadge(el: HTMLElement, grade: string): void {
  el.className = `grade-badge grade-${grade}`;
}

function renderSingleResult(res: SurfaceAuditResult): void {
  lastSingle = res;
  $("portfolio-result").classList.add("hidden");
  $("single-result").classList.remove("hidden");

  setGradeBadge($("res-badge"), res.grade);
  $("res-grade").textContent = res.grade;
  $("res-score").textContent = `${res.survival_score}/100`;
  $("res-target").textContent = `${res.target_type.toUpperCase()}  ·  ${res.target}  ·  ${res.exposure_label}`;
  $("res-headline").textContent = res.headline;
  $("res-summary").textContent = res.plain_english_summary;
  $("res-reality").textContent = res.quantum_woo_reality_check;
  $("res-basis").textContent = `Formal Basis: ${res.cryptographic_basis} | Receipt SHA-256: ${res.receipt_sha256}`;

  const ol = $("res-actions");
  ol.replaceChildren();
  for (const step of res.action_plan) {
    const li = document.createElement("li");
    li.textContent = step;
    ol.appendChild(li);
  }

  const kv = $("res-kv");
  kv.replaceChildren();
  const entries: Array<[string, string]> = [
    ["Survival Grade", `${res.grade} (${res.survival_score}/100)`],
    ["Normalized Risk R", res.risk.toFixed(2)],
    ["Exposure Level", `${res.exposure_level} (${res.exposure_label})`],
  ];
  for (const [k, v] of Object.entries(res.details)) {
    if (v === null || v === undefined || v === "") continue;
    const formatted = typeof v === "object" ? JSON.stringify(v) : String(v);
    entries.push([k.replace(/_/g, " "), formatted]);
  }
  entries.push(["Receipt SHA-256", res.receipt_sha256.slice(0, 24) + "..."]);
  for (const [k, v] of entries) {
    const card = document.createElement("div");
    card.className = "kv-item";
    const dk = document.createElement("div");
    dk.className = "kv-k";
    dk.textContent = k;
    const dv = document.createElement("div");
    dv.className = "kv-v";
    dv.textContent = v;
    card.append(dk, dv);
    kv.appendChild(card);
  }
}

function renderPortfolioResult(res: PortfolioAuditResponse): void {
  lastPortfolio = res;
  $("single-result").classList.add("hidden");
  $("portfolio-result").classList.remove("hidden");

  setGradeBadge($("port-badge"), res.minimax_grade);
  $("port-grade").textContent = res.minimax_grade;
  $("port-score").textContent = `${res.minimax_survival_score}/100`;
  $("port-headline").textContent = `Worst Surface Veto: ${res.worst_surface.target} (Grade ${res.worst_surface.grade})`;
  $("port-summary").textContent = `${res.surface_count} surfaces audited (${res.active_surface_count} active). Exposed value/surface share rho_exp = ${(res.exposed_value_ratio_rho * 100).toFixed(1)}%. Receipt: ${res.receipt_sha256.slice(0, 16)}...`;

  const cmp = res.naive_dashboard_comparison;
  const blindNote =
    cmp.l1_silently_missed_breach || cmp.l2_silently_missed_breach
      ? `THEOREM 2F BLINDNESS DETECTED: A naive enterprise L1 average reports Grade ${cmp.l1_grade} (${cmp.l1_mean_risk.toFixed(2)}) and L2 RMS reports Grade ${cmp.l2_grade} (${cmp.l2_rms_risk.toFixed(2)}), silently masking the critical breach on ${res.worst_surface.target}! PQ-Audit Minimax L∞ enforces Grade ${res.minimax_grade}.`
      : `Dashboard comparison: L1 Mean = ${cmp.l1_mean_risk.toFixed(2)} (Grade ${cmp.l1_grade}), L2 RMS = ${cmp.l2_rms_risk.toFixed(2)} (Grade ${cmp.l2_grade}), PQ-Audit Minimax L∞ = ${res.minimax_risk.toFixed(2)} (Grade ${res.minimax_grade}).`;
  $("port-blindness").textContent = blindNote;

  const tbody = $("port-tbody");
  tbody.replaceChildren();
  for (const s of res.surfaces) {
    const tr = document.createElement("tr");
    const cells = [s.target, s.target_type.toUpperCase(), `Grade ${s.grade}`, `${s.survival_score}/100`, s.headline];
    for (const c of cells) {
      const td = document.createElement("td");
      td.textContent = c;
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
}

// ---------------------------------------------------------------------------
// Zero-Dependency Pure-JS PDF 1.4 Generator (SME Post-Quantum Compliance Dossier)
// ---------------------------------------------------------------------------
function sanitizePdfText(str: string): string {
  return str
    .replace(/[^\x20-\x7E]/g, "-")
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)");
}

function wrapLines(text: string, maxChars = 84): string[] {
  const words = text.split(/\s+/);
  const lines: string[] = [];
  let cur = "";
  for (const w of words) {
    if ((cur + " " + w).trim().length > maxChars) {
      if (cur) lines.push(cur);
      cur = w;
    } else {
      cur = (cur + " " + w).trim();
    }
  }
  if (cur) lines.push(cur);
  return lines;
}

function buildCompliancePdfBytes(title: string, lines: string[]): Uint8Array {
  const cmds: string[] = [];
  cmds.push("0.04 0.06 0.10 rg 0 742 612 50 re f");
  cmds.push("BT /F2 15 Tf 1 1 1 rg 42 762 Td (" + sanitizePdfText(title) + ") Tj ET");
  cmds.push("BT /F1 8.5 Tf 0.65 0.85 0.78 rg 42 749 Td (PQ-AUDIT FORMALLY VERIFIED POST-QUANTUM COMPLIANCE CERTIFICATE  |  https://pq.wallstreetdebug.com) Tj ET");

  let y = 716;
  for (const rawLine of lines) {
    if (y < 54) break;
    const isHeader = rawLine.startsWith("## ");
    const clean = isHeader ? rawLine.slice(3) : rawLine;
    if (isHeader) {
      y -= 6;
      cmds.push("0.06 0.45 0.35 rg");
      cmds.push(`BT /F2 11 Tf 42 ${y} Td (${sanitizePdfText(clean)}) Tj ET`);
      y -= 15;
    } else if (clean === "---") {
      cmds.push(`0.82 0.85 0.90 RG 0.6 w 42 ${y + 4} m 570 ${y + 4} l S`);
      y -= 10;
    } else {
      cmds.push("0.10 0.13 0.18 rg");
      for (const wrapped of wrapLines(clean, 86)) {
        if (y < 54) break;
        cmds.push(`BT /F1 9.5 Tf 42 ${y} Td (${sanitizePdfText(wrapped)}) Tj ET`);
        y -= 13;
      }
    }
  }

  cmds.push("0.45 0.50 0.58 rg");
  cmds.push("BT /F1 8 Tf 42 30 Td (Lean 4.36.0 Certificate: 35/35 theorems, 0 sorry, SHA-256 ece453e90a305b33... | Read-only audit, zero secrets touched.) Tj ET");

  const stream = cmds.join("\n");
  const objs: string[] = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n",
    "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
    `6 0 obj\n<< /Length ${stream.length} >>\nstream\n${stream}\nendstream\nendobj\n`,
  ];

  let pdf = "%PDF-1.4\n";
  const offsets: number[] = [0];
  for (const o of objs) {
    offsets.push(pdf.length);
    pdf += o;
  }
  const xrefPos = pdf.length;
  pdf += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i++) {
    pdf += String(offsets[i]).padStart(10, "0") + " 00000 n \n";
  }
  pdf += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return new TextEncoder().encode(pdf);
}

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function downloadSinglePdf(res: SurfaceAuditResult): void {
  const lines: string[] = [
    `Audit Date (UTC): ${new Date().toISOString()}`,
    `Audited Target:   ${res.target} [${res.target_type.toUpperCase()}]`,
    `Survival Grade:   GRADE ${res.grade}  (${res.survival_score} / 100)  |  Normalized Risk R = ${res.risk.toFixed(2)}`,
    `Exposure State:   Level ${res.exposure_level} — ${res.exposure_label}`,
    "---",
    "## Executive Verdict",
    res.headline,
    res.plain_english_summary,
    "---",
    "## Cryptographic Reality Check (NIST IR 8547 / RFC 10024 / Zero Hype)",
    res.quantum_woo_reality_check,
    `Formal Verification Basis: ${res.cryptographic_basis}`,
    "---",
    "## Step-by-Step Remediation Plan",
    ...res.action_plan.map((s, i) => `${i + 1}. ${s}`),
    "---",
    "## Verified Telemetry & Audit Receipt",
    ...Object.entries(res.details)
      .filter(([, v]) => v !== null && v !== undefined && v !== "" && typeof v !== "object")
      .slice(0, 8)
      .map(([k, v]) => `- ${k}: ${String(v)}`),
    `Deterministic SHA-256 Receipt: ${res.receipt_sha256}`,
  ];
  const bytes = buildCompliancePdfBytes("PQ-Audit Post-Quantum Compliance Report", lines);
  const safeName = res.target.replace(/[^a-zA-Z0-9.-]/g, "_").slice(0, 36);
  triggerDownload(new Blob([bytes.buffer as ArrayBuffer], { type: "application/pdf" }), `PQ-Audit-Compliance-${safeName}.pdf`);
}

function downloadPortfolioPdf(res: PortfolioAuditResponse): void {
  const cmp = res.naive_dashboard_comparison;
  const lines: string[] = [
    `Audit Date (UTC):   ${new Date().toISOString()}`,
    `Minimax Grade:      GRADE ${res.minimax_grade} (${res.minimax_survival_score} / 100)  |  Risk = ${res.minimax_risk.toFixed(2)}`,
    `Worst Surface Veto: ${res.worst_surface.target} [${res.worst_surface.target_type.toUpperCase()}] -> Grade ${res.worst_surface.grade}`,
    `Surfaces Audited:   ${res.surface_count} total (${res.active_surface_count} active) | Exposed Ratio rho_exp = ${(res.exposed_value_ratio_rho * 100).toFixed(1)}%`,
    "---",
    "## Theorem 2F Dashboard Comparison (Minimax L_inf vs Naive Averages)",
    `PQ-Audit Minimax L_inf: ${res.minimax_risk.toFixed(2)} (Grade ${res.minimax_grade}, veto=${cmp.minimax_veto_triggered})`,
    `Naive L1 Mean Score:    ${cmp.l1_mean_risk.toFixed(2)} (Grade ${cmp.l1_grade}, missed_breach=${cmp.l1_silently_missed_breach})`,
    `Naive L2 RMS Score:     ${cmp.l2_rms_risk.toFixed(2)} (Grade ${cmp.l2_grade}, missed_breach=${cmp.l2_silently_missed_breach})`,
    "---",
    "## Individual Surface Breakdown",
    ...res.surfaces.slice(0, 12).map((s) => `[Grade ${s.grade} | ${s.survival_score}/100] ${s.target} (${s.target_type.toUpperCase()}): ${s.headline}`),
    "---",
    `Deterministic Portfolio Receipt SHA-256: ${res.receipt_sha256}`,
  ];
  const bytes = buildCompliancePdfBytes("PQ-Audit Full-Stack SME Minimax Compliance Dossier", lines);
  triggerDownload(new Blob([bytes.buffer as ArrayBuffer], { type: "application/pdf" }), "PQ-Audit-SME-FullStack-Compliance.pdf");
}

function downloadShareCardPng(res: SurfaceAuditResult): void {
  const canvas = document.createElement("canvas");
  canvas.width = 1200;
  canvas.height = 630;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const palette: Record<string, string> = {
    A: "#10b981",
    B: "#3b82f6",
    C: "#f59e0b",
    D: "#f97316",
    F: "#ef4444",
  };
  const accent = palette[res.grade] ?? "#10b981";

  ctx.fillStyle = "#090b10";
  ctx.fillRect(0, 0, 1200, 630);
  ctx.fillStyle = accent;
  ctx.fillRect(0, 0, 18, 630);

  ctx.fillStyle = "#94a3b8";
  ctx.font = "bold 24px -apple-system, sans-serif";
  ctx.fillText("PQ-AUDIT  ·  POST-QUANTUM & CRYPTANALYSIS SURVIVAL REPORT", 58, 66);

  // Grade badge box
  ctx.fillStyle = "#111827";
  ctx.strokeStyle = accent;
  ctx.lineWidth = 4;
  ctx.beginPath();
  ctx.roundRect(58, 110, 210, 210, 24);
  ctx.fill();
  ctx.stroke();

  ctx.fillStyle = accent;
  ctx.font = "bold 124px -apple-system, sans-serif";
  ctx.textAlign = "center";
  ctx.fillText(res.grade, 163, 242);
  ctx.fillStyle = "#e2e8f0";
  ctx.font = "bold 28px -apple-system, sans-serif";
  ctx.fillText(`${res.survival_score} / 100`, 163, 294);
  ctx.textAlign = "left";

  // Target & Headline
  ctx.fillStyle = "#64748b";
  ctx.font = "bold 22px ui-monospace, monospace";
  const shortTarget = res.target.length > 42 ? res.target.slice(0, 20) + "..." + res.target.slice(-16) : res.target;
  ctx.fillText(`${res.target_type.toUpperCase()}  |  ${shortTarget}`, 310, 152);

  ctx.fillStyle = "#f8fafc";
  ctx.font = "bold 36px -apple-system, sans-serif";
  let y = 212;
  for (const ln of wrapLines(res.headline, 36).slice(0, 2)) {
    ctx.fillText(ln, 310, y);
    y += 46;
  }

  ctx.fillStyle = "#cbd5e1";
  ctx.font = "22px -apple-system, sans-serif";
  let sy = 376;
  for (const ln of wrapLines(res.plain_english_summary, 74).slice(0, 3)) {
    ctx.fillText(ln, 58, sy);
    sy += 34;
  }

  ctx.fillStyle = "#171c2b";
  ctx.fillRect(58, 520, 1084, 64);
  ctx.fillStyle = "#6ee7b7";
  ctx.font = "bold 20px ui-monospace, monospace";
  ctx.fillText(`pq.wallstreetdebug.com  ·  Lean 4.36.0 Verified (35 Theorems, 0 sorry)  ·  100% Read-Only`, 82, 559);

  canvas.toBlob((blob) => {
    if (blob) triggerDownload(blob, `PQ-Audit-Card-Grade-${res.grade}.png`);
  }, "image/png");
}

// ---------------------------------------------------------------------------
// Wire Event Listeners (100% Strict CSP)
// ---------------------------------------------------------------------------
async function runSingleScan(rawTarget: string): Promise<void> {
  clearError();
  try {
    assertNotSecretMaterial(rawTarget);
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
    return;
  }
  const btn = $("scan-btn") as HTMLButtonElement;
  btn.disabled = true;
  btn.textContent = "Scanning...";
  try {
    const resp = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: rawTarget.trim() }),
    });
    const data = (await resp.json()) as SurfaceAuditResult & { error?: string };
    if (!resp.ok || data.error) {
      showError(data.error ?? `Scan failed (HTTP ${resp.status})`);
      return;
    }
    renderSingleResult(data);
  } catch (err) {
    showError(`Network error: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Scan Now →";
  }
}

async function runPortfolioScan(rawText: string): Promise<void> {
  clearError();
  const lines = rawText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length < 2) {
    showError("Enter at least 2 public addresses or website URLs (one per line).");
    return;
  }
  if (lines.length > 10) {
    showError("Free edge portfolio mode supports up to 10 targets per request.");
    return;
  }
  for (const ln of lines) {
    try {
      assertNotSecretMaterial(ln);
    } catch (err) {
      showError(err instanceof Error ? err.message : String(err));
      return;
    }
  }
  const btn = $("portfolio-btn") as HTMLButtonElement;
  btn.disabled = true;
  btn.textContent = "Auditing Stack...";
  try {
    const resp = await fetch("/api/portfolio", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ targets: lines, tau: 0.55 }),
    });
    const data = (await resp.json()) as PortfolioAuditResponse & { error?: string };
    if (!resp.ok || data.error) {
      showError(data.error ?? `Portfolio audit failed (HTTP ${resp.status})`);
      return;
    }
    renderPortfolioResult(data);
  } catch (err) {
    showError(`Network error: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Audit Full Stack →";
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const tabSingle = $("tab-single");
  const tabPort = $("tab-portfolio");
  const scanForm = $("scan-form");
  const portForm = $("portfolio-form");
  const targetInput = $("target-input") as HTMLInputElement;
  const portInput = $("portfolio-input") as HTMLTextAreaElement;

  tabSingle.addEventListener("click", () => {
    tabSingle.classList.add("active");
    tabPort.classList.remove("active");
    scanForm.classList.remove("hidden");
    portForm.classList.add("hidden");
    clearError();
  });

  tabPort.addEventListener("click", () => {
    tabPort.classList.add("active");
    tabSingle.classList.remove("active");
    portForm.classList.remove("hidden");
    scanForm.classList.add("hidden");
    clearError();
  });

  scanForm.addEventListener("submit", (e) => {
    e.preventDefault();
    void runSingleScan(targetInput.value);
  });

  portForm.addEventListener("submit", (e) => {
    e.preventDefault();
    void runPortfolioScan(portInput.value);
  });

  document.querySelectorAll<HTMLButtonElement>(".demo-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      const val = btn.dataset.demo ?? "";
      tabSingle.click();
      targetInput.value = val;
      void runSingleScan(val);
    });
  });

  $("btn-download-pdf").addEventListener("click", () => {
    if (lastSingle) downloadSinglePdf(lastSingle);
  });

  $("btn-port-pdf").addEventListener("click", () => {
    if (lastPortfolio) downloadPortfolioPdf(lastPortfolio);
  });

  $("btn-download-card").addEventListener("click", () => {
    if (lastSingle) downloadShareCardPng(lastSingle);
  });

  $("btn-share-x").addEventListener("click", () => {
    if (!lastSingle) return;
    const shortT =
      lastSingle.target_type === "tls"
        ? lastSingle.target
        : `${lastSingle.target.slice(0, 6)}...${lastSingle.target.slice(-4)}`;
    const text =
      `Just ran a read-only post-quantum survival check on ${shortT} (${lastSingle.target_type.toUpperCase()}):\n\n` +
      `Grade ${lastSingle.grade} (${lastSingle.survival_score}/100) — ${lastSingle.headline}\n\n` +
      `Check your own public wallet or website in 5s (zero hype, Lean 4 verified): https://pq.wallstreetdebug.com`;
    window.open(`https://x.com/intent/tweet?text=${encodeURIComponent(text)}`, "_blank", "noopener");
  });

  $("btn-copy-json").addEventListener("click", async () => {
    if (!lastSingle) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(lastSingle, null, 2));
      $("btn-copy-json").textContent = "Copied Receipt!";
      setTimeout(() => {
        $("btn-copy-json").textContent = "Copy Verified JSON Receipt";
      }, 1800);
    } catch {
      showError("Clipboard permission denied.");
    }
  });
});
