/**
 * PQ-Audit Core Math, Cryptographic Primitives & Fail-Closed Security Guards (TypeScript)
 * Bit-for-bit aligned with `lean/PQAuditCore.lean` (35/35 theorems, 0 sorry) and Python `pqaudit`.
 */

export type SurvivalGrade = "A" | "B" | "C" | "D" | "F";
export type TargetType = "bitcoin" | "ethereum" | "solana" | "tls";

export const RISK_BP = {
  TLS_PQ_HSTS: 800,         // 0.08 (2/25)  -> A (92)
  TLS_PQ_NO_HSTS: 1200,     // 0.12 (3/25)  -> A (88)
  SOL_IMMUTABLE_PDA: 1200,  // 0.12 (3/25)  -> A (88)
  ETH_IMMUTABLE_SC: 1500,   // 0.15 (3/20)  -> A (85)
  BTC_P2MR_FRESH: 1800,     // 0.18 (9/50)  -> B (82)
  BTC_P2WPKH_FRESH: 2200,   // 0.22 (11/50) -> B (78)
  ETH_UNSPENT_EOA: 2200,    // 0.22 (11/50) -> B (78)
  EMPTIED_NO_FUNDS: 2800,   // 0.28 (7/25)  -> B (72) + DO NOT REUSE
  BTC_MEMPOOL: 4800,        // 0.48 (12/25) -> C (52)
  TLS_13_CLASSICAL: 6200,   // 0.62 (31/50) -> D (38)
  BTC_P2TR_UNSPENT: 6400,   // 0.64 (16/25) -> D (36)
  SOL_ONCURVE_EOA: 6600,    // 0.66 (33/50) -> D (34)
  ETH_ACTIVE_EOA: 6800,     // 0.68 (17/25) -> D (32)
  TLS_12_ECDHE: 7200,       // 0.72 (18/25) -> D (28)
  BTC_P2PK: 7200,           // 0.72 (18/25) -> D (28)
  BTC_REUSED: 7400,         // 0.74 (37/50) -> D (26)
  TLS_BROKEN: 9200,         // 0.92 (23/25) -> F (8)
  BTC_NONCE_REUSE: 9800,    // 0.98 (49/50) -> F (2)
} as const;

export const EXPOSURE_LABELS: Record<number, string> = {
  0: "PQ_SHIELDED",
  1: "HASH_COMMITTED_UNSPENT",
  2: "MEMPOOL_SHORT_EXPOSURE",
  3: "LONG_EXPOSED_STATIC",
  4: "CLASSICAL_COMPROMISE",
};

/** Exact grade from basis-point risk (0..10000) or decimal risk [0,1]. */
export function riskGrade(risk: number): SurvivalGrade {
  const bp = Math.round(risk * 10000);
  if (bp <= 1500) return "A";
  if (bp <= 3500) return "B";
  if (bp <= 5500) return "C";
  if (bp <= 7500) return "D";
  return "F";
}

/** Conservative integer survival score `S = floor(100 * (1 - R))` (Theorem 2I — exact integer math). */
export function survivalScore(risk: number): number {
  const bp = Math.round(risk * 10000);
  if (bp <= 0) return 100;
  if (bp >= 10000) return 0;
  return Math.floor((10000 - bp) / 100);
}

export async function sha256Hex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return new Uint8Array(digest);
}

// ---------------------------------------------------------------------------
// Fail-Closed Private-Key & Seed-Phrase Rejection Guard
// ---------------------------------------------------------------------------
const WIF_UNCOMPRESSED_RE = /^5[HJK][1-9A-HJ-NP-Za-km-z]{49}$/;
const WIF_COMPRESSED_RE = /^[KL][1-9A-HJ-NP-Za-km-z]{51}$/;
const XPRV_RE = /^(xprv|yprv|zprv|tprv)[1-9A-HJ-NP-Za-km-z]{80,}$/;
const HEX_PRIVKEY_RE = /^(0x)?[0-9a-fA-F]{64}$/;
const PEM_PRIV_RE = /BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE\s+KEY/i;
const SOL_KEYPAIR_JSON_RE = /^\s*\[\s*(\d{1,3}\s*,\s*){63}\d{1,3}\s*\]\s*$/;

export class PrivateKeyRejectedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PrivateKeyRejectedError";
  }
}

export function assertNotSecretMaterial(raw: string): void {
  const s = raw.trim();
  if (!s) {
    throw new Error("Empty input: paste a public BTC/ETH/SOL address or website URL.");
  }
  const words = s.split(/\s+/);
  if (
    [12, 15, 18, 21, 24].includes(words.length) &&
    words.every((w) => /^[a-z]+$/.test(w))
  ) {
    throw new PrivateKeyRejectedError(
      "SECURITY BLOCK: Input resembles a BIP-39 mnemonic seed phrase. PQ-Audit is 100% read-only — NEVER paste seed phrases or private keys."
    );
  }
  if (PEM_PRIV_RE.test(s)) {
    throw new PrivateKeyRejectedError(
      "SECURITY BLOCK: Input contains a PEM PRIVATE KEY. PQ-Audit only inspects public domains/addresses."
    );
  }
  if (XPRV_RE.test(s) || WIF_UNCOMPRESSED_RE.test(s) || WIF_COMPRESSED_RE.test(s)) {
    throw new PrivateKeyRejectedError(
      "SECURITY BLOCK: Input looks like a Bitcoin private key (WIF/xprv). Paste ONLY PUBLIC addresses (1..., 3..., bc1q..., bc1p..., bc1z...)."
    );
  }
  if (HEX_PRIVKEY_RE.test(s)) {
    throw new PrivateKeyRejectedError(
      "SECURITY BLOCK: Input is a 64-hex string (private key / txid). For Ethereum, paste a 40-hex PUBLIC address (0x + 40 hex chars)."
    );
  }
  if (SOL_KEYPAIR_JSON_RE.test(s)) {
    throw new PrivateKeyRejectedError(
      "SECURITY BLOCK: Input looks like a 64-byte Solana JSON keypair. Paste ONLY your Base58 public address."
    );
  }
}

// ---------------------------------------------------------------------------
// Base58, Bitcoin Base58Check & Exact RFC 8032 BigInt Ed25519 Curve Check
// ---------------------------------------------------------------------------
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map<string, bigint>(
  Array.from(BASE58_ALPHABET).map((ch, idx) => [ch, BigInt(idx)])
);

export function b58Decode(s: string): Uint8Array {
  if (!s) throw new Error("Empty Base58 string");
  let num = 0n;
  for (const ch of s) {
    const val = BASE58_MAP.get(ch);
    if (val === undefined) throw new Error(`Invalid Base58 character: ${ch}`);
    num = num * 58n + val;
  }
  let leadingZeros = 0;
  for (const ch of s) {
    if (ch === "1") leadingZeros++;
    else break;
  }
  const hex = num === 0n ? "" : num.toString(16);
  const padded = hex.length % 2 === 1 ? "0" + hex : hex;
  const rawLen = padded.length / 2;
  const out = new Uint8Array(leadingZeros + rawLen);
  for (let i = 0; i < rawLen; i++) {
    out[leadingZeros + i] = parseInt(padded.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

const ED25519_P = (1n << 255n) - 19n;

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

const ED25519_D = ((-121665n * modPow(121666n, ED25519_P - 2n, ED25519_P)) % ED25519_P + ED25519_P) % ED25519_P;
const ED25519_SQRT_M1 = modPow(2n, (ED25519_P - 1n) / 4n, ED25519_P);

/** Exact RFC 8032 §5.1.3 twisted Edwards curve decompression test. */
export function ed25519IsOnCurve(pubkeyBytes: Uint8Array): boolean {
  if (pubkeyBytes.length !== 32) return false;
  const copy = new Uint8Array(pubkeyBytes);
  const signBit = (copy[31] >> 7) & 1;
  copy[31] &= 0x7f;
  let y = 0n;
  for (let i = 31; i >= 0; i--) {
    y = (y << 8n) | BigInt(copy[i]);
  }
  if (y >= ED25519_P) return false;
  const y2 = (y * y) % ED25519_P;
  const u = (y2 - 1n + ED25519_P) % ED25519_P;
  const v = (ED25519_D * y2 + 1n) % ED25519_P;
  if (v === 0n) return false;
  const x2 = (u * modPow(v, ED25519_P - 2n, ED25519_P)) % ED25519_P;
  if (x2 === 0n) return signBit === 0;
  let x = modPow(x2, (ED25519_P + 3n) / 8n, ED25519_P);
  if (((x * x - x2) % ED25519_P + ED25519_P) % ED25519_P !== 0n) {
    x = (x * ED25519_SQRT_M1) % ED25519_P;
  }
  return ((x * x - x2) % ED25519_P + ED25519_P) % ED25519_P === 0n;
}

const BTC_BASE58_RE = /^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$/;
const BTC_BECH32_RE = /^(bc1)[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,71}$/i;
const BTC_P2PK_HEX_RE = /^(04[0-9a-fA-F]{128}|0[23][0-9a-fA-F]{64})$/;
const ETH_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const SOL_ADDR_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const DOMAIN_RE =
  /^(?:https?:\/\/)?([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)(?::(\d{1,5}))?(?:\/.*)?$/;

export async function isValidBtcBase58Check(address: string): Promise<boolean> {
  if (!BTC_BASE58_RE.test(address)) return false;
  try {
    const raw = b58Decode(address);
    if (raw.length !== 25 || (raw[0] !== 0x00 && raw[0] !== 0x05)) return false;
    const h1 = await sha256Bytes(raw.slice(0, 21));
    const h2 = await sha256Bytes(h1);
    return h2[0] === raw[21] && h2[1] === raw[22] && h2[2] === raw[23] && h2[3] === raw[24];
  } catch {
    return false;
  }
}

export function classifyBtcScriptType(address: string): string {
  const addr = address.trim();
  const low = addr.toLowerCase();
  if (BTC_P2PK_HEX_RE.test(addr)) return "P2PK";
  if (addr.startsWith("1")) return "P2PKH";
  if (addr.startsWith("3")) return "P2SH";
  if (low.startsWith("bc1q")) return low.length === 42 ? "P2WPKH" : "P2WSH";
  if (low.startsWith("bc1p")) return "P2TR";
  if (low.startsWith("bc1z")) return "BIP360_P2MR";
  return "UNKNOWN_BTC";
}

export function isEip7702DelegationCode(codeHex: string): boolean {
  const c = (codeHex || "").toLowerCase().trim();
  if (!c.startsWith("0x")) return false;
  const raw = c.slice(2);
  return raw.length === 46 && raw.startsWith("ef0100");
}

export async function detectTargetType(rawInput: string): Promise<{ kind: TargetType; target: string }> {
  assertNotSecretMaterial(rawInput);
  const s = rawInput.trim();
  if (ETH_ADDR_RE.test(s)) return { kind: "ethereum", target: s };
  if (BTC_P2PK_HEX_RE.test(s)) return { kind: "bitcoin", target: s };
  if (BTC_BECH32_RE.test(s)) return { kind: "bitcoin", target: s.toLowerCase() };
  if (await isValidBtcBase58Check(s)) return { kind: "bitcoin", target: s };
  if (s.includes(".") && !s.includes(" ")) {
    const m = DOMAIN_RE.exec(s);
    if (m) {
      const host = m[1].toLowerCase();
      const port = m[2] ? Number(m[2]) : 443;
      if (port < 1 || port > 65535) throw new Error(`Invalid port: ${port}`);
      return { kind: "tls", target: port === 443 ? host : `${host}:${port}` };
    }
  }
  if (SOL_ADDR_RE.test(s)) {
    try {
      const decoded = b58Decode(s);
      if (decoded.length === 32) return { kind: "solana", target: s };
    } catch {
      // fall through
    }
  }
  throw new Error(
    "Unrecognized target. Paste a public Bitcoin (1.../3.../bc1q.../bc1p.../bc1z...), Ethereum (0x...), Solana (Base58) address, or HTTPS website URL."
  );
}

// ---------------------------------------------------------------------------
// DER ECDSA Signature Parser & Duplicate-r Nonce-Reuse Detector (Theorems 1C-1D)
// ---------------------------------------------------------------------------
export interface ECDSASample {
  txid: string;
  rHex: string;
  sHex: string;
}

export function parseDerEcdsaHex(hexStr: string): { rHex: string; sHex: string } | null {
  if (!/^[0-9a-fA-F]+$/.test(hexStr) || hexStr.length < 16 || hexStr.length % 2 !== 0) return null;
  const bytes = new Uint8Array(hexStr.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hexStr.slice(i * 2, i * 2 + 2), 16);
  if (bytes[0] !== 0x30) return null;
  const seqLen = bytes[1];
  if (seqLen + 2 > bytes.length) return null;
  let idx = 2;
  if (idx + 2 > bytes.length || bytes[idx] !== 0x02) return null;
  const rLen = bytes[idx + 1];
  idx += 2;
  if (rLen <= 0 || idx + rLen > bytes.length) return null;
  const rBytes = bytes.slice(idx, idx + rLen);
  idx += rLen;
  if (idx + 2 > bytes.length || bytes[idx] !== 0x02) return null;
  const sLen = bytes[idx + 1];
  idx += 2;
  if (sLen <= 0 || idx + sLen > bytes.length) return null;
  const sBytes = bytes.slice(idx, idx + sLen);

  const toCanonHex = (arr: Uint8Array): string => {
    let start = 0;
    while (start < arr.length - 1 && arr[start] === 0) start++;
    return Array.from(arr.slice(start))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("")
      .padStart(64, "0");
  };
  return { rHex: toCanonHex(rBytes), sHex: toCanonHex(sBytes) };
}

export function auditEcdsaRCollisions(samples: ECDSASample[]) {
  const byR = new Map<string, ECDSASample[]>();
  for (const s of samples) {
    if (/^0+$/.test(s.rHex)) continue;
    const arr = byR.get(s.rHex) ?? [];
    arr.push(s);
    byR.set(s.rHex, arr);
  }
  const collisions: Array<{ r_hex_prefix: string; count: number; txids: string[]; algebraic_branch: string }> = [];
  for (const [rHex, grp] of byR.entries()) {
    if (grp.length < 2) continue;
    const txs = Array.from(new Set(grp.map((g) => g.txid))).sort();
    const ss = Array.from(new Set(grp.map((g) => g.sHex))).sort();
    if (txs.length >= 2 || ss.length >= 2) {
      collisions.push({
        r_hex_prefix: rHex.slice(0, 16) + "...",
        count: grp.length,
        txids: txs.slice(0, 5),
        algebraic_branch: ss.length === 1 ? "low_s_opposite_or_same_s" : "standard_or_low_s",
      });
    }
  }
  return {
    signatures_inspected: samples.length,
    duplicate_r_detected: collisions.length > 0,
    collision_count: collisions.length,
    collisions,
  };
}

// ---------------------------------------------------------------------------
// Surface Result & Minimax Portfolio Aggregator (Theorem 2D/2F/3F)
// ---------------------------------------------------------------------------
export interface SurfaceAuditResult {
  target: string;
  target_type: TargetType;
  grade: SurvivalGrade;
  survival_score: number;
  risk: number;
  exposure_level: number;
  exposure_label: string;
  headline: string;
  plain_english_summary: string;
  cryptographic_basis: string;
  quantum_woo_reality_check: string;
  action_plan: string[];
  details: Record<string, unknown>;
  active: boolean;
  value_weight: number;
  receipt_sha256: string;
}

export async function finalizeSurface(
  partial: Omit<SurfaceAuditResult, "receipt_sha256">
): Promise<SurfaceAuditResult> {
  const receipt = await sha256Hex(JSON.stringify(partial));
  return { ...partial, receipt_sha256: receipt };
}

export async function aggregatePortfolioMinimax(
  surfaces: SurfaceAuditResult[],
  thresholdTau = 0.55
) {
  if (!surfaces.length) throw new Error("Portfolio must contain at least one surface.");
  const active = surfaces.filter((s) => s.active);
  const eff = active.length ? active : surfaces;

  let worst = eff[0];
  for (const s of eff) {
    if (s.risk > worst.risk || (s.risk === worst.risk && s.exposure_level > worst.exposure_level)) {
      worst = s;
    }
  }
  const maxRisk = worst.risk;
  const maxLevel = Math.max(...eff.map((s) => s.exposure_level));
  const k = eff.length;
  const l1 = eff.reduce((acc, s) => acc + s.risk, 0) / k;
  const l2 = Math.sqrt(eff.reduce((acc, s) => acc + s.risk * s.risk, 0) / k);
  const totalVal = eff.reduce((acc, s) => acc + Math.max(0, s.value_weight), 0);
  const exposedVal = eff
    .filter((s) => s.exposure_level >= 3)
    .reduce((acc, s) => acc + Math.max(0, s.value_weight), 0);
  const rhoExp = totalVal > 0 ? exposedVal / totalVal : 0;

  const minimaxVeto = maxRisk > thresholdTau;
  const result = {
    surface_count: surfaces.length,
    active_surface_count: active.length,
    minimax_risk: Number(maxRisk.toFixed(4)),
    minimax_grade: riskGrade(maxRisk),
    minimax_survival_score: survivalScore(maxRisk),
    max_exposure_level: maxLevel,
    max_exposure_label: EXPOSURE_LABELS[maxLevel] ?? "UNKNOWN",
    worst_surface: {
      target: worst.target,
      target_type: worst.target_type,
      grade: worst.grade,
      risk: worst.risk,
      headline: worst.headline,
    },
    exposed_value_ratio_rho: Number(rhoExp.toFixed(6)),
    naive_dashboard_comparison: {
      threshold_tau: thresholdTau,
      l1_mean_risk: Number(l1.toFixed(6)),
      l1_grade: riskGrade(l1),
      l1_silently_missed_breach: minimaxVeto && l1 <= thresholdTau,
      l2_rms_risk: Number(l2.toFixed(6)),
      l2_grade: riskGrade(l2),
      l2_silently_missed_breach: minimaxVeto && l2 <= thresholdTau,
      minimax_veto_triggered: minimaxVeto,
    },
    surfaces,
  };
  const receipt = await sha256Hex(JSON.stringify(result));
  return { ...result, receipt_sha256: receipt };
}
