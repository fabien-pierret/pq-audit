import assert from "node:assert/strict";
import { build } from "esbuild";
import fs from "node:fs";
import path from "node:path";

const rootDir = path.resolve(import.meta.dirname, "..");
const tmpOut = path.join(rootDir, "dist/_test_math.mjs");
fs.mkdirSync(path.dirname(tmpOut), { recursive: true });

await build({
  entryPoints: [path.join(rootDir, "src/math/pqaudit.ts")],
  bundle: true,
  format: "esm",
  platform: "node",
  outfile: tmpOut,
});

const mod = await import(tmpOut);
let passed = 0;
function check(name, cond) {
  assert.ok(cond, `FAIL: ${name}`);
  passed++;
}

// 1. Exact Lean 4 / Python parity on all 18 canonical constants
const expected = [
  ["TLS_PQ_HSTS", "A", 92],
  ["TLS_PQ_NO_HSTS", "A", 88],
  ["SOL_IMMUTABLE_PDA", "A", 88],
  ["ETH_IMMUTABLE_SC", "A", 85],
  ["BTC_P2MR_FRESH", "B", 82],
  ["BTC_P2WPKH_FRESH", "B", 78],
  ["ETH_UNSPENT_EOA", "B", 78],
  ["EMPTIED_NO_FUNDS", "B", 72],
  ["BTC_MEMPOOL", "C", 52],
  ["TLS_13_CLASSICAL", "D", 38],
  ["BTC_P2TR_UNSPENT", "D", 36],
  ["SOL_ONCURVE_EOA", "D", 34],
  ["ETH_ACTIVE_EOA", "D", 32],
  ["TLS_12_ECDHE", "D", 28],
  ["BTC_P2PK", "D", 28],
  ["BTC_REUSED", "D", 26],
  ["TLS_BROKEN", "F", 8],
  ["BTC_NONCE_REUSE", "F", 2],
];
for (const [k, g, s] of expected) {
  const r = mod.RISK_BP[k] / 10000;
  check(`grade(${k})==${g}`, mod.riskGrade(r) === g);
  check(`score(${k})==${s}`, mod.survivalScore(r) === s);
}

// 2. Theorem 2I floor boundary regression (0.154 -> 84 Grade B, 0.754 -> 24 Grade F)
check("floor 0.154 == 84", mod.survivalScore(0.154) === 84 && mod.riskGrade(0.154) === "B");
check("floor 0.754 == 24", mod.survivalScore(0.754) === 24 && mod.riskGrade(0.754) === "F");

// 3. Fail-closed private-key / seed guard
for (const secret of [
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
  "0x" + "ab".repeat(32),
  "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
]) {
  let blocked = false;
  try {
    mod.assertNotSecretMaterial(secret);
  } catch (e) {
    blocked = e instanceof mod.PrivateKeyRejectedError;
  }
  check(`blocks secret (${secret.slice(0, 12)})`, blocked);
}

// 4. Target detection (BTC Base58Check vs Solana System Program!)
check("BTC Genesis", (await mod.detectTargetType("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")).kind === "bitcoin");
check("Solana 1111...", (await mod.detectTargetType("11111111111111111111111111111111")).kind === "solana");
check("ETH vitalik", (await mod.detectTargetType("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045")).kind === "ethereum");
check("TLS domain", (await mod.detectTargetType("https://Cloudflare.com/abc")).target === "cloudflare.com");

// 5. EIP-7702 & RFC 8032 Ed25519 curve verification
check("EIP-7702 0xef0100", mod.isEip7702DelegationCode("0xef0100" + "11".repeat(20)) === true);
check("Normal contract not 7702", mod.isEip7702DelegationCode("0x60806040") === false);
check("Solana PDA off-curve", mod.ed25519IsOnCurve(mod.b58Decode("5Q544fKrFoe6tsEbD7S8EmxGTJYAKtTVhAW5Q5pge4j1")) === false);
check("Solana Treasury on-curve", mod.ed25519IsOnCurve(mod.b58Decode("9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM")) === true);

// 6. DER ECDSA duplicate-r collision detection
const der = mod.parseDerEcdsaHex("300c02041234567802040abcdef001");
check("DER parsed", der !== null && der.rHex.endsWith("12345678"));
const col = mod.auditEcdsaRCollisions([
  { txid: "tx1", rHex: der.rHex, sHex: der.sHex },
  { txid: "tx2", rHex: der.rHex, sHex: der.sHex },
]);
check("ECDSA low-S dup-r caught", col.duplicate_r_detected === true && col.collision_count === 1);

// 7. Theorem 2F Minimax vs L1/L2 dilution blindness
const sClean = await mod.finalizeSurface({
  target: "edge.corp.com", target_type: "tls", grade: "A", survival_score: 92, risk: 0.08,
  exposure_level: 0, exposure_label: "PQ_SHIELDED", headline: "ok", plain_english_summary: "ok",
  cryptographic_basis: "ok", quantum_woo_reality_check: "ok", action_plan: [], details: {}, active: true, value_weight: 1,
});
const sBroken = await mod.finalizeSurface({
  target: "legacy.corp.com", target_type: "tls", grade: "F", survival_score: 8, risk: 0.92,
  exposure_level: 4, exposure_label: "CLASSICAL_COMPROMISE", headline: "broken", plain_english_summary: "broken",
  cryptographic_basis: "broken", quantum_woo_reality_check: "broken", action_plan: [], details: {}, active: true, value_weight: 1,
});
const agg = await mod.aggregatePortfolioMinimax([sClean, sClean, sClean, sBroken], 0.55);
check("Minimax catches F while L1 & L2 miss", agg.minimax_grade === "F" && agg.naive_dashboard_comparison.l1_silently_missed_breach && agg.naive_dashboard_comparison.l2_silently_missed_breach);

fs.rmSync(tmpOut, { force: true });
console.log(`=== PASS: ${passed}/${passed} TypeScript <-> Python <-> Lean 4 parity assertions green ===`);
