"""PQ-Audit Core — Exact Rational Minimax Calculus, Cryptographic Primitives & Safety Guards.

Bit-for-bit aligned with `lean/PQAuditCore.lean` (35/35 theorems, 0 sorry) and
`saas_cloudflare/src/math/pqaudit.ts`.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import asdict, dataclass, field
from fractions import Fraction
from typing import Any, Dict, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Canonical Risk Constants (EXACT Rationals matching lean/PQAuditCore.lean §5)
# ---------------------------------------------------------------------------
RISK_CONSTANTS_FRAC: Dict[str, Fraction] = {
    "TLS_PQ_HSTS": Fraction(2, 25),       # 0.08 — Grade A (score 92)
    "TLS_PQ_NO_HSTS": Fraction(3, 25),    # 0.12 — Grade A (score 88)
    "SOL_IMMUTABLE_PDA": Fraction(3, 25), # 0.12 — Grade A (score 88)
    "ETH_IMMUTABLE_SC": Fraction(3, 20),  # 0.15 — Grade A (score 85)
    "BTC_P2MR_FRESH": Fraction(9, 50),    # 0.18 — Grade B (score 82)
    "BTC_P2WPKH_FRESH": Fraction(11, 50), # 0.22 — Grade B (score 78)
    "ETH_UNSPENT_EOA": Fraction(11, 50),  # 0.22 — Grade B (score 78)
    "EMPTIED_NO_FUNDS": Fraction(7, 25),  # 0.28 — Grade B (score 72) + DO NOT REUSE
    "BTC_MEMPOOL": Fraction(12, 25),      # 0.48 — Grade C (score 52)
    "TLS_13_CLASSICAL": Fraction(31, 50), # 0.62 — Grade D (score 38)
    "BTC_P2TR_UNSPENT": Fraction(16, 25), # 0.64 — Grade D (score 36)
    "SOL_ONCURVE_EOA": Fraction(33, 50),  # 0.66 — Grade D (score 34)
    "ETH_ACTIVE_EOA": Fraction(17, 25),   # 0.68 — Grade D (score 32)
    "TLS_12_ECDHE": Fraction(18, 25),     # 0.72 — Grade D (score 28)
    "BTC_P2PK": Fraction(18, 25),         # 0.72 — Grade D (score 28)
    "BTC_REUSED": Fraction(37, 50),       # 0.74 — Grade D (score 26)
    "TLS_BROKEN": Fraction(23, 25),       # 0.92 — Grade F (score 8)
    "BTC_NONCE_REUSE": Fraction(49, 50),  # 0.98 — Grade F (score 2)
}

RISK_CONSTANTS: Dict[str, float] = {k: float(v) for k, v in RISK_CONSTANTS_FRAC.items()}

GRADE_THRESHOLDS: Tuple[Tuple[Fraction, str], ...] = (
    (Fraction(3, 20), "A"),   # <= 0.15 -> S >= 85
    (Fraction(7, 20), "B"),   # <= 0.35 -> S >= 65
    (Fraction(11, 20), "C"),  # <= 0.55 -> S >= 45
    (Fraction(15, 20), "D"),  # <= 0.75 -> S >= 25
)

GRADE_RANK: Dict[str, int] = {"A": 0, "B": 1, "C": 2, "D": 3, "F": 4}

EXPOSURE_LABELS: Dict[int, str] = {
    0: "PQ_SHIELDED",
    1: "HASH_COMMITTED_UNSPENT",
    2: "MEMPOOL_SHORT_EXPOSURE",
    3: "LONG_EXPOSED_STATIC",
    4: "CLASSICAL_COMPROMISE",
}

# secp256k1 prime subgroup order n
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# Ed25519 twisted Edwards curve constants (RFC 8032): -x^2 + y^2 = 1 + d*x^2*y^2 (mod p)
ED25519_P = (1 << 255) - 19
ED25519_D = (-121665 * pow(121666, ED25519_P - 2, ED25519_P)) % ED25519_P

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_MAP = {ch: idx for idx, ch in enumerate(BASE58_ALPHABET)}


class PrivateKeyRejectedError(ValueError):
    """Raised immediately whenever user input resembles a private key, WIF, xprv, or seed phrase."""


def to_fraction(val: float | int | str | Fraction) -> Fraction:
    """Convert numeric risk input to exact Fraction without IEEE-754 decimal drift."""
    if isinstance(val, Fraction):
        return val
    if isinstance(val, int):
        return Fraction(val, 1)
    if isinstance(val, str):
        return Fraction(val)
    return Fraction(str(val))


def risk_grade(risk: float | Fraction) -> str:
    """Exact survival letter grade matching Lean 4 `PQAudit.riskGrade` bit-for-bit."""
    q = to_fraction(risk)
    for limit, grade in GRADE_THRESHOLDS:
        if q <= limit:
            return grade
    return "F"


def survival_score(risk: float | Fraction) -> int:
    """Conservative integer score `S = floor(100 * (1 - R))` matching `theorem_2i_floor_score_grade_iff`."""
    q = to_fraction(risk)
    if q <= 0:
        return 100
    if q >= 1:
        return 0
    return int(math.floor((1 - q) * 100))


def compute_receipt_sha256(payload: Dict[str, Any]) -> str:
    """Deterministic canonical SHA-256 audit receipt over sorted JSON."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Strict Read-Only Safety Guard (NEVER accept private keys or seed phrases!)
# ---------------------------------------------------------------------------
_WIF_UNCOMPRESSED_RE = re.compile(r"^5[HJK][1-9A-HJ-NP-Za-km-z]{49}$")
_WIF_COMPRESSED_RE = re.compile(r"^[KL][1-9A-HJ-NP-Za-km-z]{51}$")
_XPRV_RE = re.compile(r"^(xprv|yprv|zprv|tprv)[1-9A-HJ-NP-Za-km-z]{80,}$")
_HEX_PRIVKEY_RE = re.compile(r"^(0x)?[0-9a-fA-F]{64}$")
_PEM_PRIV_RE = re.compile(r"BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE\s+KEY", re.IGNORECASE)
_SOL_KEYPAIR_JSON_RE = re.compile(r"^\s*\[\s*(\d{1,3}\s*,\s*){63}\d{1,3}\s*\]\s*$")


def assert_not_secret_material(raw: str) -> None:
    """Fail-closed guard rejecting private keys, WIFs, xprv, JSON keypairs, and BIP-39 seeds."""
    s = raw.strip()
    if not s:
        raise ValueError("Empty input: provide a public BTC/ETH/SOL address or HTTPS domain.")
    words = s.split()
    if len(words) in (12, 15, 18, 21, 24) and all(w.isalpha() and w.islower() for w in words):
        raise PrivateKeyRejectedError(
            "SECURITY BLOCK: Input looks like a BIP-39 mnemonic seed phrase. "
            "PQ-Audit is 100% read-only — NEVER enter seed phrases or private keys."
        )
    if _PEM_PRIV_RE.search(s):
        raise PrivateKeyRejectedError(
            "SECURITY BLOCK: Input contains a PEM PRIVATE KEY. PQ-Audit only inspects public domains/addresses."
        )
    if _XPRV_RE.match(s) or _WIF_UNCOMPRESSED_RE.match(s) or _WIF_COMPRESSED_RE.match(s):
        raise PrivateKeyRejectedError(
            "SECURITY BLOCK: Input looks like a Bitcoin private key (WIF/xprv). "
            "Only paste PUBLIC addresses (1..., 3..., bc1q..., bc1p..., bc1z...)."
        )
    if _HEX_PRIVKEY_RE.match(s):
        raise PrivateKeyRejectedError(
            "SECURITY BLOCK: Input is a 64-hex string (32-byte private key / txid). "
            "For Ethereum, paste a 40-hex PUBLIC address (0x + 40 hex chars)."
        )
    if _SOL_KEYPAIR_JSON_RE.match(s):
        raise PrivateKeyRejectedError(
            "SECURITY BLOCK: Input looks like a 64-byte Solana JSON keypair. Paste ONLY your Base58 public address."
        )


# ---------------------------------------------------------------------------
# Base58 & Exact Ed25519 Curve Membership (RFC 8032 — Zero External Deps)
# ---------------------------------------------------------------------------
def b58decode(s: str) -> bytes:
    """Decode a Base58 string to raw bytes."""
    if not s:
        raise ValueError("Empty Base58 string")
    num = 0
    for ch in s:
        if ch not in BASE58_MAP:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + BASE58_MAP[ch]
    leading_zeros = 0
    for ch in s:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    return (b"\x00" * leading_zeros) + raw


def ed25519_is_on_curve(pubkey_bytes: bytes) -> bool:
    """Exact RFC 8032 §5.1.3 point decompression test on twisted Edwards curve Ed25519.

    Returns True iff `pubkey_bytes` (32 bytes) encodes a valid curve point (Solana EOA / keypair).
    Returns False for off-curve Program Derived Addresses (Solana PDAs / ATAs).
    """
    if len(pubkey_bytes) != 32:
        return False
    b = bytearray(pubkey_bytes)
    sign_bit = (b[31] >> 7) & 1
    b[31] &= 0x7F
    y = int.from_bytes(b, "little")
    if y >= ED25519_P:
        return False
    y2 = (y * y) % ED25519_P
    u = (y2 - 1) % ED25519_P
    v = (ED25519_D * y2 + 1) % ED25519_P
    if v == 0:
        return False
    # x^2 = u / v (mod p)
    x2 = (u * pow(v, ED25519_P - 2, ED25519_P)) % ED25519_P
    if x2 == 0:
        return sign_bit == 0
    # p ≡ 5 (mod 8): compute candidate root x = x2^((p+3)/8) mod p
    x = pow(x2, (ED25519_P + 3) // 8, ED25519_P)
    if (x * x - x2) % ED25519_P != 0:
        sqrt_m1 = pow(2, (ED25519_P - 1) // 4, ED25519_P)
        x = (x * sqrt_m1) % ED25519_P
    return (x * x - x2) % ED25519_P == 0


# ---------------------------------------------------------------------------
# Target Auto-Detection
# ---------------------------------------------------------------------------
_BTC_BASE58_RE = re.compile(r"^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$")
_BTC_BECH32_RE = re.compile(r"^(bc1)[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,71}$", re.IGNORECASE)
_BTC_P2PK_HEX_RE = re.compile(r"^(04[0-9a-fA-F]{128}|0[23][0-9a-fA-F]{64})$")
_ETH_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SOL_ADDR_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")
_DOMAIN_RE = re.compile(
    r"^(?:https?://)?([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)(?::(\d{1,5}))?(?:/.*)?$"
)


def classify_btc_script_type(address: str) -> str:
    """Classify Bitcoin public address or raw P2PK pubkey into canonical script type."""
    addr = address.strip()
    low = addr.lower()
    if _BTC_P2PK_HEX_RE.match(addr):
        return "P2PK"
    if addr.startswith("1"):
        return "P2PKH"
    if addr.startswith("3"):
        return "P2SH"
    if low.startswith("bc1q"):
        return "P2WPKH" if len(low) == 42 else "P2WSH"
    if low.startswith("bc1p"):
        return "P2TR"
    if low.startswith("bc1z"):
        return "BIP360_P2MR"
    return "UNKNOWN_BTC"


def is_valid_btc_base58check(address: str) -> bool:
    """Verify exact Bitcoin Base58Check encoding (25 bytes, mainnet version 0x00/0x05, SHA256d checksum)."""
    if not _BTC_BASE58_RE.match(address):
        return False
    try:
        raw = b58decode(address)
    except ValueError:
        return False
    if len(raw) != 25 or raw[0] not in (0x00, 0x05):
        return False
    chk = hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4]
    return raw[21:] == chk


def detect_target_type(raw_input: str) -> Tuple[str, str]:
    """Safely detect input type: ('bitcoin' | 'ethereum' | 'solana' | 'tls', normalized_target)."""
    assert_not_secret_material(raw_input)
    s = raw_input.strip()

    if _ETH_ADDR_RE.match(s):
        return "ethereum", s
    if _BTC_P2PK_HEX_RE.match(s):
        return "bitcoin", s
    if _BTC_BECH32_RE.match(s):
        return "bitcoin", s.lower()
    if is_valid_btc_base58check(s):
        return "bitcoin", s
    if "." in s and " " not in s:
        m = _DOMAIN_RE.match(s)
        if m:
            host = m.group(1).lower()
            port = int(m.group(2)) if m.group(2) else 443
            return "tls", f"{host}:{port}" if port != 443 else host
    if _SOL_ADDR_RE.match(s):
        try:
            decoded = b58decode(s)
            if len(decoded) == 32:
                return "solana", s
        except ValueError:
            pass

    raise ValueError(
        "Unrecognized target. Paste a public Bitcoin (1.../3.../bc1q.../bc1p.../bc1z...), "
        "Ethereum (0x...), Solana (Base58) address, or HTTPS domain (e.g., example.com)."
    )


# ---------------------------------------------------------------------------
# Theorem 1C–1D: ECDSA Duplicate-r Nonce-Reuse Detection (Both s1 - s2 & s1 + s2)
# ---------------------------------------------------------------------------
@dataclass
class ECDSASignatureSample:
    txid: str
    r: int
    s: int
    z: Optional[int] = None  # optional sighash digest


def audit_ecdsa_r_collisions(samples: Sequence[ECDSASignatureSample]) -> Dict[str, Any]:
    """Detect classical ECDSA duplicate-r nonce reuse across historical signatures.

    Matches Theorems 1C & 1D (`lean/PQAuditCore.lean`), handling both same-sign `(s1 - s2)`
    and BIP-62 / EIP-2 low-S opposite-sign `(s1 + s2)` branches modulo `SECP256K1_N`.
    NOTE: Never outputs recovered private keys — reports ONLY vulnerability existence & txids.
    """
    by_r: Dict[int, List[ECDSASignatureSample]] = {}
    for sig in samples:
        if sig.r <= 0 or sig.r >= SECP256K1_N:
            continue
        by_r.setdefault(sig.r, []).append(sig)

    collisions: List[Dict[str, Any]] = []
    for r_val, group in by_r.items():
        if len(group) < 2:
            continue
        distinct_txs = sorted({g.txid for g in group})
        distinct_s = sorted({g.s for g in group})
        # Even identical s on distinct digests can occur under low-S opposite-sign branch (Theorem 1D)!
        if len(distinct_txs) >= 2 or len(distinct_s) >= 2:
            branch = "low_s_opposite_or_same_s" if len(distinct_s) == 1 else "standard_or_low_s"
            collisions.append(
                {
                    "r_hex_prefix": f"{r_val:064x}"[:16] + "...",
                    "count": len(group),
                    "txids": distinct_txs[:5],
                    "algebraic_branch": branch,
                }
            )

    return {
        "signatures_inspected": len(samples),
        "duplicate_r_detected": len(collisions) > 0,
        "collision_count": len(collisions),
        "collisions": collisions,
    }


# ---------------------------------------------------------------------------
# Structured Audit Result & Theorem 2 Minimax Portfolio Aggregator
# ---------------------------------------------------------------------------
@dataclass
class SurfaceAuditResult:
    target: str
    target_type: str  # "bitcoin" | "ethereum" | "solana" | "tls"
    grade: str
    survival_score: int
    risk: float
    exposure_level: int
    exposure_label: str
    headline: str
    plain_english_summary: str
    cryptographic_basis: str
    quantum_woo_reality_check: str
    action_plan: List[str]
    details: Dict[str, Any] = field(default_factory=dict)
    active: bool = True
    value_weight: float = 1.0
    receipt_sha256: str = ""

    def finalize(self) -> "SurfaceAuditResult":
        payload = asdict(self)
        payload.pop("receipt_sha256", None)
        self.receipt_sha256 = compute_receipt_sha256(payload)
        return self

    def to_dict(self) -> Dict[str, Any]:
        if not self.receipt_sha256:
            self.finalize()
        return asdict(self)


def aggregate_portfolio_minimax(
    surfaces: Sequence[SurfaceAuditResult],
    threshold_tau: float = 0.55,
) -> Dict[str, Any]:
    """Aggregate multi-asset / multi-protocol surfaces via Lean-verified minimax `L_inf`.

    Also computes auxiliary value-weighted exposed share `rho_exp` (Theorem 3F) and
    contrasts minimax against naive equal-weight `L_1` and `L_2` compliance averages
    (Theorem 2F dilution blindness diagnostic).
    """
    if not surfaces:
        raise ValueError("Portfolio must contain at least one audited surface.")

    active_surfaces = [s for s in surfaces if s.active]
    effective = active_surfaces if active_surfaces else list(surfaces)

    risks = [to_fraction(s.risk) for s in effective]
    max_risk = max(risks)
    max_level = max(s.exposure_level for s in effective)
    worst_surface = max(effective, key=lambda s: (to_fraction(s.risk), s.exposure_level))

    k = len(risks)
    l1_avg = float(sum(risks) / k)
    l2_rms = math.sqrt(float(sum(r * r for r in risks) / k))

    total_val = sum(max(0.0, s.value_weight) for s in effective)
    exposed_val = sum(
        max(0.0, s.value_weight) for s in effective if s.exposure_level >= 3
    )
    rho_exp = (exposed_val / total_val) if total_val > 0 else 0.0

    tau_q = to_fraction(threshold_tau)
    minimax_veto = max_risk > tau_q
    l1_blind = minimax_veto and (to_fraction(l1_avg) <= tau_q)
    l2_blind = minimax_veto and (to_fraction(l2_rms) <= tau_q)

    result = {
        "surface_count": len(surfaces),
        "active_surface_count": len(active_surfaces),
        "minimax_risk": float(max_risk),
        "minimax_grade": risk_grade(max_risk),
        "minimax_survival_score": survival_score(max_risk),
        "max_exposure_level": max_level,
        "max_exposure_label": EXPOSURE_LABELS.get(max_level, "UNKNOWN"),
        "worst_surface": {
            "target": worst_surface.target,
            "target_type": worst_surface.target_type,
            "grade": worst_surface.grade,
            "risk": worst_surface.risk,
            "headline": worst_surface.headline,
        },
        "exposed_value_ratio_rho": round(rho_exp, 6),
        "naive_dashboard_comparison": {
            "threshold_tau": threshold_tau,
            "l1_mean_risk": round(l1_avg, 6),
            "l1_grade": risk_grade(l1_avg),
            "l1_silently_missed_breach": l1_blind,
            "l2_rms_risk": round(l2_rms, 6),
            "l2_grade": risk_grade(l2_rms),
            "l2_silently_missed_breach": l2_blind,
            "minimax_veto_triggered": minimax_veto,
        },
        "surfaces": [s.to_dict() for s in surfaces],
    }
    result["receipt_sha256"] = compute_receipt_sha256(result)
    return result


# ---------------------------------------------------------------------------
# Theorem 3A–3D: UTXO Migration Verifier & Theorem 1E–1F Mosca HNDL Evaluator
# ---------------------------------------------------------------------------
def verify_utxo_migration(
    unswept: Sequence[Dict[str, Any]],
    inputs: Sequence[Dict[str, Any]],
    outputs: Sequence[Dict[str, Any]],
    fee: int,
) -> Dict[str, Any]:
    """Verify full-wallet zero-leakage UTXO migration invariants (Theorems 3A–3D)."""
    spent_ids = {str(u["addr_id"]) for u in inputs}
    total_in = sum(int(u["amount"]) for u in inputs)
    total_out = sum(int(u["amount"]) for u in outputs)
    value_conserved = (total_out + int(fee) == total_in) and total_out > 0

    pre_wallet = list(unswept) + list(inputs)
    pre_max = max((int(u["exposure_level"]) for u in pre_wallet if int(u["amount"]) > 0), default=0)

    self_change_addrs = [
        str(u["addr_id"]) for u in outputs if int(u["amount"]) > 0 and str(u["addr_id"]) in spent_ids
    ]
    unswept_exposed = [
        str(u["addr_id"])
        for u in unswept
        if int(u["amount"]) > 0 and int(u["exposure_level"]) >= 3
    ]

    post_levels: List[int] = []
    for u in unswept:
        if int(u["amount"]) > 0:
            lv = max(int(u["exposure_level"]), 3) if str(u["addr_id"]) in spent_ids else int(u["exposure_level"])
            post_levels.append(lv)
    for u in outputs:
        if int(u["amount"]) > 0:
            lv = max(int(u["exposure_level"]), 3) if str(u["addr_id"]) in spent_ids else int(u["exposure_level"])
            post_levels.append(lv)
    post_max = max(post_levels, default=0)

    clean_sweep_passed = (
        value_conserved
        and len(self_change_addrs) == 0
        and len(unswept_exposed) == 0
        and post_max <= 1
    )
    return {
        "value_conserved": value_conserved,
        "total_in_sats": total_in,
        "total_out_sats": total_out,
        "fee_sats": int(fee),
        "pre_max_exposure": pre_max,
        "post_max_exposure": post_max,
        "self_change_leakage_addrs": self_change_addrs,
        "unswept_exposed_addrs": unswept_exposed,
        "clean_sweep_verified": clean_sweep_passed,
    }


def evaluate_mosca_hndl(
    current_year: float,
    secrecy_shelf_life_years: float,
    migration_years: float,
    crqc_horizon_year: float,
) -> Dict[str, Any]:
    """Evaluate Mosca HNDL urgency `current_year + X + Y > Z` (Theorems 1E–1F)."""
    margin = crqc_horizon_year - (current_year + secrecy_shelf_life_years + migration_years)
    return {
        "current_year": current_year,
        "secrecy_shelf_life_x": secrecy_shelf_life_years,
        "migration_time_y": migration_years,
        "crqc_horizon_z": crqc_horizon_year,
        "hndl_urgent": margin < 0,
        "safety_margin_years": round(margin, 2),
    }
