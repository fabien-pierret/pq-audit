"""Read-only Bitcoin Post-Quantum & ECDSA Cryptanalysis Auditor.

Queries public Mempool.space API with automatic Blockstream.info fallback.
Inspects script type (P2PK, P2PKH, P2SH, P2WPKH, P2WSH, P2TR, BIP-360 P2MR),
confirmed & mempool outgoing spends (public-key exposure), AND DER ECDSA signatures
for classical duplicate-r nonce reuse (Theorems 1C–1D).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .core import (
    EXPOSURE_LABELS,
    RISK_CONSTANTS_FRAC,
    ECDSASignatureSample,
    SurfaceAuditResult,
    assert_not_secret_material,
    audit_ecdsa_r_collisions,
    classify_btc_script_type,
    risk_grade,
    survival_score,
)

BTC_API_BASES: Tuple[str, ...] = (
    "https://mempool.space/api",
    "https://blockstream.info/api",
)


def _http_get_json(url: str, timeout: float = 10.0) -> Any:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "PQ-Audit/0.1.0 (+https://pq.wallstreetdebug.com)",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def parse_der_ecdsa_signature(sig_bytes: bytes) -> Optional[Tuple[int, int]]:
    """Parse a Bitcoin DER-encoded ECDSA signature (optionally followed by 1-byte sighash flag)."""
    if len(sig_bytes) < 8 or sig_bytes[0] != 0x30:
        return None
    seq_len = sig_bytes[1]
    if seq_len + 2 > len(sig_bytes):
        return None
    idx = 2
    if idx + 2 > len(sig_bytes) or sig_bytes[idx] != 0x02:
        return None
    r_len = sig_bytes[idx + 1]
    idx += 2
    if r_len <= 0 or idx + r_len > len(sig_bytes):
        return None
    r_val = int.from_bytes(sig_bytes[idx : idx + r_len], "big")
    idx += r_len
    if idx + 2 > len(sig_bytes) or sig_bytes[idx] != 0x02:
        return None
    s_len = sig_bytes[idx + 1]
    idx += 2
    if s_len <= 0 or idx + s_len > len(sig_bytes):
        return None
    s_val = int.from_bytes(sig_bytes[idx : idx + s_len], "big")
    return r_val, s_val


def extract_signatures_from_txs(address: str, txs: Sequence[Dict[str, Any]]) -> List[ECDSASignatureSample]:
    """Extract ECDSA (r, s) pairs from vin scriptsig / witness spending `address`."""
    samples: List[ECDSASignatureSample] = []
    target_low = address.lower()
    for tx in txs:
        txid = str(tx.get("txid", ""))
        for vin in tx.get("vin", []) or []:
            prevout = vin.get("prevout") or {}
            prev_addr = str(prevout.get("scriptpubkey_address") or "").lower()
            if prev_addr != target_low:
                continue
            # Witness items (P2WPKH / P2WSH / P2SH-P2WPKH)
            for item_hex in vin.get("witness", []) or []:
                if not isinstance(item_hex, str) or len(item_hex) < 16 or len(item_hex) > 152:
                    continue
                try:
                    raw = bytes.fromhex(item_hex)
                except ValueError:
                    continue
                parsed = parse_der_ecdsa_signature(raw)
                if parsed:
                    samples.append(ECDSASignatureSample(txid=txid, r=parsed[0], s=parsed[1]))
            # Legacy scriptsig pushdata (P2PKH / P2PK / P2SH)
            ss_hex = vin.get("scriptsig")
            if isinstance(ss_hex, str) and len(ss_hex) >= 18:
                try:
                    ss = bytes.fromhex(ss_hex)
                except ValueError:
                    ss = b""
                if len(ss) >= 2:
                    push_len = ss[0]
                    if 8 <= push_len <= 74 and 1 + push_len <= len(ss):
                        parsed = parse_der_ecdsa_signature(ss[1 : 1 + push_len])
                        if parsed:
                            samples.append(ECDSASignatureSample(txid=txid, r=parsed[0], s=parsed[1]))
    return samples


def score_bitcoin_observation(
    address: str,
    script_type: str,
    funded_txo_sum: int,
    spent_txo_sum: int,
    spent_txo_count: int,
    mempool_spent_count: int = 0,
    mempool_funded_sum: int = 0,
    mempool_spent_sum: int = 0,
    p2pk_detected: bool = False,
    ecdsa_audit: Optional[Dict[str, Any]] = None,
    api_source: str = "offline",
) -> SurfaceAuditResult:
    """Deterministic Lean-4-calibrated scoring of a Bitcoin public address observation."""
    confirmed_balance = max(0, funded_txo_sum - spent_txo_sum)
    balance_sats = max(0, confirmed_balance + mempool_funded_sum - mempool_spent_sum)
    balance_btc = balance_sats / 1e8
    duplicate_r = bool((ecdsa_audit or {}).get("duplicate_r_detected", False))

    if p2pk_detected or script_type == "P2PK":
        script_type = "P2PK"

    # Priority 1 (Level 4, Grade F): Immediate classical ECDSA duplicate-r nonce reuse!
    if duplicate_r:
        risk_q = RISK_CONSTANTS_FRAC["BTC_NONCE_REUSE"]
        level = 4
        headline = "CRITICAL: Classical ECDSA Nonce Reuse Detected (No Quantum Computer Needed)"
        summary = (
            f"Two or more signatures spending {address} share an identical ECDSA r-value. "
            "Classical linear algebra can recover the private key immediately without quantum hardware."
        )
        basis = "Theorems 1C–1D (secp256k1 ECDSA duplicate-r recovery via s1 ± s2 modulo n)."
        action = [
            "URGENT: Sweep 100% of remaining funds immediately to a brand-new hardware wallet address using RFC 6979 deterministic nonces.",
            "NEVER send any future funds to this address — the private key is permanently compromised.",
            "Audit the wallet software that generated these signatures and rotate the entire seed phrase.",
        ]
    # Priority 2 (Active balance == 0, historical key exposed or unused)
    elif balance_sats == 0 and (spent_txo_count > 0 or script_type in ("P2PK", "P2TR")):
        risk_q = RISK_CONSTANTS_FRAC["EMPTIED_NO_FUNDS"]
        level = 1  # Active at-risk exposure is low because 0 sats remain; structural key remains >=3!
        headline = f"Emptied {script_type} Address (0 BTC At Risk — DO NOT REUSE)"
        summary = (
            f"Current balance is 0 BTC, so no funds are currently at risk. However, this {script_type} "
            "address has a permanently exposed secp256k1 public key on-chain (irreversible by Theorem 1B)."
        )
        basis = "Theorem 1B (irreversible classical key lock-in) + Theorem 3E (zero-balance active filtering)."
        action = [
            "No urgent transfer needed because the balance is 0 BTC.",
            "NEVER reuse this address for future deposits — generate a fresh Native SegWit (bc1q) address instead.",
        ]
    # Priority 3 (Level 3, Grade D): Reused address with active balance > 0
    elif spent_txo_count > 0 and balance_sats > 0:
        risk_q = RISK_CONSTANTS_FRAC["BTC_REUSED"]
        level = 3
        headline = f"Long-Exposed Reused {script_type} Wallet ({balance_btc:.6f} BTC Visible Pubkey)"
        summary = (
            f"This {script_type} address has {spent_txo_count} prior outgoing spend(s) and still holds "
            f"{balance_btc:.8f} BTC. Its raw secp256k1 public key is permanently published on-chain."
        )
        basis = "Theorem 1B (spend permanently reveals raw pubkey) + Theorem 3B/3C (zero-leakage full sweep)."
        action = [
            "Generate a brand-new, never-used Native SegWit (bc1q / P2WPKH) receiving address on a modern hardware wallet.",
            "Sweep 100% of funds in ONE atomic transaction with ZERO change returning to this address (Theorem 3B).",
            "Do NOT sweep to Taproot (bc1p / P2TR) if minimizing long-exposure: P2TR exposes its tweaked public key immediately.",
            "Retire this address permanently; monitor BIP-360 (P2MR / bc1z) soft-fork adoption for future 256-bit hash shielding.",
        ]
    # Priority 4 (Level 3, Grade D): Legacy P2PK with balance > 0
    elif script_type == "P2PK" and balance_sats > 0:
        risk_q = RISK_CONSTANTS_FRAC["BTC_P2PK"]
        level = 3
        headline = f"Legacy P2PK Long-Exposure ({balance_btc:.6f} BTC — Raw Pubkey In Script)"
        summary = (
            f"Pay-to-Public-Key (Satoshi-era format) embeds the raw secp256k1 public key directly in "
            f"the locking script, exposing {balance_btc:.8f} BTC to long-term ECDLP/Shor analysis."
        )
        basis = "Theorem 3D (freshScriptExposure .p2pk = longExposedStatic, rank 3)."
        action = [
            "Sweep 100% of UTXOs in one atomic transaction to a fresh, never-used Native SegWit (bc1q / P2WPKH) address.",
            "Verify zero change returns to any P2PK or reused input address (Theorem 3C).",
        ]
    # Priority 5 (Level 3, Grade D): Unspent P2TR (Taproot) with balance > 0
    elif script_type == "P2TR" and balance_sats > 0:
        risk_q = RISK_CONSTANTS_FRAC["BTC_P2TR_UNSPENT"]
        level = 3
        headline = f"Taproot P2TR Key-Path Long-Exposure ({balance_btc:.6f} BTC)"
        summary = (
            f"Even without address reuse, Taproot (bc1p / BIP-341) directly encodes a 32-byte tweaked "
            f"secp256k1 public key Q = P + H(P||m)G on-chain. {balance_btc:.8f} BTC is long-exposed."
        )
        basis = "Theorem 3D (P2TR vs P2WPKH/BIP-360 P2MR separation — key-path exposes Q on creation)."
        action = [
            "For long-term cold storage, prefer a fresh never-spent Native SegWit v0 (bc1q / P2WPKH) or P2WSH address, which hides the public key behind a hash.",
            "Track BIP-360 Pay-to-Merkle-Root (P2MR / bc1z), specifically designed to remove Taproot's quantum-vulnerable key-path.",
            "Avoid address reuse when sweeping; send 100% of the UTXO to a fresh disjoint address.",
        ]
    # Priority 6 (Level 2, Grade C): Active unconfirmed mempool spend
    elif mempool_spent_count > 0:
        risk_q = RISK_CONSTANTS_FRAC["BTC_MEMPOOL"]
        level = 2
        headline = f"Mempool Short-Exposure Window Active ({script_type})"
        summary = (
            f"An unconfirmed outgoing spend ({mempool_spent_count} input) is currently in the public mempool, "
            "exposing the raw public key until block confirmation."
        )
        basis = "Exposure Level 2 (transient mempool short-exposure window Δt_mempool)."
        action = [
            "Wait for block confirmation and never deposit further funds to this address afterward (it transitions to Level 3 once mined).",
            "Ensure all change from this transaction went to a fresh disjoint bc1q address.",
        ]
    # Priority 7 (Level 1, Grade B): BIP-360 P2MR (bc1z) unspent
    elif script_type == "BIP360_P2MR":
        risk_q = RISK_CONSTANTS_FRAC["BTC_P2MR_FRESH"]
        level = 1
        headline = f"Hash-Shielded BIP-360 P2MR Output ({balance_btc:.6f} BTC)"
        summary = (
            "BIP-360 Pay-to-Merkle-Root commits to a 256-bit SHA-256 script tree (~128-bit Grover resistance) "
            "with no Taproot key-path. Immune to passive long-exposure; only exposed briefly when spent until PQ opcodes activate."
        )
        basis = "Theorem 3D (freshScriptExposure .p2mr = hashCommittedUnspent, 256-bit SHA-256 pre-image)."
        action = [
            "Maintain strict single-use discipline (never reuse after spending).",
            "Upgrade script-path leaf signatures once post-quantum opcodes (ML-DSA / SLH-DSA) activate.",
        ]
    # Priority 8 (Level 1, Grade B): Clean unspent P2WPKH / P2WSH / P2PKH / P2SH
    else:
        risk_q = RISK_CONSTANTS_FRAC["BTC_P2WPKH_FRESH"]
        level = 1
        headline = f"Hash-Shielded Unspent {script_type} Wallet ({balance_btc:.6f} BTC)"
        summary = (
            f"No outgoing spends detected (spent_txo_count = 0). Your secp256k1 public key is concealed "
            f"behind a cryptographic hash on-chain, shielding {balance_btc:.8f} BTC from passive long-exposure."
        )
        basis = "Theorem 3D (unspent hash-committed script: immune to passive static pubkey harvesting)."
        action = [
            "Do NOT reuse this address after your first outgoing transaction: sweep 100% to a fresh bc1q address when you spend.",
            "For multi-decade cold storage, monitor BIP-360 (P2MR / bc1z) and future Bitcoin post-quantum signature soft forks.",
        ]

    risk_f = float(risk_q)
    reality = (
        "Reality check (zero hype): secp256k1 is NOT broken today by any existing quantum computer "
        "(April 2026 Q-Day benchmark broke a 15-bit key vs 256-bit Bitcoin). "
        + (
            "HOWEVER, ECDSA nonce reuse IS an immediate classical break — move funds now."
            if duplicate_r
            else "Public-key exposure is a structural long-term hygiene risk, not an overnight emergency."
        )
    )

    exposure_label = (
        "EMPTIED_KEY_EXPOSED_DO_NOT_REUSE"
        if (balance_sats == 0 and not duplicate_r and (spent_txo_count > 0 or script_type in ("P2PK", "P2TR")))
        else EXPOSURE_LABELS[level]
    )

    return SurfaceAuditResult(
        target=address,
        target_type="bitcoin",
        grade=risk_grade(risk_q),
        survival_score=survival_score(risk_q),
        risk=risk_f,
        exposure_level=level,
        exposure_label=exposure_label,
        headline=headline,
        plain_english_summary=summary,
        cryptographic_basis=basis,
        quantum_woo_reality_check=reality,
        action_plan=action,
        active=(balance_sats > 0 or duplicate_r),
        value_weight=max(balance_btc, 1e-8) if (balance_sats > 0 or duplicate_r) else 0.0,
        details={
            "script_type": script_type,
            "balance_sats": balance_sats,
            "balance_btc": round(balance_btc, 8),
            "funded_txo_sum": funded_txo_sum,
            "spent_txo_sum": spent_txo_sum,
            "spent_txo_count": spent_txo_count,
            "mempool_spent_count": mempool_spent_count,
            "structural_key_exposed": bool(
                duplicate_r or spent_txo_count > 0 or script_type in ("P2PK", "P2TR")
            ),
            "ecdsa_nonce_audit": ecdsa_audit or {
                "signatures_inspected": 0,
                "duplicate_r_detected": False,
                "collision_count": 0,
                "collisions": [],
            },
            "api_source": api_source,
        },
    ).finalize()


def audit_bitcoin_address(address: str, timeout: float = 10.0) -> SurfaceAuditResult:
    """Perform a live, 100% read-only audit of a public Bitcoin address via Mempool/Blockstream."""
    assert_not_secret_material(address)
    addr = address.strip()
    script_type = classify_btc_script_type(addr)

    # Raw hex P2PK pubkey (no API lookup required to know pubkey is raw, though balance unknown)
    if script_type == "P2PK":
        return score_bitcoin_observation(
            address=addr,
            script_type="P2PK",
            funded_txo_sum=1,
            spent_txo_sum=0,
            spent_txo_count=0,
            p2pk_detected=True,
            api_source="local_script_parse",
        )

    last_err: Optional[Exception] = None
    info: Optional[Dict[str, Any]] = None
    txs: List[Dict[str, Any]] = []
    source_used = ""

    for base in BTC_API_BASES:
        try:
            info = _http_get_json(f"{base}/address/{addr}", timeout=timeout)
            source_used = base
            try:
                txs = _http_get_json(f"{base}/address/{addr}/txs", timeout=timeout)
                if not isinstance(txs, list):
                    txs = []
            except Exception:
                txs = []
            break
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            last_err = exc
            continue

    if info is None:
        raise RuntimeError(f"Bitcoin public API lookup failed across all endpoints: {last_err}")

    cs = info.get("chain_stats") or {}
    ms = info.get("mempool_stats") or {}

    # Detect if any received output was legacy P2PK (checking recent txs, Block-0 Genesis coinbase,
    # AND earliest pre-2013 UTXO so modern P2PKH donations cannot bury historical P2PK pubkey exposure!)
    p2pk_detected = addr == "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    if not p2pk_detected:
        for tx in txs[:25]:
            for vout in tx.get("vout", []) or []:
                if str(vout.get("scriptpubkey_address") or "").lower() == addr.lower():
                    if str(vout.get("scriptpubkey_type") or "").lower() == "p2pk":
                        p2pk_detected = True
                        break
            if p2pk_detected:
                break

    if not p2pk_detected and script_type == "P2PKH" and int(cs.get("funded_txo_count", 0)) > 25:
        try:
            utxos = _http_get_json(f"{source_used}/address/{addr}/utxo", timeout=timeout)
            if isinstance(utxos, list) and utxos:
                confirmed_utxos = [u for u in utxos if (u.get("status") or {}).get("block_height")]
                if confirmed_utxos:
                    earliest = min(confirmed_utxos, key=lambda u: int(u["status"]["block_height"]))
                    if int(earliest["status"]["block_height"]) < 250_000:
                        etx = _http_get_json(f"{source_used}/tx/{earliest['txid']}", timeout=timeout)
                        vouts = etx.get("vout") or []
                        vidx = int(earliest["vout"])
                        if 0 <= vidx < len(vouts) and str(vouts[vidx].get("scriptpubkey_type") or "").lower() == "p2pk":
                            p2pk_detected = True
        except Exception:
            pass

    sigs = extract_signatures_from_txs(addr, txs[:25])
    ecdsa_audit = audit_ecdsa_r_collisions(sigs)

    return score_bitcoin_observation(
        address=addr,
        script_type=script_type,
        funded_txo_sum=int(cs.get("funded_txo_sum", 0)),
        spent_txo_sum=int(cs.get("spent_txo_sum", 0)),
        spent_txo_count=int(cs.get("spent_txo_count", 0)),
        mempool_spent_count=int(ms.get("spent_txo_count", 0)),
        mempool_funded_sum=int(ms.get("funded_txo_sum", 0)),
        mempool_spent_sum=int(ms.get("spent_txo_sum", 0)),
        p2pk_detected=p2pk_detected,
        ecdsa_audit=ecdsa_audit,
        api_source=source_used,
    )
