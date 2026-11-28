"""Read-only Ethereum (ECDSA + EIP-7702) & Solana (Ed25519 Curve + ATA Authority) Auditors."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from .core import (
    EXPOSURE_LABELS,
    RISK_CONSTANTS_FRAC,
    SurfaceAuditResult,
    assert_not_secret_material,
    b58decode,
    ed25519_is_on_curve,
    risk_grade,
    survival_score,
)

ETH_RPC_ENDPOINTS: Tuple[str, ...] = (
    "https://ethereum-rpc.publicnode.com",
    "https://1rpc.io/eth",
    "https://eth.drpc.org",
)

SOL_RPC_ENDPOINTS: Tuple[str, ...] = (
    "https://api.mainnet-beta.solana.com",
    "https://solana-rpc.publicnode.com",
)


def _json_rpc_call(url: str, method: str, params: List[Any], timeout: float = 10.0) -> Any:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "PQ-Audit/0.1.0 (+https://pq.wallstreetdebug.com)",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if "error" in data and data["error"]:
        raise RuntimeError(f"RPC error from {url}: {data['error']}")
    return data.get("result")


# ---------------------------------------------------------------------------
# Ethereum Auditor (including EIP-7702 0xef0100 Delegation Detection!)
# ---------------------------------------------------------------------------
def is_eip7702_delegation_code(code_hex: str) -> bool:
    """Return True iff bytecode is an EIP-7702 delegation indicator `0xef0100 || <20B_addr>` (23 bytes)."""
    cleaned = code_hex.lower().strip()
    if not cleaned.startswith("0x"):
        return False
    raw_hex = cleaned[2:]
    return len(raw_hex) == 46 and raw_hex.startswith("ef0100")


def score_ethereum_observation(
    address: str,
    nonce: int,
    balance_wei: int,
    code_hex: str,
    rpc_source: str = "offline",
) -> SurfaceAuditResult:
    """Deterministic Lean-4-calibrated scoring of an Ethereum public address observation."""
    balance_eth = balance_wei / 1e18
    cleaned_code = (code_hex or "0x").lower()
    is_eip7702 = is_eip7702_delegation_code(cleaned_code)
    is_contract = cleaned_code not in ("0x", "0x0", "") and not is_eip7702

    if is_eip7702:
        delegate_target = "0x" + cleaned_code[8:]
        if balance_wei > 0:
            risk_q = RISK_CONSTANTS_FRAC["ETH_ACTIVE_EOA"]
            level = 3
            headline = f"EIP-7702 Delegated EOA — Pubkey Exposed ({balance_eth:.5f} ETH)"
            summary = (
                f"Bytecode begins with EIP-7702 delegation prefix 0xef0100 (target {delegate_target}). "
                "Unlike a pure smart contract, this EOA retains its secp256k1 private key and already "
                "exposed its public key via the EIP-7702 authorization signature."
            )
            basis = "Theorem 1B + EIP-7702 (0xef0100 delegation retains EOA key & exposes pubkey via ecrecover)."
            action = [
                "Do NOT treat an EIP-7702 delegated EOA as a keyless smart contract.",
                "Migrate long-term cold reserves to a fresh unspent EOA (nonce=0) or multisig Safe awaiting Ethereum EIP-8141 / hash-based PQ accounts.",
            ]
        else:
            risk_q = RISK_CONSTANTS_FRAC["EMPTIED_NO_FUNDS"]
            level = 1
            headline = "Emptied EIP-7702 Delegated EOA (0 ETH — DO NOT REUSE)"
            summary = (
                "Balance is 0 ETH, but the EIP-7702 authorization already exposed this EOA's secp256k1 public key."
            )
            basis = "Theorem 1B (irreversible pubkey exposure) + Theorem 3E (zero-balance active filtering)."
            action = ["Do not deposit cold-storage ETH here; use a fresh nonce=0 EOA for cold reserves."]
    elif is_contract:
        risk_q = RISK_CONSTANTS_FRAC["ETH_IMMUTABLE_SC"]
        level = 0
        headline = f"Ethereum Smart Contract — No Direct EOA Key ({balance_eth:.5f} ETH)"
        summary = (
            "Smart contract addresses are Keccak-256 hashes with no direct secp256k1 private key. "
            "IMPORTANT (Theorem 3G): actual security inherits the worst exposure of any controlling admin/Safe EOA."
        )
        basis = "Theorem 3G (Authority Minimax Inheritance: keyless surface inherits max authority exposure)."
        action = [
            "Audit every admin, owner, or Safe signer EOA controlling this contract using PQ-Audit.",
            "Track Ethereum's Account Abstraction (EIP-8141) and hash-based PQ signature roadmap (target ~2029).",
        ]
    elif nonce > 0 and balance_wei > 0:
        risk_q = RISK_CONSTANTS_FRAC["ETH_ACTIVE_EOA"]
        level = 3
        headline = f"Active Ethereum EOA — Pubkey Permanently Exposed ({balance_eth:.5f} ETH)"
        summary = (
            f"This EOA has sent {nonce} outgoing transaction(s). Any signed transaction reveals the full "
            "64-byte secp256k1 public key permanently via ecrecover(hash, v, r, s)."
        )
        basis = "Theorem 1B (irreversible classical pubkey exposure after nonce >= 1)."
        action = [
            "For long-term cold storage, move dormant reserves to a fresh EOA that has NEVER sent an outgoing transaction (nonce = 0) and never signed ERC-2612 permits.",
            "Keep active trading/DeFi funds separated from hash-shielded cold vaults.",
            "Track Ethereum's EIP-8141 & leanXMSS post-quantum account migration roadmap.",
        ]
    elif nonce > 0 and balance_wei == 0:
        risk_q = RISK_CONSTANTS_FRAC["EMPTIED_NO_FUNDS"]
        level = 1
        headline = f"Emptied Active Ethereum EOA (nonce={nonce}, 0 ETH — DO NOT REUSE)"
        summary = (
            "ETH balance is 0, so no native ETH is currently at risk (note: check ERC-20 tokens separately). "
            "The secp256k1 public key is permanently exposed on-chain."
        )
        basis = "Theorem 1B (irreversible key exposure) + Theorem 3E (zero-balance active filtering)."
        action = [
            "Verify no high-value ERC-20/NFTs remain on this address.",
            "Use a brand-new nonce=0 address for cold storage instead of reusing this EOA.",
        ]
    else:
        risk_q = RISK_CONSTANTS_FRAC["ETH_UNSPENT_EOA"]
        level = 1
        headline = f"Hash-Shielded Unspent Ethereum EOA (nonce=0, {balance_eth:.5f} ETH)"
        summary = (
            "Zero outgoing L1 transactions detected (nonce = 0). On Ethereum mainnet, your secp256k1 public key "
            "remains hidden behind Keccak-256 (caveat: verify you have not signed off-chain EIP-712/ERC-2612 permits or L2 txs with this key)."
        )
        basis = "Hash-committed unspent EOA (Level 1 — immune to passive L1 static pubkey harvesting)."
        action = [
            "Keep this address receive-only (nonce = 0) and do not reuse the same key on L2 networks (Arbitrum/Base/Optimism) or ERC-2612 permits.",
            "When eventually spending, sweep 100% of funds to a fresh receiving address.",
        ]

    exposure_label = (
        "EMPTIED_KEY_EXPOSED_DO_NOT_REUSE"
        if (balance_wei == 0 and (is_eip7702 or nonce > 0))
        else EXPOSURE_LABELS[level]
    )

    return SurfaceAuditResult(
        target=address,
        target_type="ethereum",
        grade=risk_grade(risk_q),
        survival_score=survival_score(risk_q),
        risk=float(risk_q),
        exposure_level=level,
        exposure_label=exposure_label,
        headline=headline,
        plain_english_summary=summary,
        cryptographic_basis=basis,
        quantum_woo_reality_check=(
            "Reality check (zero hype): secp256k1 is secure against all current hardware. "
            "Ethereum's L1 PQ transition roadmap targets ~late 2029; separating cold nonce=0 vaults from active wallets is smart zero-cost hygiene today."
        ),
        action_plan=action,
        active=(balance_wei > 0 or is_contract),
        value_weight=max(balance_eth, 1e-8) if balance_wei > 0 else (1.0 if is_contract else 0.0),
        details={
            "nonce": nonce,
            "balance_wei": balance_wei,
            "balance_eth": round(balance_eth, 8),
            "is_contract": is_contract,
            "is_eip7702_delegated_eoa": is_eip7702,
            "code_length_bytes": max(0, (len(cleaned_code) - 2) // 2) if cleaned_code.startswith("0x") else 0,
            "structural_key_exposed": bool(is_eip7702 or nonce > 0),
            "rpc_source": rpc_source,
        },
    ).finalize()


def audit_ethereum_address(address: str, timeout: float = 10.0) -> SurfaceAuditResult:
    """Live 100% read-only Ethereum address audit via public JSON-RPC endpoints."""
    assert_not_secret_material(address)
    addr = address.strip()
    last_err: Optional[Exception] = None
    for rpc in ETH_RPC_ENDPOINTS:
        try:
            nonce_hex = _json_rpc_call(rpc, "eth_getTransactionCount", [addr, "latest"], timeout=timeout)
            bal_hex = _json_rpc_call(rpc, "eth_getBalance", [addr, "latest"], timeout=timeout)
            code_hex = _json_rpc_call(rpc, "eth_getCode", [addr, "latest"], timeout=timeout)
            return score_ethereum_observation(
                address=addr,
                nonce=int(nonce_hex, 16),
                balance_wei=int(bal_hex, 16),
                code_hex=str(code_hex or "0x"),
                rpc_source=rpc,
            )
        except Exception as exc:
            last_err = exc
            continue
    raise RuntimeError(f"Ethereum public RPC lookup failed across all endpoints: {last_err}")


# ---------------------------------------------------------------------------
# Solana Auditor (Exact RFC 8032 Ed25519 Curve Check + ATA Authority Inheritance)
# ---------------------------------------------------------------------------
def score_solana_observation(
    address: str,
    on_curve: bool,
    lamports: int,
    owner_program: str = "",
    executable: bool = False,
    token_authority: Optional[str] = None,
    token_authority_on_curve: Optional[bool] = None,
    rpc_source: str = "offline",
) -> SurfaceAuditResult:
    """Deterministic Lean-4-calibrated scoring of a Solana public address."""
    balance_sol = lamports / 1e9

    if executable:
        risk_q = RISK_CONSTANTS_FRAC["SOL_IMMUTABLE_PDA"]
        level = 0
        headline = f"Solana On-Chain Executable Program ({balance_sol:.5f} SOL rent-exempt)"
        summary = (
            f"{address} is an executable Solana program owned by {owner_program or 'BPF/Native Loader'}. "
            "Program accounts do not hold user funds signable by a wallet private key (check upgrade authority separately via Theorem 3G)."
        )
        basis = "Executable Solana program account + Theorem 3G (audit upgrade authority if BPF Loader Upgradeable)."
        action = [
            "Verify whether the program is immutable (BPFLoader2/Native or upgrade authority burned) vs controlled by an upgradeable Ed25519 multisig.",
        ]
    elif not on_curve:
        # Off-curve PDA! Check Theorem 3G Authority Minimax Inheritance (e.g., SPL ATA owned by EOA)
        if token_authority and token_authority_on_curve:
            risk_q = RISK_CONSTANTS_FRAC["SOL_ONCURVE_EOA"]
            level = 3
            headline = f"Solana Off-Curve ATA Inheriting Exposed EOA Authority ({balance_sol:.5f} SOL rent)"
            summary = (
                f"Although {address} is an off-curve PDA (no direct Ed25519 key), its SPL token authority "
                f"({token_authority}) IS an on-curve Ed25519 public key. By Theorem 3G (Authority Minimax "
                "Inheritance), this account inherits long-term Ed25519 exposure."
            )
            basis = "Theorem 3G (Authority Minimax Inheritance: off-curve ATA inherits exposed EOA owner)."
            action = [
                "Treat SPL tokens in this ATA as having the exact same quantum exposure as its controlling Ed25519 wallet.",
                "Monitor Solana Anza/Firedancer post-quantum roadmap (FN-DSA / Winternitz vaults) for future migration.",
            ]
        else:
            risk_q = RISK_CONSTANTS_FRAC["SOL_IMMUTABLE_PDA"]
            level = 0
            headline = f"Solana Off-Curve PDA — No Direct Ed25519 Private Key ({balance_sol:.5f} SOL)"
            summary = (
                "Exact RFC 8032 curve verification confirms this 32-byte address does NOT lie on the Ed25519 "
                "curve. No Ed25519 private key can sign for it directly; only its owning on-chain program can."
            )
            basis = "Exact RFC 8032 Ed25519 off-curve proof + Theorem 3G (verify program upgrade authority)."
            action = [
                "Verify whether the owning program's upgrade authority is immutable (burned) or controlled by an Ed25519 EOA.",
                "If controlled by a multisig/EOA authority, audit that authority address directly.",
            ]
    elif lamports > 0:
        risk_q = RISK_CONSTANTS_FRAC["SOL_ONCURVE_EOA"]
        level = 3
        headline = f"Solana On-Curve Ed25519 Wallet — Pubkey Inherently Exposed ({balance_sol:.5f} SOL)"
        summary = (
            f"On Solana, every standard user wallet address IS the raw 32-byte Ed25519 public key (on-curve verified). "
            f"Unlike unspent Bitcoin bc1q or Ethereum nonce=0 addresses, {balance_sol:.6f} SOL is inherently long-exposed from creation."
        )
        basis = "Exact RFC 8032 Ed25519 point decompression (on-curve) → structural Level 3 static pubkey exposure."
        action = [
            "Do not panic: Ed25519 is unbroken today. However, note that simply rotating to another standard Solana wallet still exposes an Ed25519 public key.",
            "Keep large long-term reserves diversified; monitor Anza/Firedancer FN-DSA & Winternitz vault upgrades on Solana.",
        ]
    else:
        risk_q = RISK_CONSTANTS_FRAC["EMPTIED_NO_FUNDS"]
        level = 1
        headline = "Emptied Solana On-Curve Ed25519 Address (0 SOL At Risk)"
        summary = (
            "Native SOL balance is 0 (check SPL token accounts separately). The address itself is an on-curve "
            "Ed25519 public key exposed structurally by Solana's address format."
        )
        basis = "Theorem 3E (zero-balance active filtering) + RFC 8032 Ed25519 on-curve check."
        action = ["Verify no high-value SPL tokens sit in ATAs owned by this wallet."]

    exposure_label = (
        "EMPTIED_KEY_EXPOSED_DO_NOT_REUSE"
        if (not executable and on_curve and lamports == 0)
        else EXPOSURE_LABELS[level]
    )

    return SurfaceAuditResult(
        target=address,
        target_type="solana",
        grade=risk_grade(risk_q),
        survival_score=survival_score(risk_q),
        risk=float(risk_q),
        exposure_level=level,
        exposure_label=exposure_label,
        headline=headline,
        plain_english_summary=summary,
        cryptographic_basis=basis,
        quantum_woo_reality_check=(
            "Reality check (zero hype): Ed25519 is NOT broken today. Solana's 32-byte raw pubkey design "
            "simply means long-term post-quantum protection must arrive at the protocol/vault layer (Anza/Firedancer R&D)."
        ),
        action_plan=action,
        active=(lamports > 0 or not on_curve or executable),
        value_weight=max(balance_sol, 1e-8) if lamports > 0 else (1.0 if (not on_curve or executable) else 0.0),
        details={
            "ed25519_on_curve": on_curve,
            "is_pda": not on_curve,
            "executable": executable,
            "lamports": lamports,
            "balance_sol": round(balance_sol, 9),
            "owner_program": owner_program,
            "token_authority": token_authority,
            "token_authority_on_curve": token_authority_on_curve,
            "structural_key_exposed": bool((not executable and on_curve) or (token_authority_on_curve is True)),
            "rpc_source": rpc_source,
        },
    ).finalize()


def audit_solana_address(address: str, timeout: float = 10.0) -> SurfaceAuditResult:
    """Live 100% read-only Solana address audit (exact Ed25519 curve math + mainnet JSON-RPC)."""
    assert_not_secret_material(address)
    addr = address.strip()
    raw = b58decode(addr)
    if len(raw) != 32:
        raise ValueError(f"Invalid Solana public key length: expected 32 bytes, got {len(raw)}")
    on_curve = ed25519_is_on_curve(raw)

    last_err: Optional[Exception] = None
    for rpc in SOL_RPC_ENDPOINTS:
        try:
            acct = _json_rpc_call(rpc, "getAccountInfo", [addr, {"encoding": "jsonParsed"}], timeout=timeout)
            val = (acct or {}).get("value") if isinstance(acct, dict) else None
            lamports = int(val.get("lamports", 0)) if isinstance(val, dict) else 0
            owner_program = str(val.get("owner", "")) if isinstance(val, dict) else ""
            executable = bool(val.get("executable", False)) if isinstance(val, dict) else False

            token_auth: Optional[str] = None
            token_auth_on_curve: Optional[bool] = None
            if isinstance(val, dict):
                data_obj = val.get("data")
                if isinstance(data_obj, dict):
                    parsed = data_obj.get("parsed") or {}
                    info = parsed.get("info") if isinstance(parsed, dict) else None
                    if isinstance(info, dict) and isinstance(info.get("owner"), str):
                        token_auth = info["owner"]
                        try:
                            auth_raw = b58decode(token_auth)
                            if len(auth_raw) == 32:
                                token_auth_on_curve = ed25519_is_on_curve(auth_raw)
                        except ValueError:
                            token_auth_on_curve = None

            return score_solana_observation(
                address=addr,
                on_curve=on_curve,
                lamports=lamports,
                owner_program=owner_program,
                executable=executable,
                token_authority=token_auth,
                token_authority_on_curve=token_auth_on_curve,
                rpc_source=rpc,
            )
        except Exception as exc:
            last_err = exc
            continue
    raise RuntimeError(f"Solana public RPC lookup failed across all endpoints: {last_err}")
