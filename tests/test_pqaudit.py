"""Comprehensive pytest test suite for PQ-Audit (Lean 4 parity, crypto & security guards)."""

from __future__ import annotations

import struct
from fractions import Fraction

import pytest

from pqaudit import (
    RISK_CONSTANTS_FRAC,
    ECDSASignatureSample,
    PrivateKeyRejectedError,
    aggregate_portfolio_minimax,
    assert_not_secret_material,
    audit_ecdsa_r_collisions,
    b58decode,
    build_tls13_client_hello,
    classify_btc_script_type,
    detect_target_type,
    ed25519_is_on_curve,
    evaluate_mosca_hndl,
    parse_tls_server_hello,
    risk_grade,
    score_bitcoin_observation,
    score_ethereum_observation,
    score_solana_observation,
    score_tls_observation,
    survival_score,
    verify_utxo_migration,
)
from pqaudit.bitcoin import parse_der_ecdsa_signature
from pqaudit.evm_solana import is_eip7702_delegation_code
from pqaudit.tls_scanner import assert_public_hostname, parse_host_port


# ---------------------------------------------------------------------------
# 1. Exact Lean 4 Parity (Theorems 2I, 5A, 5B)
# ---------------------------------------------------------------------------
def test_lean4_canonical_calibration_and_floor_score_parity():
    expected = {
        "TLS_PQ_HSTS": ("A", 92),
        "TLS_PQ_NO_HSTS": ("A", 88),
        "SOL_IMMUTABLE_PDA": ("A", 88),
        "ETH_IMMUTABLE_SC": ("A", 85),
        "BTC_P2MR_FRESH": ("B", 82),
        "BTC_P2WPKH_FRESH": ("B", 78),
        "ETH_UNSPENT_EOA": ("B", 78),
        "EMPTIED_NO_FUNDS": ("B", 72),
        "BTC_MEMPOOL": ("C", 52),
        "TLS_13_CLASSICAL": ("D", 38),
        "BTC_P2TR_UNSPENT": ("D", 36),
        "SOL_ONCURVE_EOA": ("D", 34),
        "ETH_ACTIVE_EOA": ("D", 32),
        "TLS_12_ECDHE": ("D", 28),
        "BTC_P2PK": ("D", 28),
        "BTC_REUSED": ("D", 26),
        "TLS_BROKEN": ("F", 8),
        "BTC_NONCE_REUSE": ("F", 2),
    }
    assert set(RISK_CONSTANTS_FRAC.keys()) == set(expected.keys())
    for key, (exp_grade, exp_score) in expected.items():
        q = RISK_CONSTANTS_FRAC[key]
        assert Fraction(0) <= q <= Fraction(1)
        assert risk_grade(q) == exp_grade
        assert survival_score(q) == exp_score

    # Theorem 2I boundary regression (no rounding contradiction at R=0.154 = 77/500!)
    assert risk_grade(Fraction(77, 500)) == "B"
    assert survival_score(Fraction(77, 500)) == 84
    assert risk_grade(Fraction(3, 20)) == "A"
    assert survival_score(Fraction(3, 20)) == 85
    assert risk_grade(Fraction(754, 1000)) == "F"
    assert survival_score(Fraction(754, 1000)) == 24


# ---------------------------------------------------------------------------
# 2. Private-Key & Seed-Phrase Fail-Closed Security Guards
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "secret_like",
    [
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
        "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
        "0x" + "ab" * 32,
        "cd" * 32,
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg==\n-----END PRIVATE KEY-----",
        "[" + ",".join(["1"] * 64) + "]",
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
    ],
)
def test_private_key_and_seed_guard_blocks_secrets(secret_like: str):
    with pytest.raises(PrivateKeyRejectedError):
        assert_not_secret_material(secret_like)
    with pytest.raises(PrivateKeyRejectedError):
        detect_target_type(secret_like)


def test_target_auto_detection():
    assert detect_target_type("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa") == ("bitcoin", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    assert detect_target_type("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")[0] == "bitcoin"
    assert detect_target_type("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")[0] == "bitcoin"
    assert detect_target_type("bc1z000000000000000000000000000000000000000")[0] == "bitcoin"
    assert detect_target_type("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045")[0] == "ethereum"
    assert detect_target_type("11111111111111111111111111111111")[0] == "solana"
    assert detect_target_type("https://Cloudflare.COM/some/path") == ("tls", "cloudflare.com")
    assert detect_target_type("example.com:8443") == ("tls", "example.com:8443")


# ---------------------------------------------------------------------------
# 3. Bitcoin Script Classification, DER ECDSA Nonce Reuse & Migration
# ---------------------------------------------------------------------------
def test_bitcoin_script_classification_and_scoring():
    assert classify_btc_script_type("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa") == "P2PKH"
    assert classify_btc_script_type("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy") == "P2SH"
    assert classify_btc_script_type("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4") == "P2WPKH"
    assert classify_btc_script_type("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr") == "P2TR"
    assert classify_btc_script_type("bc1z" + "q" * 58) == "BIP360_P2MR"

    # Unspent P2WPKH = Grade B (0.22); Unspent P2TR = Grade D (0.64); BIP-360 P2MR = Grade B (0.18)
    r_wpkh = score_bitcoin_observation("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "P2WPKH", 100_000, 0, 0)
    r_p2tr = score_bitcoin_observation("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr", "P2TR", 100_000, 0, 0)
    r_p2mr = score_bitcoin_observation("bc1z" + "q" * 58, "BIP360_P2MR", 100_000, 0, 0)
    r_reused = score_bitcoin_observation("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "P2WPKH", 200_000, 100_000, 1)
    r_emptied = score_bitcoin_observation("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "P2WPKH", 100_000, 100_000, 1)
    assert r_p2mr.grade == "B" and r_p2mr.survival_score == 82
    assert r_wpkh.grade == "B" and r_wpkh.survival_score == 78
    assert r_p2tr.grade == "D" and r_p2tr.survival_score == 36
    assert r_reused.grade == "D" and r_reused.survival_score == 26
    assert (
        r_emptied.grade == "B"
        and r_emptied.active is False
        and r_emptied.exposure_label == "EMPTIED_KEY_EXPOSED_DO_NOT_REUSE"
        and r_emptied.details["structural_key_exposed"] is True
    )
    r_p2pk = score_bitcoin_observation("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "P2PKH", 5_772_000_000, 0, 0, p2pk_detected=True)
    assert r_p2pk.grade == "D" and r_p2pk.details["script_type"] == "P2PK" and r_p2pk.survival_score == 28


def test_ecdsa_der_parsing_and_duplicate_r_detection():
    # Construct valid DER ECDSA signature with r=0x12345678, s=0x0abcdef0 + SIGHASH_ALL (0x01)
    der1 = bytes([0x30, 0x0C, 0x02, 0x04, 0x12, 0x34, 0x56, 0x78, 0x02, 0x04, 0x0A, 0xBC, 0xDE, 0xF0, 0x01])
    parsed = parse_der_ecdsa_signature(der1)
    assert parsed == (0x12345678, 0x0ABCDEF0)

    # Same-sign AND low-S same-s collisions across 2 txids
    audit = audit_ecdsa_r_collisions([
        ECDSASignatureSample(txid="tx1", r=0x12345678, s=0x0ABCDEF0),
        ECDSASignatureSample(txid="tx2", r=0x12345678, s=0x0ABCDEF0),
    ])
    assert audit["duplicate_r_detected"] is True
    assert audit["collision_count"] == 1
    assert audit["collisions"][0]["algebraic_branch"] == "low_s_opposite_or_same_s"

    # Triggers immediate Grade F (risk 0.98)
    r_crit = score_bitcoin_observation("1TestAddr", "P2PKH", 100_000, 50_000, 2, ecdsa_audit=audit)
    assert r_crit.grade == "F"
    assert r_crit.exposure_level == 4
    assert r_crit.survival_score == 2


def test_utxo_migration_verifier_theorems_3a_to_3d():
    # Clean disjoint full sweep (3 -> 1)
    ok = verify_utxo_migration(
        unswept=[],
        inputs=[{"addr_id": "1Old", "amount": 100_000, "exposure_level": 3}],
        outputs=[{"addr_id": "bc1qNew", "amount": 99_000, "exposure_level": 1}],
        fee=1_000,
    )
    assert ok["clean_sweep_verified"] is True
    assert ok["post_max_exposure"] == 1

    # Self-change leakage fails (Theorem 3B)
    leaky = verify_utxo_migration(
        unswept=[],
        inputs=[{"addr_id": "1Old", "amount": 100_000, "exposure_level": 3}],
        outputs=[
            {"addr_id": "bc1qNew", "amount": 80_000, "exposure_level": 1},
            {"addr_id": "1Old", "amount": 19_000, "exposure_level": 1},
        ],
        fee=1_000,
    )
    assert leaky["clean_sweep_verified"] is False
    assert leaky["post_max_exposure"] == 3
    assert "1Old" in leaky["self_change_leakage_addrs"]

    # Partial sweep with unswept exposed UTXO fails (Theorem 3B)
    partial = verify_utxo_migration(
        unswept=[{"addr_id": "1Unswept", "amount": 50_000, "exposure_level": 3}],
        inputs=[{"addr_id": "1Old", "amount": 100_000, "exposure_level": 3}],
        outputs=[{"addr_id": "bc1qNew", "amount": 99_000, "exposure_level": 1}],
        fee=1_000,
    )
    assert partial["clean_sweep_verified"] is False
    assert partial["post_max_exposure"] == 3


# ---------------------------------------------------------------------------
# 4. Ethereum EIP-7702 & Solana Exact Ed25519 Curve + ATA Inheritance
# ---------------------------------------------------------------------------
def test_ethereum_eip7702_and_eoa_vs_contract():
    eip7702_code = "0xef0100" + "11" * 20
    assert is_eip7702_delegation_code(eip7702_code) is True
    assert is_eip7702_delegation_code("0x60806040") is False

    # EIP-7702 delegated EOA with balance MUST be Grade D (NOT false Grade A!)
    r_7702 = score_ethereum_observation("0x" + "aa" * 20, nonce=0, balance_wei=10**18, code_hex=eip7702_code)
    assert r_7702.grade == "D"
    assert r_7702.details["is_eip7702_delegated_eoa"] is True
    assert r_7702.details["is_contract"] is False

    r_sc = score_ethereum_observation("0x" + "bb" * 20, nonce=1, balance_wei=10**18, code_hex="0x6080604052")
    assert r_sc.grade == "A" and r_sc.details["is_contract"] is True

    r_fresh = score_ethereum_observation("0x" + "cc" * 20, nonce=0, balance_wei=10**18, code_hex="0x")
    assert r_fresh.grade == "B" and r_fresh.survival_score == 78

    r_active = score_ethereum_observation("0x" + "dd" * 20, nonce=5, balance_wei=10**18, code_hex="0x")
    assert r_active.grade == "D" and r_active.survival_score == 32


def test_solana_ed25519_curve_math_and_ata_inheritance():
    # Official Ed25519 base point B (RFC 8032 §5.1): y = 4/5 mod p -> MUST be on-curve!
    p = (1 << 255) - 19
    y_base = (4 * pow(5, p - 2, p)) % p
    base_bytes = y_base.to_bytes(32, "little")
    assert ed25519_is_on_curve(base_bytes) is True

    # Verify we can find an off-curve 32-byte point (roughly 50% of random 32-byte strings)
    off_curve_found = any(not ed25519_is_on_curve(i.to_bytes(32, "little")) for i in range(1, 20))
    assert off_curve_found is True

    # Well-known Solana mainnet System Program (all zeros -> y=0 -> x^2 = -1 mod p, √(-1) exists, on-curve)
    assert len(b58decode("11111111111111111111111111111111")) == 32

    # Off-curve ATA controlled by an on-curve EOA MUST inherit Grade D (Theorem 3G!)
    r_ata = score_solana_observation(
        address="FakeOffCurveATA11111111111111111111111111111",
        on_curve=False,
        lamports=2_039_280,
        owner_program="TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
        token_authority="SomeOnCurveEOA11111111111111111111111111111",
        token_authority_on_curve=True,
    )
    assert r_ata.grade == "D" and r_ata.exposure_level == 3

    # Off-curve immutable PDA without EOA authority -> Grade A
    r_pda = score_solana_observation(
        address="FakeOffCurvePDA11111111111111111111111111111",
        on_curve=False,
        lamports=2_039_280,
    )
    assert r_pda.grade == "A" and r_pda.exposure_level == 0

    # Executable SPL Token Program -> Grade A (not user wallet!)
    r_prog = score_solana_observation(
        address="TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
        on_curve=True,
        lamports=240_234_000,
        owner_program="BPFLoader2111111111111111111111111111111111",
        executable=True,
    )
    assert r_prog.grade == "A" and r_prog.details["executable"] is True and r_prog.details["structural_key_exposed"] is False


# ---------------------------------------------------------------------------
# 5. TLS 1.3 RFC 10024 Wire Parser, Scoring & SSRF Guard
# ---------------------------------------------------------------------------
def test_tls_wire_builder_parser_and_scoring():
    ch = build_tls13_client_hello("cloudflare.com")
    assert ch[0] == 22 and ch[5] == 1  # TLS Handshake ClientHello
    assert b"\x11\xec" in ch  # IANA 0x11EC = X25519MLKEM768 offered!

    # Synthetic RFC 10024 TLS 1.3 ServerHello selecting X25519MLKEM768 (0x11EC)
    ext_sv = struct.pack("!HHH", 0x002B, 2, 0x0304)
    ext_ks = struct.pack("!HHHH", 0x0033, 4, 0x11EC, 0)
    exts = ext_sv + ext_ks
    sh_body = (
        struct.pack("!H", 0x0303)
        + b"\x42" * 32
        + b"\x00"
        + struct.pack("!HB", 0x1301, 0)
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = struct.pack("!B", 2) + len(sh_body).to_bytes(3, "big") + sh_body
    rec = struct.pack("!BHH", 22, 0x0303, len(hs)) + hs

    parsed = parse_tls_server_hello(rec)
    assert parsed["protocol"] == "TLSv1.3"
    assert parsed["selected_group"] == "X25519MLKEM768"
    assert parsed["is_rfc10024_hybrid"] is True

    # Scoring checks (including ECDSA P-521 regression!)
    r_pq = score_tls_observation("cloudflare.com", "TLSv1.3", "X25519MLKEM768", "TLS_AES_256_GCM_SHA384", has_hsts=True, cert_pubkey_bits=521, peer_signature_type="ecdsa_secp521r1_sha512")
    assert r_pq.grade == "A" and r_pq.survival_score == 92

    r_cl = score_tls_observation("legacy.example", "TLSv1.3", "X25519", "TLS_AES_256_GCM_SHA384", has_hsts=True)
    assert r_cl.grade == "D" and r_cl.survival_score == 38

    r_broken = score_tls_observation("old.example", "TLSv1.2", "X25519", "AES256-GCM-SHA384")
    assert r_broken.grade == "F" and r_broken.survival_score == 8

    # SSRF guard blocks localhost
    with pytest.raises(ValueError, match="SSRF BLOCK"):
        assert_public_hostname("localhost", 443)
    assert parse_host_port("https://Example.com/test") == ("example.com", 443)


# ---------------------------------------------------------------------------
# 6. Theorem 2F Minimax vs Naive L1/L2 Portfolio Dilution Blindness
# ---------------------------------------------------------------------------
def test_portfolio_minimax_catches_single_breach_missed_by_l1_l2():
    s1 = score_tls_observation("www.corp.com", "TLSv1.3", "X25519MLKEM768", has_hsts=True)
    s2 = score_tls_observation("app.corp.com", "TLSv1.3", "X25519MLKEM768", has_hsts=True)
    s3 = score_tls_observation("cdn.corp.com", "TLSv1.3", "X25519MLKEM768", has_hsts=True)
    s4 = score_tls_observation("legacy-api.corp.com", "TLSv1.0", "RSA", "AES128-SHA")  # Grade F (0.92)

    agg = aggregate_portfolio_minimax([s1, s2, s3, s4], threshold_tau=0.55)
    assert agg["minimax_grade"] == "F"
    assert agg["minimax_survival_score"] == 8
    assert agg["naive_dashboard_comparison"]["l1_silently_missed_breach"] is True
    assert agg["naive_dashboard_comparison"]["l2_silently_missed_breach"] is True
    assert agg["naive_dashboard_comparison"]["minimax_veto_triggered"] is True
    assert agg["exposed_value_ratio_rho"] == pytest.approx(0.25)

    # Mosca HNDL sanity
    m = evaluate_mosca_hndl(2026.9, secrecy_shelf_life_years=10.0, migration_years=2.0, crqc_horizon_year=2035.0)
    assert m["hndl_urgent"] is True
    assert m["safety_margin_years"] == pytest.approx(-3.9)
