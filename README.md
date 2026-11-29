# PQ-Audit — Formally Verified Post-Quantum & Cryptanalysis Survival Scanner

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](./LICENSE)
[![Lean 4.36.0](https://img.shields.io/badge/Lean%204.36.0-35%2F35%20Theorems%20%7C%200%20sorry-brightgreen)](./lean/PQAuditCore.lean)
[![Live Scanner](https://img.shields.io/badge/Live%20Edge%20App-pq.wallstreetdebug.com-blue)](https://pq.wallstreetdebug.com)
[![GitHub Pages AEO](https://img.shields.io/badge/Research%20Showcase-GitHub%20Pages-indigo)](https://fabien-pierret.github.io/pq-audit/)

> **Live Web App (5-second A–F survival grade, 100% read-only):** [https://pq.wallstreetdebug.com](https://pq.wallstreetdebug.com)  
> **Author:** Fabien Pierret ([ORCID `0009-0001-1223-2170`](https://orcid.org/0009-0001-1223-2170) · [@SiliconDeskHQ](https://x.com/SiliconDeskHQ))  
> **Epistemic Hygiene:** 100% real cryptography (NIST FIPS 203/204/205, NIST IR 8547, IETF RFC 10024 `X25519MLKEM768`, Bitcoin BIP-341/BIP-360, Ethereum EIP-7702, RFC 8032 Ed25519) — **zero quantum hype / zero quantum woo**. **NEVER enter private keys or seed phrases.**

---

## Why PQ-Audit Exists

1. **Weighted-average ($L_p$) PQC dashboards hide critical breaches:** Across 1,000 simulated 10-endpoint enterprise stacks with 1 broken legacy endpoint (`Grade F`), linear ($L_1$), RMS ($L_2$), and cubic ($L_3$) averages miss **100.0%** of breaches at $\tau = 0.55$, whereas PQ-Audit's non-compensatory minimax score ($L_\infty$) blocks **100.0%** (`Theorem 2D & 2F`, machine-checked in Lean 4).
2. **Naive on-chain scanners misclassify real 2026 wallets:**
   - Unspent Bitcoin Taproot (`bc1p` / `P2TR`) directly exposes its tweaked `secp256k1` public key $Q$, unlike hash-shielded unspent SegWit (`bc1q` / `P2WPKH`) or `BIP-360 P2MR` (`bc1z`).
   - Ethereum **EIP-7702 delegated EOAs** (`0xef0100...` bytecode) retain their `secp256k1` private key and already exposed their public key — naive `code != "0x"` checks falsely grade wallets like `vitalik.eth` as keyless Grade-A smart contracts!
   - Solana off-curve SPL Associated Token Accounts (ATAs) inherit the `Ed25519` exposure of their on-curve controlling wallet (`Theorem 3G`).
3. **Zero-leakage UTXO migration:** Returning change to a spent source address or leaving an unswept exposed UTXO keeps stationary exposure $\ge 3$ (`Theorems 3B–3C`).

---

## Quickstart (MIT Python CLI)

```bash
pip install -e .
# Single read-only scans (BTC, ETH, SOL, or HTTPS domain)
pqaudit scan cloudflare.com
pqaudit scan stripe.com
pqaudit scan 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
pqaudit scan 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045
pqaudit scan 5Q544fKrFoe6tsEbD7S8EmxGTJYAKtTVhAW5Q5pge4j1

# Multi-asset / SME stack minimax audit (exposes L1/L2 dashboard dilution)
pqaudit portfolio cloudflare.com google.com wallstreetdebug.com stanford.edu
```

---

## Live Empirical Benchmark Highlights (27 November 2026)

Reproducible via `python3 sim/run_all_benchmarks.py` (`7.91 s` on Apple M4 Max, raw data in [`sim/results/all_benchmarks.json`](./sim/results/all_benchmarks.json)):

| Sector (Top-100 Live Domains, OpenSSL 4.1.0) | Reachable | TLS 1.3 | RFC 10024 `X25519MLKEM768` | HSTS | PQ Adoption |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Crypto & Web3** | 20 | 20 | 19 | 13 | **95.0%** |
| **Cloud & Big Tech** | 20 | 19 | 17 | 17 | **85.0%** |
| **Dev, SaaS & Retail** | 20 | 20 | 16 | 19 | **80.0%** |
| **Finance & Banking** | 20 | 16 | 10 | 16 | **50.0%** |
| **Gov & Academia** | 20 | 16 | 9 | 15 | **45.0%** |
| **Total** | **100** | **91** | **71** | **80** | **71.0%** |

- **Real-world Grade F TLS catch:** `stanford.edu` negotiated `TLSv1.2 / AES128-GCM-SHA256` (non-PFS static RSA key transport).
- **15 Iconic Public Wallets (Read-Only):** Over **405,600 BTC** audited in reused Binance/Bitfinex cold wallets (Grade D `26/100`), funded unspent Taproot `bc1p` (`1.02 BTC`, Grade D `36/100`) vs unspent SegWit `bc1q` (`94,643 BTC`, Grade B `78/100`), and live EIP-7702 detection (`0xef0100`) on `vitalik.eth` (Grade D `32/100`).

---

## Formal Verification Certificate (Standalone Lean 4.36.0)

```bash
bash lean/verify_lean.sh
```

- **File:** [`lean/PQAuditCore.lean`](./lean/PQAuditCore.lean) (`SHA-256: ece453e90a305b33db9c4f185a977573fb4667026d2542ba55bf9033cdbb5c9f`)
- **Result:** **`35/35` public theorems compiled with `-DwarningAsError=true`**, **`0 sorry`**, zero external dependencies, standard kernel axioms only (`propext`, `Classical.choice`, `Quot.sound`; field-general ECDSA Theorems 1C–1D use **0 axioms**).
- **Independent Dual-Agent Audit:** Full remediation report archived in [`lean/AUDIT_REPORT_2_AGENTS.md`](./lean/AUDIT_REPORT_2_AGENTS.md).

---

## Repository Layout

- [`lean/`](./lean/) — Standalone Lean 4.36.0 core (`PQAuditCore.lean`), hardened external axiom verifier (`verify_lean.sh`), and dual-agent audit report.
- [`pqaudit/`](./pqaudit/) — Zero-dependency MIT Python package & CLI (Bitcoin Mempool/Blockstream + ECDSA duplicate-$r$, Ethereum + EIP-7702, Solana RFC 8032 Ed25519 + ATA inheritance, OpenSSL / wire RFC 10024 TLS 1.3).
- [`tests/`](./tests/) — Automated `pytest` suite (`17/17` green).
- [`sim/`](./sim/) — Reproducible Top-100 domains + 15 historical wallets live benchmark + 6 figures (300 DPI).
- [`paper_latex/`](./paper_latex/) — Camera-ready English preprint (`PQAudit_Preprint_Pierret_2026.pdf`), `PQAudit_arXiv_submission.tar.gz`, and Zenodo/HAL submission kit.
- [`saas_cloudflare/`](./saas_cloudflare/) — Live Cloudflare Worker powering [`https://pq.wallstreetdebug.com`](https://pq.wallstreetdebug.com) (`53/53` TS/Python/Lean parity checks, strict CSP, pure-JS SME PDF & Canvas 𝕏 card).
- [`docs_site/`](./docs_site/) — Static SEO/AEO research showcase published on GitHub Pages (`https://fabien-pierret.github.io/pq-audit/`).
