# Live Standards, arXiv, NIST, IETF & BIP Prior-Art Audit (27 November 2026)

> **Project:** PQ-Audit (*Post-Quantum & Cryptanalysis Survival Scanner*)  
> **Author:** Fabien Pierret (`ORCID: 0009-0001-1223-2170`, `@SiliconDeskHQ`)  
> **Audit Date:** 27 November 2026  
> **Epistemic Hygiene Standard:** WallStreetDebug v2 — 100% verified real-world cryptography, zero panic-driven hype (*zero quantum woo*), strict separation between (1) immediate classical vulnerabilities, (2) passive long-exposure / Harvest-Now-Decrypt-Later (HNDL) risks, and (3) transient short-exposure mempool risks.

---

## 1. NIST Post-Quantum Cryptography (PQC) Standards Status (Nov. 2026)

| Standard | Algorithm Family | Mathematical Basis | Primary Role | Official Status (Nov. 2026) | Canonical Reference |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **FIPS 203** | **ML-KEM** (ex-CRYSTALS-Kyber; 512/768/1024) | Module-LWE (Lattice) | General Key Encapsulation Mechanism (replaces RSA-KEX, DH, ECDH) | **Finalized & Published** (13 Aug 2024) | `DOI: 10.6028/NIST.FIPS.203` |
| **FIPS 204** | **ML-DSA** (ex-CRYSTALS-Dilithium; 44/65/87) | Module-LWE / Module-SIS (Lattice) | Primary Digital Signature Standard (replaces RSA, ECDSA, EdDSA) | **Finalized & Published** (13 Aug 2024) | `DOI: 10.6028/NIST.FIPS.204` |
| **FIPS 205** | **SLH-DSA** (ex-SPHINCS+) | Stateless Hash-Based | Conservative Signature Fallback (no lattice assumptions) | **Finalized & Published** (13 Aug 2024) | `DOI: 10.6028/NIST.FIPS.205` |
| **FIPS 206** | **FN-DSA** (ex-FALCON) | NTRU Lattice (compact signatures) | Bandwidth-constrained Digital Signatures (e.g., blockchain / DNSSEC R&D) | **Draft / In Standardization** | NIST PQC Project |
| **Round-4 Backup** | **HQC** (Hamming Quasi-Cyclic) | Error-Correcting Codes | Structurally independent backup KEM to ML-KEM | **Selected** (March 2025; standard drafting ongoing) | NIST March 2025 Announcement |
| **NIST IR 8547** | Transition Roadmap | Policy & Deprecation Schedule | **Deprecation after 2030**; **Disallowance after 2035** for classical RSA/DH/ECDH/ECDSA/EdDSA. Explicitly permits hybrid schemes (e.g. `X25519MLKEM768`) past 2035 if PQ component is NIST-approved. | **Active Transition Guidance** | NIST IR 8547 |

---

## 2. TLS 1.3 Hybrid Post-Quantum Key Exchange (RFC 10024 & Live Ecosystem)

- **Formal IETF Standardization:** In **August 2026**, the IETF published **RFC 10024** (*Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*, superseding `draft-ietf-tls-ecdhe-mlkem`).
- **Standardized Named Groups & IANA Codepoints:**
  - `X25519MLKEM768` — IANA codepoint **`0x11EC`** (`4588`), combining `X25519` (classical ECDHE) with `ML-KEM-768` (FIPS 203). Primary global web group.
  - `SecP256r1MLKEM768` — IANA codepoint **`0x11EB`** (`4587`), combining NIST P-256 with `ML-KEM-768`.
  - `SecP384r1MLKEM1024` — IANA codepoint **`0x11ED`** (`4589`), combining NIST P-384 with `ML-KEM-1024`.
- **Empirical Deployment Asymmetry (Cloudflare Radar, Mid–Late 2026):**
  - **Visitor-to-Edge:** ~70% of human browser TLS 1.3 traffic into Cloudflare automatically negotiates `X25519MLKEM768` (Chrome 131+, Firefox 132+, Edge 131+, Apple macOS/iOS, OpenSSL 3.5+ / 4.1.0).
  - **Edge-to-Origin & Legacy Infrastructure Gap:** Fewer than 20–25% of origin servers behind CDNs and independent SME servers negotiate `X25519MLKEM768`, leaving back-end hops, API subdomains, and direct-origin services exposed to **Harvest-Now, Decrypt-Later (HNDL)** interception.
- **Key Cryptographic Nuance (Zero Hype):**
  - *Key exchange* (confidentiality) is urgent **today** because recorded ciphertexts can be decrypted retroactively (Mosca's inequality $X + Y > Z$).
  - *TLS X.509 leaf certificates* (authentication: ECDSA P-256 / RSA-2048) protect against **active real-time man-in-the-middle impersonation**, NOT passive HNDL! Therefore, a server with TLS 1.3 + `X25519MLKEM768` + valid ECDSA/RSA leaf certificate is **already HNDL-protected today** (Grade A/B), whereas a server running classical `X25519` or TLS 1.2 **is** HNDL-exposed today! Distinguishing HNDL confidentiality vs real-time authentication prevents fear-mongering.

---

## 3. On-Chain Public-Key Exposure: Bitcoin, Ethereum & Solana (Nov. 2026)

### 3.1. Bitcoin (`secp256k1` ECDSA & BIP-340 Schnorr)
- **Scale of Exposed Supply:** Independent studies (Deloitte, Chaincode Labs May 2025 estimating 20%–50% of supply, and Glassnode late-2026 data reporting **~7.12 million BTC / ~35.4%** of circulating supply) confirm that millions of BTC sit in scripts with permanently visible public keys.
- **Exact Script-Type Cryptographic Classification:**
  1. **P2PK (Pay-to-Public-Key):** Raw 33- or 65-byte `secp256k1` public key embedded directly in `scriptPubKey` (~1.5–1.7M BTC, early Satoshi era). **Permanent Long-Exposure.**
  2. **P2PKH (`1...`), P2SH (`3...`), P2WPKH (`bc1q...` 42 chars), P2WSH (`bc1q...` 62 chars) — NEVER SPENT FROM:** Public key is concealed behind `HASH160` (`RIPEMD160(SHA256(pk))`) or `SHA256`. Resistant to passive HNDL long-exposure; exposed **only** during the transient **mempool short-exposure window** when broadcast for spending.
  3. **Reused P2PKH / P2SH / P2WPKH (`spent_txo_count > 0` with remaining or new balance):** The first outgoing spend publishes the raw `secp256k1` public key permanently in `scriptSig` or `txinwitness`. Every satoshi remaining or subsequently deposited to that address suffers **irreversible permanent long-exposure**.
  4. **P2TR (Taproot, `bc1p...`, BIP-341):** `scriptPubKey` directly encodes the 32-byte tweaked x-only `secp256k1` public key $Q = P + H_{\text{TapTweak}}(P \| m)G$. Even an **unspent, never-reused** P2TR output exposes a curve point on-chain, creating **long-exposure** on the key-path (a critical distinction widely misunderstood by retail holders who assume `bc1p` is strictly safer than `bc1q`).
  5. **BIP 360 — Pay-to-Merkle-Root (`P2MR`, `bc1z...`):** Authored by **Hunter Beast, Ethan Heilman, and Isabel Foxen Duke** (evolved from P2QRH, merged as Draft BIP-360 into `bitcoin/bips` in February 2026). P2MR removes the quantum-vulnerable Taproot key-path spend, committing strictly to the script-tree Merkle root. Solves **long-exposure**; companion soft-fork signature upgrades (ML-DSA / SLH-DSA / hash-based schemes) and migration proposals (e.g., BIP-361) remain required to eliminate **short-exposure mempool** risk.
  6. **Immediate Classical Vulnerability — ECDSA Nonce Reuse ($r$-collision):** Completely independent of quantum computers! If two signatures from the same key share the same ECDSA $r$-coordinate on distinct sighashes $z_1 \neq z_2$, classical linear algebra recovers $k = (z_1 - z_2)(s_1 - s_2)^{-1} \bmod n$ and private key $d = (s_1 k - z_1)r^{-1} \bmod n$ instantaneously (Brengel & Rossow; historical Android `SecureRandom` bugs). Modern RFC 6979 deterministic nonces + zero address reuse eliminate this class.

### 3.2. Ethereum (`secp256k1` ECDSA)
- **Address Format:** Last 20 bytes of `Keccak256(pk_uncompressed_64B)`.
- **Unspent EOA (`nonce == 0`, `code == "0x"`):** Public key is hash-hidden behind Keccak-256 → **Long-exposure shielded** (like unspent P2WPKH).
- **Active EOA (`nonce >= 1`, `code == "0x"`):** Any outgoing transaction contains `(v, r, s)` from which `ecrecover` deterministically yields the full 64-byte `secp256k1` public key permanently on-chain → **Irreversible Long-Exposure**.
- **Smart Contract Account (`code != "0x"`):** Contract address is a hash (`Keccak256(RLP(sender, nonce))` or `CREATE2`), holding no direct EOA private key (residual exposure resides in controlling admin/owner EOAs or EIP-7702 delegates).
- **Roadmap (2025–2026):** Ethereum Foundation PQ team targets L1 transition (~late 2029) across ECDSA, BLS, KZG, and ZK layers, emphasizing hash-based signatures (`leanXMSS`) and Account Abstraction (EIP-8141).

### 3.3. Solana (`Ed25519`)
- **Architectural Difference:** A standard Solana wallet address is the **raw Base58-encoded 32-byte Ed25519 public key** itself (a valid point on the twisted Edwards curve $-x^2 + y^2 = 1 + d x^2 y^2 \pmod{2^{255}-19}$).
- **On-Curve EOA:** Public key is **exposed from address creation** (even with 0 outgoing transactions!) → **Inherently Long-Exposed**.
- **Off-Curve PDA (Program Derived Address):** Deliberately forced off the Ed25519 curve (`is_on_curve == False`), so **no private key exists**; signed exclusively by on-chain programs → **Zero direct Ed25519 key exposure** (exposure shifts to program authority keys).
- **Roadmap (2025–2026):** Anza and Firedancer R&D evaluating compact lattice signatures (**FN-DSA / Falcon**, e.g., SIMD-0461 discussions) and opt-in application-layer Winternitz hash-based vaults.

---

## 4. November 2026 Cryptanalysis News Cycle & Why Zero-Woo Rigor Matters

- **Scott Aaronson (*Shtetl-Optimized*, Nov. 2026):** Following frontier AI mathematics milestones (complexity theory proofs and viral social-media rumors claiming "Factoring in P"), Aaronson noted credible chatter of theoretical cryptanalysis results at AI labs, **while explicitly debunking claims of a verified practical break of RSA or ECC** and warning against panic amplification ("telephone game").
- **Project Eleven Q-Day Prize (April 2026):** Demonstrated breaking a **15-bit** elliptic-curve key on cloud quantum hardware — an engineering benchmark still orders of magnitude away from 256-bit `secp256k1` / `Ed25519`, which require thousands of fault-tolerant logical qubits.
- **Engineering Conclusion (Our Positioning):** Neither RSA-2048 nor `secp256k1` is broken today. Panic selling or trusting unaudited "quantum-safe wallet" scams is dangerous. **However**, cryptographic hygiene failures — **classical TLS without RFC 10024 `X25519MLKEM768` (HNDL)**, **Bitcoin address reuse / P2PK / unspent P2TR key-paths**, **active ETH EOAs with large dormant balances**, and **ECDSA nonce reuse** — are **concrete, deterministic, auditable structural exposures right now**.

---

## 5. Research Gap & Novelty Verification (arXiv / Formal Methods)

Review of 2024–2026 literature across arXiv, NIST, IETF, and Bitcoin/Ethereum research reveals a clear three-way gap:
1. **Protocol-level formal verification** (e.g., CryptoVerif on TLS 1.3 drafts) verifies cryptographic handshake security proofs, **not** multi-asset operational exposure auditing or UTXO migration hygiene.
2. **Blockchain exposure surveys** (Deloitte, Chaincode Labs, Glassnode) report aggregate macro statistics (e.g., 7.12M BTC) without a formal minimax multi-surface aggregation calculus or machine-checked migration invariants.
3. **Enterprise PQC readiness dashboards** commonly average compliance percentages across endpoints/assets (weighted $L_1$ averages), which — as we prove in Lean 4 — suffer **100% single-surface blindness** when a single legacy origin server or reused high-value key remains exposed.

**PQ-Audit fills all three gaps simultaneously** with: (a) a formal **Lean 4.36.0** machine-checked exposure, minimax aggregation, UTXO zero-leakage migration, and hybrid-combiner theory (`0 sorry`, standard axioms only); (b) a live read-only multi-chain (BTC/ETH/SOL) + RFC 10024 TLS 1.3 scanner (`pqaudit`, MIT); and (c) an empirical benchmark across Top-100 global/SME domains and real historical public addresses.
