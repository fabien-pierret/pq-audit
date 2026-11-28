# Mathematical & Cryptographic Specification — PQ-Audit Minimax Exposure Calculus (v1.1 Audited)

> **Project:** PQ-Audit (*Post-Quantum & Cryptanalysis Survival Scanner*)  
> **Author:** Fabien Pierret (`ORCID: 0009-0001-1223-2170`)  
> **Epistemic Architecture:** Strict 3-Layer Demarcation (Layer 1: Standalone Lean 4.36.0 machine-checked deterministic invariants in `lean/PQAuditCore.lean`, `35/35` public theorems, `0 sorry`, `-DwarningAsError=true`; Layer 2: Analytical cryptographic & HNDL calculus; Layer 3: Reproducible live empirical measurements).  
> **1-to-1 Synchronization:** Every theorem identifier (`1A–5B`) below maps verbatim to `lean/PQAuditCore.lean` after applying 100% of findings from the independent 2-agent audit (`lean/AUDIT_REPORT_2_AGENTS.md`).

---

## 1. Exposure State Lattice & Threat Taxonomy

Every auditable cryptographic surface $i \in \{1, \dots, K\}$ maps deterministically to a 5-level **Cryptographic Exposure Lattice** $\mathcal{L} = \{0 < 1 < 2 < 3 < 4\}$ with normalized risk score $R_i \in [0, 1]$ and conservative integer survival score $S_i = \lfloor 100 \cdot (1 - R_i) \rfloor \in \{0, \dots, 100\}$:

| Level $E_i$ | Symbolic State | Concrete Cryptographic Meaning | Representative Real-World Surfaces | Normalized Risk $R_i$ | Floor Score $S_i$ | Grade |
| :---: | :--- | :--- | :--- | :---: | :---: | :---: |
| **$0$** | `PQ_SHIELDED` | No classical public-key HNDL or static-key exposure (for TLS: HNDL-confidentiality shielded; active MitM auth still awaits PQ PKI) | TLS 1.3 + RFC 10024 `X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`; Solana off-curve PDA with immutable/burned authority; Ethereum immutable smart contract (not EIP-7702); future PQ signature | $[0.00, 0.15]$ | $85\text{–}100$ | **A** |
| **$1$** | `HASH_COMMITTED_UNSPENT` | Raw public key concealed behind pre-image-resistant hash; immune to passive long-exposure (BIP-360 `P2MR` SHA-256 ≈ 128-bit vs Grover; `HASH160` ≈ 80-bit) | Unspent never-spent BTC `BIP-360 P2MR` (`bc1z`), `P2WPKH` (`bc1q`), `P2PKH` (`1...`), `P2SH` (`3...`), `P2WSH`; unspent ETH EOA (`nonce = 0` on L1, caveat: L2 / EIP-712 / ERC-2612 permits may reveal key off-L1) | $(0.15, 0.35]$ | $65\text{–}84$ | **B** |
| **$2$** | `MEMPOOL_SHORT_EXPOSURE` | Public key transiently revealed during active broadcast window $\Delta t_{\text{mempool}}$ | Active unconfirmed spend from previously hash-committed BTC address | $(0.35, 0.55]$ | $45\text{–}64$ | **C** |
| **$3$** | `LONG_EXPOSED_STATIC` | Raw elliptic-curve public key or classical-only TLS key exchange permanently visible on-chain or passively harvestable | Legacy BTC `P2PK`; reused BTC `P2PKH`/`P2WPKH`/`P2SH`; unspent BTC `P2TR` (`bc1p` tweaked $Q = P + H_{\text{TapTweak}}(P \| m)G$); active ETH EOA (`nonce >= 1`) or **EIP-7702 delegated EOA (`0xef0100...`)**; on-curve Solana `Ed25519` wallet or ATA controlled by an EOA; classical-only TLS 1.3/1.2 (`X25519`/`P-256`) | $(0.55, 0.75]$ | $25\text{–}44$ | **D** |
| **$4$** | `CLASSICAL_COMPROMISE` | Immediate **classical** cryptanalytic or protocol compromise (requires zero quantum computer) | ECDSA duplicate-$r$ nonce reuse ($r_1 = r_2, z_1 \neq z_2$, either $s_1 - s_2$ or BIP-62/EIP-2 low-$S$ $s_1 + s_2$ branch); TLS 1.0/1.1, TLS 1.2 non-PFS RSA (no forward secrecy + Bleichenbacher/ROBOT oracle surface), weak (<2048 RSA) or expired certificate | $(0.75, 1.00]$ | $0\text{–}24$ | **F** |

**Orthogonal Separation — Structural Key Exposure vs. Active At-Risk Balance:**
- **Structural key exposure $E_{\text{key}}$** is monotonically non-decreasing and irreversible (`Theorem 1B`): a spent classical address or ECDSA-nonce-reused key NEVER returns to `HASH_COMMITTED_UNSPENT`.
- **Active portfolio exposure $E_{\text{active}}$** filters to surfaces with positive value (`amount > 0`, `Theorem 3E`): an emptied historical address (`balance == 0`) carries zero currently at-risk funds (single-address audit reports `0.28` / Grade `B` with mandatory `"DO NOT REUSE — Historical Key Exposed"` warning, unless ECDSA nonce reuse is detected, which stays Grade `F`).

---

## 2. Five Machine-Checked Theorem Families (`lean/PQAuditCore.lean`, 35/35 Public Theorems)

### Section 1 — Typed Exposure Monotonicity, Field-General ECDSA Nonce-Reuse Recovery & Timestamped Mosca HNDL (`1A–1F`)
- **Theorem 1A (`theorem_1a_typed_spend_monotone`):** Parameterized by `KeyScheme := classicalEC | postQuantum | keyless`: spending a classical elliptic-curve key monotonically locks structural exposure to $\ge 3$ (`longExposedStatic`) and is idempotent, while spending a post-quantum signature key (`ML-DSA`/`SLH-DSA`) preserves `.pqShielded` ($0$).
- **Theorem 1B (`theorem_1b_classical_history_monotone`):** Across any sequence of on-chain `receive` / `spend` / `nonceReuse` events on a classical key, structural exposure is non-decreasing; any `.spend` permanently locks exposure $\ge 3$ (can never revert to `.hashCommittedUnspent` or `.pqShielded` under arbitrary future deposits); any `.nonceReuse` absorbs to `.classicalCompromise` ($4$).
- **Theorem 1C (`theorem_1c_ecdsa_same_sign_recovery`):** Proved over an **arbitrary commutative field** `(F, CommField F)` (covering both prime field $\mathbb{F}_n$ of `secp256k1` and $\mathbb{Q}$, **zero axioms**!). Given $r \neq 0$, $z_1 \neq z_2$, $s_1 k = z_1 + rd$, $s_2 k = z_2 + rd$: derives BOTH $k \neq 0$ and $s_1 - s_2 \neq 0$, recovers $k = (z_1 - z_2)/(s_1 - s_2)$ and $d = (s_1 k - z_1)/r$, and proves uniqueness of $(k, d)$.
- **Theorem 1D (`theorem_1d_ecdsa_low_s_opposite_branch`):** Proved over arbitrary `CommField F` (**zero axioms**!). Under BIP-62/BIP-146/EIP-2 low-$S$ normalization (`(-s2) k = z2 + rd`), derives $k \neq 0$ and $s_1 + s_2 \neq 0$ (even when $s_1 = s_2$ where naive $s_1 - s_2$ divides by zero!) and recovers $k = (z_1 - z_2)/(s_1 + s_2)$, $d = (s_1 k - z_1)/r$.
- **Theorem 1E–1F (`theorem_1e_mosca_timestamped_hndl`, `theorem_1f_hndl_retroactive_vs_future`):** Timestamped HNDL monotonicity ($T_{\text{crqc}} < t_{\text{now}} + X + Y$) and retroactive capture irreversibility: classical transcripts recorded at $t_{\text{cap}} < t_{\text{upg}}$ remain retroactively compromised if $T_{\text{crqc}} < t_{\text{cap}} + X$, whereas post-upgrade RFC 10024 sessions face $Y = 0$ and post-quantum horizon $T_{\text{pq}}$.

### Section 2 — Dimension-Free Minimax IFF, Simplex Pigeonhole $L_p$ Blindness & Conservative Floor Score (`2A–2I`)
- **Theorem 2A–2D (`theorem_2a`–`theorem_2d_minimaxK_global_iff`):** For any finite stack of $K = k + 1 \ge 1$ surfaces, a normalized risk aggregator $S : [0, 1]^K \to [0, 1]$ satisfies Single-Surface Non-Compensation AND Zero False-Alarm Calibration across all $\tau \in [0, 1]$ **if and only if** $S(r) = \|r\|_\infty = \max_i r_i$.
- **Theorem 2E–2F (`theorem_2e_simplex_pigeonhole`, `theorem_2f_universal_lp_simplex_blindness`):** Every simplex weight vector $w \in \Delta^{K-1}$ assigns $w_j \le 1/K$ to some surface $j$. Consequently, for EVERY dimension $K \ge 2$, EVERY integer $p \ge 1$, EVERY simplex weight vector $w$, and EVERY threshold $0 \le \tau < 1$ with $1/K \le \tau^p$, there EXISTS a 100%-breach vector $e_j \in [0, 1]^K$ silently passed by $L_p$ (`lpPowerSumK w e_j p ≤ τ^p`) while strictly vetoed by `minimaxK`.
- **Theorem 2G–2H (`theorem_2g_grade_monotone`, `theorem_2h_grade_minimax_commute`):** Survival grade monotonicity and exact commutation: portfolio grade equals exact worst surface grade; any single Grade-`F` surface forces Grade `F`.
- **Theorem 2I (`theorem_2i_floor_score_grade_iff`):** Proves conservative floor score $S = \lfloor 100(1 - R) \rfloor$ satisfies exact boundary equivalences ($R \le 0.15 \iff S \ge 85$, $R \le 0.35 \iff S \ge 65$, $R \le 0.55 \iff S \ge 45$, $R \le 0.75 \iff S \ge 25$), eliminating the `round(...)` contradiction at $R = 0.154$.

### Section 3 — Full-Wallet Zero-Leakage UTXO Migration, $\rho_{\text{exp}}$ Separation & Authority Inheritance (`3A–3H`)
- **Theorem 3A–3C (`theorem_3a_value_conservation`, `theorem_3b_leakage_and_partial_sweep_failure`, `theorem_3c_full_wallet_clean_sweep`):** Models the **complete** post-migration wallet $W_{\text{post}} = W_{\text{unswept}} \mathbin{+\!+} \text{outputs}$ under `ValidMigrationPlan` (exact value conservation + positive preserved balance). Proves BOTH self-change leakage AND any unswept active exposed UTXO keep $W_{\text{post}}$ at exposure $\ge 3$, whereas a disjoint, clean full sweep strictly drops $W_{\text{post}}$ to $\le 1$.
- **Theorem 3D (`theorem_3d_typed_script_separation`):** Formal `ScriptType` mapping proves sweeping into unspent Taproot `P2TR` (`bc1p`) leaves stationary exposure at `3`, whereas fresh `P2WPKH` (`bc1q`) or `BIP-360 P2MR` (`bc1z`) drops stationary exposure to `1`, and future `pqSignature` drops it to `0`.
- **Theorem 3E (`theorem_3e_zero_balance_active_invariance`):** Active wallet exposure is invariant to zero-balance emptied entries, orthogonally separated from structural key lock-in (`Theorem 1B`).
- **Theorem 3F (`theorem_3f_exposed_ratio_bounds_and_separation`):** Value-weighted exposed share $\rho_{\text{exp}} = V_{\text{exposed}} / V_{\text{total}} \in [0, 1]$ vanishes iff no active UTXO has rank $\ge 3$, yet for EVERY $\varepsilon > 0$ there exists a wallet with $\rho_{\text{exp}} < \varepsilon$ and `listMaxExposure = 4` (classical compromise!), proving why $\rho_{\text{exp}}$ is an auxiliary diagnostic that must NEVER replace minimax veto.
- **Theorem 3G (`theorem_3g_authority_minimax_inheritance`):** For keyless accounts (Solana off-curve PDAs/ATAs, Ethereum Smart Contracts), effective exposure equals $\max(E_{\text{direct}}, \max_{a \in \text{Auth}} E(a))$: a keyless surface earns exposure `0` (Grade `A`) **iff** all controlling authorities have exposure `0` (burned/immutable or PQ); an ATA owned by an on-curve Ed25519 wallet or contract controlled by an exposed EOA inherits $\ge 3$ (Grade `D`).
- **Theorem 3H (`theorem_3h_concrete_readonly_noninterference`):** Concrete `FullAuditState` projection invariant proving PQ-Audit output depends exclusively on public UTXO/TLS observations and is invariant to secret keys.

### Section 4 — Assumption-Free Fréchet Hybrid KEM Combiner & Edge-to-Origin TLS Path Veto (`4A–4E`)
- **Theorem 4A (`theorem_4a_frechet_hybrid_combiner_bound`):** WITHOUT assuming independence between classical and PQ breaks, proves on any valid joint probability table $(p_{00}, p_{01}, p_{10}, p_{11})$ with additive HKDF/transcript combiner advantage $\varepsilon_{\text{comb}} \ge 0$: $p_{11} \le \min(p_c, p_q)$, $\max(0, p_c + p_q - 1) \le p_{11}$, and $p_{11} + \varepsilon_{\text{comb}} \le \min(p_c, p_q) + \varepsilon_{\text{comb}}$.
- **Theorem 4B (`theorem_4b_correlated_tightness_and_independent_corollary`):** Exhibits an explicit correlated-RNG witness where $p_{11} = \min(p_c, p_q)$ (zero strict gain), and isolates strict multiplicative improvement $\varepsilon_c \varepsilon_q < \min(\varepsilon_c, \varepsilon_q)$ strictly as an optional corollary under independent failures + ideal combiner.
- **Theorem 4C (`theorem_4c_tls_origin_gap_minimax_veto`):** Strictly uses the Grade-`A` edge hypothesis ($r_{\text{edge}} \le 0.15$) alongside classical origin ($r_{\text{origin}} > 0.55$) to prove exact path risk $= r_{\text{origin}} > r_{\text{edge}}$ and a mandatory $\ge 3$-tier survival grade drop (`A → D/F`).
- **Theorem 4D–4E (`theorem_4d_tls_suite_floor`, `theorem_4e_tls_hardening_monotone`):** Every permitted legacy fallback bounds worst-case exposure (passive legacy clients or future CRQC downgrade forgery despite RFC 8446 §4.1.3 classical anti-downgrade sentinels); removing weak suites monotonically improves or preserves worst-case exposure.

### Section 5 — Exhaustive Canonical Surface Calibration (`5A–5B`)
- **Theorem 5A (`theorem_5a_canonical_calibration_soundness`):** Proves BOTH $0 \le c \le 1$ AND exact survival grade mapping for **all 18 canonical constants** across TLS, Bitcoin, Ethereum, and Solana.
- **Theorem 5B (`theorem_5b_inter_level_lattice_separation`):** Proves strict separation across the 5 exposure lattice levels ($E = 0 < E = 1 < E = 2 < E = 3 < E = 4$), plus `P2MR (0.18) < P2WPKH (0.22) < P2TR (0.64)` (256-bit SHA-256 vs 160-bit HASH160 vs exposed Taproot key-path) and `P2PK (0.72) < BTC_Reused (0.74)` (published ECDSA signatures add classical nonce-bias/HNP attack surface). Intra-Level-3 deltas between classical curves (`secp256k1` vs `Ed25519`) are explicitly documented as **Layer-2 operational triage weights**, not asymptotic Shor separations.

---

## 3. Canonical Risk Constants (Shared Across Lean 4, Python `pqaudit` & Edge TypeScript)

| Canonical Constant | Level $E$ | Exact $\mathbb{Q}$ | Decimal $R$ | Floor Score $S$ | Grade | Operational Scope |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `riskTLS_PQ_HSTS` | 0 | `2/25` | `0.08` | `92` | **A** | TLS 1.3 + RFC 10024 hybrid KEM + valid cert + HSTS (HNDL shielded) |
| `riskTLS_PQ_NoHSTS` | 0 | `3/25` | `0.12` | `88` | **A** | TLS 1.3 + RFC 10024 hybrid KEM + valid cert (missing HSTS) |
| `riskSOL_ImmutablePDA` | 0 | `3/25` | `0.12` | `88` | **A** | Solana off-curve PDA with burned/immutable/PQ authority |
| `riskETH_ImmutableSC` | 0 | `3/20` | `0.15` | `85` | **A** | Ethereum smart contract (not EIP-7702 `0xef0100`, no exposed admin EOA) |
| `riskBTC_P2MR_Fresh` | 1 | `9/50` | `0.18` | `82` | **B** | Unspent `BIP-360 P2MR` (`bc1z`, 256-bit SHA-256 Merkle root, classical script-path) |
| `riskBTC_P2WPKH_Fresh` | 1 | `11/50` | `0.22` | `78` | **B** | Unspent never-spent `P2WPKH` / `P2PKH` / `P2SH` / `P2WSH` |
| `riskETH_UnspentEOA` | 1 | `11/50` | `0.22` | `78` | **B** | Ethereum EOA `nonce == 0` on L1 (note: check L2/EIP-712 permits) |
| `riskEmptied_NoFunds` | 1* | `7/25` | `0.28` | `72` | **B** | Emptied classical address (`balance == 0`, 0 active funds; warn **DO NOT REUSE** — structural key remains $\ge 3$) |
| `riskBTC_Mempool` | 2 | `12/25` | `0.48` | `52` | **C** | Unconfirmed outgoing BTC spend in public mempool |
| `riskTLS_13_Classical` | 3 | `31/50` | `0.62` | `38` | **D** | TLS 1.3 classical-only (`X25519` / `P-256`) — HNDL exposed |
| `riskBTC_P2TR_Unspent` | 3 | `16/25` | `0.64` | `36` | **D** | Unspent Taproot `P2TR` (`bc1p`, tweaked key-path $Q$ visible on-chain) |
| `riskSOL_OnCurveEOA` | 3 | `33/50` | `0.66` | `34` | **D** | Solana on-curve `Ed25519` EOA (or SPL ATA controlled by an on-curve EOA) |
| `riskETH_ActiveEOA` | 3 | `17/25` | `0.68` | `32` | **D** | Ethereum active EOA (`nonce >= 1`) or **EIP-7702 delegated EOA (`0xef0100...`)** |
| `riskTLS_12_ECDHE` | 3 | `18/25` | `0.72` | `28` | **D** | TLS 1.2 classical ECDHE (no TLS 1.3, HNDL exposed) |
| `riskBTC_P2PK` | 3 | `18/25` | `0.72` | `28` | **D** | Legacy Bitcoin `P2PK` (raw pubkey in `scriptPubKey`, balance $> 0$) |
| `riskBTC_Reused` | 3 | `37/50` | `0.74` | `26` | **D** | Reused Bitcoin address (`spent_txo > 0`, balance $> 0$, static pubkey + published sigs) |
| `riskTLS_Broken` | 4 | `23/25` | `0.92` | `8` | **F** | TLS 1.0/1.1, TLS 1.2 non-PFS RSA (Bleichenbacher/ROBOT), expired/weak cert |
| `riskBTC_NonceReuse` | 4 | `49/50` | `0.98` | `2` | **F** | ECDSA duplicate-$r$ nonce reuse (immediate classical private-key recovery) |
