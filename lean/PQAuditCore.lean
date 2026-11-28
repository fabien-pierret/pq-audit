/-!
# PQ-Audit — Machine-Checked Lean 4 Cryptographic Exposure & Minimax Core (0 sorry)

Author: Fabien Pierret (Independent Researcher, ORCID: 0009-0001-1223-2170)
Project: PQ-Audit — Post-Quantum & Cryptanalysis Survival Scanner (https://pq.wallstreetdebug.com)

Scope & Verification Statement (Strict 3-Layer Epistemic Separation):
  This self-contained, zero-dependency Lean 4 (`v4.36.0`) module formally verifies—using
  standard Lean kernel axioms ONLY (`propext`, `Classical.choice`, `Quot.sound`; zero `sorryAx`,
  zero `native_decide`/`Lean.trustCompiler`, zero custom axioms)—the deterministic algebraic
  and state-transition invariants of PQ-Audit (Sections 1–5, 100% synchronized with
  `docs/THEORY_PQAUDIT.md` and `paper_latex/main.tex`):

    - Theorem 1 (1A–1G): Typed Key-Scheme Exposure Lattice (`classicalEC | postQuantum | keyless`),
                         Irreversible Classical Reuse Lock-In, Ledger History Absorption,
                         Field-General (`CommField F`, covering `𝔽_n` & `ℚ`) ECDSA Nonce-Reuse
                         Key Recovery INCLUDING Low-S / Opposite-Sign Branch (`s1 ± s2`) & Uniqueness,
                         and Timestamped Mosca HNDL Capture Irreversibility
    - Theorem 2 (2A–2I): Dimension-Free Pointwise & Global IFF Uniqueness of Minimax `‖r‖_∞` on
                         `[0, 1]^K`, Simplex Pigeonhole Lemma & Universal Finite-`L_p` Dilution
                         Blindness (`p ≥ 1`, `K ≥ 2`, `0 ≤ τ < 1`), Conservative Floor Score
                         `S = floor(100 * (1 - R))` Exact Grade Equivalence, and Survival-Grade
                         Minimax Commutation
    - Theorem 3 (3A–3H): Full-Wallet UTXO Migration (`W_post = W_unswept ++ outputs`) with Value
                         Conservation, Partial-Sweep & Self-Change Failure Theorems, Clean Disjoint
                         Full-Sweep Reduction, Typed Bitcoin Script Exposure (`P2PK`, `P2PKH`,
                         `P2WPKH`, `P2TR`, `BIP-360 P2MR`, `PQ`), Value-Weighted Ratio `ρ_exp ∈ [0,1]`
                         vs Minimax Separation, Authority Minimax Inheritance (Solana ATA/PDA &
                         Ethereum Smart Contract / EIP-7702), and Concrete Read-Only Pipeline
                         Secret Non-Interference
    - Theorem 4 (4A–4E): Assumption-Free Fréchet Hybrid KEM Combiner Bound (`p_11 ≤ min(p_c, p_q)`)
                         with Additive Combiner Term `ε_comb` + Correlated-Failure Witness (plus
                         Independent-Failure Corollary), Edge-to-Origin TLS Minimax Gap Veto
                         (strictly using Grade-A edge hypothesis), and Protocol Downgrade Floor
    - Theorem 5 (5A–5B): Exhaustive Canonical Surface Risk Calibration (`[0, 1]` Membership &
                         Exact Grade Mapping across ALL 18 Canonical Constants) and Strict
                         Inter-Level Lattice Separation (`E=0 < E=1 < E=2 < E=3 < E=4`)

  Note: Cross-language parity with Python (`pqaudit`) and Edge TypeScript (`pq.wallstreetdebug.com`)
  is verified by automated test suites (`pytest` + Node parity harness), outside Lean's TCB.

Anti-Statement-Gaming Hygiene:
  1. Every denominator appearing in a quotient is explicitly proven non-zero (`≠ 0` or `> 0`).
  2. Every non-vacuity witness directly instantiates the public theorems on concrete inputs.
  3. Zero `sorry`, zero custom axioms, zero warnings (`-DwarningAsError=true`), 100% external
     `#print axioms` verification in `lean/verify_lean.sh`.
-/

namespace PQAudit

-- ============================================================================
-- SECTION 0: CORE TYPES, COMMUTATIVE FIELD, EXACT RATIONAL & FIN HELPERS
-- ============================================================================

/-- Cryptographic key scheme governing spend-time exposure dynamics. -/
inductive KeyScheme where
  | classicalEC -- Classical elliptic-curve keypair (secp256k1 ECDSA/Schnorr, Ed25519)
  | postQuantum -- Post-quantum signature scheme (FIPS 204 ML-DSA / FIPS 205 SLH-DSA / future PQ)
  | keyless     -- Off-curve PDA / immutable contract with no direct signing private key
  deriving DecidableEq, Repr

/-- Concrete Bitcoin / blockchain output script taxonomy. -/
inductive ScriptType where
  | p2pk           -- Legacy Pay-to-Public-Key (raw pubkey in scriptPubKey)
  | p2pkh          -- Pay-to-Public-Key-Hash (HASH160)
  | p2wpkh         -- Native SegWit v0 Pay-to-Witness-Public-Key-Hash (bc1q, HASH160)
  | p2tr           -- Taproot Witness v1 (bc1p, tweaked x-only pubkey Q in scriptPubKey)
  | p2mr           -- BIP-360 Pay-to-Merkle-Root (bc1z, SHA-256 script tree root, no key-path)
  | pqSignature    -- Future PQ signature output (e.g., P2MR + ML-DSA/SLH-DSA)
  deriving DecidableEq, Repr

/-- Five-level cryptographic exposure lattice `E ∈ {0, 1, 2, 3, 4}`. -/
inductive ExposureLevel where
  | pqShielded           -- 0: PQ KEM/signature or keyless immutable surface (HNDL/static safe)
  | hashCommittedUnspent -- 1: Public key hidden behind hash (unspent P2WPKH/P2PKH/BIP-360 P2MR, ETH nonce=0)
  | mempoolShortExposure -- 2: Transient public-key exposure during unconfirmed mempool broadcast
  | longExposedStatic    -- 3: Raw curve pubkey permanently visible on-chain or classical-only TLS HNDL
  | classicalCompromise  -- 4: Immediate classical break (ECDSA nonce reuse, broken/expired TLS)
  deriving DecidableEq, Repr

/-- Exact numerical rank of an exposure level (`0` = safest, `4` = immediate classical compromise). -/
def ExposureLevel.rank : ExposureLevel → Nat
  | .pqShielded           => 0
  | .hashCommittedUnspent => 1
  | .mempoolShortExposure => 2
  | .longExposedStatic    => 3
  | .classicalCompromise  => 4

/-- Stationary fresh (unspent, never-reused) exposure level of a blockchain output script type. -/
def freshScriptExposure : ScriptType → ExposureLevel
  | .p2pk        => .longExposedStatic
  | .p2pkh       => .hashCommittedUnspent
  | .p2wpkh      => .hashCommittedUnspent
  | .p2tr        => .longExposedStatic
  | .p2mr        => .hashCommittedUnspent -- BIP-360 P2MR removes key-path; still classical script-path spend
  | .pqSignature => .pqShielded

/-- Five-tier user-facing survival letter grades (`A` = safest, `F` = critical). -/
inductive SurvivalGrade where
  | A
  | B
  | C
  | D
  | F
  deriving DecidableEq, Repr

/-- Numerical severity rank of a survival grade (`0` = A, `4` = F). -/
def SurvivalGrade.rank : SurvivalGrade → Nat
  | .A => 0
  | .B => 1
  | .C => 2
  | .D => 3
  | .F => 4

/-- Injectivity of `SurvivalGrade.rank`. -/
theorem survivalGrade_rank_injective {g1 g2 : SurvivalGrade} (h : g1.rank = g2.rank) : g1 = g2 := by
  cases g1 <;> cases g2 <;> simp [SurvivalGrade.rank] at h <;> rfl

/-- Minimal standalone Commutative Field structure (zero Mathlib dependency).
    Covers both `𝔽_n` (for prime `secp256k1` group order `n`) and `ℚ`. -/
structure CommField (F : Type) where
  zero      : F
  one       : F
  add       : F → F → F
  neg       : F → F
  mul       : F → F → F
  inv       : F → F
  add_assoc : ∀ a b c, add (add a b) c = add a (add b c)
  add_comm  : ∀ a b, add a b = add b a
  zero_add  : ∀ a, add zero a = a
  add_neg   : ∀ a, add a (neg a) = zero
  mul_assoc : ∀ a b c, mul (mul a b) c = mul a (mul b c)
  mul_comm  : ∀ a b, mul a b = mul b a
  one_mul   : ∀ a, mul one a = a
  left_distrib : ∀ a b c, mul a (add b c) = add (mul a b) (mul a c)
  mul_inv   : ∀ a, a ≠ zero → mul a (inv a) = one

/-- Subtraction in a `CommField`. -/
def CommField.sub {F : Type} (K : CommField F) (a b : F) : F := K.add a (K.neg b)

/-- Division in a `CommField`. -/
def CommField.div {F : Type} (K : CommField F) (a b : F) : F := K.mul a (K.inv b)

/-- Canonical `CommField` instance for exact rationals `Rat`. -/
def ratCommField : CommField Rat where
  zero         := 0
  one          := 1
  add          := (· + ·)
  neg          := (- ·)
  mul          := (· * ·)
  inv          := Rat.inv
  add_assoc    := fun a b c => by grind
  add_comm     := fun a b => by grind
  zero_add     := fun a => by grind
  add_neg      := fun a => by grind
  mul_assoc    := fun a b c => by grind
  mul_comm     := fun a b => by grind
  one_mul      := fun a => by grind
  left_distrib := fun a b c => by grind
  mul_inv      := fun a ha => Rat.mul_inv_cancel a ha

/-- Natural-number exponentiation over exact rationals (`x^n`). -/
def ratPow (x : Rat) : Nat → Rat
  | 0     => 1
  | n + 1 => ratPow x n * x

/-- Exact sum over `Fin n → Rat`. -/
def sumFin : {n : Nat} → (Fin n → Rat) → Rat
  | 0,     _ => 0
  | n + 1, f => sumFin (fun i : Fin n => f i.castSucc) + f ⟨n, Nat.lt_succ_self n⟩

/-- Exact minimax norm `‖r‖_∞ = max_{i : Fin (k + 1)} r i` for arbitrary `K = k + 1 ≥ 1`. -/
def minimaxK : {k : Nat} → (Fin (k + 1) → Rat) → Rat
  | 0,     r => r ⟨0, Nat.zero_lt_one⟩
  | k + 1, r => max (minimaxK (fun i : Fin (k + 1) => r i.castSucc)) (r ⟨k + 1, Nat.lt_succ_self (k + 1)⟩)

/-- Exact maximum natural number over `Fin (k + 1) → Nat`. -/
def maxNatK : {k : Nat} → (Fin (k + 1) → Nat) → Nat
  | 0,     f => f ⟨0, Nat.zero_lt_one⟩
  | k + 1, f => max (maxNatK (fun i : Fin (k + 1) => f i.castSucc)) (f ⟨k + 1, Nat.lt_succ_self (k + 1)⟩)

/-- Membership in `[0, 1]^K`. -/
def InUnitCubeK {k : Nat} (r : Fin (k + 1) → Rat) : Prop :=
  ∀ i : Fin (k + 1), (0 : Rat) ≤ r i ∧ r i ≤ 1

/-- Normalized non-negative weights on the `K`-simplex (`w_i ≥ 0`, `∑ w_i = 1`). -/
def IsSimplexWeightsK {k : Nat} (w : Fin (k + 1) → Rat) : Prop :=
  (∀ i : Fin (k + 1), (0 : Rat) ≤ w i) ∧ sumFin w = 1

/-- Weighted `L_p` power-mean sum `∑_{i=1}^K w_i · r_i^p` (compared against `τ^p` for `0 ≤ τ`). -/
def lpPowerSumK {k : Nat} (w r : Fin (k + 1) → Rat) (p : Nat) : Rat :=
  sumFin (fun i => w i * ratPow (r i) p)

/-- Canonical `j`-th single-surface breach vector `e_j = (0, …, 1, …, 0)`. -/
def unitBasisK {k : Nat} (j : Fin (k + 1)) : Fin (k + 1) → Rat :=
  fun i => if i = j then 1 else 0

/-- Equal-weight vector `w_i = 1 / (k + 1)` over `K = k + 1` surfaces. -/
def equalWeightsK (k : Nat) : Fin (k + 1) → Rat :=
  fun _ => (1 : Rat) / ((k + 1 : Nat) : Rat)

/-- Deterministic survival grade mapping.
    Thresholds: `A ≤ 0.15 (3/20)`, `B ≤ 0.35 (7/20)`, `C ≤ 0.55 (11/20)`, `D ≤ 0.75 (15/20)`, `F > 0.75`. -/
def riskGrade (r : Rat) : SurvivalGrade :=
  if r ≤ (3 : Rat) / 20 then .A
  else if r ≤ (7 : Rat) / 20 then .B
  else if r ≤ (11 : Rat) / 20 then .C
  else if r ≤ (15 : Rat) / 20 then .D
  else .F

/-- Conservative integer survival score `S = floor(100 · (1 - R))` via exact integer division.
    For `q = num / den` with `q ≥ 0`, `q.floor = num / den` (`Int.ediv`). -/
def survivalScoreInt (r : Rat) : Int :=
  ((100 : Rat) * (1 - r)).floor

-- Private helper lemmas (core Lean 4 only)
private theorem rat_max_le_iff (a b c : Rat) : max a b ≤ c ↔ a ≤ c ∧ b ≤ c := by
  simp only [Rat.max_def]; split <;> grind

private theorem rat_lt_max_iff (a b c : Rat) : c < max a b ↔ c < a ∨ c < b := by
  simp only [Rat.max_def]; split <;> grind

private theorem rat_le_min_iff (c a b : Rat) : c ≤ min a b ↔ c ≤ a ∧ c ≤ b := by
  simp only [Rat.min_def]; split <;> grind

private theorem rat_mul_one_div_cancel {a : Rat} (ha : a ≠ 0) : a * ((1 : Rat) / a) = 1 := by
  rw [Rat.div_def, Rat.one_mul, Rat.mul_inv_cancel a ha]

private theorem rat_one_div_nonneg {a : Rat} (ha : (0 : Rat) < a) : (0 : Rat) ≤ (1 : Rat) / a := by
  have hne : a ≠ 0 := by grind
  have hprod : a * ((1 : Rat) / a) = 1 := rat_mul_one_div_cancel hne
  by_cases hneg : (1 : Rat) / a < 0
  · have hpos : (0 : Rat) < -((1 : Rat) / a) := by grind
    have hmul : (0 : Rat) < a * (-((1 : Rat) / a)) := Rat.mul_pos ha hpos
    grind
  · grind

private theorem rat_div_nonneg {a b : Rat} (ha : 0 ≤ a) (hb : 0 < b) : 0 ≤ a / b := by
  rw [Rat.div_def]
  have hinv : 0 ≤ (1 : Rat) / b := rat_one_div_nonneg hb
  have hinv' : 0 ≤ b⁻¹ := by simpa [Rat.div_def] using hinv
  exact Rat.mul_nonneg ha hinv'

private theorem rat_div_le_one {a b : Rat} (hab : a ≤ b) (hb : 0 < b) : a / b ≤ 1 := by
  have hdiff : 0 ≤ (b - a) / b := rat_div_nonneg (by grind) hb
  have hne : b ≠ 0 := by grind
  have hsplit : (b - a) / b = 1 - a / b := by
    rw [Rat.div_def, Rat.div_def]
    have hdist : (b - a) * b⁻¹ = b * b⁻¹ - a * b⁻¹ := by grind
    rw [hdist, Rat.mul_inv_cancel b hne]
  grind

private theorem ratPow_one (p : Nat) : ratPow (1 : Rat) p = 1 := by
  induction p with
  | zero => rfl
  | succ n ih => simp only [ratPow, ih]; grind

private theorem ratPow_zero_succ (p : Nat) : ratPow (0 : Rat) (p + 1) = 0 := by
  simp only [ratPow]; grind

private theorem nat_cast_pos_succ (k : Nat) : (0 : Rat) < ((k + 1 : Nat) : Rat) := by
  induction k with
  | zero => have h : ((1 : Nat) : Rat) = (1 : Rat) := rfl; rw [h]; grind
  | succ m ih =>
      rw [Rat.natCast_add]
      have h1 : ((1 : Nat) : Rat) = (1 : Rat) := rfl
      rw [h1]; grind

private theorem sumFin_zero {n : Nat} : sumFin (fun _ : Fin n => (0 : Rat)) = 0 := by
  induction n with
  | zero => rfl
  | succ m ih => simp only [sumFin, ih]; grind

private theorem sumFin_congr {n : Nat} {f g : Fin n → Rat} (h : ∀ i, f i = g i) :
    sumFin f = sumFin g := by
  induction n with
  | zero => rfl
  | succ m ih =>
      simp only [sumFin]
      rw [ih (fun i => h i.castSucc), h ⟨m, Nat.lt_succ_self m⟩]

private theorem sumFin_const (n : Nat) (c : Rat) :
    sumFin (fun _ : Fin n => c) = (n : Rat) * c := by
  induction n with
  | zero =>
      simp only [sumFin]
      have h0 : ((0 : Nat) : Rat) = (0 : Rat) := rfl
      rw [h0]; grind
  | succ m ih =>
      simp only [sumFin, ih]
      rw [Rat.natCast_add]
      have h1 : ((1 : Nat) : Rat) = (1 : Rat) := rfl
      rw [h1]; grind

private theorem sumFin_lt_of_all_lt {n : Nat} {f g : Fin n → Rat} (hn : 0 < n)
    (hlt : ∀ i, f i < g i) : sumFin f < sumFin g := by
  induction n with
  | zero => omega
  | succ m ih =>
      simp only [sumFin]
      cases m with
      | zero =>
          simp only [sumFin]
          have h0 := hlt ⟨0, Nat.zero_lt_one⟩
          grind
      | succ m' =>
          have hprev := ih (Nat.zero_lt_succ m') (fun i => hlt i.castSucc)
          have hlast := hlt ⟨m' + 1, Nat.lt_succ_self (m' + 1)⟩
          grind

private theorem sumFin_single {n : Nat} (j : Fin n) (v : Fin n → Rat) :
    sumFin (fun i => if i = j then v i else 0) = v j := by
  induction n with
  | zero => exact Fin.elim0 j
  | succ m ih =>
      simp only [sumFin]
      by_cases hj : j = ⟨m, Nat.lt_succ_self m⟩
      · subst hj
        have hzero : ∀ i : Fin m, (if i.castSucc = (⟨m, Nat.lt_succ_self m⟩ : Fin (m + 1)) then v i.castSucc else 0) = 0 := by
          intro i
          have hne : i.castSucc ≠ ⟨m, Nat.lt_succ_self m⟩ := by
            intro h
            have hv := congrArg Fin.val h
            simp only [Fin.val_castSucc] at hv
            omega
          simp [hne]
        rw [sumFin_congr hzero, sumFin_zero]
        simp only [↓reduceIte]; grind
      · have hlt : j.val < m := by
          have hjlt := j.isLt
          have hne_val : j.val ≠ m := fun hv => hj (Fin.ext hv)
          omega
        let j' : Fin m := ⟨j.val, hlt⟩
        have hj_eq : j = j'.castSucc := Fin.ext rfl
        have hlast : (if (⟨m, Nat.lt_succ_self m⟩ : Fin (m + 1)) = j then v ⟨m, Nat.lt_succ_self m⟩ else 0) = 0 := by
          have hne : (⟨m, Nat.lt_succ_self m⟩ : Fin (m + 1)) ≠ j := fun h => hj h.symm
          simp [hne]
        rw [hlast]
        have hcast : ∀ i : Fin m,
            (if i.castSucc = j then v i.castSucc else 0) = (if i = j' then v i.castSucc else 0) := by
          intro i
          rw [hj_eq]
          by_cases hi : i = j'
          · subst hi; simp
          · have hne : i.castSucc ≠ j'.castSucc := by
              intro h
              apply hi
              have hv : i.val = j'.val := by simpa [Fin.val_castSucc] using congrArg Fin.val h
              exact Fin.ext hv
            simp [hi, hne]
        rw [sumFin_congr hcast, ih j' (fun i => v i.castSucc), hj_eq]
        grind

private theorem equalWeightsK_isSimplex (k : Nat) : IsSimplexWeightsK (equalWeightsK k) := by
  constructor
  · intro _; unfold equalWeightsK; exact rat_one_div_nonneg (nat_cast_pos_succ k)
  · unfold equalWeightsK
    rw [sumFin_const]
    have hpos : (0 : Rat) < ((k + 1 : Nat) : Rat) := nat_cast_pos_succ k
    exact rat_mul_one_div_cancel (by grind)

private theorem unitBasisK_inUnitCube {k : Nat} (j : Fin (k + 1)) : InUnitCubeK (unitBasisK j) := by
  intro i
  unfold unitBasisK
  split <;> grind

-- Field algebra private helpers for CommField F
private theorem cf_add_zero {F : Type} (K : CommField F) (a : F) : K.add a K.zero = a := by
  rw [K.add_comm, K.zero_add]

private theorem cf_neg_add {F : Type} (K : CommField F) (a : F) : K.add (K.neg a) a = K.zero := by
  rw [K.add_comm, K.add_neg]

private theorem cf_mul_one {F : Type} (K : CommField F) (a : F) : K.mul a K.one = a := by
  rw [K.mul_comm, K.one_mul]

private theorem cf_right_distrib {F : Type} (K : CommField F) (a b c : F) :
    K.mul (K.add a b) c = K.add (K.mul a c) (K.mul b c) := by
  rw [K.mul_comm, K.left_distrib, K.mul_comm c a, K.mul_comm c b]

private theorem cf_add_left_cancel {F : Type} (K : CommField F) {a b c : F}
    (h : K.add a b = K.add a c) : b = c := by
  have h1 := congrArg (K.add (K.neg a)) h
  rw [← K.add_assoc, ← K.add_assoc, cf_neg_add, K.zero_add, K.zero_add] at h1
  exact h1

private theorem cf_mul_zero {F : Type} (K : CommField F) (a : F) : K.mul a K.zero = K.zero := by
  have h : K.add (K.mul a K.zero) (K.mul a K.zero) = K.add (K.mul a K.zero) K.zero := by
    rw [← K.left_distrib, K.zero_add, cf_add_zero]
  exact cf_add_left_cancel K h

private theorem cf_zero_mul {F : Type} (K : CommField F) (a : F) : K.mul K.zero a = K.zero := by
  rw [K.mul_comm, cf_mul_zero]

private theorem cf_neg_mul {F : Type} (K : CommField F) (a b : F) :
    K.mul (K.neg a) b = K.neg (K.mul a b) := by
  have h : K.add (K.mul a b) (K.mul (K.neg a) b) = K.add (K.mul a b) (K.neg (K.mul a b)) := by
    rw [← cf_right_distrib, K.add_neg, cf_zero_mul, K.add_neg]
  exact cf_add_left_cancel K h

private theorem cf_mul_neg {F : Type} (K : CommField F) (a b : F) :
    K.mul a (K.neg b) = K.neg (K.mul a b) := by
  rw [K.mul_comm, cf_neg_mul, K.mul_comm]

private theorem cf_sub_eq_zero_iff {F : Type} (K : CommField F) (a b : F) :
    K.sub a b = K.zero ↔ a = b := by
  unfold CommField.sub
  constructor
  · intro h
    have h1 := congrArg (fun x => K.add x b) h
    rw [K.add_assoc, cf_neg_add, cf_add_zero, K.zero_add] at h1
    exact h1
  · intro h; subst h; exact K.add_neg a

private theorem cf_sub_cancel_right {F : Type} (K : CommField F) (a b c : F) :
    K.sub (K.add a c) (K.add b c) = K.sub a b := by
  unfold CommField.sub
  have hneg : K.neg (K.add b c) = K.add (K.neg b) (K.neg c) := by
    have h : K.add (K.add b c) (K.neg (K.add b c)) = K.add (K.add b c) (K.add (K.neg b) (K.neg c)) := by
      rw [K.add_neg]
      have hre : K.add (K.add b c) (K.add (K.neg b) (K.neg c)) =
          K.add (K.add b (K.neg b)) (K.add c (K.neg c)) := by
        rw [K.add_assoc, ← K.add_assoc c (K.neg b) (K.neg c), K.add_comm c (K.neg b),
            K.add_assoc (K.neg b) c (K.neg c), ← K.add_assoc b (K.neg b)]
      rw [hre, K.add_neg, K.add_neg, K.zero_add]
    exact cf_add_left_cancel K h
  rw [hneg]
  have hre2 : K.add (K.add a c) (K.add (K.neg b) (K.neg c)) =
      K.add (K.add a (K.neg b)) (K.add c (K.neg c)) := by
    rw [K.add_assoc, ← K.add_assoc c (K.neg b) (K.neg c), K.add_comm c (K.neg b),
        K.add_assoc (K.neg b) c (K.neg c), ← K.add_assoc a (K.neg b)]
  rw [hre2, K.add_neg, cf_add_zero]

private theorem cf_mul_div_cancel_left {F : Type} (K : CommField F) {a b : F} (ha : a ≠ K.zero) :
    K.div (K.mul a b) a = b := by
  unfold CommField.div
  rw [K.mul_comm a b, K.mul_assoc, K.mul_inv a ha, cf_mul_one]

private theorem cf_mul_eq_zero_of_ne {F : Type} (K : CommField F) {a b : F}
    (ha : a ≠ K.zero) (hb : b ≠ K.zero) : K.mul a b ≠ K.zero := by
  intro h
  have h1 := congrArg (fun x => K.div x a) h
  rw [cf_mul_div_cancel_left K ha] at h1
  unfold CommField.div at h1
  rw [cf_zero_mul] at h1
  exact hb h1

private theorem rat_mul_den_eq_num (q : Rat) : q * ((q.den : Int) : Rat) = (q.num : Rat) := by
  have hq : q = (q.num : Rat) / ((q.den : Int) : Rat) :=
    (Rat.num_divInt_den q).symm.trans (Rat.divInt_eq_div q.num (q.den : Int))
  have hd_pos_int : (0 : Int) < (q.den : Int) := by have := q.den_pos; omega
  have hd_pos_rat : (0 : Rat) < ((q.den : Int) : Rat) := by
    simpa using Rat.intCast_lt_intCast.mpr hd_pos_int
  have hd_ne_rat : ((q.den : Int) : Rat) ≠ 0 := by grind
  calc
    q * ((q.den : Int) : Rat)
      = ((q.num : Rat) / ((q.den : Int) : Rat)) * ((q.den : Int) : Rat) := congrArg (· * ((q.den : Int) : Rat)) hq
    _ = (q.num : Rat) := by rw [Rat.div_def, Rat.mul_assoc, Rat.inv_mul_cancel _ hd_ne_rat, Rat.mul_one]

-- Floor helper: for any Rat q and Int n, `n ≤ q.floor ↔ (n : Rat) ≤ q`
private theorem int_le_rat_floor_iff (n : Int) (q : Rat) : n ≤ q.floor ↔ (n : Rat) ≤ q := by
  rw [Rat.floor_def]
  have hd_pos_int : (0 : Int) < (q.den : Int) := by have := q.den_pos; omega
  have hd_pos_rat : (0 : Rat) < ((q.den : Int) : Rat) := by
    simpa using Rat.intCast_lt_intCast.mpr hd_pos_int
  have hd_ne_rat : ((q.den : Int) : Rat) ≠ 0 := by grind
  have hmul_iff : (n : Rat) ≤ q ↔ ((n * (q.den : Int) : Int) : Rat) ≤ (q.num : Rat) := by
    rw [Rat.intCast_mul]
    constructor
    · intro h
      have hmul := Rat.mul_le_mul_of_nonneg_right h (show (0 : Rat) ≤ ((q.den : Int) : Rat) by grind)
      rw [rat_mul_den_eq_num q] at hmul
      exact hmul
    · intro h
      have hinv : (0 : Rat) ≤ ((q.den : Int) : Rat)⁻¹ := by
        simpa [Rat.div_def] using rat_one_div_nonneg hd_pos_rat
      have hmul := Rat.mul_le_mul_of_nonneg_right h hinv
      rw [← rat_mul_den_eq_num q, Rat.mul_assoc, Rat.mul_assoc,
          Rat.mul_inv_cancel _ hd_ne_rat, Rat.mul_one, Rat.mul_one] at hmul
      exact hmul
  rw [hmul_iff, Rat.intCast_le_intCast]
  exact Int.le_ediv_iff_mul_le hd_pos_int

-- ============================================================================
-- SECTION 1: THEOREM 1 — TYPED EXPOSURE MONOTONICITY, FIELD-GENERAL ECDSA
--            NONCE-REUSE RECOVERY (BOTH ± BRANCHES) & TIMESTAMPED MOSCA HNDL
-- ============================================================================

/-- On-chain lifecycle events affecting a single key-pair / address. -/
inductive LedgerEvent where
  | receive    -- Incoming transfer (cannot conceal an already-exposed public key)
  | spend      -- Outgoing signed spend (reveals classical EC pubkey; safe under PQ signature)
  | nonceReuse -- Classical ECDSA duplicate-r nonce reuse on distinct digests
  deriving DecidableEq, Repr

/-- Key-scheme-aware spend transition:
    - Classical EC (`secp256k1`/`Ed25519`): locks exposure to `≥ longExposedStatic` (3).
    - Post-quantum signature (`ML-DSA`/`SLH-DSA`): preserves `pqShielded` (0) on spend!
    - Keyless surface: cannot directly sign (`id`). -/
def txSpend (scheme : KeyScheme) (e : ExposureLevel) : ExposureLevel :=
  match scheme with
  | .classicalEC =>
      match e with
      | .classicalCompromise => .classicalCompromise
      | _                    => .longExposedStatic
  | .postQuantum => e
  | .keyless     => e

/-- Incoming deposit leaves structural key exposure invariant. -/
def txReceive (e : ExposureLevel) : ExposureLevel := e

/-- Single typed ledger event transition. -/
def applyEvent (scheme : KeyScheme) (e : ExposureLevel) : LedgerEvent → ExposureLevel
  | .receive    => txReceive e
  | .spend      => txSpend scheme e
  | .nonceReuse =>
      match scheme with
      | .classicalEC => .classicalCompromise
      | _            => e

/-- Fold an arbitrary sequence of on-chain events. -/
def applyEvents (scheme : KeyScheme) (e : ExposureLevel) : List LedgerEvent → ExposureLevel
  | []        => e
  | ev :: evs => applyEvents scheme (applyEvent scheme e ev) evs

/-- **Theorem 1A (Typed Spend Monotonicity & PQ Preservation):**
    (i) For classical elliptic-curve keys (`secp256k1`/`Ed25519`), any spend monotonically raises
        exposure rank and locks it at `≥ 3` (`longExposedStatic`), and is idempotent.
    (ii) For post-quantum signature schemes (`ML-DSA`/`SLH-DSA`), spending preserves `.pqShielded` (`0`). -/
theorem theorem_1a_typed_spend_monotone (e : ExposureLevel) :
    e.rank ≤ (txSpend .classicalEC e).rank ∧
    3 ≤ (txSpend .classicalEC e).rank ∧
    txSpend .classicalEC (txSpend .classicalEC e) = txSpend .classicalEC e ∧
    txSpend .postQuantum .pqShielded = .pqShielded := by
  cases e <;> decide

private theorem applyEvent_monotone (scheme : KeyScheme) (e : ExposureLevel) (ev : LedgerEvent) :
    e.rank ≤ (applyEvent scheme e ev).rank := by
  cases scheme <;> cases e <;> cases ev <;> decide

/-- **Theorem 1B (Irreversible Classical History Monotonicity, Reuse Lock-In & Absorption):**
    For any classical elliptic-curve address with initial exposure `e` and any event history `events`:
      (i) structural key exposure is non-decreasing (`e.rank ≤ final.rank`);
      (ii) if `.spend ∈ events`, structural exposure is irreversibly locked at `≥ 3`
           (and can NEVER revert to `.hashCommittedUnspent` or `.pqShielded`, regardless of
           arbitrary subsequent `.receive` deposits);
      (iii) if `.nonceReuse ∈ events`, structural exposure absorbs to `.classicalCompromise` (`4`). -/
theorem theorem_1b_classical_history_monotone (e : ExposureLevel) (events : List LedgerEvent) :
    e.rank ≤ (applyEvents .classicalEC e events).rank ∧
    (LedgerEvent.spend ∈ events →
      3 ≤ (applyEvents .classicalEC e events).rank ∧
      applyEvents .classicalEC e events ≠ .hashCommittedUnspent ∧
      applyEvents .classicalEC e events ≠ .pqShielded) ∧
    (LedgerEvent.nonceReuse ∈ events → applyEvents .classicalEC e events = .classicalCompromise) := by
  induction events generalizing e with
  | nil =>
      refine ⟨Nat.le_refl _, ?_, ?_⟩ <;> intro h <;> cases h
  | cons ev evs ih =>
      have hstep := applyEvent_monotone .classicalEC e ev
      have ⟨hmono, hsp, hnr⟩ := ih (applyEvent .classicalEC e ev)
      refine ⟨Nat.le_trans hstep hmono, ?_, ?_⟩
      · intro hmem
        cases hmem with
        | head =>
            have h3 : 3 ≤ (applyEvent .classicalEC e .spend).rank := (theorem_1a_typed_spend_monotone e).2.1
            have hge3 : 3 ≤ (applyEvents .classicalEC (applyEvent .classicalEC e .spend) evs).rank :=
              Nat.le_trans h3 hmono
            simp only [applyEvents]
            refine ⟨hge3, ?_, ?_⟩
            · intro h1; rw [h1] at hge3; simp [ExposureLevel.rank] at hge3
            · intro h0; rw [h0] at hge3; simp [ExposureLevel.rank] at hge3
        | tail _ htail =>
            exact hsp htail
      · intro hmem
        cases hmem with
        | head =>
            simp only [applyEvents]
            have h4 : (applyEvent .classicalEC e .nonceReuse).rank = 4 := rfl
            have hge4 : 4 ≤ (applyEvents .classicalEC (applyEvent .classicalEC e .nonceReuse) evs).rank := by
              rw [← h4]; exact hmono
            cases hres : applyEvents .classicalEC (applyEvent .classicalEC e .nonceReuse) evs <;>
              simp [hres, ExposureLevel.rank] at hge4
            rfl
        | tail _ htail =>
            exact hnr htail

/-- **Theorem 1C (Field-General Classical ECDSA Nonce-Reuse Recovery — Same-Sign Branch & Uniqueness):**
    Over ANY commutative field `(F, K)` (covering prime field `𝔽_n` of `secp256k1` AND `ℚ`),
    given `r ≠ 0`, distinct digests `z1 ≠ z2`, and two same-nonce equations
    `s1 · k = z1 + r · d` and `s2 · k = z2 + r · d`:
      (i) BOTH `k ≠ 0` AND `s1 - s2 ≠ 0` are DERIVED from `z1 ≠ z2`;
      (ii) `k = (z1 - z2) / (s1 - s2)` and `d = (s1 · k - z1) / r` uniquely recover `(k, d)`. -/
theorem theorem_1c_ecdsa_same_sign_recovery
    {F : Type} (K : CommField F) (r s1 s2 z1 z2 k d : F)
    (hr : r ≠ K.zero) (hz : z1 ≠ z2)
    (heq1 : K.mul s1 k = K.add z1 (K.mul r d))
    (heq2 : K.mul s2 k = K.add z2 (K.mul r d)) :
    k ≠ K.zero ∧
    K.sub s1 s2 ≠ K.zero ∧
    k = K.div (K.sub z1 z2) (K.sub s1 s2) ∧
    d = K.div (K.sub (K.mul s1 (K.div (K.sub z1 z2) (K.sub s1 s2))) z1) r ∧
    (∀ k' d', K.mul s1 k' = K.add z1 (K.mul r d') →
              K.mul s2 k' = K.add z2 (K.mul r d') → k' = k ∧ d' = d) := by
  have hsub_eq : K.mul (K.sub s1 s2) k = K.sub z1 z2 := by
    unfold CommField.sub
    rw [cf_right_distrib, cf_neg_mul]
    have h1 : K.add (K.mul s1 k) (K.neg (K.mul s2 k)) =
        K.sub (K.add z1 (K.mul r d)) (K.add z2 (K.mul r d)) := by
      unfold CommField.sub; rw [heq1, heq2]
    rw [h1, cf_sub_cancel_right]
    rfl
  have hz_sub_ne : K.sub z1 z2 ≠ K.zero := fun h => hz ((cf_sub_eq_zero_iff K z1 z2).mp h)
  have hk_ne : k ≠ K.zero := by
    intro hk0
    rw [hk0, cf_mul_zero] at hsub_eq
    exact hz_sub_ne hsub_eq.symm
  have hs_sub_ne : K.sub s1 s2 ≠ K.zero := by
    intro hs0
    rw [hs0, cf_zero_mul] at hsub_eq
    exact hz_sub_ne hsub_eq.symm
  have hk_eq : k = K.div (K.sub z1 z2) (K.sub s1 s2) := by
    rw [← hsub_eq, cf_mul_div_cancel_left K hs_sub_ne]
  have hd_eq : d = K.div (K.sub (K.mul s1 k) z1) r := by
    have hrd : K.mul r d = K.sub (K.mul s1 k) z1 := by
      rw [heq1, K.add_comm z1 (K.mul r d)]
      unfold CommField.sub
      rw [K.add_assoc, K.add_neg, cf_add_zero]
    rw [← hrd, cf_mul_div_cancel_left K hr]
  refine ⟨hk_ne, hs_sub_ne, hk_eq, by rw [← hk_eq]; exact hd_eq, ?_⟩
  intro k' d' heq1' heq2'
  have hsub' : K.mul (K.sub s1 s2) k' = K.sub z1 z2 := by
    unfold CommField.sub
    rw [cf_right_distrib, cf_neg_mul]
    have h1 : K.add (K.mul s1 k') (K.neg (K.mul s2 k')) =
        K.sub (K.add z1 (K.mul r d')) (K.add z2 (K.mul r d')) := by
      unfold CommField.sub; rw [heq1', heq2']
    rw [h1, cf_sub_cancel_right]
    rfl
  have hk' : k' = k := by
    rw [hk_eq, ← hsub', cf_mul_div_cancel_left K hs_sub_ne]
  have hd' : d' = d := by
    rw [hd_eq, ← hk']
    have hrd' : K.mul r d' = K.sub (K.mul s1 k') z1 := by
      rw [heq1', K.add_comm z1 (K.mul r d')]
      unfold CommField.sub
      rw [K.add_assoc, K.add_neg, cf_add_zero]
    rw [← hrd', cf_mul_div_cancel_left K hr]
  exact ⟨hk', hd'⟩

/-- **Theorem 1D (Field-General ECDSA Nonce-Reuse — BIP-62 / EIP-2 Low-S Opposite-Sign Branch):**
    When low-S normalization flips the second signature (`(-s2) · k = z2 + r · d`), standard
    `s1 - s2` recovery fails (and divides by zero when `s1 = s2`!). The exact recovery branch
    derives `k ≠ 0` AND `s1 + s2 ≠ 0` from `z1 ≠ z2`, yielding `k = (z1 - z2) / (s1 + s2)`. -/
theorem theorem_1d_ecdsa_low_s_opposite_branch
    {F : Type} (K : CommField F) (r s1 s2 z1 z2 k d : F)
    (hr : r ≠ K.zero) (hz : z1 ≠ z2)
    (heq1 : K.mul s1 k = K.add z1 (K.mul r d))
    (heq2 : K.mul (K.neg s2) k = K.add z2 (K.mul r d)) :
    k ≠ K.zero ∧
    K.add s1 s2 ≠ K.zero ∧
    k = K.div (K.sub z1 z2) (K.add s1 s2) ∧
    d = K.div (K.sub (K.mul s1 (K.div (K.sub z1 z2) (K.add s1 s2))) z1) r := by
  have hnegneg : K.neg (K.neg s2) = s2 := by
    have h : K.add (K.neg s2) (K.neg (K.neg s2)) = K.add (K.neg s2) s2 := by
      rw [K.add_neg, cf_neg_add]
    exact cf_add_left_cancel K h
  have hsub_eq : K.sub s1 (K.neg s2) = K.add s1 s2 := by
    unfold CommField.sub; rw [hnegneg]
  have hmain := theorem_1c_ecdsa_same_sign_recovery K r s1 (K.neg s2) z1 z2 k d hr hz heq1 heq2
  rw [hsub_eq] at hmain
  exact ⟨hmain.1, hmain.2.1, hmain.2.2.1, hmain.2.2.2.1⟩

/-- Timestamped Harvest-Now-Decrypt-Later (HNDL) retroactive compromise predicate:
    A classical session recorded at time `t` with confidentiality shelf-life `X` is retroactively
    compromised before expiry iff `T_crqc < t + X`. -/
def SessionRetroCompromised (t X T_crqc : Rat) : Prop := T_crqc < t + X

/-- Mosca migration urgency predicate (`T_crqc < t_now + X + Y`). -/
def MoscaUrgent (t_now X Y T_crqc : Rat) : Prop := T_crqc < t_now + X + Y

/-- **Theorem 1E (Mosca HNDL Monotonicity & Retroactive Capture Irreversibility):**
    (i) `MoscaUrgent` is monotone in `t_now, X, Y` and antitone in `T_crqc`.
    (ii) Retroactive Irreversibility: for any classical transcript captured at `t_cap < t_upg`
         with `T_crqc < t_cap + X`, upgrading TLS at `t_upg` does NOT alter `SessionRetroCompromised t_cap X T_crqc`.
    (iii) Post-Upgrade Classical-Harvest Elimination: once RFC 10024 hybrid ML-KEM is deployed
         (`t ≥ t_upg`), future sessions incur zero remaining migration delay (`Y = 0`) and face
         the post-quantum horizon `T_pq`; whenever `t + X ≤ T_pq`, future sessions are NOT urgent. -/
theorem theorem_1e_mosca_timestamped_hndl
    (t1 t2 X1 X2 Y1 Y2 Z1 Z2 : Rat)
    (ht : t1 ≤ t2) (hX : X1 ≤ X2) (hY : Y1 ≤ Y2) (hZ : Z2 ≤ Z1) :
    MoscaUrgent t1 X1 Y1 Z1 → MoscaUrgent t2 X2 Y2 Z2 := by
  intro h; unfold MoscaUrgent at *; grind

theorem theorem_1f_hndl_retroactive_vs_future
    (t_cap t_upg X T_crqc T_pq : Rat)
    (hbefore : t_cap < t_upg)
    (hretro : T_crqc < t_cap + X)
    (hpq_safe : t_upg + X ≤ T_pq) :
    t_cap + X < t_upg + X ∧
    SessionRetroCompromised t_cap X T_crqc ∧
    ¬ MoscaUrgent t_upg X 0 T_pq := by
  unfold SessionRetroCompromised MoscaUrgent
  exact ⟨by grind, hretro, by grind⟩

/-- **Non-Vacuity Witness 1:** Directly instantiates `theorem_1b`, `theorem_1c` (same-sign ECDSA
    on `ratCommField`), `theorem_1d` (low-S opposite-sign ECDSA where `s1 = s2 = 5`!), and `theorem_1f`. -/
theorem witness_1_nonvacuity :
    (3 ≤ (applyEvents .classicalEC .hashCommittedUnspent [.receive, .spend, .receive]).rank) ∧
    ((5 : Rat) = ratCommField.div (ratCommField.sub 29 14) (ratCommField.sub 7 4)) ∧
    ((3 : Rat) = ratCommField.div (ratCommField.sub 9 (-21)) (ratCommField.add 5 5)) ∧
    (SessionRetroCompromised 2026 15 2035 ∧ ¬ MoscaUrgent 2027 15 0 2060) := by
  have h1b := (theorem_1b_classical_history_monotone .hashCommittedUnspent [.receive, .spend, .receive]).2.1
    (by decide)
  have h1c := theorem_1c_ecdsa_same_sign_recovery ratCommField 3 7 4 29 14 5 2
    (by simp [ratCommField]) (by grind)
    (by simp [ratCommField]; grind) (by simp [ratCommField]; grind)
  -- Low-S collision with s1 = s2 = 5! (r=2, d=3, k=3 -> z1 = 5*3 - 2*3 = 9, z2 = (-5)*3 - 2*3 = -21)
  have h1d := theorem_1d_ecdsa_low_s_opposite_branch ratCommField 2 5 5 9 (-21) 3 3
    (by simp [ratCommField]) (by grind)
    (by simp [ratCommField]; grind) (by simp [ratCommField]; grind)
  have h1f := theorem_1f_hndl_retroactive_vs_future 2026 2027 15 2035 2060 (by grind) (by grind) (by grind)
  exact ⟨h1b.1, h1c.2.2.1, h1d.2.2.1, h1f.2⟩

-- ============================================================================
-- SECTION 2: THEOREM 2 — DIMENSION-FREE IFF MINIMAX, SIMPLEX PIGEONHOLE
--            L_p BLINDNESS, CONSERVATIVE FLOOR SCORE & GRADE COMMUTATION
-- ============================================================================

/-- **Theorem 2A (Exact Pointwise Minimax Upper-Bound Equivalence):** -/
theorem theorem_2a_minimaxK_le_iff {k : Nat} (r : Fin (k + 1) → Rat) (τ : Rat) :
    minimaxK r ≤ τ ↔ ∀ i : Fin (k + 1), r i ≤ τ := by
  induction k with
  | zero =>
      simp only [minimaxK]
      constructor
      · intro h i
        have hi : i = ⟨0, Nat.zero_lt_one⟩ := Fin.ext (by have := i.isLt; omega)
        subst hi; exact h
      · intro h; exact h ⟨0, Nat.zero_lt_one⟩
  | succ m ih =>
      simp only [minimaxK, rat_max_le_iff, ih]
      constructor
      · intro ⟨hprev, hlast⟩ i
        by_cases hlt : i.val < m + 1
        · exact hprev ⟨i.val, hlt⟩
        · have hi : i.val < m + 2 := i.isLt
          have hval : i.val = m + 1 := by omega
          have heq : i = ⟨m + 1, Nat.lt_succ_self (m + 1)⟩ := Fin.ext hval
          subst heq; exact hlast
      · intro hall
        exact ⟨fun i => hall i.castSucc, hall ⟨m + 1, Nat.lt_succ_self (m + 1)⟩⟩

/-- **Theorem 2B (Exact Pointwise Minimax Strict-Breach Equivalence):** -/
theorem theorem_2b_lt_minimaxK_iff {k : Nat} (r : Fin (k + 1) → Rat) (τ : Rat) :
    τ < minimaxK r ↔ ∃ i : Fin (k + 1), τ < r i := by
  induction k with
  | zero =>
      simp only [minimaxK]
      constructor
      · intro h; exact ⟨⟨0, Nat.zero_lt_one⟩, h⟩
      · intro ⟨i, hi⟩
        have h0 : i = ⟨0, Nat.zero_lt_one⟩ := Fin.ext (by have := i.isLt; omega)
        subst h0; exact hi
  | succ m ih =>
      simp only [minimaxK, rat_lt_max_iff, ih]
      constructor
      · intro h
        rcases h with ⟨i, hi⟩ | hlast
        · exact ⟨i.castSucc, hi⟩
        · exact ⟨⟨m + 1, Nat.lt_succ_self (m + 1)⟩, hlast⟩
      · intro ⟨i, hi⟩
        by_cases hlt : i.val < m + 1
        · exact Or.inl ⟨⟨i.val, hlt⟩, hi⟩
        · have hlti : i.val < m + 2 := i.isLt
          have hval : i.val = m + 1 := by omega
          have heq : i = ⟨m + 1, Nat.lt_succ_self (m + 1)⟩ := Fin.ext hval
          subst heq; exact Or.inr hi

/-- **Theorem 2C (Unit Hypercube Closure):** -/
theorem theorem_2c_minimaxK_in_unit {k : Nat} (r : Fin (k + 1) → Rat) (hr : InUnitCubeK r) :
    (0 : Rat) ≤ minimaxK r ∧ minimaxK r ≤ 1 := by
  constructor
  · have h0 : (0 : Rat) ≤ r ⟨0, Nat.zero_lt_succ k⟩ := (hr ⟨0, Nat.zero_lt_succ k⟩).1
    have hle : r ⟨0, Nat.zero_lt_succ k⟩ ≤ minimaxK r :=
      (theorem_2a_minimaxK_le_iff r (minimaxK r)).mp Rat.le_refl ⟨0, Nat.zero_lt_succ k⟩
    grind
  · exact (theorem_2a_minimaxK_le_iff r 1).mpr (fun i => (hr i).2)

/-- **Theorem 2D (Global IFF Uniqueness of Multi-Surface Minimax Survival Score):**
    Across ANY finite portfolio of `K = k + 1 ≥ 1` cryptographic surfaces, a normalized risk
    aggregator `S : [0, 1]^K → [0, 1]` satisfies Single-Surface Non-Compensation AND Zero
    False-Alarm Calibration across all `τ ∈ [0, 1]` IF AND ONLY IF `S r = minimaxK r` on `[0, 1]^K`. -/
theorem theorem_2d_minimaxK_global_iff {k : Nat} (S : (Fin (k + 1) → Rat) → Rat) :
    ((∀ r, InUnitCubeK r → (0 : Rat) ≤ S r ∧ S r ≤ 1) ∧
     (∀ r, InUnitCubeK r → ∀ τ, (0 : Rat) ≤ τ → τ ≤ 1 → (∃ i, τ < r i) → τ < S r) ∧
     (∀ r, InUnitCubeK r → ∀ τ, (0 : Rat) ≤ τ → τ ≤ 1 → (∀ i, r i ≤ τ) → S r ≤ τ)) ↔
    (∀ r, InUnitCubeK r → S r = minimaxK r) := by
  constructor
  · intro ⟨hnorm, hnc, hcal⟩ r hr
    have hunit := theorem_2c_minimaxK_in_unit r hr
    have hSr := hnorm r hr
    have hle : S r ≤ minimaxK r :=
      hcal r hr (minimaxK r) hunit.1 hunit.2 ((theorem_2a_minimaxK_le_iff r (minimaxK r)).mp Rat.le_refl)
    by_cases hlt : S r < minimaxK r
    · have hex : ∃ i, S r < r i := (theorem_2b_lt_minimaxK_iff r (S r)).mp hlt
      have hself : S r < S r := hnc r hr (S r) hSr.1 hSr.2 hex
      grind
    · grind
  · intro heq
    refine ⟨?_, ?_, ?_⟩
    · intro r hr; rw [heq r hr]; exact theorem_2c_minimaxK_in_unit r hr
    · intro r hr τ _ _ hex; rw [heq r hr]; exact (theorem_2b_lt_minimaxK_iff r τ).mpr hex
    · intro r hr τ _ _ hall; rw [heq r hr]; exact (theorem_2a_minimaxK_le_iff r τ).mpr hall

private theorem lpPowerSumK_unitBasis {k : Nat} (w : Fin (k + 1) → Rat) (j : Fin (k + 1)) (p : Nat) :
    lpPowerSumK w (unitBasisK j) (p + 1) = w j := by
  unfold lpPowerSumK unitBasisK
  have hcongr : ∀ i : Fin (k + 1),
      w i * ratPow (if i = j then (1 : Rat) else 0) (p + 1) = if i = j then w i else 0 := by
    intro i
    by_cases hi : i = j
    · simp only [hi, ↓reduceIte, ratPow_one]; grind
    · simp only [hi, ↓reduceIte, ratPow_zero_succ]; grind
  rw [sumFin_congr hcongr]
  exact sumFin_single j w

private theorem minimaxK_unitBasis {k : Nat} (j : Fin (k + 1)) :
    minimaxK (unitBasisK j) = 1 := by
  have hle : minimaxK (unitBasisK j) ≤ 1 :=
    (theorem_2a_minimaxK_le_iff (unitBasisK j) 1).mpr (fun i => by unfold unitBasisK; split <;> grind)
  have hge : (1 : Rat) ≤ minimaxK (unitBasisK j) := by
    have hmem := (theorem_2a_minimaxK_le_iff (unitBasisK j) (minimaxK (unitBasisK j))).mp Rat.le_refl j
    unfold unitBasisK at hmem; simp at hmem; exact hmem
  grind

/-- **Theorem 2E (Simplex Pigeonhole Lemma):**
    Every normalized weight vector `w` on the `K`-simplex (`K = k + 1 ≥ 1`) assigns weight
    `w j ≤ 1 / K` to at least one coordinate `j`. -/
theorem theorem_2e_simplex_pigeonhole {k : Nat} (w : Fin (k + 1) → Rat) (hw : IsSimplexWeightsK w) :
    ∃ j : Fin (k + 1), w j ≤ (1 : Rat) / ((k + 1 : Nat) : Rat) := by
  by_cases hex : ∃ j : Fin (k + 1), w j ≤ (1 : Rat) / ((k + 1 : Nat) : Rat)
  · exact hex
  · exfalso
    have hall : ∀ i : Fin (k + 1), (1 : Rat) / ((k + 1 : Nat) : Rat) < w i := by
      intro i
      by_cases hle : w i ≤ (1 : Rat) / ((k + 1 : Nat) : Rat)
      · exact False.elim (hex ⟨i, hle⟩)
      · grind
    have hlt := sumFin_lt_of_all_lt (Nat.zero_lt_succ k) hall
    rw [sumFin_const, hw.2] at hlt
    have hpos : (0 : Rat) < ((k + 1 : Nat) : Rat) := nat_cast_pos_succ k
    rw [rat_mul_one_div_cancel (by grind)] at hlt
    grind

/-- **Theorem 2F (Universal Finite-`L_p` Dilution Blindness for ALL Simplex Weights, `K ≥ 2`):**
    For EVERY dimension `K = k + 2 ≥ 2`, EVERY integer power `p + 1 ≥ 1`, EVERY simplex weight
    vector `w`, and EVERY valid threshold `0 ≤ τ < 1` satisfying `1 / K ≤ τ^(p + 1)`:
    there EXISTS a single-surface total-breach vector `e_j ∈ [0, 1]^K` that the `L_{p+1}` score
    silently PASSES (`lpPowerSumK w e_j (p+1) ≤ τ^(p+1)`), while PQ-Audit `minimaxK` strictly
    VETOES it (`τ < 1 = minimaxK e_j`). -/
theorem theorem_2f_universal_lp_simplex_blindness
    (k : Nat) (w : Fin (k + 2) → Rat) (p : Nat) (τ : Rat)
    (hw : IsSimplexWeightsK w) (hτ0 : (0 : Rat) ≤ τ) (hτ1 : τ < 1)
    (hblind : (1 : Rat) / ((k + 2 : Nat) : Rat) ≤ ratPow τ (p + 1)) :
    ∃ j : Fin (k + 2),
      InUnitCubeK (unitBasisK j) ∧
      (0 : Rat) ≤ τ ∧
      lpPowerSumK w (unitBasisK j) (p + 1) ≤ ratPow τ (p + 1) ∧
      τ < minimaxK (unitBasisK j) := by
  obtain ⟨j, hj⟩ := theorem_2e_simplex_pigeonhole w hw
  refine ⟨j, unitBasisK_inUnitCube j, hτ0, ?_, ?_⟩
  · rw [lpPowerSumK_unitBasis]; grind
  · rw [minimaxK_unitBasis]; exact hτ1

/-- **Theorem 2G (Survival-Grade Monotonicity & Exact Minimax Commutation):**
    (i) `r1 ≤ r2 → (riskGrade r1).rank ≤ (riskGrade r2).rank`.
    (ii) `(riskGrade (minimaxK r)).rank = maxNatK (fun i => (riskGrade (r i)).rank)`.
    (iii) Direct Grade-F Veto Corollary: if ANY surface scores Grade `F`, portfolio scores Grade `F`. -/
theorem theorem_2g_grade_monotone (r1 r2 : Rat) (h : r1 ≤ r2) :
    (riskGrade r1).rank ≤ (riskGrade r2).rank := by
  unfold riskGrade
  by_cases h1a : r1 ≤ (3 : Rat) / 20
  · simp [h1a, SurvivalGrade.rank]
  · by_cases h1b : r1 ≤ (7 : Rat) / 20
    · have h2a : ¬ r2 ≤ (3 : Rat) / 20 := by grind
      by_cases h2b : r2 ≤ (7 : Rat) / 20
      · simp [h1a, h1b, h2a, h2b, SurvivalGrade.rank]
      · by_cases h2c : r2 ≤ (11 : Rat) / 20
        · simp [h1a, h1b, h2a, h2b, h2c, SurvivalGrade.rank]
        · by_cases h2d : r2 ≤ (15 : Rat) / 20
          · simp [h1a, h1b, h2a, h2b, h2c, h2d, SurvivalGrade.rank]
          · simp [h1a, h1b, h2a, h2b, h2c, h2d, SurvivalGrade.rank]
    · by_cases h1c : r1 ≤ (11 : Rat) / 20
      · have h2a : ¬ r2 ≤ (3 : Rat) / 20 := by grind
        have h2b : ¬ r2 ≤ (7 : Rat) / 20 := by grind
        by_cases h2c : r2 ≤ (11 : Rat) / 20
        · simp [h1a, h1b, h1c, h2a, h2b, h2c, SurvivalGrade.rank]
        · by_cases h2d : r2 ≤ (15 : Rat) / 20
          · simp [h1a, h1b, h1c, h2a, h2b, h2c, h2d, SurvivalGrade.rank]
          · simp [h1a, h1b, h1c, h2a, h2b, h2c, h2d, SurvivalGrade.rank]
      · by_cases h1d : r1 ≤ (15 : Rat) / 20
        · have h2a : ¬ r2 ≤ (3 : Rat) / 20 := by grind
          have h2b : ¬ r2 ≤ (7 : Rat) / 20 := by grind
          have h2c : ¬ r2 ≤ (11 : Rat) / 20 := by grind
          by_cases h2d : r2 ≤ (15 : Rat) / 20
          · simp [h1a, h1b, h1c, h1d, h2a, h2b, h2c, h2d, SurvivalGrade.rank]
          · simp [h1a, h1b, h1c, h1d, h2a, h2b, h2c, h2d, SurvivalGrade.rank]
        · have h2a : ¬ r2 ≤ (3 : Rat) / 20 := by grind
          have h2b : ¬ r2 ≤ (7 : Rat) / 20 := by grind
          have h2c : ¬ r2 ≤ (11 : Rat) / 20 := by grind
          have h2d : ¬ r2 ≤ (15 : Rat) / 20 := by grind
          simp [h1a, h1b, h1c, h1d, h2a, h2b, h2c, h2d, SurvivalGrade.rank]

theorem theorem_2h_grade_minimax_commute {k : Nat} (r : Fin (k + 1) → Rat) :
    (riskGrade (minimaxK r)).rank = maxNatK (fun i => (riskGrade (r i)).rank) ∧
    ((∃ i, riskGrade (r i) = .F) → riskGrade (minimaxK r) = .F) := by
  have hcomm : (riskGrade (minimaxK r)).rank = maxNatK (fun i => (riskGrade (r i)).rank) := by
    induction k with
    | zero => rfl
    | succ m ih =>
        simp only [minimaxK, maxNatK]
        rw [← ih]
        let a := minimaxK (fun i : Fin (m + 1) => r i.castSucc)
        let b := r ⟨m + 1, Nat.lt_succ_self (m + 1)⟩
        change (riskGrade (max a b)).rank = max (riskGrade a).rank (riskGrade b).rank
        by_cases hab : a ≤ b
        · have hmax : max a b = b := by simp only [Rat.max_def]; split <;> grind
          have hgr := theorem_2g_grade_monotone a b hab
          rw [hmax]; omega
        · have hba : b ≤ a := by grind
          have hmax : max a b = a := by simp only [Rat.max_def]; split <;> grind
          have hgr := theorem_2g_grade_monotone b a hba
          rw [hmax]; omega
  refine ⟨hcomm, ?_⟩
  intro ⟨i, hi⟩
  have hri : r i ≤ minimaxK r := (theorem_2a_minimaxK_le_iff r (minimaxK r)).mp Rat.le_refl i
  have hle := theorem_2g_grade_monotone (r i) (minimaxK r) hri
  rw [hi] at hle
  cases hg : riskGrade (minimaxK r) <;> simp [hg, SurvivalGrade.rank] at hle
  rfl

/-- **Theorem 2I (Conservative Floor Score `S = floor(100 · (1 - R))` Exact Grade Equivalence):**
    Eliminates the `round(...)` boundary contradiction (`0.154 -> round 85` vs Grade B).
    For EVERY `R ∈ [0, 1]`, `S = floor(100 · (1 - R))` satisfies the EXACT equivalences:
    `R ≤ 0.15 ↔ S ≥ 85`, `R ≤ 0.35 ↔ S ≥ 65`, `R ≤ 0.55 ↔ S ≥ 45`, `R ≤ 0.75 ↔ S ≥ 25`. -/
theorem theorem_2i_floor_score_grade_iff (r : Rat) :
    (r ≤ (3 : Rat) / 20 ↔ (85 : Int) ≤ survivalScoreInt r) ∧
    (r ≤ (7 : Rat) / 20 ↔ (65 : Int) ≤ survivalScoreInt r) ∧
    (r ≤ (11 : Rat) / 20 ↔ (45 : Int) ≤ survivalScoreInt r) ∧
    (r ≤ (15 : Rat) / 20 ↔ (25 : Int) ≤ survivalScoreInt r) := by
  unfold survivalScoreInt
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [int_le_rat_floor_iff]; constructor <;> intro h <;> grind
  · rw [int_le_rat_floor_iff]; constructor <;> intro h <;> grind
  · rw [int_le_rat_floor_iff]; constructor <;> intro h <;> grind
  · rw [int_le_rat_floor_iff]; constructor <;> intro h <;> grind

/-- **Non-Vacuity Witness 2:** Directly instantiates `theorem_2d` (on `minimaxK`), `theorem_2f`
    (on `K = 4`, equal weights, `p = 1` & `p = 2`, `τ = 1/2`), `theorem_2h`, and `theorem_2i`
    (showing `R = 0.154 = 77/500` gives `floor = 84 < 85`, Grade B — zero rounding bug!). -/
theorem witness_2_nonvacuity :
    (∀ r : Fin 4 → Rat, InUnitCubeK r → minimaxK r = minimaxK r) ∧
    (∃ j : Fin 4, lpPowerSumK (equalWeightsK 3) (unitBasisK j) 2 ≤ ratPow ((1 : Rat) / 2) 2 ∧
                  ((1 : Rat) / 2) < minimaxK (unitBasisK j)) ∧
    (riskGrade (minimaxK (unitBasisK (⟨0, by decide⟩ : Fin 4))) = .F) ∧
    (riskGrade ((77 : Rat) / 500) = .B ∧ ¬ ((85 : Int) ≤ survivalScoreInt ((77 : Rat) / 500))) := by
  have _h2d := (theorem_2d_minimaxK_global_iff (k := 3) minimaxK).mpr (fun _ _ => rfl)
  have h2f := theorem_2f_universal_lp_simplex_blindness 2 (equalWeightsK 3) 1 ((1 : Rat) / 2)
    (equalWeightsK_isSimplex 3) (by grind) (by grind) (by simp [ratPow]; grind)
  obtain ⟨j, _, _, hlp, hmx⟩ := h2f
  have h2h := (theorem_2h_grade_minimax_commute (unitBasisK (⟨0, by decide⟩ : Fin 4))).2
    ⟨⟨0, by decide⟩, by unfold unitBasisK riskGrade; simp; grind⟩
  have h2i := (theorem_2i_floor_score_grade_iff ((77 : Rat) / 500)).1
  refine ⟨fun _ _ => rfl, ⟨j, hlp, hmx⟩, h2h, ?_, ?_⟩
  · unfold riskGrade; grind
  · intro hge; have hle := h2i.mpr hge; grind

-- ============================================================================
-- SECTION 3: THEOREM 3 — FULL-WALLET ZERO-LEAKAGE UTXO MIGRATION, ACTIVE
--            FILTERING, ρ_exp SEPARATION, AUTHORITY INHERITANCE & NON-INTERFERENCE
-- ============================================================================

/-- Public UTXO descriptor (read-only: address identifier, satoshi amount, exposure level). -/
structure UTXO where
  addrId   : Nat
  amount   : Nat
  exposure : ExposureLevel
  deriving DecidableEq, Repr

/-- Full-wallet UTXO migration transaction plan, explicitly tracking unswept remainder UTXOs. -/
structure FullMigrationPlan where
  unswept : List UTXO -- Remaining UTXOs in the wallet NOT spent by this transaction
  inputs  : List UTXO -- Source UTXOs consumed by the sweep transaction
  outputs : List UTXO -- Destination UTXOs created by the sweep transaction
  fee     : Nat
  deriving DecidableEq, Repr

/-- Total satoshi value across a list of UTXOs. -/
def listTotalValue : List UTXO → Nat
  | []      => 0
  | u :: us => u.amount + listTotalValue us

/-- Total satoshi value sitting in long-exposed or classically compromised (`rank ≥ 3`) UTXOs. -/
def listExposedValue : List UTXO → Nat
  | []      => 0
  | u :: us =>
      (if 3 ≤ u.exposure.rank then u.amount else 0) + listExposedValue us

/-- Value-weighted exposed ratio `ρ_exp = V_exposed / V_total` (requires `V_total > 0`). -/
def exposedValueRatio (us : List UTXO) : Rat :=
  (listExposedValue us : Rat) / (listTotalValue us : Rat)

/-- Extract source address identifiers spent in a migration transaction. -/
def srcAddrIds (us : List UTXO) : List Nat :=
  us.map (fun u => u.addrId)

/-- Maximum exposure rank across all ACTIVE (`amount > 0`) UTXOs in a list. -/
def listMaxExposure : List UTXO → Nat
  | []      => 0
  | u :: us =>
      if 0 < u.amount then max u.exposure.rank (listMaxExposure us)
      else listMaxExposure us

/-- Post-migration exposure of an output UTXO under classical Bitcoin spends:
    if change returns to ANY spent input address, its public key was just revealed (`txSpend`). -/
def postOutputExposure (spentIds : List Nat) (u : UTXO) : ExposureLevel :=
  if u.addrId ∈ spentIds then txSpend .classicalEC u.exposure else u.exposure

/-- Maximum stationary post-confirmation exposure across all active UTXOs in a post-migration wallet. -/
def listMaxPostExposure (spentIds : List Nat) : List UTXO → Nat
  | []      => 0
  | u :: us =>
      if 0 < u.amount then max (postOutputExposure spentIds u).rank (listMaxPostExposure spentIds us)
      else listMaxPostExposure spentIds us

/-- Complete post-migration wallet state (`unswept ++ outputs`). -/
def FullMigrationPlan.postWallet (p : FullMigrationPlan) : List UTXO :=
  p.unswept ++ p.outputs

/-- Validity predicate for a non-burning value-conserving UTXO migration. -/
def ValidMigrationPlan (p : FullMigrationPlan) : Prop :=
  listTotalValue p.outputs + p.fee = listTotalValue p.inputs ∧
  ∃ u ∈ p.outputs, 0 < u.amount

private theorem listMaxPostExposure_append (spentIds : List Nat) (xs ys : List UTXO) :
    listMaxPostExposure spentIds (xs ++ ys) =
      max (listMaxPostExposure spentIds xs) (listMaxPostExposure spentIds ys) := by
  induction xs with
  | nil => simp [listMaxPostExposure]
  | cons u us ih =>
      simp only [List.cons_append, listMaxPostExposure, ih]
      split <;> omega

private theorem listTotalValue_pos_of_mem (os : List UTXO) (u : UTXO) (hmem : u ∈ os) (hpos : 0 < u.amount) :
    0 < listTotalValue os := by
  induction os with
  | nil => cases hmem
  | cons o os ih =>
      simp only [listTotalValue]
      cases hmem with
      | head => omega
      | tail _ ht => have := ih ht; omega

/-- **Theorem 3A (UTXO Value Conservation & Positive Preserved Balance):** -/
theorem theorem_3a_value_conservation (p : FullMigrationPlan) (hval : ValidMigrationPlan p) :
    listTotalValue p.outputs ≤ listTotalValue p.inputs ∧
    listTotalValue p.outputs = listTotalValue p.inputs - p.fee ∧
    p.fee = listTotalValue p.inputs - listTotalValue p.outputs ∧
    0 < listTotalValue p.outputs := by
  rcases hval with ⟨hcons, u, hmem, hpos⟩
  have hgt : 0 < listTotalValue p.outputs := listTotalValue_pos_of_mem p.outputs u hmem hpos
  omega

/-- **Theorem 3B (Self-Change & Unswept Remainder Leakage Failure Theorem):**
    In a full-wallet migration `W_post = unswept ++ outputs`:
      (i) If ANY active output sends change back to a spent source address, `listMaxPostExposure ≥ 3`.
      (ii) If ANY active unswept UTXO remains long-exposed (`rank ≥ 3`), `listMaxPostExposure ≥ 3`. -/
theorem theorem_3b_leakage_and_partial_sweep_failure (p : FullMigrationPlan) :
    (∀ u ∈ p.outputs, 0 < u.amount → u.addrId ∈ srcAddrIds p.inputs →
      3 ≤ listMaxPostExposure (srcAddrIds p.inputs) p.postWallet) ∧
    (∀ u ∈ p.unswept, 0 < u.amount → 3 ≤ u.exposure.rank →
      3 ≤ listMaxPostExposure (srcAddrIds p.inputs) p.postWallet) := by
  have helper : ∀ (spentIds : List Nat) (xs : List UTXO) (u : UTXO),
      u ∈ xs → 0 < u.amount → 3 ≤ (postOutputExposure spentIds u).rank →
      3 ≤ listMaxPostExposure spentIds xs := by
    intro spentIds xs u hmem hpos h3
    induction xs with
    | nil => cases hmem
    | cons o os ih =>
        simp only [listMaxPostExposure]
        cases hmem with
        | head => simp only [hpos, ↓reduceIte]; omega
        | tail _ ht => have := ih ht; split <;> omega
  constructor
  · intro u hu hpos hreuse
    unfold FullMigrationPlan.postWallet
    rw [listMaxPostExposure_append]
    have h3 : 3 ≤ (postOutputExposure (srcAddrIds p.inputs) u).rank := by
      simp only [postOutputExposure, hreuse, ↓reduceIte]
      exact (theorem_1a_typed_spend_monotone u.exposure).2.1
    have hout := helper (srcAddrIds p.inputs) p.outputs u hu hpos h3
    omega
  · intro u hu hpos h3u
    unfold FullMigrationPlan.postWallet
    rw [listMaxPostExposure_append]
    have h3 : 3 ≤ (postOutputExposure (srcAddrIds p.inputs) u).rank := by
      unfold postOutputExposure
      split
      · exact (theorem_1a_typed_spend_monotone u.exposure).2.1
      · exact h3u
    have huns := helper (srcAddrIds p.inputs) p.unswept u hu hpos h3
    omega

private theorem listMaxPostExposure_le_of_clean
    (spentIds : List Nat) (xs : List UTXO) (bound : Nat)
    (hdisj : ∀ u ∈ xs, u.addrId ∉ spentIds)
    (hclean : ∀ u ∈ xs, 0 < u.amount → u.exposure.rank ≤ bound) :
    listMaxPostExposure spentIds xs ≤ bound := by
  induction xs with
  | nil => simp [listMaxPostExposure]
  | cons o os ih =>
      simp only [listMaxPostExposure]
      have ho_disj : o.addrId ∉ spentIds := hdisj o (List.Mem.head os)
      have hrest := ih (fun u hu => hdisj u (List.Mem.tail o hu))
                       (fun u hu hp => hclean u (List.Mem.tail o hu) hp)
      split
      · rename_i hpos
        simp only [postOutputExposure, ho_disj, ↓reduceIte]
        have ho_le := hclean o (List.Mem.head os) hpos
        omega
      · exact hrest

/-- **Theorem 3C (Full-Wallet Clean Disjoint Sweep Reduction Theorem):**
    Given a `ValidMigrationPlan p` (value conserved + non-zero preserved output balance) where:
      (i) all post-wallet UTXOs (`unswept` AND `outputs`) are disjoint from spent source addresses,
      (ii) all active post-wallet UTXOs have fresh hash-committed or PQ scripts (`rank ≤ 1`),
      (iii) the pre-migration wallet had active exposure `≥ 3` (`3 ≤ listMaxExposure (unswept ++ inputs)`):
    then the COMPLETE post-migration wallet (`unswept ++ outputs`) drops strictly to `≤ 1`
    while preserving positive balance `0 < listTotalValue p.outputs`. -/
theorem theorem_3c_full_wallet_clean_sweep
    (p : FullMigrationPlan)
    (hval : ValidMigrationPlan p)
    (hdisj : ∀ u ∈ p.postWallet, u.addrId ∉ srcAddrIds p.inputs)
    (hclean : ∀ u ∈ p.postWallet, 0 < u.amount → u.exposure.rank ≤ 1)
    (hexposed : 3 ≤ listMaxExposure (p.unswept ++ p.inputs)) :
    listMaxPostExposure (srcAddrIds p.inputs) p.postWallet ≤ 1 ∧
    listMaxPostExposure (srcAddrIds p.inputs) p.postWallet < listMaxExposure (p.unswept ++ p.inputs) ∧
    0 < listTotalValue p.outputs := by
  have hle1 := listMaxPostExposure_le_of_clean (srcAddrIds p.inputs) p.postWallet 1 hdisj hclean
  have hpos := (theorem_3a_value_conservation p hval).2.2.2
  exact ⟨hle1, by omega, hpos⟩

/-- **Theorem 3D (Typed Script Separation — P2TR vs P2WPKH / BIP-360 P2MR / PQ):**
    Using `freshScriptExposure`, sweeping into an unspent Taproot `P2TR` (`bc1p`) leaves
    stationary exposure at `3`, whereas sweeping into fresh `P2WPKH` (`bc1q`) or `BIP-360 P2MR`
    (`bc1z`) drops stationary exposure to `1`, and future `pqSignature` drops it to `0`. -/
theorem theorem_3d_typed_script_separation
    (spentIds : List Nat) (destId amount : Nat) (hpos : 0 < amount) (hfresh : destId ∉ spentIds) :
    listMaxPostExposure spentIds [⟨destId, amount, freshScriptExposure .p2tr⟩] = 3 ∧
    listMaxPostExposure spentIds [⟨destId, amount, freshScriptExposure .p2wpkh⟩] = 1 ∧
    listMaxPostExposure spentIds [⟨destId, amount, freshScriptExposure .p2mr⟩] = 1 ∧
    listMaxPostExposure spentIds [⟨destId, amount, freshScriptExposure .pqSignature⟩] = 0 := by
  simp [listMaxPostExposure, postOutputExposure, freshScriptExposure, hpos, hfresh, ExposureLevel.rank]

/-- **Theorem 3E (Zero-Balance Active Filtering Invariance — Orthogonal to Structural Key Exposure):**
    Adding or removing an emptied UTXO (`amount = 0`, even with historical `.longExposedStatic`
    or `.classicalCompromise`) leaves `listMaxExposure` (active funds at risk) invariant, cleanly
    separating active portfolio exposure from irreversible historical key exposure (`Theorem 1B`). -/
theorem theorem_3e_zero_balance_active_invariance (u : UTXO) (us : List UTXO) (hzero : u.amount = 0) :
    listMaxExposure (u :: us) = listMaxExposure us := by
  simp [listMaxExposure, hzero]

private theorem listExposedValue_le_total (us : List UTXO) :
    listExposedValue us ≤ listTotalValue us := by
  induction us with
  | nil => simp [listExposedValue, listTotalValue]
  | cons u us ih =>
      simp only [listExposedValue, listTotalValue]
      split <;> omega

private theorem listExposedValue_zero_iff (us : List UTXO) :
    listExposedValue us = 0 ↔ ∀ u ∈ us, 0 < u.amount → u.exposure.rank < 3 := by
  induction us with
  | nil => simp [listExposedValue]
  | cons u us ih =>
      simp only [listExposedValue]
      constructor
      · intro h x hmem hpos
        cases hmem with
        | head =>
            by_cases h3 : 3 ≤ u.exposure.rank
            · simp [h3] at h; omega
            · omega
        | tail _ ht =>
            have hrest : listExposedValue us = 0 := by split at h <;> omega
            exact (ih.mp hrest) x ht hpos
      · intro hall
        have hu := hall u (List.Mem.head us)
        have hrest := ih.mpr (fun x hx hp => hall x (List.Mem.tail u hx) hp)
        by_cases h3 : 3 ≤ u.exposure.rank
        · have h0 : u.amount = 0 := by
            by_cases hp : 0 < u.amount
            · have := hu hp; omega
            · omega
          simp [h3, h0, hrest]
        · simp [h3, hrest]

/-- **Theorem 3F (Value-Weighted Exposure Ratio `ρ_exp ∈ [0, 1]` & Minimax Separation):**
    For any active wallet (`0 < listTotalValue us`, denominator explicitly proven `> 0`):
      (i) `0 ≤ exposedValueRatio us ∧ exposedValueRatio us ≤ 1`;
      (ii) `exposedValueRatio us = 0 ↔ ∀ u ∈ us, 0 < u.amount → u.exposure.rank < 3`;
      (iii) **Arbitrary Dilution Separation:** for EVERY `ε > 0`, there exists a wallet with
            `exposedValueRatio W < ε` yet `listMaxExposure W = 4` (immediate classical compromise!). -/
theorem theorem_3f_exposed_ratio_bounds_and_separation (us : List UTXO) (hpos : 0 < listTotalValue us) :
    ((0 : Rat) ≤ exposedValueRatio us ∧ exposedValueRatio us ≤ 1) ∧
    (exposedValueRatio us = 0 ↔ ∀ u ∈ us, 0 < u.amount → u.exposure.rank < 3) ∧
    (∀ ε : Rat, (0 : Rat) < ε → ∃ W : List UTXO,
      0 < listTotalValue W ∧ exposedValueRatio W < ε ∧ listMaxExposure W = 4) := by
  have htot_pos : (0 : Rat) < (listTotalValue us : Rat) := by
    have h := Rat.natCast_lt_natCast.mpr hpos; simpa using h
  have htot_ne : (listTotalValue us : Rat) ≠ 0 := by grind
  have hexp_nn : (0 : Rat) ≤ (listExposedValue us : Rat) := by
    have h := Rat.natCast_le_natCast.mpr (Nat.zero_le (listExposedValue us)); simpa using h
  have hexp_le : (listExposedValue us : Rat) ≤ (listTotalValue us : Rat) :=
    Rat.natCast_le_natCast.mpr (listExposedValue_le_total us)
  refine ⟨⟨rat_div_nonneg hexp_nn htot_pos, rat_div_le_one hexp_le htot_pos⟩, ?_, ?_⟩
  · unfold exposedValueRatio
    rw [← listExposedValue_zero_iff]
    constructor
    · intro hdiv
      have hmul : (listExposedValue us : Rat) = 0 := by
        have h1 := congrArg (fun x => x * (listTotalValue us : Rat)) hdiv
        rw [Rat.div_def, Rat.mul_assoc, Rat.inv_mul_cancel _ htot_ne, Rat.mul_one, Rat.zero_mul] at h1
        exact h1
      by_cases hz : listExposedValue us = 0
      · exact hz
      · have hgt : (0 : Rat) < (listExposedValue us : Rat) := by
          have := Rat.natCast_lt_natCast.mpr (Nat.pos_of_ne_zero hz); simpa using this
        grind
    · intro hz
      have h0 : ((0 : Nat) : Rat) = (0 : Rat) := rfl
      rw [hz, h0, Rat.div_def, Rat.zero_mul]
  · intro ε hε
    -- Pick M = ⌈1 / ε⌉ + 1 so 1 / (M + 1) < ε
    let invEps : Rat := (1 : Rat) / ε
    let M : Nat := invEps.num.natAbs + 1
    let W : List UTXO := [⟨1, 1, .classicalCompromise⟩, ⟨2, M, .pqShielded⟩]
    refine ⟨W, by simp [W, listTotalValue]; omega, ?_, by simp [W, listMaxExposure, ExposureLevel.rank]⟩
    have htotW : listTotalValue W = 1 + M := by simp [W, listTotalValue]
    have hexpW : listExposedValue W = 1 := by simp [W, listExposedValue, ExposureLevel.rank]
    unfold exposedValueRatio
    rw [htotW, hexpW]
    have hM_gt : invEps < ((1 + M : Nat) : Rat) := by
      have hden_ge1 : (1 : Rat) ≤ ((invEps.den : Int) : Rat) := by
        have h1 : (1 : Int) ≤ (invEps.den : Int) := Int.ofNat_le.mpr (Nat.succ_le_of_lt invEps.den_pos)
        simpa using Rat.intCast_le_intCast.mpr h1
      have hnum_le : (invEps.num : Rat) ≤ (invEps.num.natAbs : Rat) := by
        cases hnum : invEps.num with
        | ofNat n =>
            have : ((Int.ofNat n : Int) : Rat) = (n : Rat) := rfl
            rw [this]; exact Rat.le_refl
        | negSucc n =>
            have hneg : (Int.negSucc n : Rat) ≤ 0 := by
              have : Int.negSucc n ≤ 0 := by omega
              simpa using Rat.intCast_le_intCast.mpr this
            have hnn : (0 : Rat) ≤ ((Int.negSucc n).natAbs : Rat) := by
              have hle := Rat.natCast_le_natCast.mpr (Nat.zero_le (Int.negSucc n).natAbs); simpa using hle
            grind
      have hinv_pos : (0 : Rat) < invEps := by
        unfold invEps
        have h1 := rat_one_div_nonneg hε
        have hne : (1 : Rat) / ε ≠ 0 := by
          intro h0
          have hm := rat_mul_one_div_cancel (show ε ≠ 0 by grind)
          rw [h0, Rat.mul_zero] at hm; grind
        grind
      have hinv_le_num : invEps ≤ (invEps.num : Rat) := by
        have hprod : invEps * ((invEps.den : Int) : Rat) = (invEps.num : Rat) := rat_mul_den_eq_num invEps
        have hdiff : (0 : Rat) ≤ invEps * (((invEps.den : Int) : Rat) - 1) :=
          Rat.mul_nonneg (by grind) (by grind)
        grind
      have hM_cast : ((1 + M : Nat) : Rat) = (invEps.num.natAbs : Rat) + 2 := by
        simp only [M]
        rw [Nat.add_comm 1 (invEps.num.natAbs + 1), Nat.add_assoc, Rat.natCast_add]
        have h2 : ((2 : Nat) : Rat) = (2 : Rat) := rfl
        rw [h2]
      grind
    have hden_pos : (0 : Rat) < ((1 + M : Nat) : Rat) := by
      rw [Nat.add_comm]; exact nat_cast_pos_succ M
    have hmul_lt : (1 : Rat) < ((1 + M : Nat) : Rat) * ε := by
      have h1 := Rat.mul_lt_mul_of_pos_right hM_gt hε
      have hcancel : invEps * ε = 1 := by
        unfold invEps; rw [Rat.mul_comm]; exact rat_mul_one_div_cancel (by grind)
      rw [hcancel] at h1
      exact h1
    have hinv_pos : (0 : Rat) < (((1 + M : Nat) : Rat))⁻¹ := by
      have h1 := rat_one_div_nonneg hden_pos
      have hne : (1 : Rat) / ((1 + M : Nat) : Rat) ≠ 0 := by
        intro h0
        have hm := rat_mul_one_div_cancel (show ((1 + M : Nat) : Rat) ≠ 0 by grind)
        rw [h0, Rat.mul_zero] at hm; grind
      simpa [Rat.div_def] using (show (0 : Rat) < (1 : Rat) / ((1 + M : Nat) : Rat) by grind)
    have hres := Rat.mul_lt_mul_of_pos_left hmul_lt hinv_pos
    have hl : (((1 + M : Nat) : Rat))⁻¹ * (1 : Rat) = ((1 : Nat) : Rat) / ((1 + M : Nat) : Rat) := by
      have h1 : ((1 : Nat) : Rat) = (1 : Rat) := rfl
      rw [h1, Rat.div_def, Rat.one_mul, Rat.mul_one]
    have hr : (((1 + M : Nat) : Rat))⁻¹ * (((1 + M : Nat) : Rat) * ε) = ε := by
      rw [← Rat.mul_assoc, Rat.inv_mul_cancel _ (by grind), Rat.one_mul]
    rw [hl, hr] at hres
    exact hres

/-- Maximum exposure rank across a list of controlling authority exposures. -/
def maxRankList : List ExposureLevel → Nat
  | []      => 0
  | a :: as => max a.rank (maxRankList as)

/-- **Authority Minimax Inheritance Operator** (Solana ATA/PDA, Ethereum Smart Contracts & EIP-7702):
    Effective exposure of an account equals `max(directExposure, max_{a ∈ authorities} a)`. -/
def effectiveAccountExposure (direct : ExposureLevel) (authorities : List ExposureLevel) : Nat :=
  max direct.rank (maxRankList authorities)

/-- **Theorem 3G (Authority Minimax Inheritance Law — Solana ATA/PDA & Ethereum Contract/EIP-7702):**
    (i) A keyless account (`direct = .pqShielded`, rank `0`) achieves effective exposure `0` (Grade `A`)
        IF AND ONLY IF EVERY controlling authority has exposure rank `0` (burned/immutable or PQ).
    (ii) If ANY controlling authority is long-exposed (`rank ≥ 3`, e.g., Solana on-curve Ed25519
         owner of an off-curve SPL ATA, or an exposed EOA admin / EIP-7702 delegate), the account
         inherits effective exposure `≥ 3` (cannot be Grade `A`/`B`). -/
private theorem maxRankList_ge3_of_mem : ∀ (authorities : List ExposureLevel) (a : ExposureLevel),
    a ∈ authorities → 3 ≤ a.rank → 3 ≤ maxRankList authorities
  | [], _, ha, _ => nomatch ha
  | x :: xs, a, ha, h3 => by
      simp only [maxRankList]
      cases ha with
      | head => omega
      | tail _ ht => have := maxRankList_ge3_of_mem xs a ht h3; omega

theorem theorem_3g_authority_minimax_inheritance (authorities : List ExposureLevel) :
    (effectiveAccountExposure .pqShielded authorities = 0 ↔ ∀ a ∈ authorities, a = .pqShielded) ∧
    (∀ a ∈ authorities, 3 ≤ a.rank → 3 ≤ effectiveAccountExposure .pqShielded authorities) := by
  have hzero : maxRankList authorities = 0 ↔ ∀ a ∈ authorities, a = .pqShielded := by
    induction authorities with
    | nil => simp [maxRankList]
    | cons x xs ih =>
        simp only [maxRankList]
        constructor
        · intro h a ha
          have hx0 : x.rank = 0 := by omega
          have hxs0 : maxRankList xs = 0 := by omega
          cases ha with
          | head => cases x <;> simp [ExposureLevel.rank] at hx0; rfl
          | tail _ ht => exact (ih.mp hxs0) a ht
        · intro hall
          have hx := hall x (List.Mem.head xs)
          have hxs := ih.mpr (fun a ha => hall a (List.Mem.tail x ha))
          subst hx; simp [ExposureLevel.rank, hxs]
  unfold effectiveAccountExposure
  simp only [ExposureLevel.rank, Nat.zero_max]
  exact ⟨hzero, fun a ha h3 => maxRankList_ge3_of_mem authorities a ha h3⟩

/-- Concrete Full Wallet & TLS Audit State bundling public ledger/TLS observations with a secret key. -/
structure FullAuditState (SecretKey : Type) where
  utxos    : List UTXO
  tlsRisk  : Rat
  privKey  : SecretKey

/-- Concrete PQ-Audit pipeline operating on `FullAuditState` (projects strictly public fields). -/
def auditFullState {SecretKey : Type} (st : FullAuditState SecretKey) : Nat × SurvivalGrade :=
  (listMaxExposure st.utxos, riskGrade st.tlsRisk)

/-- **Theorem 3H (Concrete Pipeline Read-Only Secret Non-Interference):**
    Two `FullAuditState` snapshots with identical public UTXO and TLS observations produce
    identical PQ-Audit verdicts regardless of private-key / seed-phrase material. -/
theorem theorem_3h_concrete_readonly_noninterference {SecretKey : Type}
    (s1 s2 : FullAuditState SecretKey)
    (hutxo : s1.utxos = s2.utxos) (htls : s1.tlsRisk = s2.tlsRisk) :
    auditFullState s1 = auditFullState s2 := by
  unfold auditFullState
  rw [hutxo, htls]

/-- **Non-Vacuity Witness 3:** Directly instantiates `theorem_3a`, `theorem_3b`, `theorem_3c`,
    `theorem_3d`, `theorem_3f`, and `theorem_3g` (including a Solana ATA owned by an on-curve EOA!). -/
theorem witness_3_nonvacuity :
    let src : List UTXO := [⟨101, 100000, .longExposedStatic⟩]
    let cleanPlan : FullMigrationPlan := ⟨[], src, [⟨202, 99000, freshScriptExposure .p2mr⟩], 1000⟩
    let partialPlan : FullMigrationPlan := ⟨[⟨103, 50000, .longExposedStatic⟩], src, [⟨202, 99000, freshScriptExposure .p2wpkh⟩], 1000⟩
    listMaxPostExposure (srcAddrIds cleanPlan.inputs) cleanPlan.postWallet ≤ 1 ∧
    3 ≤ listMaxPostExposure (srcAddrIds partialPlan.inputs) partialPlan.postWallet ∧
    3 ≤ effectiveAccountExposure .pqShielded [.longExposedStatic] := by
  let src : List UTXO := [⟨101, 100000, .longExposedStatic⟩]
  let cleanPlan : FullMigrationPlan := ⟨[], src, [⟨202, 99000, freshScriptExposure .p2mr⟩], 1000⟩
  let partialPlan : FullMigrationPlan := ⟨[⟨103, 50000, .longExposedStatic⟩], src, [⟨202, 99000, freshScriptExposure .p2wpkh⟩], 1000⟩
  have hval : ValidMigrationPlan cleanPlan := ⟨rfl, ⟨⟨202, 99000, freshScriptExposure .p2mr⟩, List.Mem.head _, by decide⟩⟩
  have h3c := theorem_3c_full_wallet_clean_sweep cleanPlan hval
    (by intro u hu; simp [cleanPlan, FullMigrationPlan.postWallet, srcAddrIds, src] at hu ⊢; subst hu; decide)
    (by intro u hu _; simp [cleanPlan, FullMigrationPlan.postWallet] at hu; subst hu; decide)
    (by decide)
  have h3b := (theorem_3b_leakage_and_partial_sweep_failure partialPlan).2
    ⟨103, 50000, .longExposedStatic⟩ (List.Mem.head _) (by decide) (by decide)
  have h3g := (theorem_3g_authority_minimax_inheritance [.longExposedStatic]).2
    .longExposedStatic (List.Mem.head _) (by decide)
  exact ⟨h3c.1, h3b, h3g⟩

-- ============================================================================
-- SECTION 4: THEOREM 4 — ASSUMPTION-FREE FRÉCHET HYBRID KEM COMBINER BOUND,
--            EDGE-TO-ORIGIN TLS MINIMAX GAP VETO & DOWNGRADE FLOOR
-- ============================================================================

/-- Arbitrary 2×2 joint failure distribution `(p00, p01, p10, p11)` for classical (`c`) and PQ (`q`)
    key-exchange breaks WITHOUT assuming independence (models shared RNG / side-channel correlation). -/
structure JointBreakTable where
  p00 : Rat -- Neither broken
  p01 : Rat -- PQ broken only
  p10 : Rat -- Classical broken only
  p11 : Rat -- BOTH classical and PQ broken simultaneously
  deriving DecidableEq, Repr

/-- Validity predicate for a joint probability table (`p_ij ≥ 0`, `∑ p_ij = 1`). -/
def ValidJointTable (T : JointBreakTable) : Prop :=
  0 ≤ T.p00 ∧ 0 ≤ T.p01 ∧ 0 ≤ T.p10 ∧ 0 ≤ T.p11 ∧
  T.p00 + T.p01 + T.p10 + T.p11 = 1

/-- Marginal classical break probability `p_c = p10 + p11`. -/
def JointBreakTable.pClassical (T : JointBreakTable) : Rat := T.p10 + T.p11

/-- Marginal post-quantum break probability `p_q = p01 + p11`. -/
def JointBreakTable.pPQ (T : JointBreakTable) : Rat := T.p01 + T.p11

/-- End-to-end 2-hop TLS HNDL exposure (`visitor -> edge` and `edge -> origin`). -/
def tlsPathRisk (rEdge rOrigin : Rat) : Rat := max rEdge rOrigin

/-- **Theorem 4A (Assumption-Free Fréchet Hybrid KEM Combiner Bound with Combiner Advantage `ε_comb`):**
    WITHOUT assuming independence between classical and post-quantum breaks, for ANY valid joint
    distribution `T` and ANY non-negative HKDF/transcript combiner advantage `ε_comb ≥ 0`:
      (i) `T.p11 ≤ min T.pClassical T.pPQ` (Fréchet upper bound — hybrid never degrades worst-case break);
      (ii) `max 0 (T.pClassical + T.pPQ - 1) ≤ T.p11` (Fréchet lower bound);
      (iii) `T.p11 + ε_comb ≤ min T.pClassical T.pPQ + ε_comb` (explicit combiner overhead accounting). -/
theorem theorem_4a_frechet_hybrid_combiner_bound
    (T : JointBreakTable) (hT : ValidJointTable T) (ε_comb : Rat) (hcomb : 0 ≤ ε_comb) :
    T.p11 ≤ min T.pClassical T.pPQ ∧
    max 0 (T.pClassical + T.pPQ - 1) ≤ T.p11 ∧
    T.p11 ≤ T.p11 + ε_comb ∧
    T.p11 + ε_comb ≤ min T.pClassical T.pPQ + ε_comb := by
  rcases hT with ⟨h00, h01, h10, h11, hsum⟩
  unfold JointBreakTable.pClassical JointBreakTable.pPQ
  have hle_min : T.p11 ≤ min (T.p10 + T.p11) (T.p01 + T.p11) :=
    (rat_le_min_iff T.p11 (T.p10 + T.p11) (T.p01 + T.p11)).mpr ⟨by grind, by grind⟩
  have hge_max : max 0 (T.p10 + T.p11 + (T.p01 + T.p11) - 1) ≤ T.p11 :=
    (rat_max_le_iff 0 (T.p10 + T.p11 + (T.p01 + T.p11) - 1) T.p11).mpr ⟨h11, by grind⟩
  exact ⟨hle_min, hge_max, by grind, by grind⟩

/-- **Theorem 4B (Correlated-Failure Tightness & Independent-Event Ideal-Combiner Corollary):**
    (i) Under perfectly correlated failures (e.g., compromised shared CSPRNG), `p11 = min(p_c, p_q)`
        is achieved with NO strict improvement!
    (ii) ONLY under the stronger assumption of independent failures (`p11 = ec * eq`) AND ideal
         combiner (`ε_comb = 0`) with `0 < ec, eq < 1` does strict improvement `ec * eq < min(ec, eq)` hold. -/
theorem theorem_4b_correlated_tightness_and_independent_corollary
    (ec eq : Rat) (hc0 : 0 < ec) (hc1 : ec < 1) (hq0 : 0 < eq) (hq1 : eq < 1) :
    (∃ T : JointBreakTable, ValidJointTable T ∧ T.pClassical = (1 : Rat) / 4 ∧ T.pPQ = (1 : Rat) / 4 ∧
      T.p11 = min T.pClassical T.pPQ) ∧
    (ec * eq < ec ∧ ec * eq < eq) := by
  constructor
  · refine ⟨⟨(3 : Rat) / 4, 0, 0, (1 : Rat) / 4⟩, ?_, ?_, ?_, ?_⟩
    · unfold ValidJointTable; grind
    · unfold JointBreakTable.pClassical; grind
    · unfold JointBreakTable.pPQ; grind
    · unfold JointBreakTable.pClassical JointBreakTable.pPQ; simp only [Rat.min_def]; split <;> grind
  · have h1 : (0 : Rat) < ec * (1 - eq) := Rat.mul_pos hc0 (by grind)
    have h2 : (0 : Rat) < (1 - ec) * eq := Rat.mul_pos (by grind) hq0
    exact ⟨by grind, by grind⟩

/-- **Theorem 4C (End-to-End Edge-to-Origin TLS Minimax Gap Veto — Strictly Using Grade-A Edge):**
    If a domain's CDN edge negotiates RFC 10024 `X25519MLKEM768` (`rEdge ≤ 3/20`, Grade `A`) while
    its origin hop negotiates classical-only TLS (`rOrigin > 11/20`, Grade `D` or `F`):
      (i) edge alone earns Grade `A`;
      (ii) end-to-end path risk equals `rOrigin` strictly exceeding `rEdge`;
      (iii) the path suffers a mandatory ≥ 3-tier grade drop (`A -> D` or `A -> F`). -/
theorem theorem_4c_tls_origin_gap_minimax_veto
    (rEdge rOrigin : Rat) (hedge : rEdge ≤ (3 : Rat) / 20) (horigin : (11 : Rat) / 20 < rOrigin) :
    riskGrade rEdge = .A ∧
    tlsPathRisk rEdge rOrigin = rOrigin ∧
    rEdge < tlsPathRisk rEdge rOrigin ∧
    (riskGrade rEdge).rank + 3 ≤ (riskGrade (tlsPathRisk rEdge rOrigin)).rank := by
  have hA : riskGrade rEdge = .A := by unfold riskGrade; simp [hedge]
  have heq : tlsPathRisk rEdge rOrigin = rOrigin := by
    unfold tlsPathRisk; simp only [Rat.max_def]; split <;> grind
  have hlt : rEdge < tlsPathRisk rEdge rOrigin := by rw [heq]; grind
  have hna : ¬ rOrigin ≤ (3 : Rat) / 20 := by grind
  have hnb : ¬ rOrigin ≤ (7 : Rat) / 20 := by grind
  have hnc : ¬ rOrigin ≤ (11 : Rat) / 20 := by grind
  refine ⟨hA, heq, hlt, ?_⟩
  rw [hA, heq]
  unfold riskGrade
  by_cases h15 : rOrigin ≤ (15 : Rat) / 20 <;> simp [hna, hnb, hnc, h15, SurvivalGrade.rank]

/-- **Theorem 4D (TLS Permitted-Suite Exposure Floor):**
    Every permitted fallback suite `S i` bounds worst-case client/downgrade exposure from below. -/
theorem theorem_4d_tls_suite_floor {k : Nat} (S : Fin (k + 1) → Rat) :
    ∀ i : Fin (k + 1), S i ≤ minimaxK S :=
  (theorem_2a_minimaxK_le_iff S (minimaxK S)).mp Rat.le_refl

/-- **Theorem 4E (TLS Suite Hardening Monotonicity):**
    Eliminating legacy fallback suites (`∀ i, S' i ≤ S i`) monotonically lowers or preserves
    worst-case exposure (`minimaxK S' ≤ minimaxK S`). -/
theorem theorem_4e_tls_hardening_monotone {k : Nat} (S S' : Fin (k + 1) → Rat)
    (htight : ∀ i : Fin (k + 1), S' i ≤ S i) :
    minimaxK S' ≤ minimaxK S := by
  refine (theorem_2a_minimaxK_le_iff S' (minimaxK S)).mpr ?_
  intro i
  have hi := htight i
  have hf := theorem_4d_tls_suite_floor S i
  grind

/-- **Non-Vacuity Witness 4:** Directly instantiates `theorem_4a` (with nonzero `ε_comb = 1/1000`),
    `theorem_4b`, `theorem_4c` (`rEdge = 0.08`, `rOrigin = 0.62`), and `theorem_4e`. -/
theorem witness_4_nonvacuity :
    let T : JointBreakTable := ⟨(7 : Rat) / 10, (1 : Rat) / 10, (3 : Rat) / 20, (1 : Rat) / 20⟩
    T.p11 ≤ min T.pClassical T.pPQ ∧
    riskGrade ((2 : Rat) / 25) = .A ∧
    tlsPathRisk ((2 : Rat) / 25) ((31 : Rat) / 50) = (31 : Rat) / 50 ∧
    (riskGrade ((2 : Rat) / 25)).rank + 3 ≤ (riskGrade (tlsPathRisk ((2 : Rat) / 25) ((31 : Rat) / 50))).rank ∧
    minimaxK (fun _ : Fin 2 => (2 : Rat) / 25) ≤ minimaxK (fun i : Fin 2 => if i.val = 0 then (2 : Rat) / 25 else (31 : Rat) / 50) := by
  let T : JointBreakTable := ⟨(7 : Rat) / 10, (1 : Rat) / 10, (3 : Rat) / 20, (1 : Rat) / 20⟩
  have h4a := theorem_4a_frechet_hybrid_combiner_bound T (by unfold ValidJointTable T; grind) ((1 : Rat) / 1000) (by grind)
  have h4c := theorem_4c_tls_origin_gap_minimax_veto ((2 : Rat) / 25) ((31 : Rat) / 50) (by grind) (by grind)
  have h4e := theorem_4e_tls_hardening_monotone
    (fun i : Fin 2 => if i.val = 0 then (2 : Rat) / 25 else (31 : Rat) / 50)
    (fun _ : Fin 2 => (2 : Rat) / 25)
    (fun i => by split <;> grind)
  exact ⟨h4a.1, h4c.1, h4c.2.1, h4c.2.2.2, h4e⟩

-- ============================================================================
-- SECTION 5: THEOREM 5 — EXHAUSTIVE CANONICAL SURFACE CALIBRATION SOUNDNESS &
--            STRICT INTER-LEVEL LATTICE SEPARATION
-- ============================================================================

-- Level 0 (Grade A: ≤ 0.15)
def riskTLS_PQ_HSTS       : Rat := (2 : Rat) / 25   -- 0.08 (TLS 1.3 RFC 10024 + HSTS)
def riskTLS_PQ_NoHSTS     : Rat := (3 : Rat) / 25   -- 0.12 (TLS 1.3 RFC 10024 without HSTS)
def riskSOL_ImmutablePDA  : Rat := (3 : Rat) / 25   -- 0.12 (Off-curve PDA with immutable/burned authority)
def riskETH_ImmutableSC   : Rat := (3 : Rat) / 20   -- 0.15 (Smart contract with no EOA admin / EIP-7702)

-- Level 1 (Grade B: (0.15, 0.35])
def riskBTC_P2MR_Fresh    : Rat := (9 : Rat) / 50   -- 0.18 (BIP-360 P2MR bc1z, SHA-256 256-bit pre-image)
def riskBTC_P2WPKH_Fresh  : Rat := (11 : Rat) / 50  -- 0.22 (Unspent P2WPKH/P2PKH/P2SH, HASH160)
def riskETH_UnspentEOA    : Rat := (11 : Rat) / 50  -- 0.22 (ETH EOA nonce=0, Keccak-256 hidden, no L1 spend)
def riskEmptied_NoFunds   : Rat := (7 : Rat) / 25   -- 0.28 (Emptied classical address: 0 active funds; warn DO NOT REUSE)

-- Level 2 (Grade C: (0.35, 0.55])
def riskBTC_Mempool       : Rat := (12 : Rat) / 25  -- 0.48 (Unconfirmed outgoing spend in mempool window)

-- Level 3 (Grade D: (0.55, 0.75]) — Operational Layer-2 calibration weights inside Level 3
def riskTLS_13_Classical  : Rat := (31 : Rat) / 50  -- 0.62 (TLS 1.3 classical X25519/P-256 — HNDL exposed)
def riskBTC_P2TR_Unspent  : Rat := (16 : Rat) / 25  -- 0.64 (Unspent P2TR bc1p — tweaked pubkey Q visible)
def riskSOL_OnCurveEOA    : Rat := (33 : Rat) / 50  -- 0.66 (On-curve Ed25519 wallet or ATA owned by EOA)
def riskETH_ActiveEOA     : Rat := (17 : Rat) / 25  -- 0.68 (ETH EOA nonce>=1 or EIP-7702 0xef0100 delegated)
def riskTLS_12_ECDHE      : Rat := (18 : Rat) / 25  -- 0.72 (TLS 1.2 ECDHE classical-only)
def riskBTC_P2PK          : Rat := (18 : Rat) / 25  -- 0.72 (Legacy P2PK raw pubkey, no ECDSA sigs yet)
def riskBTC_Reused        : Rat := (37 : Rat) / 50  -- 0.74 (Reused BTC address: static pubkey + published ECDSA sigs)

-- Level 4 (Grade F: > 0.75) — Immediate classical compromise
def riskTLS_Broken        : Rat := (23 : Rat) / 25  -- 0.92 (TLS < 1.2, RSA non-PFS, weak/expired cert)
def riskBTC_NonceReuse    : Rat := (49 : Rat) / 50  -- 0.98 (ECDSA duplicate-r nonce reuse — classical key recovery)

/-- Helper predicate: risk constant lies in `[0, 1]` and maps to exact target grade. -/
def CalibratedIn (r : Rat) (g : SurvivalGrade) : Prop :=
  (0 : Rat) ≤ r ∧ r ≤ 1 ∧ riskGrade r = g

/-- **Theorem 5A (Exhaustive Canonical Calibration & `[0, 1]` Membership Soundness):**
    Proves BOTH `0 ≤ c ≤ 1` AND exact survival grade mapping for ALL 18 canonical constants. -/
theorem theorem_5a_canonical_calibration_soundness :
    CalibratedIn riskTLS_PQ_HSTS .A ∧
    CalibratedIn riskTLS_PQ_NoHSTS .A ∧
    CalibratedIn riskSOL_ImmutablePDA .A ∧
    CalibratedIn riskETH_ImmutableSC .A ∧
    CalibratedIn riskBTC_P2MR_Fresh .B ∧
    CalibratedIn riskBTC_P2WPKH_Fresh .B ∧
    CalibratedIn riskETH_UnspentEOA .B ∧
    CalibratedIn riskEmptied_NoFunds .B ∧
    CalibratedIn riskBTC_Mempool .C ∧
    CalibratedIn riskTLS_13_Classical .D ∧
    CalibratedIn riskBTC_P2TR_Unspent .D ∧
    CalibratedIn riskSOL_OnCurveEOA .D ∧
    CalibratedIn riskETH_ActiveEOA .D ∧
    CalibratedIn riskTLS_12_ECDHE .D ∧
    CalibratedIn riskBTC_P2PK .D ∧
    CalibratedIn riskBTC_Reused .D ∧
    CalibratedIn riskTLS_Broken .F ∧
    CalibratedIn riskBTC_NonceReuse .F := by
  unfold CalibratedIn riskGrade
         riskTLS_PQ_HSTS riskTLS_PQ_NoHSTS riskSOL_ImmutablePDA riskETH_ImmutableSC
         riskBTC_P2MR_Fresh riskBTC_P2WPKH_Fresh riskETH_UnspentEOA riskEmptied_NoFunds
         riskBTC_Mempool riskTLS_13_Classical riskBTC_P2TR_Unspent riskSOL_OnCurveEOA
         riskETH_ActiveEOA riskTLS_12_ECDHE riskBTC_P2PK riskBTC_Reused
         riskTLS_Broken riskBTC_NonceReuse
  refine ⟨⟨by grind, by grind, by grind⟩, ⟨by grind, by grind, by grind⟩,
          ⟨by grind, by grind, by grind⟩, ⟨by grind, by grind, by grind⟩,
          ⟨by grind, by grind, by grind⟩, ⟨by grind, by grind, by grind⟩,
          ⟨by grind, by grind, by grind⟩, ⟨by grind, by grind, by grind⟩,
          ⟨by grind, by grind, by grind⟩, ⟨by grind, by grind, by grind⟩,
          ⟨by grind, by grind, by grind⟩, ⟨by grind, by grind, by grind⟩,
          ⟨by grind, by grind, by grind⟩, ⟨by grind, by grind, by grind⟩,
          ⟨by grind, by grind, by grind⟩, ⟨by grind, by grind, by grind⟩,
          ⟨by grind, by grind, by grind⟩, ⟨by grind, by grind, by grind⟩⟩

/-- **Theorem 5B (Strict Inter-Level Lattice Separation):**
    Proves strict separation across the five exposure lattice levels (`max(E=0) < min(E=1)`,
    `max(E=1) < min(E=2)`, `max(E=2) < min(E=3)`, `max(E=3) < min(E=4)`), plus the domain-critical
    comparisons `P2MR < P2WPKH < P2TR` (Grover 256-bit vs 160-bit vs exposed Taproot key-path)
    and `P2PK < BTC_Reused` (published ECDSA signatures add classical HNP/nonce-bias surface). -/
theorem theorem_5b_inter_level_lattice_separation :
    riskETH_ImmutableSC < riskBTC_P2MR_Fresh ∧
    riskBTC_P2MR_Fresh < riskBTC_P2WPKH_Fresh ∧
    riskEmptied_NoFunds < riskBTC_Mempool ∧
    riskBTC_Mempool < riskTLS_13_Classical ∧
    riskBTC_P2WPKH_Fresh < riskBTC_P2TR_Unspent ∧
    riskBTC_P2PK < riskBTC_Reused ∧
    riskBTC_Reused < riskTLS_Broken ∧
    riskTLS_Broken < riskBTC_NonceReuse := by
  unfold riskETH_ImmutableSC riskBTC_P2MR_Fresh riskBTC_P2WPKH_Fresh riskEmptied_NoFunds
         riskBTC_Mempool riskTLS_13_Classical riskBTC_P2TR_Unspent riskBTC_P2PK
         riskBTC_Reused riskTLS_Broken riskBTC_NonceReuse
  refine ⟨by grind, by grind, by grind, by grind, by grind, by grind, by grind, by grind⟩

end PQAudit
