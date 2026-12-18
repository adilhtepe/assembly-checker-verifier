/-
The arithmetic that the trusted comparison in `mcv/domain.py` (and two rules of
`mcv/semantics.py`) relies on, proved in Lean 4 (core library only; check with
`lean proofs/Domain.lean`).

What this is: for each step the Python code takes when it decides `a <= b`, the
statement over the integers that makes the step sound, with a proof. What it is
not: a proof about the Python code. Nothing here is extracted from it or linked
to it mechanically; each theorem names the function whose step it states, and a
reader has to compare the two.

Python's `//` and `%` round towards minus infinity; Lean's `/` and `%` on `Int`
are Euclidean. They agree whenever the divisor is positive, which every divisor
below is assumed to be (the code only divides by moduli and by gcds).
-/

namespace Mcv

/-! ## Bounds of an affine expression: `amax`, `amin` -/

/-- An affine expression `c + sum (k * sym)`, as `Aff` keeps it. -/
structure Aff where
  c : Int
  t : List (String × Int)

/-- Its value when every symbol has the value `ρ` gives it. -/
def evalTerms (ρ : String → Int) : List (String × Int) → Int
  | [] => 0
  | (s, k) :: ts => k * ρ s + evalTerms ρ ts

def Aff.eval (e : Aff) (ρ : String → Int) : Int := e.c + evalTerms ρ e.t

/-- `amax`: each symbol at the end of its range that makes its term largest. -/
def maxTerms (lo hi : String → Int) : List (String × Int) → Int
  | [] => 0
  | (s, k) :: ts => k * (if k > 0 then hi s else lo s) + maxTerms lo hi ts

def minTerms (lo hi : String → Int) : List (String × Int) → Int
  | [] => 0
  | (s, k) :: ts => k * (if k > 0 then lo s else hi s) + minTerms lo hi ts

def Aff.amax (e : Aff) (lo hi : String → Int) : Int := e.c + maxTerms lo hi e.t
def Aff.amin (e : Aff) (lo hi : String → Int) : Int := e.c + minTerms lo hi e.t

theorem term_le (k x lo hi : Int) (h1 : lo ≤ x) (h2 : x ≤ hi) :
    k * x ≤ k * (if k > 0 then hi else lo) := by
  by_cases hk : k > 0
  · simp only [hk, ↓reduceIte]; exact Int.mul_le_mul_of_nonneg_left h2 (Int.le_of_lt hk)
  · simp only [hk, ↓reduceIte]
    have hk' : k ≤ 0 := Int.not_lt.mp hk
    exact Int.mul_le_mul_of_nonpos_left hk' h1

theorem term_ge (k x lo hi : Int) (h1 : lo ≤ x) (h2 : x ≤ hi) :
    k * (if k > 0 then lo else hi) ≤ k * x := by
  by_cases hk : k > 0
  · simp only [hk, ↓reduceIte]; exact Int.mul_le_mul_of_nonneg_left h1 (Int.le_of_lt hk)
  · simp only [hk, ↓reduceIte]
    have hk' : k ≤ 0 := Int.not_lt.mp hk
    exact Int.mul_le_mul_of_nonpos_left hk' h2

/-- `amax(e, env)` is an upper bound of `e` wherever every symbol lies in its range. -/
theorem amax_sound (e : Aff) (ρ lo hi : String → Int)
    (h : ∀ s, lo s ≤ ρ s ∧ ρ s ≤ hi s) : e.eval ρ ≤ e.amax lo hi := by
  have key : ∀ ts : List (String × Int), evalTerms ρ ts ≤ maxTerms lo hi ts := by
    intro ts
    induction ts with
    | nil => simp [evalTerms, maxTerms]
    | cons p ts ih =>
      obtain ⟨s, k⟩ := p
      simp only [evalTerms, maxTerms]
      have := term_le k (ρ s) (lo s) (hi s) (h s).1 (h s).2
      omega
  have := key e.t
  simp only [Aff.eval, Aff.amax]
  omega

/-- `amin(e, env)` is a lower bound of `e` wherever every symbol lies in its range. -/
theorem amin_sound (e : Aff) (ρ lo hi : String → Int)
    (h : ∀ s, lo s ≤ ρ s ∧ ρ s ≤ hi s) : e.amin lo hi ≤ e.eval ρ := by
  have key : ∀ ts : List (String × Int), minTerms lo hi ts ≤ evalTerms ρ ts := by
    intro ts
    induction ts with
    | nil => simp [evalTerms, minTerms]
    | cons p ts ih =>
      obtain ⟨s, k⟩ := p
      simp only [evalTerms, minTerms]
      have := term_ge k (ρ s) (lo s) (hi s) (h s).1 (h s).2
      omega
  have := key e.t
  simp only [Aff.eval, Aff.amin]
  omega

/-- `leq`, first exit: if `amax(a - b) <= 0` then `a <= b` (here with `d` for `a - b`). -/
theorem leq_by_ranges (d : Aff) (ρ lo hi : String → Int)
    (h : ∀ s, lo s ≤ ρ s ∧ ρ s ≤ hi s) (hmax : d.amax lo hi ≤ 0) : d.eval ρ ≤ 0 := by
  have := amax_sound d ρ lo hi h
  omega

/-! ## Facts: `_slack`, `_combine` -/

/-- `_slack`: a fact `f <= 0` gives `d <= d - f`. -/
theorem slack_one (d f : Int) (hf : f ≤ 0) : d ≤ d - f := by omega

/-- `_slack`: two facts (or one twice) give `d <= d - f - g`. -/
theorem slack_two (d f g : Int) (hf : f ≤ 0) (hg : g ≤ 0) : d ≤ d - f - g := by omega

/-- `_combine`, one step: with `f <= 0`, `m > 0`, `k >= 0`, if `m*d - k*f <= 0` then `d <= 0`. -/
theorem combine_step (d f m k : Int) (hf : f ≤ 0) (hm : 0 < m) (hk : 0 ≤ k)
    (he : m * d - k * f ≤ 0) : d ≤ 0 := by
  have h1 : k * f ≤ k * 0 := Int.mul_le_mul_of_nonneg_left hf hk
  have h2 : m * d ≤ 0 := by simp at h1; omega
  apply Int.not_lt.mp
  intro hd
  have h3 : m * 1 ≤ m * d := Int.mul_le_mul_of_nonneg_left (by omega) (Int.le_of_lt hm)
  omega

/-! ## Rounding: `_le0`, `add_fact` -/

/-- `_le0`: `d = g * q` with `g > 0` is `<= 0` exactly when `q` is. -/
theorem le0_gcd (g q : Int) (hg : 0 < g) : g * q ≤ 0 ↔ q ≤ 0 := by
  constructor
  · intro h
    apply Int.not_lt.mp
    intro hq
    have : g * 1 ≤ g * q := Int.mul_le_mul_of_nonneg_left (by omega) (Int.le_of_lt hg)
    omega
  · intro h
    have : g * q ≤ g * 0 := Int.mul_le_mul_of_nonneg_left h (Int.le_of_lt hg)
    simpa using this

/-- `_le0`: a bound `ub` of `g * q` gives the bound `ub // g` of `q`. -/
theorem le0_gcd_bound (g q ub : Int) (hg : 0 < g) (h : g * q ≤ ub) : q ≤ ub / g := by
  apply Int.le_ediv_of_mul_le hg
  rw [Int.mul_comm]; exact h

/-- `_le0`: `d <= ub` and `d ≡ r (mod m)` give `d <= ub - (ub - r) % m`: the bound rounded down
onto the class of `r`. (`d ≡ r` is stated as `d = r + m * q`.) -/
theorem le0_residue (d ub r m q : Int) (hm : 0 < m) (hd : d = r + m * q) (hub : d ≤ ub) :
    d ≤ ub - (ub - r) % m := by
  have hq : q ≤ (ub - r) / m := by
    apply Int.le_ediv_of_mul_le hm
    rw [Int.mul_comm]; omega
  have h1 : m * q ≤ m * ((ub - r) / m) := Int.mul_le_mul_of_nonneg_left hq (Int.le_of_lt hm)
  have h2 : m * ((ub - r) / m) + (ub - r) % m = ub - r := Int.mul_ediv_add_emod (ub - r) m
  omega

/-- `add_fact`: `g * x + c <= 0` with `g > 0` is recorded as `x - ((-c) // g) <= 0`. -/
theorem add_fact_gcd (g x c : Int) (hg : 0 < g) (h : g * x + c ≤ 0) : x - (-c) / g ≤ 0 := by
  have : x ≤ (-c) / g := by
    apply Int.le_ediv_of_mul_le hg
    rw [Int.mul_comm]; omega
  omega

/-- `add_fact`: `f <= 0` and `f ≡ r (mod m)` with `0 < r < m` give `f + (m - r) <= 0`: the largest
value of that class that is not positive is `r - m`. -/
theorem add_fact_residue (f r m q : Int) (hr : 0 < r) (hf : f = r + m * q) (h : f ≤ 0) (hm : 0 < m) :
    f + (m - r) ≤ 0 := by
  have hq : q ≤ -1 := by
    apply Int.not_lt.mp
    intro hq
    have : m * 0 ≤ m * q := Int.mul_le_mul_of_nonneg_left (by omega) (Int.le_of_lt hm)
    simp at this; omega
  have : m * q ≤ m * (-1) := Int.mul_le_mul_of_nonneg_left hq (Int.le_of_lt hm)
  omega

/-! ## Derived symbols `modM(e)`: the facts `leq` adds, and `_residue` -/

/-- `leq`: a remainder is at most the number it was taken from, if that is not negative. -/
theorem mod_le_self (e m : Int) (he : 0 ≤ e) (hm : 0 < m) : e % m ≤ e := by
  have h1 : m * (e / m) + e % m = e := Int.mul_ediv_add_emod e m
  have h2 : 0 ≤ e / m := Int.ediv_nonneg he (Int.le_of_lt hm)
  have h3 : m * 0 ≤ m * (e / m) := Int.mul_le_mul_of_nonneg_left h2 (Int.le_of_lt hm)
  simp at h3; omega

/-- `leq`, `fit`, `entails`: a remainder is the number itself, if that is in `[0, m)`. -/
theorem mod_eq_self (e m : Int) (he : 0 ≤ e) (hlt : e < m) : e % m = e :=
  Int.emod_eq_of_lt he hlt

/-- `leq`: `e mod m <= e' mod M` when `m` divides `M` and `e ≡ e' (mod m)`. -/
theorem mod_le_mod (e e' m M : Int) (hm : 0 < m) (hM : 0 < M) (hdvd : m ∣ M)
    (hcong : e % m = e' % m) : e % m ≤ e' % M := by
  have h1 : (e' % M) % m = e' % m := Int.emod_emod_of_dvd e' hdvd
  have h2 : 0 ≤ e' % M := Int.emod_nonneg e' (by omega)
  have h3 := mod_le_self (e' % M) m h2 hm
  omega

/-- `leq`: `e mod m + e' mod m = m - 1` when `e + e' + 1` is a multiple of `m`, as `-e - 1` is:
the remainder of `4095*n + 4095` by 4096 is `4095 - n mod 4096`. -/
theorem mod_mirror (e e' m : Int) (hm : 0 < m) (h : m ∣ (e + e' + 1)) : e % m + e' % m = m - 1 := by
  have h1 : m * (e / m) + e % m = e := Int.mul_ediv_add_emod e m
  have h2 : m * (e' / m) + e' % m = e' := Int.mul_ediv_add_emod e' m
  have r0 : 0 ≤ e % m := Int.emod_nonneg e (by omega)
  have r1 : e % m < m := Int.emod_lt_of_pos e hm
  have s0 : 0 ≤ e' % m := Int.emod_nonneg e' (by omega)
  have s1 : e' % m < m := Int.emod_lt_of_pos e' hm
  obtain ⟨c, hc⟩ := h
  have hk : e % m + e' % m + 1 = m * (c - e / m - e' / m) := by
    rw [Int.mul_sub, Int.mul_sub]; omega
  generalize c - e / m - e' / m = k at hk
  have k1 : 1 ≤ k := by
    apply Classical.byContradiction
    intro hn
    have : m * k ≤ m * 0 := Int.mul_le_mul_of_nonneg_left (by omega) (Int.le_of_lt hm)
    simp at this; omega
  have k2 : k ≤ 1 := by
    apply Classical.byContradiction
    intro hn
    have : m * 2 ≤ m * k := Int.mul_le_mul_of_nonneg_left (by omega) (Int.le_of_lt hm)
    omega
  have : k = 1 := by omega
  subst this; simp at hk; omega

/-- `leq`: `(a + b) mod m <= a mod m + b` for `b` not negative, with `e - e' - b` a multiple of `m`. -/
theorem mod_shift (e e' b m : Int) (hm : 0 < m) (hb : 0 ≤ b) (h : m ∣ (e - e' - b)) : e % m ≤ e' % m + b := by
  have h1 : m * (e / m) + e % m = e := Int.mul_ediv_add_emod e m
  have h2 : m * (e' / m) + e' % m = e' := Int.mul_ediv_add_emod e' m
  have r1 : e % m < m := Int.emod_lt_of_pos e hm
  have s0 : 0 ≤ e' % m := Int.emod_nonneg e' (by omega)
  obtain ⟨c, hc⟩ := h
  have hk : e % m - e' % m - b = m * (c - e / m + e' / m) := by
    rw [Int.mul_add, Int.mul_sub]; omega
  generalize c - e / m + e' / m = k at hk
  have : k ≤ 0 := by
    apply Classical.byContradiction
    intro hn
    have : m * 1 ≤ m * k := Int.mul_le_mul_of_nonneg_left (by omega) (Int.le_of_lt hm)
    omega
  have : m * k ≤ m * 0 := Int.mul_le_mul_of_nonneg_left this (Int.le_of_lt hm)
  simp at this; omega

/-- `_residue`: a derived symbol `s = e mod M` with coefficient `k` may be replaced by `k * e`
modulo `m`, when `m` divides `k * M`. -/
theorem residue_rewrite (e k m M : Int) (h : m ∣ k * M) : m ∣ (k * e - k * (e % M)) := by
  have h1 : M * (e / M) + e % M = e := Int.mul_ediv_add_emod e M
  have h2 : k * e - k * (e % M) = (k * M) * (e / M) := by
    have : e - e % M = M * (e / M) := by omega
    rw [← Int.mul_sub, this, Int.mul_assoc]
  rw [h2]
  exact Int.dvd_trans h (Int.dvd_mul_right _ _)

/-- `_residue`: a stated congruence `s ≡ rs (mod ms)` gives `k * s ≡ k * rs (mod m)`, when `m`
divides `k * ms`. -/
theorem residue_congruence (s rs k m ms : Int) (hs : ms ∣ (s - rs)) (h : m ∣ k * ms) :
    m ∣ (k * s - k * rs) := by
  obtain ⟨q, hq⟩ := hs
  have : k * s - k * rs = (k * ms) * q := by
    rw [← Int.mul_sub, hq, Int.mul_assoc]
  rw [this]
  exact Int.dvd_trans h (Int.dvd_mul_right _ _)

/-! ## Rules of `mcv/semantics.py` -/

/-- `shr` by `k` of a value `e` whose remainder modulo `m = 2**k` is `d`: `(e - d) / m`, exactly,
and scaling it back gives `e - d`. -/
theorem shr_exact (e d m : Int) (hm : 0 < m) (hd : e % m = d) :
    (e - d) / m = e / m ∧ m * (e / m) = e - d := by
  have h1 : m * (e / m) + e % m = e := Int.mul_ediv_add_emod e m
  have h2 : e - d = m * (e / m) := by omega
  constructor
  · rw [h2]; exact Int.mul_ediv_cancel_left _ (by omega)
  · omega

/-- `scaled`: a register holding `e >> k`, scaled by `2**j` with `j >= k`, is `2**(j-k) * (e - e mod
2**k)` (here `m = 2**k` and `n = 2**(j-k)`). -/
theorem quot_scaled (e m n : Int) : (n * m) * (e / m) = n * (e - e % m) := by
  have h1 : m * (e / m) + e % m = e := Int.mul_ediv_add_emod e m
  have h2 : e - e % m = m * (e / m) := by omega
  rw [h2, Int.mul_assoc]

/-- `fit`: what a value is congruent to modulo its stride stays true of its low bytes, modulo a
common divisor `g` of the stride and of `m = 2**(8*size)`. -/
theorem fit_congruence (v an st m g : Int) (hst : g ∣ st) (hm : g ∣ m) (h : st ∣ (v - an)) :
    g ∣ (v % m - an) := by
  have h1 : m * (v / m) + v % m = v := Int.mul_ediv_add_emod v m
  have h2 : v % m - an = (v - an) - m * (v / m) := by omega
  rw [h2]
  exact Int.dvd_sub (Int.dvd_trans hst h) (Int.dvd_trans hm (Int.dvd_mul_right _ _))

/-- `iv_entails`: an interval whose upper bound is not above its lower one is a single value. -/
theorem single_value (v lo hi : Int) (h1 : lo ≤ v) (h2 : v ≤ hi) (h3 : hi ≤ lo) : v = lo := by omega

/-- `hull` (a `cmov` not split, a join): a value that is one of two is within the wider bounds. -/
theorem hull_sound (x a b la ha lb hb : Int) (hx : x = a ∨ x = b)
    (h1 : la ≤ a) (h2 : a ≤ ha) (h3 : lb ≤ b) (h4 : b ≤ hb) : min la lb ≤ x ∧ x ≤ max ha hb := by
  omega

/-- `vadd`: a pointer `base + off` whose offset is `-base + n` is the number `n`. -/
theorem base_cancels (base n : Int) : base + (-base + n) = n := by omega

end Mcv
