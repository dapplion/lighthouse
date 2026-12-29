module

public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.Bytes
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import Mathlib.Tactic.Linarith
public import Mathlib.Tactic.Ring

/-!
# The committees of a slot as ranges of the shuffled positions

`startOf` is the first position of a committee.
`committee_eth` gives `beaconCommitteeOf`, and `members_eth` the members of all committees of a slot, which the payload committee draws from.

Source: `Refines/Ptc.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Base.Uint64 EthLib.Serialization.Ssz

theorem ptc_size : Preset.mainnet.PTC_SIZE.toNat = 512 := by decide

/-- The first position of committee `ci` of slot `j`, for `n` shuffled validators and `c` committees a slot. -/
def startOf (n c j ci : Nat) : Nat := n * (j * c + ci) / (c * 32)

theorem startOf_mono (n c j ci : Nat) : startOf n c j ci ≤ startOf n c j (ci + 1) :=
  Nat.div_le_div_right (Nat.mul_le_mul_left _ (by omega))

theorem startOf_le (n c j ci : Nat) (hc : 0 < c) (hj : j < 32) (hci : ci ≤ c) : startOf n c j ci ≤ n := by
  unfold startOf
  calc n * (j * c + ci) / (c * 32) ≤ n * (c * 32) / (c * 32) :=
        Nat.div_le_div_right (Nat.mul_le_mul_left _ (by nlinarith))
    _ = n := Nat.mul_div_cancel _ (by omega)

/-- The validator at shuffled position `x`, as EthLib reads it. -/
def memberAt (active shuffled : Array UInt64) (x : Nat) : UInt64 := active.getD (shuffled.getD x 0).toNat 0

theorem committee_eth (slot c : UInt64) (hc : 0 < c.toNat) (hc64 : c.toNat ≤ 64) (ci : Nat) (hci : ci < c.toNat)
    (active shuffled : Array UInt64) (hL : active.size < 2 ^ 40) :
    beaconCommitteeOf Preset.mainnet slot ci.toUInt64 c active shuffled =
      .ok ((List.range' (startOf active.size c.toNat (slot.toNat % 32) ci)
        (startOf active.size c.toNat (slot.toNat % 32) (ci + 1) - startOf active.size c.toNat (slot.toNat % 32) ci)).map
          (memberAt active shuffled)).toArray := by
  have hj : slot.toNat % 32 < 32 := Nat.mod_lt _ (by decide)
  have hspe : Preset.mainnet.SLOTS_PER_EPOCH = 32 := rfl
  have hci64 : (ci.toUInt64).toNat = ci := by simp; omega
  have hjc : slot.toNat % 32 * c.toNat ≤ 31 * 64 := Nat.mul_le_mul (by omega) hc64
  obtain ⟨p1, hp1⟩ : ∃ p1 : UInt64, p1.toNat = slot.toNat % 32 * c.toNat :=
    ⟨UInt64.ofNatLT _ (by rw [UInt64.size]; omega), rfl⟩
  have hm1 : mulChecked (slot % Preset.mainnet.SLOTS_PER_EPOCH) c = .ok p1 := by
    rw [mulChecked_ok_iff, hspe, UInt64.toNat_mod, hp1]
    exact ⟨by simp; omega, by simp⟩
  obtain ⟨p2, hp2⟩ : ∃ p2 : UInt64, p2.toNat = slot.toNat % 32 * c.toNat + ci :=
    ⟨UInt64.ofNatLT _ (by rw [UInt64.size]; omega), rfl⟩
  have ha1 : addChecked p1 ci.toUInt64 = .ok p2 := by
    rw [addChecked_ok_iff, hp1, hp2, hci64]
    exact ⟨by omega, rfl⟩
  obtain ⟨cnt, hcnt⟩ : ∃ cnt : UInt64, cnt.toNat = c.toNat * 32 := ⟨UInt64.ofNatLT _ (by rw [UInt64.size]; omega), rfl⟩
  have hm2 : mulChecked c Preset.mainnet.SLOTS_PER_EPOCH = .ok cnt := by
    rw [mulChecked_ok_iff, hspe, hcnt]
    exact ⟨by simp; omega, by simp⟩
  have hcnt0 : cnt ≠ 0 := by
    intro h
    rw [h] at hcnt
    simp at hcnt
    omega
  have hle := startOf_le active.size c.toNat (slot.toNat % 32) (ci + 1) hc hj (by omega)
  unfold beaconCommitteeOf
  simp only [liftArith, hm1, ha1, hm2, Except.mapError, Bind.bind, Except.bind]
  unfold shuffledCommittee
  have hfit : p2.toNat + 1 < 2 ^ 64 ∧ active.size * (p2.toNat + 1) < 2 ^ 64 := by
    rw [hp2]
    constructor <;> nlinarith
  simp only [hcnt0, hfit, ↓reduceIte, Bind.bind, Except.bind, Pure.pure, Except.pure]
  have hstop : active.size * (p2.toNat + 1) / cnt.toNat = startOf active.size c.toNat (slot.toNat % 32) (ci + 1) := by
    rw [hp2, hcnt, startOf, Nat.add_assoc]
  have hstart : active.size * p2.toNat / cnt.toNat = startOf active.size c.toNat (slot.toNat % 32) ci := by
    rw [hp2, hcnt, startOf]
  rw [hstop, hstart]
  have hno : ¬ (startOf active.size c.toNat (slot.toNat % 32) ci < startOf active.size c.toNat (slot.toNat % 32) (ci + 1) ∧
      active.size < startOf active.size c.toNat (slot.toNat % 32) (ci + 1)) := by omega
  simp only [hno, ↓reduceIte]
  rw [List.range'_eq_map_range, List.map_map]
  rfl

/-- The shuffled positions of the members of slot `j`'s committees from committee `lo` on. -/
def slotPositions (n c j lo : Nat) : List Nat :=
  (List.range' lo (c - lo)).flatMap fun ci => List.range' (startOf n c j ci) (startOf n c j (ci + 1) - startOf n c j ci)

theorem slotPositions_length (n c j lo : Nat) (hlo : lo ≤ c) :
    (slotPositions n c j lo).length = startOf n c j c - startOf n c j lo := by
  induction h : c - lo generalizing lo with
  | zero =>
    have : lo = c := by omega
    subst this
    simp [slotPositions]
  | succ m ih =>
    have hmono := startOf_mono n c j lo
    have hrest : ∀ ci, lo + 1 ≤ ci → ci ≤ c → startOf n c j (lo + 1) ≤ startOf n c j ci := by
      intro ci h1 h2
      induction ci, h1 using Nat.le_induction with
      | base => exact le_refl _
      | succ ci hci ihc => exact le_trans (ihc (by omega)) (startOf_mono n c j ci)
    have ih' := ih (lo + 1) (by omega) (by omega)
    have hc := hrest c (by omega) (le_refl _)
    unfold slotPositions at ih' ⊢
    rw [h, List.range'_succ, List.flatMap_cons, List.length_append, List.length_range']
    rw [show c - (lo + 1) = m by omega] at ih'
    rw [ih']
    omega

theorem mem_slotPositions (n c j lo x : Nat) (hc : 0 < c) (hj : j < 32) (hx : x ∈ slotPositions n c j lo) :
    x < n := by
  unfold slotPositions at hx
  simp only [List.mem_flatMap, List.mem_range'_1] at hx
  obtain ⟨ci, ⟨hlo, hci⟩, -, hlt⟩ := hx
  have := startOf_le n c j (ci + 1) hc hj (by omega)
  have := startOf_mono n c j ci
  omega

theorem members_fold (c : Nat) (f : Array UInt64 → Nat → Except AccessorError (Array UInt64))
    (part : Nat → List UInt64) (hf : ∀ acc ci, ci < c → f acc ci = .ok (acc ++ (part ci).toArray)) :
    ∀ m lo (acc : Array UInt64), c - lo = m →
      (List.range' lo m).foldlM f acc = .ok (acc ++ ((List.range' lo m).flatMap part).toArray) := by
  intro m
  induction m with
  | zero => intro lo acc _; simp [Pure.pure, Except.pure]
  | succ m ih =>
    intro lo acc hm
    rw [List.range'_succ, List.foldlM_cons, hf acc lo (by omega)]
    simp only [Bind.bind, Except.bind]
    rw [ih (lo + 1) _ (by omega)]
    simp [List.flatMap_cons, _root_.Array.append_assoc]

theorem members_eth (slot c : UInt64) (hc : 0 < c.toNat) (hc64 : c.toNat ≤ 64) (active shuffled : Array UInt64)
    (hL : active.size < 2 ^ 40) :
    slotCommitteeMembersOf Preset.mainnet slot c active shuffled =
      .ok ((slotPositions active.size c.toNat (slot.toNat % 32) 0).map (memberAt active shuffled)).toArray := by
  unfold slotCommitteeMembersOf
  rw [List.range_eq_range', members_fold c.toNat _
    (fun ci => (List.range' (startOf active.size c.toNat (slot.toNat % 32) ci)
      (startOf active.size c.toNat (slot.toNat % 32) (ci + 1) - startOf active.size c.toNat (slot.toNat % 32) ci)).map
        (memberAt active shuffled))
    (fun acc ci hci => by
      simp only [committee_eth slot c hc hc64 ci hci active shuffled hL, Bind.bind, Except.bind, Pure.pure,
        Except.pure])
    _ 0 _ (by omega)]
  simp [slotPositions, List.map_flatMap]

theorem startOf_gap (n c j : Nat) (hc : 0 < c) (h32 : 32 ≤ n) : startOf n c j 0 < startOf n c j c := by
  unfold startOf
  have e1 : n * (j * c + 0) / (c * 32) = n * j / 32 := by
    rw [Nat.add_zero, show n * (j * c) = n * j * c by ring, ← Nat.div_div_eq_div_mul, Nat.mul_div_cancel _ hc]
  have e2 : n * (j * c + c) / (c * 32) = (n * j + n) / 32 := by
    rw [show n * (j * c + c) = (n * j + n) * c by ring, ← Nat.div_div_eq_div_mul, Nat.mul_div_cancel _ hc]
  rw [e1, e2]
  generalize n * j = q
  omega

theorem committeeCount_toNat (k : UInt64) :
    (committeeCountOf Preset.mainnet k).toNat = max 1 (min 64 (k.toNat / 32 / 128)) := by
  unfold committeeCountOf
  have h1 : Preset.mainnet.MAX_COMMITTEES_PER_SLOT = 64 := rfl
  have h2 : Preset.mainnet.SLOTS_PER_EPOCH = 32 := rfl
  have h3 : Preset.mainnet.TARGET_COMMITTEE_SIZE = 128 := rfl
  rw [h1, h2, h3]
  simp only [Max.max, Min.min, UInt64.le_iff_toNat_le, UInt64.toNat_div]
  have hq : (k / 32 / 128).toNat = k.toNat / 32 / 128 := by simp [UInt64.toNat_div]
  by_cases ha : 64 ≤ k.toNat / 32 / 128
  · simp [ha]
  · by_cases hb : 1 ≤ k.toNat / 32 / 128
    · simp [ha, hb, hq]
    · simp [ha, hb, hq]

theorem mapM_ok_length {α β ε : Type} (f : α → Except ε β) :
    ∀ (l : List α) (r : List β), l.mapM f = .ok r → r.length = l.length := by
  intro l
  induction l with
  | nil => intro r h; cases h; rfl
  | cons a l ih =>
    intro r h
    rw [List.mapM_cons] at h
    cases hfa : f a with
    | error e => rw [hfa] at h; cases h
    | ok b =>
      rw [hfa] at h
      cases hl : l.mapM f with
      | error e => simp [hl, Bind.bind, Except.bind] at h
      | ok r' =>
        simp only [hl, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq] at h
        subst h
        simp [ih r' hl]

theorem option_mapM_forall₂ {α β : Type} (f : α → Option β) :
    ∀ (l : List α) (r : List β), List.Forall₂ (fun a b => f a = some b) l r → l.mapM f = some r := by
  intro l r h
  induction h with
  | nil => rfl
  | cons hab _ ih => simp [List.mapM_cons, hab, ih]

theorem option_mapM_forall₂' {α β : Type} (f : α → Option β) :
    ∀ (l : List α) (r : List β), l.mapM f = some r → List.Forall₂ (fun a b => f a = some b) l r := by
  intro l
  induction l with
  | nil => intro r h; cases h; exact .nil
  | cons a l ih =>
    intro r h
    rw [List.mapM_cons] at h
    cases hfa : f a with
    | none => simp [hfa] at h
    | some b =>
      cases hl : l.mapM f with
      | none => simp [hfa, hl] at h
      | some bs =>
        simp only [hfa, hl, Option.bind_eq_bind, Option.bind_some, Option.pure_def, Option.some.injEq] at h
        subst h
        exact .cons hfa (ih bs hl)

end LeanLh.Spec
