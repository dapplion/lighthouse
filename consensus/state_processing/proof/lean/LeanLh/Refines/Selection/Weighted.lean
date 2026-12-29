module

public import LeanLh.Refines.Selection.WeightedStep
public import LeanLh.Refines.Selection.ForkNames
public import LeanLh.Spec.Shuffling

/-!
# The balance-weighted selection

The loop of the code has no bound of its own. It ends when the spec's search ends: both count the draws in 64 bits,
and both return an error when the count would reach `2^64`. So no condition on the draws is needed.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing

variable {fork : Fork}

theorem drawHash_eq (pectra : .pectra ≤ fork) (seed : Bytes32) (i : Nat) :
    drawHash fork seed i = seedHash seed (i / 16) := by
  simp only [drawHash, drawsPerHash, pectra, ↓reduceIte, drawInput, seedHash]

/-- The code multiplies in the other order. So it can return another error, but it accepts the same. -/
theorem drawAccepts_of_ok (pectra : .pectra ≤ fork) {random : Bytes32} {i : Nat} {balance : UInt64} {accepted : Bool}
    (h : accepts Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA balance (drawValue random i) = .ok accepted) :
    drawAccepts Preset.mainnet fork random i balance = .ok accepted := by
  simp only [drawAccepts, pectra, ↓reduceIte]
  simp only [accepts] at h
  change liftArith (do
    let a ← mulChecked Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA (drawValue random i)
    let b ← mulChecked balance 65535
    return decide (a ≤ b)) = _
  cases one : mulChecked balance 65535 <;> rw [one] at h
  · cases h
  · cases two : mulChecked Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA (drawValue random i) <;> rw [two] at h
    · cases h
    · cases h; rfl

theorem drawAccepts_of_error (pectra : .pectra ≤ fork) {random : Bytes32} {i : Nat} {balance : UInt64} {err : ArithError}
    (h : accepts Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA balance (drawValue random i) = .error err) :
    ∃ err', drawAccepts Preset.mainnet fork random i balance = .error err' := by
  simp only [drawAccepts, pectra, ↓reduceIte]
  simp only [accepts] at h
  change ∃ err', liftArith (do
    let a ← mulChecked Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA (drawValue random i)
    let b ← mulChecked balance 65535
    return decide (a ≤ b)) = _
  cases two : mulChecked Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA (drawValue random i) with
  | error e => exact ⟨_, rfl⟩
  | ok y =>
    cases one : mulChecked balance 65535 with
    | error e => exact ⟨_, rfl⟩
    | ok x => rw [one, two] at h; cases h

/-- The loop of the code is the search of the spec. -/
theorem weighted_loop {S : Type} {state : DrawState → S}
    {body : S → Result (ControlFlow S (core.result.Result (alloc.vec.Vec Usize) StateError))}
    {indices : List Usize} {balance : Usize → UInt64} {order : Nat → Nat} {seed : Bytes32} {size : Nat}
    (pass : WeightedBody state body indices balance order seed Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA size)
    (pectra : .pectra ≤ fork) (pos : 0 < indices.length) (inside : ∀ p < indices.length, order p < indices.length)
    (left n : Nat) (i : Usize) (selected : alloc.vec.Vec Usize) (random : alloc.vec.Vec U8)
    (at_ : i.val = n) (here : 2 ^ 64 - n = left)
    (hash : i.val % 16 ≠ 0 → random = rootVec (seedHash seed (i.val / 16)))
    (chosen : Array ValidatorIndex) (same : chosen.toList = selected.val.map index) (bound : chosen.size ≤ size)
    (random' : { random // random = drawHash fork seed n }) :
    Corr (loop body (state (selected, random, i)))
      (balanceWeightedSearch Preset.mainnet fork (indices.map index).toArray (indices.map balance).toArray order seed
        size chosen bound n random')
      (fun r s => ∃ l, r = .Ok l ∧ l.val.map index = s.toList) (fun r => ∃ e, r = .Err e) := by
  induction left using Nat.strongRecOn generalizing n i selected random chosen with
  | ind left ih =>
    have count : chosen.size = selected.val.length := by
      have := congrArg List.length same
      simpa using this
    rw [balanceWeightedSearch]
    split
    · rename_i full
      refine .inl ⟨_, _, ?_, rfl, selected, rfl, same.symm⟩
      rw [loop.eq_1, pass.full _ _ _ (by omega), bind_ok]
    · rename_i more
      obtain ⟨j, found⟩ : ∃ j, indices[order (n % indices.length)]? = some j :=
        ⟨_, List.getElem?_eq_getElem (inside _ (Nat.mod_lt _ pos))⟩
      have reads : (indices.map balance).toArray.getD (order (n % (indices.map index).toArray.size)) 0 = balance j := by
        simp [Array.getD_eq_getD_getElem?, found]
      have takes : (indices.map index).toArray.getD (order (n % (indices.map index).toArray.size)) 0 = index j := by
        simp [Array.getD_eq_getD_getElem?, found]
      have step := pass.step selected random i j (by omega) hash (by rw [at_]; exact found)
      have drawn : random'.val = seedHash seed (n / 16) := random'.2.trans (drawHash_eq pectra seed n)
      simp only [at_] at step
      simp only [reads, takes, drawn]
      cases draw : accepts Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA (balance j)
          (drawValue (seedHash seed (n / 16)) n) with
      | error err =>
        obtain ⟨err', spec⟩ := drawAccepts_of_error pectra draw
        rw [draw] at step
        obtain ⟨c, run, e, rfl⟩ := step.of_spec_error rfl
        rw [spec]
        exact .inr ⟨_, err', by rw [loop.eq_1, run, bind_ok], rfl, e, rfl⟩
      | ok accepted =>
        rw [drawAccepts_of_ok pectra draw]
        rw [draw] at step
        by_cases last : n + 1 < 2 ^ 64
        · obtain ⟨c, run, selected', i', rfl, sel, next⟩ := step.of_spec_ok ((ite_eq_left last).trans rfl)
          rw [loop.eq_1, run, bind_ok]
          refine Eq.mpr (congrArg (fun y => Corr _ y _ _) (ite_eq_left last)) ?_
          refine ih _ (by omega) (n + 1) i' selected' _ next rfl ?_ _ ?_ _ _
          · intro inner
            rw [next] at inner ⊢
            rw [show (n + 1) / 16 = n / 16 by omega]
          · cases accepted
            · simpa [sel] using same
            · simp [sel, same]
        · obtain ⟨c, run, e, rfl⟩ := step.of_spec_error ((ite_eq_right last).trans rfl)
          refine .inr ⟨_, .arith .overflow, by rw [loop.eq_1, run, bind_ok], ?_, e, rfl⟩
          exact ite_eq_right last

/-- What a caller of the selection gives: a candidate list in the registry, and how to read a balance. -/
structure Candidates {C : Type} (inst : core.ops.function.Fn C Usize (core.result.Result U64 StateError)) (c : C)
    (t : BeaconState Preset.mainnet fork) (indices : Slice Usize) (shuffle : Bool) : Prop where
  known : ∀ j ∈ indices.val, j.val < t.validators.data.size
  reads : ∀ j ∈ indices.val, ∃ b, inst.call c j = ok (.Ok b) ∧
    u64 b = LeanLh.Spec.balanceAt t.validators.data (index j)
  few : shuffle = true → indices.val.length ≤ 2 ^ 24

/-- The order in which the spec draws the candidates. -/
def drawOrder (shuffle : Bool) (seed : Bytes32) (count : Nat) : Nat → Nat :=
  if shuffle then LeanLh.Spec.shuffleOrder seed count else id

theorem drawOrder_shuffle (seed : Bytes32) (count : Nat) :
    drawOrder true seed count = LeanLh.Spec.shuffleOrder seed count := ite_eq_left rfl

theorem drawOrder_plain (seed : Bytes32) (count : Nat) : drawOrder false seed count = id :=
  ite_eq_right Bool.false_ne_true

theorem drawOrder_lt (shuffle : Bool) (seed : Bytes32) (count : Nat) :
    ∀ p < count, drawOrder shuffle seed count p < count := by
  intro p inside
  cases shuffle
  · rw [drawOrder_plain]; exact inside
  · rw [drawOrder_shuffle]; exact Shuffle.shuffledIndex_lt (rounds := 90) inside

theorem Candidates.args {C : Type} {inst : core.ops.function.Fn C Usize (core.result.Result U64 StateError)} {c : C}
    {t : BeaconState Preset.mainnet fork} {indices : Slice Usize} {shuffle : Bool}
    {spec : types.core.chain_spec.ChainSpec} {config : Config} (setting : Setting spec config)
    (given : Candidates inst c t indices shuffle) (pos : 0 < indices.val.length) (seed : Slice U8)
    (hseed : seed.val.length = 32) :
    WeightedArgs inst c indices seed (Slice.len indices) shuffle spec
      (fun j => LeanLh.Spec.balanceAt t.validators.data (index j))
      (drawOrder shuffle (sliceBytes seed hseed) indices.val.length) := by
  have count : (Slice.len indices).val = indices.val.length := by simp [Slice.len]
  refine ⟨count, pos, given.reads, fun p inside mode => ?_, fun mode => by rw [mode, drawOrder_plain]⟩
  obtain ⟨k, run, value⟩ := compute_shuffled_index_some setting.h64 p (Slice.len indices) seed hseed
    spec.shuffle_round_count inside (by rw [count]; exact given.few mode)
  refine ⟨k, run, ?_⟩
  rw [value, setting.fits.shuffle_round_count, LeanLh.Spec.shuffle_round_count, count, mode, drawOrder_shuffle, Shuffle.shuffledIndex]

theorem selection_spec (t : BeaconState Preset.mainnet fork) (indices : Array ValidatorIndex) (seed : Bytes32)
    (size : UInt64) (shuffle : Bool) (pos : 0 < indices.size) (few : shuffle = true → indices.size ≤ 2 ^ 24)
    (small : indices.size < 2 ^ 64) (known : ∀ p (h : p < indices.size), (indices[p]).toNat < t.validators.data.size) :
    computeBalanceWeightedSelection t indices seed size shuffle =
      balanceWeightedSearch Preset.mainnet fork indices (indices.map (LeanLh.Spec.balanceAt t.validators.data))
        (drawOrder shuffle seed indices.size) seed size.toNat #[] (Nat.zero_le _) 0 ⟨drawHash fork seed 0, rfl⟩ := by
  cases shuffle with
  | true =>
    have := few rfl
    rw [drawOrder_shuffle]
    exact LeanLh.Spec.selection_eq t indices seed pos (by omega) known size
  | false =>
    unfold computeBalanceWeightedSelection
    simp only [Nat.pos_iff_ne_zero.mp pos, ↓reduceIte, small, LeanLh.Spec.balances_ok t indices known, drawOrder_plain,
      Bool.false_eq_true, false_and]
    simp only [Bind.bind, Except.bind, ↓reduceIte]

/-- The whole selection, for a caller whose loop has the body `body`. -/
theorem weighted_selection {S : Type} {state : DrawState → S} {C : Type} {inst : core.ops.function.Fn C Usize (core.result.Result U64 StateError)} {c : C}
    {body : S → Result (ControlFlow S (core.result.Result (alloc.vec.Vec Usize) StateError))}
    {t : BeaconState Preset.mainnet fork} {indices : Slice Usize} {shuffle : Bool} {seed : Bytes32} {size : Usize}
    (h64 : System.Platform.numBits = 64) (pectra : .pectra ≤ fork) (given : Candidates inst c t indices shuffle)
    (pos : 0 < indices.val.length)
    (pass : WeightedBody state body indices.val (fun j => LeanLh.Spec.balanceAt t.validators.data (index j))
      (drawOrder shuffle seed indices.val.length) seed Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA size.val)
    (size' : UInt64) (sizes : size'.toNat = size.val) :
    Corr (loop body (state (alloc.vec.Vec.with_capacity Usize size, alloc.vec.Vec.new U8, 0#usize)))
      (computeBalanceWeightedSelection t (indices.val.map index).toArray seed size' shuffle)
      (fun r s => ∃ l, r = .Ok l ∧ l.val.map index = s.toList) (fun r => ∃ e, r = .Err e) := by
  have count : (indices.val.map index).toArray.size = indices.val.length := by simp
  have small : indices.val.length < 2 ^ 64 := by
    have := indices.property
    have := usize_max h64
    omega
  rw [selection_spec t _ seed size' shuffle (by rw [count]; exact pos) (by rw [count]; exact given.few)
    (by rw [count]; exact small) (by
      intro p h
      simp only [List.getElem_toArray, List.getElem_map, index_toNat h64]
      exact given.known _ (List.getElem_mem _)), count]
  rw [show (indices.val.map index).toArray.map (LeanLh.Spec.balanceAt t.validators.data) =
    (indices.val.map fun j => LeanLh.Spec.balanceAt t.validators.data (index j)).toArray by simp]
  rw [← sizes] at pass
  exact weighted_loop pass pectra pos (drawOrder_lt _ _ _) (2 ^ 64) 0 0#usize _ _ rfl rfl
    (fun h => absurd rfl h) #[] rfl (Nat.zero_le _) _

section
variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem weighted_selection_sync (setting : Setting spec config) (v : View f)
    {inst : core.ops.function.Fn types.state.beacon_state.BeaconState.get_next_sync_committee_indices.closure Usize (core.result.Result U64 StateError)}
    {c : types.state.beacon_state.BeaconState.get_next_sync_committee_indices.closure}
    {indices : Slice Usize} {shuffle : Bool} (given : Candidates inst c v.abs indices shuffle)
    (seed : Slice U8) (hseed : seed.val.length = 32) (size : Usize) (size' : UInt64) (sizes : size'.toNat = size.val) :
    Corr (types.state.beacon_state.BeaconState.compute_balance_weighted_selection.get_next_sync_committee_indices
        inst v.state indices seed size shuffle c spec)
      (computeBalanceWeightedSelection v.abs (indices.val.map index).toArray (sliceBytes seed hseed) size' shuffle)
      (fun r s => ∃ l, r = .Ok l ∧ l.val.map index = s.toList) (fun r => ∃ e, r = .Err e) := by
  unfold types.state.beacon_state.BeaconState.compute_balance_weighted_selection.get_next_sync_committee_indices
  have count : (Slice.len indices).val = indices.val.length := by simp [Slice.len]
  by_cases empty : indices.val.length = 0
  · rw [ite_eq_left (usize_ext (by rw [count, empty]; rfl))]
    refine .inr ⟨_, .noCandidates, rfl, ?_, _, rfl⟩
    unfold computeBalanceWeightedSelection
    rw [ite_eq_left (by simpa using empty)]; rfl
  · rw [ite_eq_right (fun h => empty (by rw [← count, h]; rfl))]
    have pos : 0 < indices.val.length := Nat.pos_of_ne_zero empty
    have pass := weighted_body_sync setting.h64 indices seed hseed size (Slice.len indices) shuffle spec
      spec.max_effective_balance_electra _ _ inst c (given.args setting pos seed hseed)
    rw [setting.fits.max_effective_balance_electra] at pass
    have go := weighted_selection setting.h64 (pectra_le f) given pos pass size' sizes
    simp only [fork_name_state, max_effective_balance_eq, bind_ok]
    exact go

theorem weighted_selection_ptc (setting : Setting spec config) (v : View f)
    {inst : core.ops.function.Fn types.state.beacon_state.BeaconState.compute_ptc_with_cache.closure_1 Usize (core.result.Result U64 StateError)}
    {c : types.state.beacon_state.BeaconState.compute_ptc_with_cache.closure_1}
    {indices : Slice Usize} {shuffle : Bool} (given : Candidates inst c v.abs indices shuffle)
    (seed : Slice U8) (hseed : seed.val.length = 32) (size : Usize) (size' : UInt64) (sizes : size'.toNat = size.val) :
    Corr (types.state.beacon_state.BeaconState.compute_balance_weighted_selection.compute_ptc_with_cache
        inst v.state indices seed size shuffle c spec)
      (computeBalanceWeightedSelection v.abs (indices.val.map index).toArray (sliceBytes seed hseed) size' shuffle)
      (fun r s => ∃ l, r = .Ok l ∧ l.val.map index = s.toList) (fun r => ∃ e, r = .Err e) := by
  unfold types.state.beacon_state.BeaconState.compute_balance_weighted_selection.compute_ptc_with_cache
  have count : (Slice.len indices).val = indices.val.length := by simp [Slice.len]
  by_cases empty : indices.val.length = 0
  · rw [ite_eq_left (usize_ext (by rw [count, empty]; rfl))]
    refine .inr ⟨_, .noCandidates, rfl, ?_, _, rfl⟩
    unfold computeBalanceWeightedSelection
    rw [ite_eq_left (by simpa using empty)]; rfl
  · rw [ite_eq_right (fun h => empty (by rw [← count, h]; rfl))]
    have pos : 0 < indices.val.length := Nat.pos_of_ne_zero empty
    have pass := weighted_body_ptc setting.h64 indices seed hseed size (Slice.len indices) shuffle spec
      spec.max_effective_balance_electra _ _ inst c (given.args setting pos seed hseed)
    rw [setting.fits.max_effective_balance_electra] at pass
    have go := weighted_selection setting.h64 (pectra_le f) given pos pass size' sizes
    simp only [fork_name_state, max_effective_balance_eq, bind_ok]
    exact go

theorem weighted_selection_proposers (setting : Setting spec config) (v : View f)
    {inst : core.ops.function.Fn types.state.beacon_state.BeaconState.compute_proposer_indices.closure.closure Usize (core.result.Result U64 StateError)}
    {c : types.state.beacon_state.BeaconState.compute_proposer_indices.closure.closure}
    {indices : Slice Usize} {shuffle : Bool} (given : Candidates inst c v.abs indices shuffle)
    (seed : Slice U8) (hseed : seed.val.length = 32) (size : Usize) (size' : UInt64) (sizes : size'.toNat = size.val) :
    Corr (types.state.beacon_state.BeaconState.compute_balance_weighted_selection.compute_proposer_indices
        inst v.state indices seed size shuffle c spec)
      (computeBalanceWeightedSelection v.abs (indices.val.map index).toArray (sliceBytes seed hseed) size' shuffle)
      (fun r s => ∃ l, r = .Ok l ∧ l.val.map index = s.toList) (fun r => ∃ e, r = .Err e) := by
  unfold types.state.beacon_state.BeaconState.compute_balance_weighted_selection.compute_proposer_indices
  have count : (Slice.len indices).val = indices.val.length := by simp [Slice.len]
  by_cases empty : indices.val.length = 0
  · rw [ite_eq_left (usize_ext (by rw [count, empty]; rfl))]
    refine .inr ⟨_, .noCandidates, rfl, ?_, _, rfl⟩
    unfold computeBalanceWeightedSelection
    rw [ite_eq_left (by simpa using empty)]; rfl
  · rw [ite_eq_right (fun h => empty (by rw [← count, h]; rfl))]
    have pos : 0 < indices.val.length := Nat.pos_of_ne_zero empty
    have pass := weighted_body_proposers setting.h64 indices seed hseed size (Slice.len indices) shuffle spec
      spec.max_effective_balance_electra _ _ inst c (given.args setting pos seed hseed)
    rw [setting.fits.max_effective_balance_electra] at pass
    have go := weighted_selection setting.h64 (pectra_le f) given pos pass size' sizes
    simp only [fork_name_state, max_effective_balance_eq, bind_ok]
    exact go

end

end LeanLh.Refines.Selection
