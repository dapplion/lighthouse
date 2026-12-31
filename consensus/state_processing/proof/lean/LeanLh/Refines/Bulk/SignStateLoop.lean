module

public import LeanLh.Refines.Bulk.SignStateNeeds

/-!
# The cheap loop over the slots

`partial_state_advance` gives the root of the first state, and then zero for each later one. Its state is the one of the
spec, but for the state roots and the historical summaries.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec lean_entry LeanLh.Refines.Hashing

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

/-- The root of 32 zero bytes. In a header it means that the state root is not known yet. -/
def zeroRoot : alloy_primitives.bits.fixed.FixedBytes 32#usize := Array.repeat 32#usize 0#u8

/-- The latest header of the state has its state root. -/
def HeaderRooted (v : View f) : Prop := v.latest_block_header.state_root.val ≠ List.replicate 32 0#u8

/-- The root `r` makes the latest header right: the header has a root already, or `r` is the root of the right state `t`. -/
def HeaderGiven (v : View f) (t : BeaconState Preset.mainnet f.fork)
    (r : alloy_primitives.bits.fixed.FixedBytes 32#usize) : Prop :=
  HeaderRooted v ∨ (SszType.hashTreeRoot t = .ok (root r) ∧ r.val ≠ List.replicate 32 0#u8)

theorem HeaderGiven.filled {v : View f} {t : BeaconState Preset.mainnet f.fork} {r : alloy_primitives.bits.fixed.FixedBytes 32#usize}
    (h : HeaderGiven v t r) : (filled v.latest_block_header r).state_root.val ≠ List.replicate 32 0#u8 := by
  unfold Refines.filled
  split
  · rename_i empty
    rcases h with rooted | ⟨-, some⟩
    · exact absurd empty rooted
    · exact some
  · assumption

/-- With any root, the cached state is the right one but for the roots. -/
theorem cacheSlot_same (h64 : System.Platform.numBits = 64) {v : View f} {t : BeaconState Preset.mainnet f.fork}
    (same : SameButRoots v.abs t) {r blockRoot : alloy_primitives.bits.fixed.FixedBytes 32#usize} (given : HeaderGiven v t r)
    (block : SszType.hashTreeRoot (header (filled v.latest_block_header r)) = .ok (root blockRoot)) :
    ∃ c, cacheSlot t = .ok c ∧ SameButRoots (v.cached r blockRoot).abs c := by
  obtain ⟨roots, summaries, rfl⟩ := view_of_same same
  obtain ⟨computed, made⟩ := (v.withRoots roots summaries).hashTreeRoot_ok h64
  rw [← root_toRoot computed] at made
  generalize toRoot computed = right at made
  have latest : filled v.latest_block_header right = filled v.latest_block_header r := by
    rcases given with rooted | ⟨rooted, -⟩
    · simp only [Refines.filled, ite_eq_right rooted]
    · rw [root_injective (Except.ok.inj (rooted.symm.trans made))]
  have cached := cacheSlot_abs (v.withRoots roots summaries) made (blockRoot := blockRoot) (by
    show SszType.hashTreeRoot (header (filled v.latest_block_header right)) = _
    rw [latest]; exact block)
  refine ⟨_, cached, ?_, fun capella => ?_⟩
  · have : ((v.withRoots roots summaries).cached right blockRoot) =
        { v.cached r blockRoot with
          state_roots := setFixed roots (v.slot.val % 8192) right, historical_summaries := summaries } := by
      simp only [View.cached, View.withRoots, latest]
    rw [this]
    cases f <;> rfl
  · have := same.summaries capella
    cases f <;> exact this

/-- One slot with any root, against the right slot. -/
theorem per_slot_processing_other (setting : Setting spec config) (ready : ConfigReady config budget scoreBound)
    {s : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot} (held : ChainSpecState config s)
    (needs : SlotsNeeds config budget scoreBound s slot) {m : Nat} {v : View f} {t : BeaconState Preset.mainnet f.fork}
    (way : OnWay config s slot.toNat m ⟨f.fork, t⟩) (same : SameButRoots v.abs t) (keep : SlotsKeep slot.toNat v)
    {r : alloy_primitives.bits.fixed.FixedBytes 32#usize} (given : HeaderGiven v t r)
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext) :
    Corr (state_processing.per_slot_processing.per_slot_processing v.state (some r) gloas_context spec)
      (advanceSlotAcross config .bls ⟨f.fork, t⟩)
      (fun r t => ∃ x w, r = (.Ok x, AnyView.state w) ∧ SameButRootsAcross w.forked t ∧ SlotKeep v w ∧ HeaderRooted w.view)
      (fun r => ∃ e, r.1 = .Err e) := by
  obtain ⟨blockRoot, block, run⟩ := header_root_ok (filled v.latest_block_header r)
  obtain ⟨c, cached, same'⟩ := cacheSlot_same setting.h64 same given block
  have before : v.slot.val < slot.toNat := by
    have := way.slot
    have := way.before
    have here : (⟨f.fork, t⟩ : ForkedBeaconState Preset.mainnet).state.slot.toNat = v.slot.val := by
      show t.slot.toNat = _
      rw [same.slot, View.abs_slot, u64_toNat]
    omega
  have needs' := givenNeeds_onWay (spec := spec) setting ready held needs way same keep.caches keep.bits (keep.atEnd before)
    keep.progressive cached same'
  have ran := cache_state_given setting v r needs'.room run
  rw [advanceSlotAcross_eq config .bls cached]
  have related := (same'.slotRestAcross config .bls (by cases f <;> decide)).cases
  rcases per_slot_processing_given setting v keep.caches keep.bits r ran gloas_context needs' with
    ⟨_, t', code, spec', x, w, rfl, rfl, kept, header⟩ | ⟨a, e, code, spec', failed⟩
  · rcases related with ⟨one, two, first, second, like⟩ | ⟨e, first, -⟩
    · rw [spec'] at first
      cases first
      exact .inl ⟨_, two, code, second, x, w, rfl, like, kept, by
        unfold HeaderRooted; rw [header]; exact given.filled⟩
    · rw [spec'] at first; cases first
  · rcases related with ⟨one, two, first, -, -⟩ | ⟨e', first, second⟩
    · rw [spec'] at first; cases first
    · exact .inr ⟨_, e', code, second, failed⟩

/-- The loop of `partial_state_advance`: it takes the state root of the first slot, and zero for the others. -/
noncomputable def partialStates (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext)
    (spec : types.core.chain_spec.ChainSpec) :
    Nat → alloy_primitives.bits.fixed.FixedBytes 32#usize → types.state.beacon_state.BeaconState →
      Result (core.result.Result Unit state_processing.per_slot_processing.Error × types.state.beacon_state.BeaconState)
  | 0, _, state => ok (.Ok (), state)
  | count + 1, r, state => do
    let (r, state) ← state_processing.per_slot_processing.per_slot_processing state (some r) gloas_context spec
    match r with
    | .Ok _ => partialStates gloas_context spec count zeroRoot state
    | .Err e => ok (.Err e, state)

theorem advanceSlotsAcross_snoc {m : Nat} {s t u : ForkedBeaconState Preset.mainnet}
    (walked : advanceSlotsAcross config .bls m s = .ok t) (one : advanceSlotAcross config .bls t = .ok u) :
    advanceSlotsAcross config .bls (m + 1) s = .ok u := by
  rw [advanceSlotsAcross_add, walked]
  show advanceSlotsAcross config .bls 1 t = _
  rw [advanceSlotsAcross, one]
  rfl

/-- What the cheap loop gives. -/
structure Cheap (v : View f) (count : Nat) (w : AnyView) (t : ForkedBeaconState Preset.mainnet) : Prop where
  same : SameButRootsAcross w.forked t
  slot : w.view.slot.val = v.slot.val + count
  gives : SlotsGive v w
  /-- The first slot of an epoch builds the committees of the state. -/
  committees : (0 < count ∨ ∀ relative, CommitteesBuilt v relative) → (v.slot.val + count) % 32 = 0 →
    ∀ relative, CommitteesBuilt w.view relative

theorem partialStates_corr (setting : Setting spec config) (ready : ConfigReady config budget scoreBound)
    {s : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot} (held : ChainSpecState config s)
    (needs : SlotsNeeds config budget scoreBound s slot)
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext) :
    ∀ (count m : Nat) {f : Live} (v : View f) (t : BeaconState Preset.mainnet f.fork)
      (r : alloy_primitives.bits.fixed.FixedBytes 32#usize), advanceSlotsAcross config .bls m s = .ok ⟨f.fork, t⟩ →
      s.state.slot.toNat + m + count ≤ slot.toNat → SameButRoots v.abs t → SlotsKeep slot.toNat v → HeaderGiven v t r →
      Corr (partialStates gloas_context spec count r v.state) (advanceSlotsAcross config .bls count ⟨f.fork, t⟩)
        (fun r t => ∃ w, r = (.Ok (), AnyView.state w) ∧ Cheap v count w t) (fun r => ∃ e, r.1 = .Err e)
  | 0, m, f, v, t, r, walked, before, same, keep, given =>
    .inl ⟨_, _, rfl, rfl, ⟨f, v⟩, rfl, .intro same, rfl, .refl keep.caches keep.bits, fun built _ => built.resolve_left (Nat.lt_irrefl 0)⟩
  | count + 1, m, f, v, t, r, walked, before, same, keep, given => by
    rcases per_slot_processing_other setting ready held needs ⟨walked, by omega⟩ same keep given gloas_context with
      ⟨_, u, run, stepped, x, ⟨g, w⟩, rfl, like, kept, rooted⟩ | ⟨⟨r', state⟩, err, run, stepped, e, failed⟩
    · have here : partialStates gloas_context spec (count + 1) r v.state =
          partialStates gloas_context spec count zeroRoot w.state := by
        simp only [partialStates, run, lh]; rfl
      have next : advanceSlotsAcross config .bls (count + 1) ⟨f.fork, t⟩ = advanceSlotsAcross config .bls count u := by
        rw [advanceSlotsAcross, stepped]; rfl
      rw [here, next]
      obtain ⟨fork, u⟩ := u
      obtain rfl : g.fork = fork := by cases like; rfl
      have like : SameButRoots w.abs u := by cases like; assumption
      refine (partialStates_corr setting ready held needs gloas_context count (m + 1) w u zeroRoot
        (advanceSlotsAcross_snoc walked stepped) (by omega) like (keep.after kept.gives) (.inl rooted)).mono ?_ fun _ h => h
      rintro _ t' ⟨z, rfl, cheap⟩
      have moved : w.slot.val = v.slot.val + 1 := kept.slot
      refine ⟨z, rfl, cheap.same, by rw [cheap.slot, moved]; omega, kept.gives.trans cheap.gives, fun _ first => ?_⟩
      refine cheap.committees ?_ (by rw [moved, ← first]; congr 1; omega)
      rcases Nat.eq_zero_or_pos count with rfl | more
      · refine .inr (kept.committees ?_)
        unfold LastSlot
        rw [View.abs_slot]
        exact first
      · exact .inl more
    · dsimp only at failed
      subst failed
      refine .inr ⟨(.Err e, state), err, ?_, ?_, e, rfl⟩
      · simp only [partialStates, run, lh]
      · rw [advanceSlotsAcross, stepped]; rfl

end LeanLh.Refines.Bulk
