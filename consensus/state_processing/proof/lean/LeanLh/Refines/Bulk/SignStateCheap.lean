module

public import LeanLh.Refines.Bulk.SignStateLoop
public import LeanLh.Refines.Bulk.SignStateSigners

/-!
# The cheap state at the start of the epoch of the block

The cheap loop stops at the first slot of the epoch. The spec goes on to the slot of the block. Those slots never fail, and
they change no signer. So both sides fail together, and the cheap state has the signers of the right one.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

/-- `w` is a state of the epoch of `slot`. It has the registry, the mixes and the proposers of the right state `t`, and with
its slot set to `slot` it has the signers of `t`. -/
structure SignersOf (config : Config) (slot : Consensus.Slot) (w : AnyView) (t : ForkedBeaconState Preset.mainnet) : Prop where
  epoch : getCurrentEpoch w.view.abs = computeEpochAtSlot Preset.mainnet slot
  same : ∃ t' : BeaconState Preset.mainnet w.live.fork, t = ⟨w.live.fork, t'⟩ ∧ t'.slot = slot ∧ SameSources w.view.abs t' ∧
    SignsLike config { w.view.abs with slot := slot } t'

/-- The conditions for a slot are conditions for each earlier one. -/
theorem _root_.LeanLh.Refines.SlotsNeeds.earlier {s : ForkedBeaconState Preset.mainnet} {slot start : Consensus.Slot}
    (h : SlotsNeeds config budget scoreBound s slot) (le : start.toNat ≤ slot.toNat) :
    SlotsNeeds config budget scoreBound s start where
  early := Nat.lt_of_le_of_lt le h.early
  time := Nat.lt_of_le_of_lt (Nat.add_le_add_left (Nat.mul_le_mul_right _ le) _) h.time
  heze := Nat.lt_of_le_of_lt le h.heze
  few := h.few
  supplies := fun m f w c altair walked cached boundary small =>
    h.supplies m f w c altair walked cached boundary (Nat.lt_of_lt_of_le small le)

/-- Lighthouse can build the committees of a state of the chain. -/
theorem ChainSpecState.registryFits {s : ForkedBeaconState Preset.mainnet} (held : ChainSpecState config s)
    (few : registryLoad s.state ≤ 2 ^ 24) : RegistryFits s.state :=
  registryFits_of held.fulu held.carried.lookahead held.previous held.carried.effective
    (Nat.le_trans (size_le_registryLoad s.state) few)

/-- The cheap loop to the start of a later epoch, against the spec's slots to a slot of this epoch. -/
theorem cheap_corr (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) {x : AnyView}
    {slot start : Consensus.Slot} (state : SlotsState config slot.toNat x) (needs : SlotsNeeds config budget scoreBound x.forked slot)
    (first : start.toNat = slot.toNat / 32 * 32) (later : x.view.slot.val < start.toNat)
    {r : alloy_primitives.bits.fixed.FixedBytes 32#usize} (given : HeaderGiven x.view x.view.abs r) :
    Corr (partialStates .FullVerification spec (start.toNat - x.view.slot.val) r x.state)
      (processSlotsAcross config .bls x.forked slot)
      (fun r t => ∃ w, r = (.Ok (), AnyView.state w) ∧ SlotsKeep slot.toNat w.view ∧ RegistryFits w.view.abs ∧ SignersOf config slot w t)
      (fun r => ∃ e, r.1 = .Err e) := by
  have le : start.toNat ≤ slot.toNat := by omega
  have here : x.forked.state.slot.toNat = x.view.slot.val := by
    show x.view.abs.slot.toNat = _
    rw [View.abs_slot, u64_toNat]
  have after : x.forked.state.slot < slot := UInt64.lt_iff_toNat_lt.mpr (by omega)
  have before : x.forked.state.slot < start := UInt64.lt_iff_toNat_lt.mpr (by omega)
  have split : processSlotsAcross config .bls x.forked slot =
      advanceSlotsAcross config .bls (start.toNat - x.view.slot.val) x.forked >>=
        advanceSlotsAcross config .bls (slot.toNat - start.toNat) := by
    unfold processSlotsAcross ensure
    rw [ite_eq_left after, here, ← advanceSlotsAcross_add]
    show advanceSlotsAcross config .bls _ _ = _
    congr 1
    omega
  rw [split]
  rcases partialStates_corr setting ready state.spec needs .FullVerification (start.toNat - x.view.slot.val) 0 x.view
      x.view.abs r rfl (by omega) (.refl _) state.keep given with
    ⟨_, t, run, walked, w, rfl, cheap⟩ | ⟨a, e, run, walked, failed⟩
  · have walked : advanceSlotsAcross config .bls (start.toNat - x.view.slot.val) x.forked = .ok t := walked
    obtain ⟨live, w⟩ := w
    obtain ⟨fork, t⟩ := t
    obtain ⟨same, reached, give, -⟩ := cheap
    have keep := state.keep.after give
    obtain rfl : live.fork = fork := by cases same; rfl
    have same : SameButRoots w.abs t := by cases same; assumption
    have reached : w.slot.val = start.toNat := by dsimp only at reached; omega
    have slots : processSlotsAcross config .bls x.forked start = .ok ⟨live.fork, t⟩ := by
      unfold processSlotsAcross ensure
      rw [ite_eq_left before, here]
      exact walked
    have held : ChainSpecState config ⟨live.fork, t⟩ :=
      state.spec.after_slots (needs.earlier le) live.notHeze slots
    have fits : RegistryFits w.abs := same.symm.registryFits (state.spec.registry held needs.few slots)
    obtain ⟨roots, summaries, rfl⟩ := view_of_same same
    have epoch : computeEpochAtSlot Preset.mainnet slot = getCurrentEpoch w.abs := by
      apply UInt64.toNat_inj.mp
      simp only [getCurrentEpoch, computeEpochAtSlot, UInt64.toNat_div, View.abs_slot, u64_toNat, reached, first,
        show Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 from rfl]
      omega
    have moved : (w.withRoots roots summaries).abs.slot.toNat = start.toNat := by
      rw [View.abs_slot, u64_toNat]; exact reached
    obtain ⟨t', rest, landed, sources, signs⟩ := signsLike_inside (config := config) setting.h64 (w.withRoots roots summaries)
      ⟨keep.bits.justification, by have := keep.bits.availability; cases live <;> exact this⟩ (slot := slot)
      (by rw [epoch]; simp only [getCurrentEpoch, same.slot]) (UInt64.le_iff_toNat_le.mpr (by omega))
    rw [moved] at rest
    refine .inl ⟨_, _, run, by rw [walked]; exact rest, ⟨live, w⟩, rfl, keep, fits, epoch.symm, t', rfl, landed,
      same.sources.trans sources, ?_⟩
    exact (same.signsLike slot).trans signs
  · refine .inr ⟨_, e, run, ?_, failed⟩
    have walked : advanceSlotsAcross config .bls (start.toNat - x.view.slot.val) x.forked = .error e := walked
    rw [walked]
    rfl

/-- In the epoch of the state, no slot fails and the state has the signers of the later one. -/
theorem same_epoch_ok (h64 : System.Platform.numBits = 64) {x : AnyView} {slot : Consensus.Slot} (bits : BitsShaped x.view)
    (epoch : computeEpochAtSlot Preset.mainnet slot = getCurrentEpoch x.view.abs) (later : x.view.abs.slot < slot) :
    ∃ t, processSlotsAcross config .bls x.forked slot = .ok t ∧ SignersOf config slot x t := by
  obtain ⟨t, rest, landed, sources, signs⟩ := signsLike_inside (config := config) h64 x.view bits epoch
    (UInt64.le_iff_toNat_le.mpr (Nat.le_of_lt (UInt64.lt_iff_toNat_lt.mp later)))
  refine ⟨_, ?_, epoch.symm, t, rfl, landed, sources, signs⟩
  unfold processSlotsAcross ensure
  rw [ite_eq_left (show x.forked.state.slot < slot from later)]
  exact rest

/-- The two committee caches that the import builds on the state. -/
theorem build_both_ok (setting : Setting spec config) (v : View f) (fits : RegistryFits v.abs) {limit : Nat} (keep : SlotsKeep limit v) :
    ∃ w₁ w₂ : View f, types.state.beacon_state.BeaconState.build_committee_cache v.state .Previous spec =
        ok (.Ok (), w₁.state) ∧
      types.state.beacon_state.BeaconState.build_committee_cache w₁.state .Current spec = ok (.Ok (), w₂.state) ∧
      BuildsFrom v w₂ ∧ w₂.abs = v.abs ∧ (∀ limit, SlotsKeep limit v → SlotsKeep limit w₂) ∧
        (PubkeysBuilt v → PubkeysBuilt w₂) ∧ SignReady w₂ := by
  obtain ⟨w₁, run₁, from₁, previous, -, -, kept⟩ := Committees.build_committee_cache_total setting v fits .Previous
  have abs₁ := from₁.abs
  obtain ⟨w₂, run₂, from₂, current, total, -⟩ := build_committee_cache_ok setting w₁ (by rw [abs₁]; exact fits) .Current
  have both := from₁.trans from₂
  have fresh : TotalFresh w₁ := by
    rcases keep.total with empty | built
    · exact .inl ((kept (fun same => nomatch same)).trans empty)
    · exact .inr (from₁.total built)
  have caches := both.caches keep.caches
  refine ⟨w₁, w₂, run₁, run₂, both, both.abs, ?_, ?_, ⟨caches, from₂.built _ previous, current⟩⟩
  · have full := total rfl fresh
    obtain ⟨committees, balance, rfl⟩ := both.same
    exact fun limit keep => ⟨caches, ⟨keep.bits.justification, by have := keep.bits.availability; cases f <;> exact this⟩,
      .inr full, keep.progressive.moved rfl (currentEpoch_congr rfl), keep.slashings⟩
  · obtain ⟨committees, balance, rfl⟩ := both.same
    exact id

/-- What the import knows of the state that it checks the signatures on. `t` is the right state at the slot of the block. -/
structure SignatureState (config : Config) (slot : Consensus.Slot) (w : AnyView) (t : ForkedBeaconState Preset.mainnet) : Prop where
  ready : SignReady w.view
  keep : SlotsKeep slot.toNat w.view
  signers : SignersOf config slot w t

/-- `x'` is `x` with more caches. -/
structure MoreCaches (x x' : AnyView) : Prop where
  forked : x'.forked = x.forked
  keep : ∀ limit, SlotsKeep limit x.view → SlotsKeep limit x'.view
  pubkeys : PubkeysBuilt x.view → PubkeysBuilt x'.view

theorem MoreCaches.chain {x x' : AnyView} (more : MoreCaches x x') {limit : Nat} (state : SlotsState config limit x) :
    SlotsState config limit x' :=
  ⟨more.keep limit state.keep, by rw [more.forked]; exact state.spec⟩

/-- The signers of the right state do not change with the caches. -/
theorem SignersOf.congr {slot : Consensus.Slot} {w w' : View f} {t : ForkedBeaconState Preset.mainnet}
    (signers : SignersOf config slot ⟨f, w⟩ t) (same : w'.abs = w.abs) : SignersOf config slot ⟨f, w'⟩ t := by
  obtain ⟨epoch, t', whole, landed, sources, signs⟩ := signers
  exact ⟨by rw [← epoch]; exact congrArg getCurrentEpoch same, t', whole, landed, by rw [same]; exact sources,
    by rw [same]; exact signs⟩

end LeanLh.Refines.Bulk
