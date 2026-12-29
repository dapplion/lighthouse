module

public import LeanLh.Refines.Final.ImportStart
public import LeanLh.Refines.Segment.InsideEpoch

/-!
# The one state of the batch

The import makes one state for the signatures of the whole run, for the slot of the last block. `signature_state_same`: the code
makes the same state for each slot of the epoch. So `import_slots` speaks about it for each block of the run, and `run_slots`
puts this together: at the slot of each block, the state `w` of the batch has the signers of `t1`, the state of the spec at the
slot of the first block.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}

/-! ## The slots of the spec inside of an epoch -/

theorem slotNotAfter_lt {s t : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot}
    (walked : processSlotsAcross config .bls s slot = .ok t) : s.state.slot < slot := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at walked
  obtain ⟨_, later, _⟩ := walked
  exact later

theorem processSlotsAcross_inside {t : BeaconState Preset.mainnet f.fork} {slot : Consensus.Slot}
    (epoch : computeEpochAtSlot Preset.mainnet slot = getCurrentEpoch t) :
    processSlotsAcross config .bls ⟨f.fork, t⟩ slot = processSlots config .bls t slot >>= fun u => pure ⟨f.fork, u⟩ := by
  unfold processSlotsAcross processSlots
  by_cases later : t.slot < slot
  · have same := congrArg UInt64.toNat epoch
    have order := UInt64.lt_iff_toNat_lt.mp later
    simp only [computeEpochAtSlot, getCurrentEpoch, UInt64.toNat_div, show Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 from rfl] at same
    simp only [ensure, later, ↓reduceIte]
    exact advanceSlotsAcross_inside _ t fun j _ small => by omega
  · simp only [ensure, later, ↓reduceIte]
    rfl

/-- Slots inside of the epoch, as `InsideEpoch`. -/
theorem InsideEpoch.of_across {t : BeaconState Preset.mainnet f.fork} {slot : Consensus.Slot} {after : ForkedBeaconState Preset.mainnet}
    (epoch : computeEpochAtSlot Preset.mainnet slot = getCurrentEpoch t)
    (ran : processSlotsAcross config .bls ⟨f.fork, t⟩ slot = .ok after) :
    ∃ u, after = ⟨f.fork, u⟩ ∧ processSlots config .bls t slot = .ok u ∧ InsideEpoch t u := by
  rw [processSlotsAcross_inside epoch] at ran
  obtain ⟨u, slots, made⟩ := bind_ok_iff.mp ran
  exact ⟨u, (Except.ok.inj made).symm, slots, .of_slots epoch slots⟩

/-! ## The state of the code -/

/-- `signature_state` reads the slot of the block only for its epoch, once the state is not after the block. -/
theorem signature_state_same (v : View f) (known : Option B256) {a b : types.core.slot_epoch.Slot}
    (epoch : computeEpochAtSlot Preset.mainnet (u64 a) = computeEpochAtSlot Preset.mainnet (u64 b))
    (beforeA : v.slot.val ≤ a.val) (beforeB : v.slot.val ≤ b.val) :
    signature_state_mainnet v.state known a spec = signature_state_mainnet v.state known b spec := by
  have notA : ¬ u64 a < u64 v.slot := by rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]; omega
  have notB : ¬ u64 b < u64 v.slot := by rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]; omega
  unfold signature_state_mainnet
  simp only [lh, epoch, notA, notB]

theorem AnyView.state_injective {v w : AnyView} (same : v.state = w.state) : v = w := by
  obtain ⟨lv, v⟩ := v
  obtain ⟨lw, w⟩ := w
  have forks : lv = lw := by
    cases lv <;> cases lw <;> first | rfl | exact nomatch same
  subst forks
  exact congrArg _ (View.state_injective same)

/-- The state `w` of the batch against `u`, the state of the spec at the slot of the first block. -/
structure EarlyState (config : Config) (slots : List types.core.slot_epoch.Slot) (w u : AnyView) : Prop where
  ready : SignReady w.view
  same : ∃ t1 : BeaconState Preset.mainnet w.live.fork, u.forked = ⟨w.live.fork, t1⟩ ∧
    getCurrentEpoch w.view.abs = getCurrentEpoch t1 ∧ SameSources w.view.abs t1 ∧
    ∀ slot ∈ slots, SignsLike config { w.view.abs with slot := u64 slot } { t1 with slot := u64 slot }

/-- What the caches need for a slot, they need for each slot of its epoch. -/
theorem LoadedKeep.inside {v : View f} {a b : Nat} (keep : LoadedKeep a v) (same : a / 32 = b / 32) : LoadedKeep b v :=
  ⟨⟨keep.slots.caches, keep.slots.bits, keep.slots.total, keep.slots.progressive, fun gloas early =>
    keep.slots.slashings gloas (by rw [same]; exact early)⟩, fun gloas late => keep.pubkeys gloas (by rw [same]; exact late)⟩

theorem slot_div (slot : Consensus.Slot) : (computeEpochAtSlot Preset.mainnet slot).toNat = slot.toNat / 32 := UInt64.toNat_div _ _

/-- **The state of the batch and the slots to the first block.** If the slots of the spec fail, the import returns an error
before it checks a signature. `y` is the loaded state with some more caches. -/
theorem run_slots (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {s : ForkedBeaconState Preset.mainnet} {x : AnyView} {first highest parentSlot : types.core.slot_epoch.Slot} {stateRoot : B256}
    (keep : LoadedKeep (u64 first).toNat x.view) (held : ChainSpecState config s) (later : s.state.slot < u64 first)
    (loaded : ImportFrom config s x stateRoot) (order : x.view.slot.val ≤ first.val) (parent : s.state.slot = u64 parentSlot)
    (slots : List types.core.slot_epoch.Slot) (firstIn : first ∈ slots) (highestIn : highest ∈ slots)
    (needs : ∀ slot ∈ slots, SlotsNeeds config budget scoreBound s (u64 slot))
    (epoch : ∀ slot ∈ slots, computeEpochAtSlot Preset.mainnet (u64 slot) = computeEpochAtSlot Preset.mainnet (u64 first))
    (after : ∀ slot ∈ slots, first.val ≤ slot.val) :
    (∃ w y u : AnyView,
      signature_state_cached cache x.state (knownRoot parentSlot x.view.slot stateRoot) highest spec = ok (.Ok w.state, y.state) ∧
      y.forked = x.forked ∧
      importSlots cache parentSlot stateRoot spec (first.val - x.view.slot.val) y.state = ok (.Ok (), u.state) ∧
      processSlotsAcross config .bls s (u64 first) = .ok u.forked ∧
      (x.forked = u.forked ∨ processSlotsAcross config .bls x.forked (u64 first) = .ok u.forked) ∧
      Advanced (u64 first) u ∧ (u.live = .gloas → PubkeysBuilt u.view) ∧ EarlyState config slots w u) ∨
    (∃ e y err,
      signature_state_cached cache x.state (knownRoot parentSlot x.view.slot stateRoot) highest spec = ok (.Err e, y) ∧
      processSlotsAcross config .bls s (u64 first) = .error err) := by
  have code : ∀ slot ∈ slots, signature_state_cached cache x.state (knownRoot parentSlot x.view.slot stateRoot) slot spec =
      signature_state_cached cache x.state (knownRoot parentSlot x.view.slot stateRoot) first spec := fun slot inside => by
    rw [signature_state_cached_eq, signature_state_cached_eq]
    exact signature_state_same x.view _ (epoch slot inside) (Nat.le_trans order (after slot inside)) order
  rw [code highest highestIn]
  rcases import_slots setting ready cache keep held (needs first firstIn) later loaded order parent with
    ⟨w, y, u, signing, unmoved, ran, walked, way, signer, advanced, filled⟩ | ⟨e, y, err, signing, walked⟩
  swap
  · exact .inr ⟨e, y, err, signing, walked⟩
  refine .inl ⟨w, y, u, signing, unmoved, ran, walked, way, advanced, filled, signer.ready, ?_⟩
  obtain ⟨now, t1, forked, landed, sources, signs⟩ := signer.signers
  have now1 : getCurrentEpoch t1 = computeEpochAtSlot Preset.mainnet (u64 first) := by rw [getCurrentEpoch, landed]
  refine ⟨t1, forked, now.trans now1.symm, sources, fun slot inside => ?_⟩
  by_cases same : slot = first
  · subst same
    have still : ({ t1 with slot := u64 slot } : BeaconState Preset.mainnet w.live.fork) = t1 := by rw [← landed]
    rw [still]
    exact signs
  have more : first.val < slot.val := by
    have := after slot inside
    have : ¬ slot.val = first.val := fun h => same (UScalar.eq_of_val_eq h)
    omega
  have more' : u64 first < u64 slot := by rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]; exact more
  have keep' : LoadedKeep (u64 slot).toNat x.view := keep.inside (by rw [← slot_div, ← slot_div, epoch slot inside])
  rcases import_slots setting ready cache keep' held (needs slot inside) (UInt64.lt_trans later more') loaded (by omega) parent with
    ⟨w', y', u', signing', -, -, walked', -, signer', -⟩ | ⟨e, y', err, signing', -⟩
  swap
  · rw [code slot inside, signing] at signing'
    simp at signing'
  have states : w'.state = w.state := by
    rw [code slot inside, signing] at signing'
    simp only [ok.injEq, Prod.mk.injEq, core.result.Result.Ok.injEq] at signing'
    exact signing'.1.symm
  obtain rfl := AnyView.state_injective states
  obtain ⟨-, t2, forked', landed', -, signs'⟩ := signer'.signers
  rw [processSlotsAcross_split walked more', forked, forked'] at walked'
  have epoch1 : computeEpochAtSlot Preset.mainnet (u64 slot) = getCurrentEpoch t1 := (epoch slot inside).trans now1.symm
  obtain ⟨t3, same3, slots3, -⟩ := InsideEpoch.of_across epoch1 walked'
  obtain rfl : t2 = t3 := eq_of_heq (ForkedBeaconState.mk.inj same3).2
  obtain ⟨fields, builders⟩ := signerFields_processSlots epoch1 slots3
  exact signs'.trans (fields.symm.signsLike builders.symm)

/-! ## The slots to a later block -/

/-- **The slots from the state that the store gives.** -/
theorem loaded_slots (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {s : ForkedBeaconState Preset.mainnet} {y : AnyView} {slot parentSlot : types.core.slot_epoch.Slot} {stateRoot : B256}
    (keep : LoadedKeep slot.val y.view) (held : ChainSpecState config s) (needs : SlotsNeeds config budget scoreBound s (u64 slot))
    (later : s.state.slot < u64 slot) (loaded : ImportFrom config s y stateRoot) (order : y.view.slot.val ≤ slot.val)
    (parent : s.state.slot = u64 parentSlot) :
    (∃ u : AnyView, importSlots cache parentSlot stateRoot spec (slot.val - y.view.slot.val) y.state = ok (.Ok (), u.state) ∧
      processSlotsAcross config .bls s (u64 slot) = .ok u.forked ∧
      (y.forked = u.forked ∨ processSlotsAcross config .bls y.forked (u64 slot) = .ok u.forked) ∧
      Advanced (u64 slot) u ∧ (u.live = .gloas → PubkeysBuilt u.view)) ∨
    (∃ e after err, importSlots cache parentSlot stateRoot spec (slot.val - y.view.slot.val) y.state = ok (.Err e, after) ∧
      processSlotsAcross config .bls s (u64 slot) = .error err) := by
  have size : (u64 slot).toNat = slot.val := u64_toNat slot
  by_cases left : y.view.slot.val < slot.val
  swap
  · -- The state is at the slot of the block.
    obtain rfl : y.view.slot = slot := UScalar.eq_of_val_eq (by omega)
    have walked : processSlotsAcross config .bls s (u64 y.view.slot) = .ok y.forked := by
      rcases loaded.state with same | slots
      · rw [← same, show y.forked.state.slot = u64 y.view.slot from View.abs_slot y.view] at later
        exact absurd later (UInt64.lt_irrefl _)
      · rwa [View.abs_slot] at slots
    refine .inl ⟨y, by rw [Nat.sub_self]; rfl, walked, .inl rfl,
      ⟨View.abs_slot y.view, keep.slots.caches, keep.slots.bits, keep.slots.progressive, keep.slots.total⟩,
      fun gloas => keep.pubkeys gloas (Nat.le_refl _)⟩
  -- Some slots are left. The facts of the loaded state.
  obtain ⟨heldY, needsY, below, first, split⟩ : ChainSpecState config y.forked ∧ SlotsNeeds config budget scoreBound y.forked (u64 slot) ∧
      parentSlot.val ≤ y.view.slot.val ∧
      (y.view.slot.val = parentSlot.val → Serialization.Ssz.SszType.hashTreeRoot y.view.abs = .ok (root stateRoot)) ∧
      processSlotsAcross config .bls s (u64 slot) = processSlotsAcross config .bls y.forked (u64 slot) := by
    rcases loaded.state with same | slots
    · have here : u64 y.view.slot = u64 parentSlot := by
        rw [← parent, ← same]; exact (View.abs_slot y.view).symm
      exact ⟨same ▸ held, same ▸ needs, Nat.le_of_eq (congrArg _ (u64_injective here)).symm,
        fun _ => by have := loaded.right; rw [← same] at this; exact this, by rw [same]⟩
    · have middle : y.view.abs.slot < u64 slot := by rw [UInt64.lt_iff_toNat_lt, View.abs_slot, u64_toNat, u64_toNat]; exact left
      have ahead : s.state.slot < y.view.abs.slot := by
        have walked := slots
        simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at walked
        exact walked.choose_spec.1
      rw [parent, UInt64.lt_iff_toNat_lt, View.abs_slot, u64_toNat, u64_toNat] at ahead
      exact ⟨held.after_slots (needs.earlier (Nat.le_of_lt (UInt64.lt_iff_toNat_lt.mp middle))) y.live.notHeze slots,
        needs.after held slots, Nat.le_of_lt ahead, fun same => absurd same (by omega), processSlotsAcross_split slots middle⟩
  rw [split]
  rcases importSlots_corr setting (areaSteps setting) ready cache (parentSlot := parentSlot) (stateRoot := stateRoot)
      ⟨by rw [size]; exact keep.slots, heldY⟩ needsY left below first with
    ⟨_, t, ran, walked, u, rfl, rfl, advanced, give⟩ | ⟨⟨r, after⟩, err, ran, walked, e, stopped⟩
  · refine .inl ⟨u, ran, walked, .inr walked, advanced, fun gloas => ?_⟩
    have reached : u.view.slot.val = slot.val := by rw [← size, ← advanced.slot, View.abs_slot, u64_toNat]
    exact (keep.after give).pubkeys gloas (Nat.le_of_eq (by rw [reached]))
  · dsimp only at stopped
    subst stopped
    exact .inr ⟨e, after, err, ran, walked⟩

end LeanLh.Refines
