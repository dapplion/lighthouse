module

public import LeanLh.Refines.Final.Main
public import LeanLh.Refines.Final.ImportLoop
public import LeanLh.Refines.Bulk.SignState

/-!
# The states that the import starts from

The import loads the state of the parent of a block from the database. That state can be ahead: Lighthouse advances the state
of the head to the next slot before the block comes (`state_advance_timer`), and `get_advanced_hot_state` gives the latest one
that is not after the block. So there are three cases:

1. the state right after the parent, with the root from the block of the parent;
2. that state after some of the slots before the block;
3. that state after all of them. No slot is left.

In the last two cases the import has no root for the state. `import_slots` gives the same facts for the three.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}

/-! ## The slots of the spec, in two parts -/

/-- The slots up to `slot` are the slots up to `middle` and then the others. -/
theorem processSlotsAcross_split {s t : ForkedBeaconState Preset.mainnet} {middle slot : Consensus.Slot}
    (first : processSlotsAcross config .bls s middle = .ok t) (order : middle < slot) :
    processSlotsAcross config .bls s slot = processSlotsAcross config .bls t slot := by
  have reached : t.state.slot = middle := processSlotsAcross_slot first
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at first
  obtain ⟨_, later, first⟩ := first
  have one := UInt64.lt_iff_toNat_lt.mp later
  have two := UInt64.lt_iff_toNat_lt.mp order
  have after : s.state.slot < slot := UInt64.lt_trans later order
  have rest : t.state.slot < slot := by rw [reached]; exact order
  simp only [processSlotsAcross, ensure, after, rest, ↓reduceIte]
  show advanceSlotsAcross config .bls (slot.toNat - s.state.slot.toNat) s =
    advanceSlotsAcross config .bls (slot.toNat - t.state.slot.toNat) t
  rw [show slot.toNat - s.state.slot.toNat = (middle.toNat - s.state.slot.toNat) + (slot.toNat - t.state.slot.toNat) by
    rw [reached]; omega, advanceSlotsAcross_add, first]
  rfl

/-- What the slots need, after some of them. -/
theorem SlotsNeeds.after {s t : ForkedBeaconState Preset.mainnet} {middle slot : Consensus.Slot}
    (needs : SlotsNeeds config budget scoreBound s slot) (held : ChainSpecState config s)
    (first : processSlotsAcross config .bls s middle = .ok t) : SlotsNeeds config budget scoreBound t slot := by
  have time := genesisTime_processSlotsAcross held.fulu first
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at first
  obtain ⟨_, _, first⟩ := first
  refine ⟨needs.early, by rw [time]; exact needs.time, needs.heze,
    Nat.le_trans (advanceSlotsAcross_registryLoad_le first (Nat.le_trans (by decide) held.fulu)) needs.few, ?_⟩
  intro m g w c altair walked
  refine needs.supplies ((middle.toNat - s.state.slot.toNat) + m) g w c altair ?_
  rw [advanceSlotsAcross_add, first]
  exact walked

/-! ## The code with no root -/

/-- With the root in the header, the code does not need one from the caller. -/
theorem partial_state_advance_none (v : View f) (rooted : HeaderRooted v)
    (order : v.latest_block_header.slot.val ≤ v.slot.val) (target : types.core.slot_epoch.Slot) :
    state_processing.state_advance.partial_state_advance v.state none target none spec =
      state_processing.state_advance.partial_state_advance v.state (some Bulk.zeroRoot) target none spec := by
  have zero : alloy_primitives.bits.fixed.FixedBytes.is_zero v.latest_block_header.state_root = ok false := by
    have size : v.latest_block_header.state_root.val.length = 32 := v.latest_block_header.state_root.property
    rw [alloy_primitives.bits.fixed.FixedBytes.is_zero, ok.injEq, Bool.eq_false_iff]
    intro all
    apply rooted
    simpa only [List.all_eq_true, decide_eq_true_eq, List.eq_replicate_iff, size, true_and] using all
  have empty : fixed_bytes.FixedBytes.zero.as_FnOnce.call_once
      (alloy_primitives.bits.fixed.FixedBytes.Insts.Fixed_bytesFixedBytesExtended.zero 32#usize) () = ok Bulk.zeroRoot := rfl
  unfold state_processing.state_advance.partial_state_advance
  by_cases above : u64 v.latest_block_header.slot < u64 v.slot
  · simp only [lh, above, core.option.Option.unwrap_or_else, empty, ↓reduceIte]
  · have same : u64 v.slot = u64 v.latest_block_header.slot := by
      rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat] at above
      apply UInt64.toNat_inj.mp; rw [u64_toNat, u64_toNat]; omega
    simp [lh, above, same, zero]

theorem signature_state_mainnet_none (v : View f) (rooted : HeaderRooted v)
    (order : v.latest_block_header.slot.val ≤ v.slot.val) (slot : types.core.slot_epoch.Slot) :
    signature_state_mainnet v.state none slot spec = signature_state_mainnet v.state (some Bulk.zeroRoot) slot spec := by
  unfold signature_state_mainnet
  simp only [types.state.beacon_state.Clone.clone, lh, partial_state_advance_none v rooted order]

/-! ## The caches of the loaded state -/

theorem Live.fork_injective {f g : Live} (same : f.fork = g.fork) : f = g := by
  cases f <;> cases g <;> first | rfl | cases same

/-- What the import of a block at `slot` needs of the caches of the state that it loads.

The import itself builds only the committees. A built cache is right, and an empty one is no problem, but for two caches of a
Gloas state: the one of the slashed validators if an epoch end comes before the block (`SlotsKeep`), and the one of the keys if
none comes. The payload of the parent is the first step of a block at Gloas, and its requests read the key cache before the block
fills it. A key that is not there is skipped, so the state would be another than the one of the spec: `pubkey_cache_needed`. At an
epoch end `per_slot_processing` fills all caches. At Fulu the block fills the key cache before it reads it.

The store gives it. `get_advanced_hot_state` runs `build_all_caches` on a state that it reads from the disk: `LoadedKeep.of_built`.
The states in its cache come from an import, which gives `BlockKeep`: `BlockKeep.loaded`. Slots after that keep it:
`LoadedKeep.after`. -/
structure LoadedKeep (slot : Nat) (v : View f) : Prop where
  slots : SlotsKeep slot v
  pubkeys : f = .gloas → slot / 32 ≤ v.slot.val / 32 → PubkeysBuilt v

/-- The state after an accepted block can be loaded for any later block. -/
theorem BlockKeep.loaded {v : View f} (keep : BlockKeep v) (slot : Nat) : LoadedKeep slot v :=
  ⟨keep.state.before slot, fun _ _ => keep.pubkeys⟩

/-- A state with all its caches built. `build_caches_ok` gives each of these facts, and the last two are of the state itself. -/
theorem LoadedKeep.of_built {v : View f} (caches : CachesOk v) (total : TotalBuilt v) (slashings : SlashingsBuilt v)
    (pubkeys : PubkeysBuilt v) (bits : BitsShaped v) (progressive : ProgressiveCurrent v) (slot : Nat) : LoadedKeep slot v :=
  ⟨⟨caches, bits, .inr total, progressive, fun _ _ => slashings⟩, fun _ _ => pubkeys⟩

/-- After some of the slots, the state can still be loaded. -/
theorem LoadedKeep.after {slot : Nat} {v : View f} {w : AnyView} (keep : LoadedKeep slot v) (give : SlotsGive v w) :
    LoadedKeep slot w.view := by
  refine ⟨keep.slots.after give, fun gloas late => ?_⟩
  have := give.later
  by_cases turn : v.slot.val / 32 < w.view.slot.val / 32
  · exact (give.built turn).2
  · exact give.pubkeys (keep.pubkeys ((give.live (by omega)).symm.trans gloas) (by omega))

/-! ## The three cases -/

/-- A root that is not the empty one of a new header. -/
def NotEmpty (r : Root) : Prop := r ≠ Vector.replicate 32 0

/-- The first slot writes the root of the state into the latest header, and no later slot changes it. -/
theorem header_after_slots {checks : SignatureChecks} : ∀ {count : Nat} {s t : ForkedBeaconState Preset.mainnet},
    advanceSlotsAcross config checks count s = .ok t →
    NotEmpty s.state.latestBlockHeader.stateRoot ∨ (0 < count ∧ ∀ r, SszType.hashTreeRoot s.state = .ok r → NotEmpty r) →
    NotEmpty t.state.latestBlockHeader.stateRoot
  | 0, s, t, ok, start => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at ok
    rw [← ok]
    exact start.resolve_right (by omega)
  | count + 1, s, t, ok, start => by
    simp only [advanceSlotsAcross, bind_ok_iff] at ok
    obtain ⟨next, nextOk, rest⟩ := ok
    refine header_after_slots rest (.inl ?_)
    obtain ⟨-, -, -, r, hashed, header⟩ := advanceSlotAcross_cases nextOk
    rw [header]
    split
    · rename_i empty
      exact start.elim (fun filled => absurd empty filled) fun given => given.2 r hashed
    · rename_i filled
      exact filled

theorem headerRooted_of (v : View f) (filled : NotEmpty v.abs.latestBlockHeader.stateRoot) : HeaderRooted v := by
  intro empty
  refine filled (Eq.trans ?_ ((root_eq_zero v.latest_block_header.state_root).mpr empty))
  cases f <;> rfl

/-- How the state `x` that the import loads comes from the state `s` right after the parent. `stateRoot` is the root in the block
of the parent. -/
structure ImportFrom (config : Config) (s : ForkedBeaconState Preset.mainnet) (x : AnyView) (stateRoot : B256) : Prop where
  /-- The root in the block of the parent is the one of its state: the import of the parent has compared them. -/
  right : SszType.hashTreeRoot s.state = .ok (root stateRoot)
  /-- A real root is not zero, but no proof can say so. -/
  nonzero : stateRoot.val ≠ List.replicate 32 0#u8
  /-- It is that state, or it is ahead by one slot or more. -/
  state : x.forked = s ∨ processSlotsAcross config .bls s x.view.abs.slot = .ok x.forked

/-- The cheap state of the bulk check, and the full state of the block. -/
structure Loaded (config : Config) (slot : Consensus.Slot) (w u : AnyView) : Prop where
  signing : SignatureState config slot w u.forked
  advanced : Advanced slot u
  pubkeys : u.live = .gloas → PubkeysBuilt u.view

/-- **The cheap state and the slots, from each of the three states.** If the slots of the spec fail, the import returns an error
before it checks a signature. `y` is the loaded state with some more caches. -/
theorem import_slots (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {s : ForkedBeaconState Preset.mainnet} {x : AnyView} {slot parentSlot : types.core.slot_epoch.Slot} {stateRoot : B256}
    (keep : LoadedKeep (u64 slot).toNat x.view) (held : ChainSpecState config s) (needs : SlotsNeeds config budget scoreBound s (u64 slot))
    (later : s.state.slot < u64 slot) (loaded : ImportFrom config s x stateRoot) (order : x.view.slot.val ≤ slot.val)
    (parent : s.state.slot = u64 parentSlot) :
    (∃ w y u : AnyView,
      signature_state_cached cache x.state (knownRoot parentSlot x.view.slot stateRoot) slot spec = ok (.Ok w.state, y.state) ∧
      y.forked = x.forked ∧
      importSlots cache parentSlot stateRoot spec (slot.val - x.view.slot.val) y.state = ok (.Ok (), u.state) ∧
      processSlotsAcross config .bls s (u64 slot) = .ok u.forked ∧
      (x.forked = u.forked ∨ processSlotsAcross config .bls x.forked (u64 slot) = .ok u.forked) ∧ Loaded config (u64 slot) w u) ∨
    (∃ e after err,
      signature_state_cached cache x.state (knownRoot parentSlot x.view.slot stateRoot) slot spec = ok (.Err e, after) ∧
      processSlotsAcross config .bls s (u64 slot) = .error err) := by
  simp only [signature_state_cached_eq]
  -- With slots left, from a state `x` of the chain and a root that is good for it.
  have go : ∀ (r : B256) (known : Option B256), SlotsState config (u64 slot).toNat x → SlotsNeeds config budget scoreBound x.forked (u64 slot) →
      x.forked.state.slot < u64 slot → HeaderGiven x.view x.view.abs r → parentSlot.val ≤ x.view.slot.val →
      (x.view.slot.val = parentSlot.val → SszType.hashTreeRoot x.forked.state = .ok (root stateRoot)) →
      signature_state_mainnet x.state known slot spec = signature_state_mainnet x.state (some r) slot spec →
      (∃ w y u : AnyView, signature_state_mainnet x.state known slot spec = ok (.Ok w.state, y.state) ∧ y.forked = x.forked ∧
        importSlots cache parentSlot stateRoot spec (slot.val - x.view.slot.val) y.state = ok (.Ok (), u.state) ∧
        processSlotsAcross config .bls x.forked (u64 slot) = .ok u.forked ∧
        (x.forked = u.forked ∨ processSlotsAcross config .bls x.forked (u64 slot) = .ok u.forked) ∧ Loaded config (u64 slot) w u) ∨
      (∃ e after err, signature_state_mainnet x.state known slot spec = ok (.Err e, after) ∧
        processSlotsAcross config .bls x.forked (u64 slot) = .error err) := by
    intro r known state needs later given order first cheap
    rcases signature_state_mainnet_corr setting ready state needs later given with
      ⟨_, t, signing, walked, w, y, rfl, signer, more⟩ | ⟨_, err, signing, walked, e, rfl⟩
    · have here : y.view.slot.val = x.view.slot.val := by
        have := congrArg (fun forked => forked.state.slot.toNat) more.forked
        simp only [AnyView.forked, View.abs_slot, u64_toNat] at this
        exact this
      have later : y.view.slot.val < slot.val := by
        have : x.view.abs.slot < u64 slot := later
        rw [UInt64.lt_iff_toNat_lt, View.abs_slot, u64_toNat, u64_toNat] at this
        omega
      rcases importSlots_corr setting (areaSteps setting) ready cache (parentSlot := parentSlot) (stateRoot := stateRoot) (more.chain state)
          (by rw [more.forked]; exact needs) later (by omega) (fun same => by
            have := first (here.symm.trans same)
            rw [← more.forked] at this
            exact this) with
        ⟨_, t2, ran, walked2, u, rfl, rfl, advanced, give⟩ | ⟨_, err, -, walked2, -⟩
      · have filled : u.live = .gloas → PubkeysBuilt u.view := by
          have live : y.live = x.live := Live.fork_injective (congrArg ForkedBeaconState.fork more.forked)
          have reached : u.view.slot.val = (u64 slot).toNat := by rw [← advanced.slot, View.abs_slot, u64_toNat]
          have := give.later
          intro gloas
          by_cases turn : y.view.slot.val / 32 < u.view.slot.val / 32
          · exact (give.built turn).2
          · exact give.pubkeys (more.pubkeys (keep.pubkeys (live.symm.trans ((give.live (by omega)).symm.trans gloas)) (by omega)))
        rw [more.forked, walked] at walked2
        obtain rfl := Except.ok.inj walked2
        rw [here] at ran
        exact .inl ⟨w, y, u, cheap.trans signing, more.forked, ran, walked, .inr walked, signer, advanced, filled⟩
      · rw [more.forked, walked] at walked2
        cases walked2
    · exact .inr ⟨e, _, err, cheap.trans signing, walked⟩
  obtain ⟨right, nonzero, same | slots⟩ := loaded
  · subst same
    have here : x.view.slot.val = parentSlot.val := by
      have := congrArg UInt64.toNat parent
      rw [show x.forked.state.slot = u64 x.view.slot from View.abs_slot x.view, u64_toNat, u64_toNat] at this
      exact this
    rw [knownRoot, ite_eq_left here]
    exact go stateRoot _ ⟨keep.slots, held⟩ needs later (.inr ⟨right, nonzero⟩) (Nat.le_of_eq here.symm) (fun _ => right) rfl
  · have rooted : HeaderRooted x.view := by
      have walked := slots
      simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at walked
      obtain ⟨_, before, walked⟩ := walked
      have before := UInt64.lt_iff_toNat_lt.mp before
      refine headerRooted_of _ (header_after_slots walked (.inr ⟨by omega, fun r hashed => ?_⟩))
      cases right.symm.trans hashed
      exact fun empty => nonzero ((root_eq_zero stateRoot).mp empty)
    have ahead : s.state.slot < x.view.abs.slot := by
      have first := slots
      simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at first
      obtain ⟨_, later, _⟩ := first
      exact later
    have after : parentSlot.val < x.view.slot.val := by
      have := UInt64.lt_iff_toNat_lt.mp ahead
      rwa [parent, View.abs_slot, u64_toNat, u64_toNat] at this
    have apart : ¬ x.view.slot.val = parentSlot.val := by omega
    rw [knownRoot, ite_eq_right apart]
    have notHeze : x.live.fork < .hegota := by cases x.live <;> decide
    by_cases left : x.view.slot.val < slot.val
    · -- Some slots are left.
      have middle : x.view.abs.slot < u64 slot := by
        rw [UInt64.lt_iff_toNat_lt, View.abs_slot, u64_toNat, u64_toNat]; exact left
      have needsX := needs.after held slots
      have heldX : ChainSpecState config x.forked := held.after_slots (needs.earlier (Nat.le_of_lt (UInt64.lt_iff_toNat_lt.mp middle))) notHeze slots
      rw [processSlotsAcross_split slots middle]
      refine go Bulk.zeroRoot _ ⟨keep.slots, heldX⟩ needsX middle (.inl rooted) (Nat.le_of_lt after) (fun here => absurd here apart)
        (signature_state_mainnet_none x.view rooted ?_ slot)
      have := UInt64.le_iff_toNat_le.mp heldX.carried.header
      have header : x.forked.state.latestBlockHeader.slot = u64 x.view.latest_block_header.slot := by
        obtain ⟨live, z⟩ := x
        cases live <;> rfl
      rw [header, show x.forked.state.slot = u64 x.view.slot from View.abs_slot x.view, u64_toNat, u64_toNat] at this
      exact this
    · -- The state is at the slot of the block.
      obtain rfl : x.view.slot = slot := UScalar.eq_of_val_eq (by omega)
      rw [View.abs_slot] at slots
      have heldX : ChainSpecState config x.forked := held.after_slots needs notHeze slots
      obtain ⟨live, z⟩ := x
      have epoch : getCurrentEpoch z.abs = computeEpochAtSlot Preset.mainnet (u64 z.slot) := by rw [← View.abs_slot]; rfl
      have few : registryLoad z.abs ≤ 2 ^ 24 := (needs.after held slots).few
      obtain ⟨w₁, w₂, run₁, run₂, from₂, same, more, filled, both⟩ := build_both_ok setting z (ChainSpecState.registryFits heldX few) keep.slots
      have keep' := more _ keep.slots
      have unmoved : AnyView.forked ⟨live, w₂⟩ = AnyView.forked ⟨live, z⟩ := by simp only [AnyView.forked, same]
      have moved : ({ w₂.abs with slot := u64 z.slot } : BeaconState Preset.mainnet live.fork) = w₂.abs := by
        rw [same, ← View.abs_slot]
      refine .inl ⟨⟨live, w₂⟩, ⟨live, w₂⟩, ⟨live, w₂⟩, ?_, unmoved, ?_, ?_, .inl unmoved.symm, ⟨both, keep', ?_⟩, ?_, fun gloas => filled (keep.pubkeys gloas (Nat.le_of_eq (by rw [u64_toNat])))⟩
      · show signature_state_mainnet z.state none z.slot spec = _
        simp [signature_state_mainnet, types.state.beacon_state.Clone.clone, lh, epoch, run₁, run₂]
        rfl
      · show importSlots cache parentSlot stateRoot spec (z.slot.val - z.slot.val) w₂.state = _
        rw [Nat.sub_self]
        rfl
      · show processSlotsAcross config .bls s (u64 z.slot) = .ok ⟨live.fork, w₂.abs⟩
        rw [same]; exact slots
      · refine ⟨by rw [← epoch]; exact congrArg getCurrentEpoch same, w₂.abs, rfl, by rw [same, View.abs_slot],
          ⟨rfl, rfl, rfl, rfl⟩, ?_⟩
        show SignsLike config { w₂.abs with slot := u64 z.slot } w₂.abs
        rw [moved]
        exact ⟨fun _ => .rfl, fun _ => .rfl, fun _ => .rfl, fun _ => .rfl⟩
      · exact ⟨by show w₂.abs.slot = _; rw [same, View.abs_slot], keep'.caches, keep'.bits, keep'.progressive, keep'.total⟩

end LeanLh.Refines
