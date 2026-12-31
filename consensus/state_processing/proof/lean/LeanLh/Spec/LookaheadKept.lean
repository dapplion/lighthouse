module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Proofs.Transition.LookaheadActive
public import EthLib.Consensus.Proofs.Transition.ProposerLookahead
public import EthLib.Consensus.Transition.StateTransition

/-!
# `LookaheadActive` across the slots before a block

EthLib proves the invariant along a run from genesis, and keeps its lemmas for one step private.
The first section copies those lemmas, so the names stay in EthLib's namespace.

Source: `Refines/LookaheadKept.lean` of the Silver proof.
-/

@[expose] public section

namespace EthLib.Consensus

open Base

variable {preset : Preset} {fork : Base.Fork} {config : Config} {checks : SignatureChecks}

/-- An epoch in the lookahead is no later than the fixed epoch, one epoch on. -/
theorem lookahead_le_fixed (covers : preset.MIN_SEED_LOOKAHEAD.toNat + 1 ≤
      preset.MAX_SEED_LOOKAHEAD.toNat)
    {state : BeaconState preset fork} {k : Nat}
    (inside : k < (preset.MIN_SEED_LOOKAHEAD.toNat + 1) * preset.SLOTS_PER_EPOCH.toNat)
    {epoch : Epoch} (shift : Nat)
    (he : epoch.toNat = (getCurrentEpoch state).toNat + shift + k / preset.SLOTS_PER_EPOCH.toNat)
    (small : shift ≤ 1) : epoch ≤ activityFixedEpoch state := by
  -- The steps keep activity up to the current epoch plus `MAX_SEED_LOOKAHEAD`.
  --
  -- That bound covers the whole lookahead.
  rw [UInt64.le_iff_toNat_le, activityFixedEpoch_toNat]
  have div : k / preset.SLOTS_PER_EPOCH.toNat < preset.MIN_SEED_LOOKAHEAD.toNat + 1 :=
    Nat.div_lt_of_lt_mul (by rw [Nat.mul_comm]; exact inside)
  have := epoch.toNat_lt
  generalize k / preset.SLOTS_PER_EPOCH.toNat = q at he div
  omega

/-- A state of the same epoch and lookahead, with the activity of the first, keeps the invariant. -/
theorem LookaheadActive.keep {s t : BeaconState preset fork}
    (covers : preset.MIN_SEED_LOOKAHEAD.toNat + 1 ≤ preset.MAX_SEED_LOOKAHEAD.toNat)
    (h : LookaheadActive s) (epoch : getCurrentEpoch t = getCurrentEpoch s)
    (look : t.proposerLookahead = s.proposerLookahead)
    (kept : ActiveKept (activityFixedEpoch s) s t) : LookaheadActive t := by
  intro fulu k inside e he
  rw [epoch] at he
  rw [look, kept e (lookahead_le_fixed covers inside 0 (by simpa using he) (Nat.zero_le _))]
  exact h fulu k inside e he

/-- A block keeps the invariant. -/
theorem LookaheadActive.processBlock
    (covers : preset.MIN_SEED_LOOKAHEAD.toNat + 1 ≤ preset.MAX_SEED_LOOKAHEAD.toNat)
    {engine : ExecutionEngine preset fork} {state after : BeaconState preset fork}
    {block : BeaconBlock preset fork} (h : LookaheadActive state)
    (ok : Consensus.processBlock config checks engine state block = .ok after) :
    LookaheadActive after :=
  -- Every step other than the upgrade to Fulu and the epoch step keeps the lookahead.
  h.keep covers (by simp only [getCurrentEpoch, (frame_processBlock ok).slot])
    (processBlock_proposerLookahead ok) (activeKept_processBlock ok)

/-- The upgrade to Fulu draws the lookahead from its own registry, so it starts the invariant. -/
theorem LookaheadActive.upgradeToFulu {pre : BeaconState preset .pectra}
    {post : BeaconState preset .fusaka} (ok : Consensus.upgradeToFulu config pre = .ok post) :
    LookaheadActive post := by
  simp only [Consensus.upgradeToFulu, bind_ok_iff, liftAccessor_ok, pure, Except.pure,
    Except.ok.injEq] at ok
  obtain ⟨lookahead, drawn, rfl⟩ := ok
  intro _ k inside e he
  obtain ⟨epoch, proposers, epochNat, computed, member⟩ :=
    initializeProposerLookahead_drawn drawn k inside
  obtain rfl : e = epoch := UInt64.toNat_inj.mp (by rw [he, epochNat]; rfl)
  obtain ⟨validator, found, active⟩ := getBeaconProposerIndices_active computed _ member
  exact isActiveAt_eq_true_iff.mpr ⟨validator, found, active⟩

/-- A slot keeps the invariant. -/
theorem LookaheadActive.advanceSlot
    (covers : preset.MIN_SEED_LOOKAHEAD.toNat + 1 ≤ preset.MAX_SEED_LOOKAHEAD.toNat)
    {state after : BeaconState preset fork} (h : LookaheadActive state)
    (ok : Consensus.advanceSlot config checks state = .ok after) : LookaheadActive after := by
  obtain ⟨run, rfl⟩ := advanceSlot_steps ok
  obtain ⟨_, cachedEq⟩ := processSlot_ok run.cachedOk
  have epochedOk := run.epochedOk
  rw [cachedEq] at epochedOk
  obtain ⟨end_, epochedOk⟩ | ⟨inner, same⟩ := processEpochIfLastSlot_cases epochedOk
  · intro fulu k inside e he
    obtain ⟨m, looked, mSlot, mLook, draw, validators, lookEq, -⟩ :=
      processEpoch_lookahead_cut fulu epochedOk
    -- The epoch step shifts the lookahead by one epoch.
    --
    -- It draws the new last epoch from the registry.
    obtain ⟨ahead, last, aheadEq, drawn, spec⟩ := processProposerLookahead_spec draw
    have positive : 0 < preset.SLOTS_PER_EPOCH.toNat :=
      Nat.pos_of_ne_zero fun zero => by simp [zero] at inside
    have epochNext :
        (getCurrentEpoch run.result).toNat =
        (getCurrentEpoch state).toNat + 1 := by
      simp only [getCurrentEpoch_toNat]
      exact nextSlot_epoch_of_boundary run.next_toNat end_
    have kept : ActiveKept (activityFixedEpoch state) state
        run.result :=
      (ActiveKept.of_validators rfl _).trans
        ((activeKept_processEpoch epochedOk).trans (ActiveKept.of_validators rfl _))
    rw [show run.result.proposerLookahead fulu =
      looked.proposerLookahead fulu from congrFun lookEq fulu, spec k inside]
    split
    · rename_i shifted
      rw [show m.proposerLookahead fulu = state.proposerLookahead fulu from congrFun mLook fulu,
        kept e (lookahead_le_fixed covers inside 1 (by rw [he, epochNext]) (Nat.le_refl _))]
      exact h fulu (k + preset.SLOTS_PER_EPOCH.toNat) shifted e (by
        rw [Nat.add_div_right _ positive, he, epochNext]; omega)
    · rename_i unshifted
      have curM : (getCurrentEpoch m).toNat = (getCurrentEpoch state).toNat := by
        simp only [getCurrentEpoch_toNat, mSlot]
      have top : k / preset.SLOTS_PER_EPOCH.toNat = preset.MIN_SEED_LOOKAHEAD.toNat :=
        Nat.div_eq_of_lt_le (by
          have := unshifted
          simp only [Nat.not_lt, Nat.add_mul, Nat.one_mul] at this
          omega) inside
      obtain rfl : e = ahead := UInt64.toNat_inj.mp (by
        rw [he, epochNext, top, aheadEq, curM]
        omega)
      rw [isActiveAt_eq_true_iff,
        show run.result.validators.data =
          m.validators.data from validators]
      exact getBeaconProposerIndices_active drawn _ (by simp)
  · rw [AdvanceSlotRun.result, same]
    refine h.keep covers (UInt64.toNat_inj.mp ?_) rfl (ActiveKept.of_validators rfl _)
    simp only [getCurrentEpoch_toNat]
    exact nextSlot_epoch_of_inside run.next_toNat inner

/-- The upgrades keep the invariant, and Fulu starts it.

From Fulu, an upgrade copies the registry, the slot and the lookahead. -/
theorem LookaheadActive.upgradeNext {pre : ForkedBeaconState preset}
    {post : {post : ForkedBeaconState preset // pre.fork < post.fork}}
    (h : LookaheadActive pre.state) (ok : upgradeNext config checks pre = .ok post) :
    LookaheadActive post.val.state := by
  by_cases early : .fusaka ≤ pre.fork
  · -- From Fulu, each entry and the validator it names are those of the state before.
    intro late k inside e he
    have held := h early k inside e (by
      rw [he]
      simp only [getCurrentEpoch, (upgradeFrame_upgradeNext ok).slot])
    rw [upgradeNext_proposerLookahead ok early]
    unfold isActiveAt at held ⊢
    rw [upgradeNext_validators_of_electra (Nat.le_trans (by decide) early) ok]
    exact held
  · -- Before Fulu, only the upgrade to Fulu reaches a fork with a lookahead.
    obtain ⟨fork, state⟩ := pre
    change ¬ .fusaka ≤ fork at early
    cases fork <;>
      simp only [Consensus.upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw,
        throwThe, MonadExceptOf.throw, reduceCtorEq] at ok <;>
      first
        | (obtain ⟨_, upgraded, rfl⟩ := ok
           first
             | exact LookaheadActive.upgradeToFulu upgraded
             | exact fun fulu => absurd fulu (by dsimp only; decide)
             | exact absurd (by decide) early)

/-- A step of a chain keeps the invariant. -/
theorem LookaheadActive.chainStep
    (covers : preset.MIN_SEED_LOOKAHEAD.toNat + 1 ≤ preset.MAX_SEED_LOOKAHEAD.toNat)
    {x y : ForkedBeaconState preset} (step : ChainStep config checks x y)
    (h : LookaheadActive x.state) : LookaheadActive y.state := by
  cases step with
  | slot ok =>
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp ok
    exact processUpgrades_induction (config := config) (checks := checks)
      (forked := ⟨x.fork, advanced⟩) (property := fun u => LookaheadActive u.state)
      (fun held stepOk => held.upgradeNext stepOk) (h.advanceSlot covers advancedOk) upgraded
  | block engine signed validated ok =>
    obtain ⟨blockRun, rfl⟩ := applySignedBlock_steps ok
    exact h.processBlock covers blockRun.processedOk

end EthLib.Consensus

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

theorem advanceSlotsAcross_lookaheadActive {config : Config} {checks : SignatureChecks} :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config checks count forked = .ok after → LookaheadActive forked.state →
      LookaheadActive after.state
  | 0, forked, after, computed, held => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ held
  | count + 1, forked, after, computed, held => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    exact advanceSlotsAcross_lookaheadActive rest
      (LookaheadActive.chainStep (by decide) (ChainStep.slot nextOk) held)

/-- The slots before a block keep `LookaheadActive`, with the upgrades on the way. -/
theorem processSlotsAcross_lookaheadActive {config : Config} {checks : SignatureChecks}
    {forked after : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot}
    (computed : processSlotsAcross config checks forked slot = .ok after) (held : LookaheadActive forked.state) :
    LookaheadActive after.state := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  exact advanceSlotsAcross_lookaheadActive advanced held

end LeanLh.Spec
