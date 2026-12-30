module

public import LeanLh.Refines.Signatures.SyncKeys
public import LeanLh.Spec.SlotsWalk
import EthLib.Consensus.Proofs.SyncCommittee
import EthLib.Consensus.Proofs.Transition.Upgrade
import LeanLh.Spec.SyncCommitteesKept

/-!
# The aggregate key of each sync committee is the sum of its keys, along a chain

`SyncKeysOk` is the statement for one committee. An epoch that starts a new period makes the next committee current,
and draws the new next one with `getNextSyncCommittee`, which sums the keys. All other steps keep both committees.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus LeanLh.Refines.Signatures

variable {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- `SyncKeysOk` holds of the current and of the next sync committee. It says nothing before Altair. -/
def SyncCommitteesOk (s : BeaconState Preset.mainnet fork) : Prop :=
  ∀ altair : .altair ≤ fork,
    SyncKeysOk (s.currentSyncCommittee altair).value ∧ SyncKeysOk (s.nextSyncCommittee altair).value

/-- The draw of the next sync committee gives the sum of its keys. -/
theorem syncKeysOk_getNextSyncCommittee {s : BeaconState Preset.mainnet fork} {committee : SyncCommittee Preset.mainnet}
    (ok : getNextSyncCommittee s = .ok committee) : SyncKeysOk committee := by
  obtain ⟨_, -, -, aggregate⟩ := getNextSyncCommittee_eq_ok_iff.mp ok
  exact mapError_ok_iff.mp aggregate

/-- A step that keeps both committees keeps the property. -/
theorem SyncCommitteesOk.of_kept {s t : BeaconState Preset.mainnet fork} (held : SyncCommitteesOk s)
    (current : t.currentSyncCommittee = s.currentSyncCommittee) (next : t.nextSyncCommittee = s.nextSyncCommittee) :
    SyncCommitteesOk t := by
  intro altair
  rw [current, next]
  exact held altair

/-- The update of the sync committees keeps the property. -/
theorem syncCommitteesOk_update {s t : BeaconState Preset.mainnet fork} {altair : .altair ≤ fork}
    (ok : processSyncCommitteeUpdates s altair = .ok t) (held : SyncCommitteesOk s) : SyncCommitteesOk t := by
  simp only [processSyncCommitteeUpdates, bind_ok_iff, liftAccessor_ok] at ok
  obtain ⟨_, _, ok⟩ := ok
  split at ok
  · simp only [bind_ok_iff, liftAccessor_ok, pure, Except.pure, Except.ok.injEq] at ok
    obtain ⟨committee, drawn, rfl⟩ := ok
    exact fun _ => ⟨(held altair).2, syncKeysOk_getNextSyncCommittee drawn⟩
  · cases ok
    exact held

/-- An epoch transition keeps the property. -/
theorem syncCommitteesOk_processEpoch {s t : BeaconState Preset.mainnet fork}
    (ok : processEpoch config checks s = .ok t) (held : SyncCommitteesOk s) : SyncCommitteesOk t := by
  by_cases altair : Fork.altair ≤ fork
  case neg => exact fun later => absurd later altair
  refine (processEpoch_trace ok).transport (fun a b => SyncCommitteesOk a → SyncCommitteesOk b) (fun _ => id)
    (fun one two => two ∘ one) (fun k _ a b computed => ?_) held
  have edge := EpochStage.action_cases.mp computed
  by_cases update : k = .syncCommittees
  · subst update
    simp only [EpochStage.Edge, altair, ↓reduceDIte] at edge
    exact syncCommitteesOk_update edge
  · have kept := syncCommittees_stage altair update edge
    exact fun before => before.of_kept kept.1 kept.2

/-- One slot, with its epoch transition, keeps the property. -/
theorem syncCommitteesOk_advanceSlot {s t : BeaconState Preset.mainnet fork}
    (ok : advanceSlot config checks s = .ok t) (held : SyncCommitteesOk s) : SyncCommitteesOk t := by
  obtain ⟨run, rfl⟩ := advanceSlot_steps ok
  obtain ⟨_, cachedEq⟩ := processSlot_ok run.cachedOk
  have cached : SyncCommitteesOk run.cached := by
    rw [cachedEq]
    exact held
  have epoched : SyncCommitteesOk run.epoched := by
    obtain ⟨_, epochOk⟩ | ⟨_, same⟩ := epochIfLast_cases run.epochedOk
    · exact syncCommitteesOk_processEpoch epochOk cached
    · rw [same]
      exact cached
  exact epoched

/-- The upgrade to Electra copies both committees. -/
theorem committees_upgradeToElectra {pre : BeaconState Preset.mainnet .dencun} {after : BeaconState Preset.mainnet .pectra}
    (computed : upgradeToElectra config pre = .ok after) (altair : .altair ≤ Fork.pectra) (before : .altair ≤ Fork.dencun) :
    after.currentSyncCommittee altair = pre.currentSyncCommittee before ∧
      after.nextSyncCommittee altair = pre.nextSyncCommittee before := by
  simp only [upgradeToElectra, bind_ok_iff] at computed
  obtain ⟨_, -, _, -, _, -, _, -, middle, queued, compounded⟩ := computed
  let Same (s t : BeaconState Preset.mainnet .pectra) : Prop :=
    t.currentSyncCommittee = s.currentSyncCommittee ∧ t.nextSyncCommittee = s.nextSyncCommittee
  have join {a b c : BeaconState Preset.mainnet .pectra} (one : Same a b) (two : Same b c) : Same a c :=
    ⟨two.1.trans one.1, two.2.trans one.2⟩
  have first := foldlM_ok_rel Same (fun _ => ⟨rfl, rfl⟩) join (fun s index t step => by
    simp only [queuePreActivation, bind_ok_iff, liftAccessor_ok, pure, Except.pure, Except.ok.injEq] at step
    obtain ⟨_, -, _, -, _, -, _, set₁, _, set₂, rfl⟩ := step
    obtain ⟨_, rfl⟩ := setBalance_ok set₁
    obtain ⟨_, rfl⟩ := setValidator_ok set₂
    exact ⟨rfl, rfl⟩) queued
  have second := foldlM_ok_rel Same (fun _ => ⟨rfl, rfl⟩) join (fun s index t step => by
    unfold queueCompoundingExcess at step
    split at step
    · split at step
      · obtain ⟨_, rfl⟩ := queueExcessActiveBalance_writes (liftAccessor_ok.mp step)
        exact ⟨rfl, rfl⟩
      · cases step
        exact ⟨rfl, rfl⟩
    · cases step
      exact ⟨rfl, rfl⟩) compounded
  have whole := join first second
  exact ⟨congrFun whole.1 altair, congrFun whole.2 altair⟩

/-- From Fulu, an upgrade keeps the property: it copies both committees. -/
theorem syncCommitteesOk_upgradeNext {pre : ForkedBeaconState Preset.mainnet}
    {post : {post : ForkedBeaconState Preset.mainnet // pre.fork < post.fork}} (fulu : .fusaka ≤ pre.fork)
    (ok : upgradeNext config checks pre = .ok post) (held : SyncCommitteesOk pre.state) :
    SyncCommitteesOk post.val.state := by
  obtain ⟨preFork, preState⟩ := pre
  dsimp only at fulu
  cases preFork <;>
    simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw, throwThe, MonadExceptOf.throw,
      reduceCtorEq] at ok
  all_goals try exact absurd fulu (by decide)
  · obtain ⟨_, upgraded, rfl⟩ := ok
    simp only [upgradeToGloas, bind_ok_iff] at upgraded
    obtain ⟨_, _, _, _, onboarded⟩ := upgraded
    obtain ⟨⟨_, _, rfl⟩, _⟩ := onboardBuildersFromPendingDeposits_spec onboarded
    exact fun _ => held (by dsimp only; decide)
  · obtain ⟨_, upgraded, rfl⟩ := ok
    obtain rfl := upgradeToHeze_ok_iff.mp upgraded
    exact fun _ => held (by dsimp only; decide)

/-- From Fulu, the slots before a block keep the property, across epochs and upgrades. -/
theorem syncCommitteesOk_processSlotsAcross {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (fulu : .fusaka ≤ s.fork) (ok : processSlotsAcross config checks s slot = .ok t)
    (held : SyncCommitteesOk s.state) : SyncCommitteesOk t.state :=
  (processSlotsAcross_walk (property := fun st => SyncCommitteesOk st.state)
    (fun _ step held => syncCommitteesOk_advanceSlot step held)
    (fun fulu _ step held => syncCommitteesOk_upgradeNext fulu step held) fulu ok held).2

/-- A block keeps the property. -/
theorem syncCommitteesOk_processBlock {s t : BeaconState Preset.mainnet fork}
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (ok : processBlock config checks engine s block = .ok t) (held : SyncCommitteesOk s) : SyncCommitteesOk t := by
  have kept := syncCommittees_processBlock ok
  exact held.of_kept kept.1 kept.2

end LeanLh.Spec
