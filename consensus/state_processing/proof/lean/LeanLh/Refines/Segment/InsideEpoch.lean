module

public import LeanLh.Refines.Bulk.SignedParent
public import LeanLh.Refines.Bulk.SignedSlots
public import LeanLh.Refines.Bulk.UncheckedExecution
public import LeanLh.Refines.Slots.BlockSign

/-!
# What blocks and slots inside of one epoch keep

`InsideEpoch s t`: `t` is a state of the epoch of `s`, after slots and good blocks. A block can start the exit of a validator,
slash one, add a mix, change a withdrawal address, and put a new builder in the place of an old one. None of this changes who
signs in this epoch:

- an exit or a slashing sets an exit epoch that is after the next epoch, so the committees stay;
- a mix is only for the current epoch, and the committees read older mixes;
- the proposers, the committee of the payload, the sync committee and the fork change only at the start of an epoch;
- no block adds a validator, from Fulu on;
- a new builder has the current epoch as its deposit epoch, so it is not active yet (`BuilderKeysKept`).
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.Spec lean_entry

variable {fork : Base.Fork} {f : Live} {config : Config} {checks : SignatureChecks}

/-! ## The builders -/

section Builders

variable {s t u : BeaconState Preset.mainnet fork}

/-- A step that keeps the key and the deposit epoch of each builder. -/
theorem _root_.LeanLh.Spec.BuilderKeysKept.of_maps {gloas : .glamsterdam ≤ fork} (slot : t.slot = s.slot)
    (keys : (t.builders gloas).data.map (·.pubkey) = (s.builders gloas).data.map (·.pubkey))
    (epochs : (t.builders gloas).data.map (·.depositEpoch) = (s.builders gloas).data.map (·.depositEpoch)) :
    BuilderKeysKept gloas s t := by
  refine ⟨slot, fun i b found _ => ?_⟩
  have key := congrArg (·[i]?) keys
  have epoch := congrArg (·[i]?) epochs
  simp only [Array.getElem?_map, found, Option.map_some] at key epoch
  obtain ⟨b0, there, same⟩ := Option.map_eq_some_iff.mp key.symm
  rw [there, Option.map_some, Option.some.injEq] at epoch
  exact ⟨b0, there, same, epoch.symm⟩

theorem _root_.LeanLh.Spec.BuilderKeysKept.of_same {gloas : .glamsterdam ≤ fork} (slot : t.slot = s.slot)
    (same : t.builders = s.builders) : BuilderKeysKept gloas s t :=
  .of_maps slot (by rw [same]) (by rw [same])

theorem ActivityKept.deposits (h : ActivityKept s t) (gloas : .glamsterdam ≤ fork) :
    (t.builders gloas).data.map (·.depositEpoch) = (s.builders gloas).data.map (·.depositEpoch) := by
  have := congrArg (Array.map Prod.fst) (h.builders gloas)
  simpa [Array.map_map, Function.comp_def] using this

theorem activityKept_processBlockExecution {engine : ExecutionEngine Preset.mainnet fork}
    {body : BeaconBlockBody Preset.mainnet fork} {bellatrix : .bellatrix ≤ fork}
    (ran : processBlockExecution config checks engine s body bellatrix = .ok t) : ActivityKept s t :=
  processBlockExecution_of_writes ActivityKept (.refl s) (fun one two => one.trans two) activityKept_processWithdrawals
    (fun _ _ => .of_fields) ran

/-- The step writes no builder. -/
abbrev SameBuilders (s t : BeaconState Preset.mainnet fork) : Prop := t.builders = s.builders

theorem SameBuilders.foldlM {α ε : Type} {step : BeaconState Preset.mainnet fork → α → Except ε (BeaconState Preset.mainnet fork)}
    (each : ∀ s x t, step s x = .ok t → SameBuilders s t) {items : List α} (ran : items.foldlM step s = .ok t) :
    SameBuilders s t :=
  foldlM_ok_rel SameBuilders (fun _ => rfl) (fun one two => two.trans one) each ran

theorem SameBuilders.of_writes (writes : WritesRegistry s t) : SameBuilders s t := by
  obtain ⟨_, rfl⟩ := writes
  rfl

theorem sameBuilders_slashValidator {index : ValidatorIndex} {whistleblower : Option ValidatorIndex}
    (ran : slashValidator config s index whistleblower = .ok t) : SameBuilders s t := .of_writes (writesRegistry_slashValidator ran)

theorem sameBuilders_processAttesterSlashing {slashing : AttesterSlashing Preset.mainnet fork}
    (ran : processAttesterSlashing config checks s slashing = .ok t) : SameBuilders s t :=
  foldlM_slashIfSlashable_rel SameBuilders (fun _ => rfl) (fun one two => two.trans one)
    (fun _ _ slashed => sameBuilders_slashValidator slashed) (foldlM_slashIfSlashable_of_processAttesterSlashing ran)

theorem sameBuilders_processAttestation (altair : .altair ≤ fork) {parentSlot : Consensus.Slot} {attestation : Attestation Preset.mainnet fork}
    (ran : processAttestation config checks s parentSlot attestation = .ok t) : SameBuilders s t := by
  rw [processAttestation_of_altair altair] at ran
  obtain ⟨updated, _, _, raised, paid, written⟩ := processAttestationAltair_writes ran
  obtain ⟨_, _, rfl⟩ := increaseBalance_eq_ok_iff.mp paid
  rw [written]
  unfold setEpochParticipation
  split <;> rfl

theorem sameBuilders_processBlsToExecutionChange {signed : SignedBLSToExecutionChange}
    (ran : processBlsToExecutionChange config checks s signed = .ok t) : SameBuilders s t := by
  obtain ⟨run, rfl⟩ := processBlsToExecutionChange_ok ran
  exact .of_writes (writesRegistry_setValidator run.nextOk)

theorem sameBuilders_processExecutionRequests {body : BeaconBlockBody Preset.mainnet fork}
    {electra : .pectra ≤ fork ∧ fork < .glamsterdam} (ran : processExecutionRequests config s body electra = .ok t) :
    SameBuilders s t := by
  simp only [processExecutionRequests, bind_ok_iff, ← Array.foldlM_toList] at ran
  obtain ⟨_, deposits, _, withdrawals, consolidations⟩ := ran
  have one := SameBuilders.foldlM (fun _ _ _ ok => by obtain ⟨-, -, -, _, _, rfl⟩ := processDepositRequest_ok ok; rfl) deposits
  have two := SameBuilders.foldlM (fun _ _ _ ok => .of_writes (writesRegistry_processWithdrawalRequest ok)) withdrawals
  have three := SameBuilders.foldlM (fun _ _ _ ok => .of_writes (writesRegistry_processConsolidationRequest ok)) consolidations
  exact (three.trans two).trans one

theorem sameBuilders_processOperations (fulu : .fusaka ≤ fork) {body : BeaconBlockBody Preset.mainnet fork} {parentSlot : Consensus.Slot}
    (ran : processOperations config checks s body parentSlot = .ok t) : SameBuilders s t := by
  have altair : Fork.altair ≤ fork := Nat.le_trans (by decide) fulu
  have electra : Fork.pectra ≤ fork := Nat.le_trans (by decide) fulu
  have capella : Fork.shapella ≤ fork := Nat.le_trans (by decide) fulu
  have empty := processOperations_no_deposit fulu ran
  have proposers {items : List _} {s t : BeaconState Preset.mainnet fork}
      (ok : items.foldlM (processProposerSlashing config checks) s = .ok t) : SameBuilders s t :=
    .foldlM (fun _ _ _ ok => sameBuilders_slashValidator (slashValidator_of_processProposerSlashing ok)) ok
  have exits {items : List _} {s t : BeaconState Preset.mainnet fork}
      (ok : items.foldlM (processVoluntaryExit config checks) s = .ok t) : SameBuilders s t :=
    .foldlM (fun _ _ _ ok => .of_writes (writesRegistry_initiateValidatorExit (processVoluntaryExit_initiates ok))) ok
  by_cases gloas : .glamsterdam ≤ fork
  · obtain ⟨run, rfl⟩ := processOperations_steps_of_gloas gloas ran
    have votes := SameBuilders.foldlM (fun s _ _ ok => by
      simp only [processPayloadAttestation, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
      obtain ⟨_, _, _, _, _, _, _, _, _, _, rfl⟩ := ok
      rfl) run.payloadAttestedOk
    exact votes.trans ((SameBuilders.foldlM (fun _ _ _ ok => sameBuilders_processBlsToExecutionChange ok) run.changedOk).trans
      ((exits run.exitedOk).trans ((SameBuilders.foldlM (fun _ _ _ ok => sameBuilders_processAttestation altair ok) run.attestedOk).trans
        ((SameBuilders.foldlM (fun _ _ _ ok => sameBuilders_processAttesterSlashing ok) run.attesterSlashedOk).trans
          (proposers run.proposerSlashedOk)))))
  · have none : (body.deposits (Nat.lt_trans (Nat.lt_of_not_le gloas) (by decide))).data = #[] :=
      Array.eq_empty_of_size_eq_zero (empty _)
    simp only [processOperations, gloas, ↓reduceDIte, none, electra, processBlsToExecutionChanges, capella, bind_ok_iff,
      ← Array.foldlM_toList, List.foldlM_nil, pure, Except.pure, Except.ok.injEq, exists_eq_left'] at ran
    obtain ⟨_, -, _, -, _, slashed, _, attesters, _, attested, _, left, _, changes, requests⟩ := ran
    exact (sameBuilders_processExecutionRequests requests).trans
      ((SameBuilders.foldlM (fun _ _ _ ok => sameBuilders_processBlsToExecutionChange ok) changes).trans
      ((exits left).trans ((SameBuilders.foldlM (fun _ _ _ ok => sameBuilders_processAttestation altair ok) attested).trans
        ((SameBuilders.foldlM (fun _ _ _ ok => sameBuilders_processAttesterSlashing ok) attesters).trans (proposers slashed)))))

theorem sameBuilders_processBlockHeader {block : BeaconBlock Preset.mainnet fork} (ran : processBlockHeader s block = .ok t) :
    SameBuilders s t := by
  obtain ⟨_, _, rfl⟩ := processBlockHeader_eq ran
  rfl

theorem sameBuilders_processRandao {body : BeaconBlockBody Preset.mainnet fork}
    (ran : processRandao config checks s body = .ok t) : SameBuilders s t := by
  obtain ⟨_, rfl⟩ := processRandao_eq ran
  rfl

theorem sameBuilders_processEth1Data {before : fork < .hegota} {body : BeaconBlockBody Preset.mainnet fork}
    (ran : processEth1Data before s body = .ok t) : SameBuilders s t := by
  obtain ⟨_, _, rest⟩ := processEth1Data_eq ran
  rw [← rest]

theorem sameBuilders_processSyncAggregate {altair : .altair ≤ fork} {aggregate : SyncAggregate Preset.mainnet}
    (ran : processSyncAggregate config checks s altair aggregate = .ok t) : SameBuilders s t := by
  obtain ⟨_, rfl⟩ := processSyncAggregate_eq ran
  rfl

end Builders

/-! ## One block -/

/-- The steps after the header change no signer, and keep the key and the deposit epoch of each builder. -/
theorem signerStep_afterHeader {s t : BeaconState Preset.mainnet f.fork} {body : BeaconBlockBody Preset.mainnet f.fork}
    {parentSlot : Consensus.Slot} (ran : afterHeader config s body parentSlot = .ok t) :
    SignerStep s t ∧ ∀ gloas, (t.builders gloas).data.map (·.depositEpoch) = (s.builders gloas).data.map (·.depositEpoch) := by
  simp only [afterHeader, bind_ok_iff] at ran
  obtain ⟨a, execution, b, randao, c, eth1, d, operations, sync⟩ := ran
  have one := (signerStep_processBlockExecution execution).trans (signerStep_processRandao randao)
  have two := (signerStep_processEth1Data eth1).trans (signerStep_processOperations (fulu_le f) operations)
  refine ⟨(one.trans two).trans (signerStep_processSyncAggregate sync), fun gloas => ?_⟩
  have same : t.builders = a.builders := (sameBuilders_processSyncAggregate sync).trans
    ((sameBuilders_processOperations (fulu_le f) operations).trans ((sameBuilders_processEth1Data eth1).trans
      (sameBuilders_processRandao randao)))
  rw [same]
  exact (activityKept_processBlockExecution execution).deposits gloas

/-- A good block changes no signer of its epoch. -/
theorem signerFields_processBlock {s t : BeaconState Preset.mainnet f.fork} {block : BeaconBlock Preset.mainnet f.fork}
    (ran : processBlock config .bls (.constant true) s block = .ok t) :
    SignerFields s t ∧ ∀ gloas, BuilderKeysKept gloas s t := by
  rw [processBlock_parts] at ran
  obtain ⟨u, parent, ran⟩ := bind_ok_iff.mp ran
  obtain ⟨headed, header, rest⟩ := bind_ok_iff.mp ran
  have one := parentStep_part parent
  have two := signerStep_processBlockHeader header
  obtain ⟨three, deposits⟩ := signerStep_afterHeader rest
  have later := two.trans three
  refine ⟨one.toSignerFields.trans later.toSignerFields, fun gloas => ?_⟩
  have first : BuilderKeysKept gloas s u := by
    simp only [parentPart, gloas, ↓reduceDIte] at parent
    exact builderKeysKept_parentPayload parent
  exact first.trans (.of_maps later.slot (later.builders gloas)
    ((deposits gloas).trans (by rw [sameBuilders_processBlockHeader header])))

/-! ## The relation -/

/-- `t` is a state of the epoch of `s`, after slots and good blocks. -/
structure InsideEpoch (s t : BeaconState Preset.mainnet fork) : Prop where
  epoch : getCurrentEpoch t = getCurrentEpoch s
  signers : SignerFields { s with slot := t.slot } t
  /-- Exits and slashings leave this epoch and the next ones as they are. -/
  active : ActiveKept (activityFixedEpoch s) s t
  finalized : t.finalizedCheckpoint = s.finalizedCheckpoint
  builders : ∀ gloas, BuilderKeysKept gloas { s with slot := t.slot } t

section Relation

variable {s t u : BeaconState Preset.mainnet fork}

theorem InsideEpoch.refl (s : BeaconState Preset.mainnet fork) : InsideEpoch s s :=
  ⟨rfl, .refl s, .refl _ _, rfl, fun _ => .refl s⟩

/-- The slot of both states can change inside of the epoch. -/
theorem SignerFields.with_slot (h : SignerFields s t) {slot : Consensus.Slot} (epoch : computeEpochAtSlot Preset.mainnet slot = getCurrentEpoch s) :
    SignerFields { s with slot := slot } { t with slot := slot } := by
  have same : getCurrentEpoch { s with slot := slot } = getCurrentEpoch s := epoch
  exact ⟨rfl, h.genesis, h.versions, h.keys, h.lookahead, h.committee, h.window,
    by rw [same]; exact fun epoch le i => h.active epoch le i, by rw [same]; exact fun epoch other => h.mixes epoch other⟩

theorem _root_.LeanLh.Spec.BuilderKeysKept.with_slot {gloas : .glamsterdam ≤ fork} (h : BuilderKeysKept gloas s t) {slot : Consensus.Slot}
    (epoch : computeEpochAtSlot Preset.mainnet slot = getCurrentEpoch s) :
    BuilderKeysKept gloas { s with slot := slot } { t with slot := slot } :=
  ⟨rfl, fun i b found older => h.2 i b found (by rw [← epoch]; exact older)⟩

theorem InsideEpoch.trans (one : InsideEpoch s t) (two : InsideEpoch t u) : InsideEpoch s u where
  epoch := two.epoch.trans one.epoch
  signers := by
    have moved := one.signers.with_slot (slot := u.slot) (two.epoch.trans one.signers.epoch)
    exact moved.trans two.signers
  active := by
    have fixed : activityFixedEpoch t = activityFixedEpoch s := by simp only [activityFixedEpoch, one.epoch]
    exact one.active.trans (fixed ▸ two.active)
  finalized := two.finalized.trans one.finalized
  builders := fun gloas => by
    have moved := (one.builders gloas).with_slot (slot := u.slot) (two.epoch.trans one.signers.epoch)
    exact moved.trans (two.builders gloas)

/-- Slots inside of the epoch. -/
theorem InsideEpoch.of_slots {slot : Consensus.Slot} (epoch : computeEpochAtSlot Preset.mainnet slot = getCurrentEpoch s)
    (ran : processSlots config checks s slot = .ok t) : InsideEpoch s t := by
  obtain ⟨later, reached⟩ := processSlots_slot ran
  obtain ⟨fields, builders⟩ := signerFields_processSlots epoch ran
  have advanced := ran
  simp only [processSlots, bind_ok_iff, ensure_ok_iff] at advanced
  obtain ⟨_, _, advanced⟩ := advanced
  have later := UInt64.lt_iff_toNat_lt.mp later
  have same := congrArg UInt64.toNat epoch
  simp only [computeEpochAtSlot, getCurrentEpoch, UInt64.toNat_div, show Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 from rfl] at same
  obtain ⟨w, written⟩ := advanceSlots_inside _
    (by rw [show s.slot.toNat + (slot.toNat - s.slot.toNat) = slot.toNat by omega]; exact same) advanced
  refine ⟨by rw [← epoch, getCurrentEpoch, reached], by rw [reached]; exact fields, ?_, ?_, fun gloas => .of_same rfl builders⟩
  · rw [written]
    exact .of_validators rfl _
  · rw [written]

end Relation

/-- A good block. -/
theorem InsideEpoch.of_block {s t : BeaconState Preset.mainnet f.fork} {block : BeaconBlock Preset.mainnet f.fork}
    (ran : processBlock config .bls (.constant true) s block = .ok t) : InsideEpoch s t := by
  obtain ⟨fields, builders⟩ := signerFields_processBlock ran
  have same : { s with slot := t.slot } = s := by rw [fields.slot]
  exact ⟨fields.epoch, by rw [same]; exact fields, activeKept_processBlock ran, (frame_processBlock ran).finalized,
    fun gloas => by rw [same]; exact builders gloas⟩

end LeanLh.Refines.Bulk
