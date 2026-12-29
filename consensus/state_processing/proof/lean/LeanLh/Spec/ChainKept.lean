module

public import EthLib.Consensus.Proofs.Transition.Totality.ChainRun

/-!
# EthLib's chain facts, in the shape the block theorems use

`ChainHolds` bounds what grows along a chain: the supply, the exit queue, the churn, the slashed balances.
EthLib proves that the slots before a block succeed from a state that has it, and that a block keeps it.
EthLib states the second over `stateTransitionAcross`.
The block theorems here run `processSlotsAcross`, then `processBlock`, so this file restates both for that shape.

Source: `Refines/ChainKept.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {config : Config} {fork bf : Fork}

/-- The slots before a block succeed from a state of a chain, and keep the facts of the chain. -/
theorem chainHolds_processSlotsAcross {start : RunStart} {step : BlockStep}
    {budget epochs lastEpoch startEpoch blocks : Nat} {s : BeaconState Preset.mainnet fork} {slot : Consensus.Slot}
    (conditions : ChainConditions Preset.mainnet config start step budget epochs lastEpoch)
    (fits : startEpoch + epochs ≤ lastEpoch)
    (holds : ChainHolds config start step budget startEpoch blocks s) (altair : .altair ≤ fork)
    (later : s.slot < slot) (within : slot.toNat / 32 ≤ startEpoch + epochs)
    (signers : SignersAtEnds config SignatureChecks.bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat))
    (draws : DrawsEnd config SignatureChecks.bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat))
    (sized : StatesSized config SignatureChecks.bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat)) :
    ∃ after, processSlotsAcross config SignatureChecks.bls ⟨fork, s⟩ slot = .ok after ∧
      ChainHolds config start step budget startEpoch blocks after.state :=
  ChainHolds.processSlotsAcross_exists_ok (forked := ⟨fork, s⟩) conditions fits holds later within signers draws
    sized (fun before => absurd altair (Nat.not_le_of_lt before))

/-- The slots and the block of one transition, as EthLib's transition with no validation of the result. -/
theorem stateTransitionAcross_of_parts {checks : SignatureChecks} {s : BeaconState Preset.mainnet fork}
    {st d : BeaconState Preset.mainnet bf} {engine : ExecutionEngine Preset.mainnet bf}
    {block : BeaconBlock Preset.mainnet bf} (signature : Cryptography.Bls.BLSSignature)
    (consensus : bf.consensus = bf)
    (slots : processSlotsAcross config checks ⟨fork, s⟩ block.slot = .ok ⟨bf, st⟩)
    (applied : processBlock config checks engine st block = .ok d) :
    stateTransitionAcross config checks engine ⟨fork, s⟩ ⟨block, signature⟩ false = .ok d := by
  unfold stateTransitionAcross
  rw [slots]
  show (if same : bf = bf ∧ bf.consensus = bf then
    applySignedBlock config checks engine (same.1 ▸ st) ⟨block, signature⟩ false
    else throw (.blockForkMismatch bf bf)) = .ok d
  rw [dite_eq_left ⟨rfl, consensus⟩]
  simp [applySignedBlock, checkBlockSignature, checkStateRoot, applied, bind, Except.bind, pure, Except.pure]

/-- One transition keeps the facts of a chain, with one more block and what the block spends moved into the start. -/
theorem chainHolds_after_transition {start : RunStart} {step : BlockStep} {limits : BlockLimits}
    {budget epochs lastEpoch startEpoch blocks : Nat} {s : BeaconState Preset.mainnet fork}
    {st d : BeaconState Preset.mainnet bf} {engine : ExecutionEngine Preset.mainnet bf}
    {block : BeaconBlock Preset.mainnet bf}
    (conditions : ChainConditions Preset.mainnet config start step budget epochs lastEpoch)
    (fits : startEpoch + epochs ≤ lastEpoch) (covers : step.Covers Preset.mainnet limits start budget epochs)
    (withdrawable : 0 < config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat)
    (holds : ChainHolds config start step budget startEpoch blocks s)
    (bounded : BlockBounded limits block.body) (spent : blockSpend block.body ≤ step.allowance)
    (within : block.slot.toNat / 32 ≤ startEpoch + epochs)
    (signers : SignersAtEnds config SignatureChecks.bls ⟨fork, s⟩ (block.slot.toNat - s.slot.toNat))
    (consensus : bf.consensus = bf)
    (slots : processSlotsAcross config SignatureChecks.bls ⟨fork, s⟩ block.slot = .ok ⟨bf, st⟩)
    (applied : processBlock config SignatureChecks.bls engine st block = .ok d) :
    ChainHolds config (start.spend (blockSpend block.body)) (step.spend (blockSpend block.body)) budget startEpoch
      (blocks + 1) d :=
  ChainHolds.of_stateTransitionAcross (forked := ⟨fork, s⟩) (signed := ⟨block, default⟩) conditions fits covers
    (by decide) withdrawable (by decide) holds bounded spent within signers
    (stateTransitionAcross_of_parts default consensus slots applied)

/-- The numbers that stay fixed along one chain of EthLib. -/
structure ChainFrame where
  limits : BlockLimits
  start : RunStart
  step : BlockStep
  budget : Nat
  epochs : Nat
  lastEpoch : Nat
  startEpoch : Nat

/-- EthLib's facts of a chain at one state, once the blocks so far spent `spent` of the allowance.

Only `within` and `holds` depend on the state or on what was spent. -/
structure ChainStart (config : Config) (frame : ChainFrame) (spent : ChainSpend)
    (s : BeaconState Preset.mainnet fork) : Prop where
  conditions : ChainConditions Preset.mainnet config frame.start frame.step frame.budget frame.epochs frame.lastEpoch
  fits : frame.startEpoch + frame.epochs ≤ frame.lastEpoch
  covers : frame.step.Covers Preset.mainnet frame.limits frame.start frame.budget frame.epochs
  withdrawable : 0 < config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat
  within : spent ≤ frame.step.allowance
  period : frame.lastEpoch + config.SHARD_COMMITTEE_PERIOD.toNat < 2 ^ 64
  withdrawals : Preset.mainnet.MAX_WITHDRAWALS_PER_PAYLOAD.toNat * (32 * (frame.lastEpoch + 1)) ≤ 2 ^ 64
  holds : ∃ blocks,
    ChainHolds config (frame.start.spend spent) (frame.step.spend spent) frame.budget frame.startEpoch blocks s

/-- A block inside the epochs of a chain has room for one payload of withdrawals at each slot up to its own. -/
theorem ChainStart.slotted {frame : ChainFrame} {spent : ChainSpend} {s : BeaconState Preset.mainnet fork}
    {slot : Consensus.Slot} (chain : ChainStart config frame spent s)
    (inside : slot.toNat / 32 ≤ frame.startEpoch + frame.epochs) :
    Preset.mainnet.MAX_WITHDRAWALS_PER_PAYLOAD.toNat * slot.toNat < 2 ^ 64 := by
  have fits := chain.fits
  have room := chain.withdrawals
  have payload : Preset.mainnet.MAX_WITHDRAWALS_PER_PAYLOAD.toNat = 16 := rfl
  rw [payload] at room ⊢
  omega

/-- The slots before a block succeed from a state of a chain. -/
theorem ChainStart.slots_ok {frame : ChainFrame} {spent : ChainSpend} {s : BeaconState Preset.mainnet fork}
    {slot : Consensus.Slot} (chain : ChainStart config frame spent s) (altair : .altair ≤ fork)
    (later : s.slot < slot) (inside : slot.toNat / 32 ≤ frame.startEpoch + frame.epochs)
    (signers : SignersAtEnds config SignatureChecks.bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat))
    (draws : DrawsEnd config SignatureChecks.bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat))
    (sized : StatesSized config SignatureChecks.bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat)) :
    ∃ after, processSlotsAcross config SignatureChecks.bls ⟨fork, s⟩ slot = .ok after := by
  obtain ⟨blocks, holds⟩ := chain.holds
  obtain ⟨after, computed, -⟩ := chainHolds_processSlotsAcross (chain.conditions.spend chain.within) chain.fits
    holds altair later inside signers draws sized
  exact ⟨after, computed⟩

/-- One transition keeps the facts of a chain, and adds what its block spends. -/
theorem ChainStart.after_transition {frame : ChainFrame} {spent : ChainSpend} {s : BeaconState Preset.mainnet fork}
    {st d : BeaconState Preset.mainnet bf} {engine : ExecutionEngine Preset.mainnet bf}
    {block : BeaconBlock Preset.mainnet bf} (chain : ChainStart config frame spent s)
    (bounded : BlockBounded frame.limits block.body)
    (spends : spent + blockSpend block.body ≤ frame.step.allowance)
    (inside : block.slot.toNat / 32 ≤ frame.startEpoch + frame.epochs)
    (signers : SignersAtEnds config SignatureChecks.bls ⟨fork, s⟩ (block.slot.toNat - s.slot.toNat))
    (consensus : bf.consensus = bf)
    (slots : processSlotsAcross config SignatureChecks.bls ⟨fork, s⟩ block.slot = .ok ⟨bf, st⟩)
    (applied : processBlock config SignatureChecks.bls engine st block = .ok d) :
    ChainStart config frame (spent + blockSpend block.body) d := by
  obtain ⟨blocks, holds⟩ := chain.holds
  obtain ⟨depositsLe, loadLe⟩ := spends
  simp only [ChainSpend.add_deposits, ChainSpend.add_load] at depositsLe loadLe
  have blockLe : blockSpend block.body ≤ (frame.step.spend spent).allowance := by
    simp only [BlockStep.spend, ChainSpend.le_def, ChainSpend.sub_deposits, ChainSpend.sub_load]
    omega
  have next := chainHolds_after_transition (chain.conditions.spend chain.within) chain.fits
    (chain.covers.spend chain.within) chain.withdrawable holds bounded blockLe inside signers consensus slots applied
  rw [RunStart.spend_spend, BlockStep.spend_spend] at next
  exact ⟨chain.conditions, chain.fits, chain.covers, chain.withdrawable, ⟨depositsLe, loadLe⟩, chain.period, chain.withdrawals,
    blocks + 1,
    next⟩

end LeanLh.Spec
