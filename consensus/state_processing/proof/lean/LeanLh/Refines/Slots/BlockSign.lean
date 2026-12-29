module

public import LeanLh.Refines.Slots.BlockDefs
public import LeanLh.Refines.Payload.ParentSpec
public import LeanLh.Spec.ExecutionRequests
public import LeanLh.Spec.HeaderOrder
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.Operations

/-!
# The signature of a block, after the header

The spec checks the signature of a block first. Lighthouse checks it after the payload of the parent and the header.
The check reads the slot, the fork versions, the genesis root and the keys, and these two steps keep them.
So the two orders accept the same blocks, with the same result.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

/-- The spec side can take another form that accepts the same, with the same values. -/
theorem Corr.of_iff {α β ε : Type} {x : Result α} {y y' : Except ε β} {Rel : α → β → Prop} {Stop : α → Prop}
    (same : ∀ b, y = .ok b ↔ y' = .ok b) (h : Corr x y' Rel Stop) : Corr x y Rel Stop := by
  rcases h with ⟨a, b, run, value, rel⟩ | ⟨a, err, run, value, stop⟩
  · exact .inl ⟨a, b, run, (same b).mpr value, rel⟩
  · rcases accepted : y with e | b
    · exact .inr ⟨a, e, run, rfl, stop⟩
    · rw [(same b).mp accepted] at value
      cases value

variable {fork : Base.Fork} {config : Config} {checks : SignatureChecks}

/-- The key of a validator, from the keys of the registry. -/
theorem getValidator_key {s t : BeaconState Preset.mainnet fork} (keys : validatorKeys t = validatorKeys s)
    (i : ValidatorIndex) : (getValidator t i).map (·.pubkey) = (getValidator s i).map (·.pubkey) := by
  have at_ (x : BeaconState Preset.mainnet fork) : (validatorKeys x)[i.toNat]? = x.validators.data[i.toNat]?.map (·.pubkey) := by
    simp [validatorKeys]
  have same : t.validators.data[i.toNat]?.map (·.pubkey) = s.validators.data[i.toNat]?.map (·.pubkey) := by
    rw [← at_, ← at_, keys]
  have size : t.validators.data.size = s.validators.data.size := by
    simpa [validatorKeys] using congrArg List.length keys
  unfold getValidator
  rcases ht : t.validators.data[i.toNat]? with _ | a <;> rcases hs : s.validators.data[i.toNat]? with _ | b <;>
    simp_all [Except.map]

/-- The check of the signature reads four fields of the state. -/
theorem verifyBlockSignature_congr {s t : BeaconState Preset.mainnet fork} (signed : SignedBeaconBlock Preset.mainnet fork)
    (slot : t.slot = s.slot) (forks : t.forkVersions = s.forkVersions)
    (genesis : t.genesisValidatorsRoot = s.genesisValidatorsRoot) (keys : validatorKeys t = validatorKeys s) :
    verifyBlockSignature config checks t signed = verifyBlockSignature config checks s signed := by
  have domain : getDomain config t DOMAIN_BEACON_PROPOSER = getDomain config s DOMAIN_BEACON_PROPOSER := by
    simp only [getDomain, getCurrentEpoch, slot, forks, genesis]
  have key := getValidator_key keys signed.message.proposerIndex
  unfold verifyBlockSignature
  rw [domain]
  rcases ht : getValidator t signed.message.proposerIndex with e | a <;>
    rcases hs : getValidator s signed.message.proposerIndex with e' | b <;>
    simp only [ht, hs, Except.map, reduceCtorEq, Except.error.injEq, Except.ok.injEq] at key
  · rw [key]
  · simp only [liftAccessor, Except.mapError, Bind.bind, Except.bind, key]

theorem getCurrentEpoch_le_fixed (s : BeaconState Preset.mainnet fork) : getCurrentEpoch s ≤ activityFixedEpoch s := by
  have bound := UInt64.toNat_lt (getCurrentEpoch s)
  rw [UInt64.le_iff_toNat_le, activityFixedEpoch, UInt64.toNat_ofNat']
  have : min ((getCurrentEpoch s).toNat + Preset.mainnet.MAX_SEED_LOOKAHEAD.toNat) (2 ^ 64 - 1) < 2 ^ 64 := by omega
  rw [Nat.mod_eq_of_lt this]
  omega

/-- What the payload of the parent keeps of the registry. -/
structure ParentKept (s t : BeaconState Preset.mainnet fork) : Prop where
  request : RequestStep s t
  active : ActiveStep s t

theorem parentKept {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    {body : BeaconBlockBody Preset.mainnet fork}
    (ok : processParentExecutionPayload config checks s gloas body = .ok t) : ParentKept s t := by
  have active : ActiveStep s t := processParentExecutionPayload_step_of ActiveStep ActiveStep.refl ActiveStep.trans
    (fun frame same => .of_validators (congrArg (·.data) same) frame.slot) activeStep_processWithdrawalRequest
    activeStep_processConsolidationRequest ok
  have effective := effectiveKept_parentPayload ok
  have keys : validatorKeys t = validatorKeys s :=
    validatorKeys_eq_of_prefix_size (frame_processParentExecutionPayload ok).pubkeysPrefix effective.2
  refine ⟨⟨active.1, effective.2, active.2.mono ?_, fun i => ?_, keys⟩, active⟩
  · have := getCurrentEpoch_le_fixed s
    exact this
  · by_cases inside : i < s.validators.data.size
    · exact effective.1 i inside
    · have outside : ¬ i < t.validators.data.size := by rw [effective.2]; exact inside
      simp only [effectiveAt, Array.getElem?_eq_none (Nat.le_of_not_lt inside), Array.getElem?_eq_none (Nat.le_of_not_lt outside)]

/-! ## The order of Lighthouse -/

variable {f : Live}

theorem Live.bellatrix (f : Live) : Fork.bellatrix ≤ f.fork := by cases f <;> decide
theorem Live.beforeHeze (f : Live) : f.fork < .hegota := by cases f <;> decide

/-- The payload of the parent, which only Gloas has. -/
def parentPart (config : Config) (t : BeaconState Preset.mainnet f.fork) (body : BeaconBlockBody Preset.mainnet f.fork) :
    Except TransitionError (BeaconState Preset.mainnet f.fork) :=
  if gloas : .glamsterdam ≤ f.fork then processParentExecutionPayload config .bls t gloas body else pure t

/-- The steps of the spec after the header. -/
def afterHeader (config : Config) (t : BeaconState Preset.mainnet f.fork) (body : BeaconBlockBody Preset.mainnet f.fork)
    (parentSlot : Slot) : Except TransitionError (BeaconState Preset.mainnet f.fork) := do
  let t ← processBlockExecution config .bls (.constant true) t body f.bellatrix
  let t ← processRandao config .bls t body
  let t ← processEth1Data f.beforeHeze t body
  let t ← processOperations config .bls t body parentSlot
  processSyncAggregate config .bls t f.altair (body.syncAggregate f.altair)

/-- The block of the spec in the order of Lighthouse. -/
def orderedBlock (config : Config) (t : BeaconState Preset.mainnet f.fork) (block : BlockOf f) :
    Except TransitionError (BeaconState Preset.mainnet f.fork) := do
  let u ← parentPart config t block.abs.message.body
  let headed ← processBlockHeader u block.abs.message
  checkBlockSignature true config .bls headed block.abs
  afterHeader config headed block.abs.message.body t.latestBlockHeader.slot

theorem processBlock_parts (config : Config) (t : BeaconState Preset.mainnet f.fork)
    (block : BeaconBlock Preset.mainnet f.fork) :
    processBlock config .bls (.constant true) t block = (do
      let u ← parentPart config t block.body
      let headed ← processBlockHeader u block
      afterHeader config headed block.body t.latestBlockHeader.slot) := by
  simp only [processBlock, f.altair, ↓reduceDIte, processBlockAltair, stateBeforeOperations, f.bellatrix, f.beforeHeze,
    parentPart, afterHeader, bind_assoc]

/-- The check of the signature is the same on the state before the block and after the header. -/
theorem checkBlockSignature_after {t u headed : BeaconState Preset.mainnet f.fork}
    {block : SignedBeaconBlock Preset.mainnet f.fork} (parent : parentPart config t block.message.body = .ok u)
    (header : processBlockHeader u block.message = .ok headed) :
    checkBlockSignature true config .bls headed block = checkBlockSignature true config .bls t block := by
  obtain ⟨_, _, rfl⟩ := processBlockHeader_eq header
  unfold parentPart at parent
  split at parent
  · have frame := frame_processParentExecutionPayload parent
    have kept := parentKept parent
    simp only [checkBlockSignature, ↓reduceIte]
    rw [verifyBlockSignature_congr (s := t) block (by exact frame.slot) (by exact frame.forkVersions)
      (by exact frame.genesisValidatorsRoot) (by exact kept.request.keys)]
  · cases parent
    rfl

/-- The two orders accept the same blocks, with the same state. -/
theorem blockOnState_iff (config : Config) (t : BeaconState Preset.mainnet f.fork) (block : BlockOf f)
    (after : BeaconState Preset.mainnet f.fork) :
    blockOnState config t block = .ok after ↔ orderedBlock config t block = .ok after := by
  unfold blockOnState orderedBlock
  rw [processBlock_parts]
  simp only [bind_ok_iff]
  constructor
  · rintro ⟨⟨⟩, signed, u, parent, headed, header, rest⟩
    exact ⟨u, parent, headed, header, ⟨⟩, by rw [checkBlockSignature_after parent header]; exact signed, rest⟩
  · rintro ⟨u, parent, headed, header, ⟨⟩, signed, rest⟩
    exact ⟨⟨⟩, by rw [← checkBlockSignature_after parent header]; exact signed, u, parent, headed, header, rest⟩

end LeanLh.Refines
