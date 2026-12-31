module

public import LeanLh.Refines.Payload.ApplyParent
public import LeanLh.Refines.Payload.Bid
public import EthLib.Consensus.Proofs.Containers.Requests
import all Aeneas.Std.Core.Cmp

/-!
# `process_parent_execution_payload`

The parent is full when the bid of the block builds on the hash of the parent bid. For an empty parent the
block must carry no request. For a full one the root of the requests is the root in the parent bid.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry Hashing
open state_processing.per_block_processing

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

instance : SszType.AlwaysSized DepositRequest := .of_countsBounded (by decide)
instance : SszType.AlwaysSized WithdrawalRequest := .of_countsBounded (by decide)
instance : SszType.AlwaysSized ConsolidationRequest := .of_countsBounded (by decide)
instance : SszType.AlwaysSized BuilderDepositRequest := .of_countsBounded (by decide)
instance : SszType.AlwaysSized BuilderExitRequest := .of_countsBounded (by decide)

/-- The requests of a payload can always be hashed. -/
theorem requests_sized (h64 : System.Platform.numBits = 64)
    (r : types.execution.execution_requests.ExecutionRequestsGloas) : SszType.Sized (requestsGloas r) := by
  have max := usize_max_lt h64
  have small : ∀ {T U : Type} (g : T → U) (xs : alloc.vec.Vec T), (xs.val.map g).toArray.size < 2 ^ 256 := fun g xs => by
    have := xs.property
    rw [List.size_toArray, List.length_map]; omega
  have deposits : (requestsGloas r).deposits.data.size < 2 ^ 256 := small depositRequest r.deposits.vec
  have withdrawals : (requestsGloas r).withdrawals.data.size < 2 ^ 256 := small withdrawalRequest r.withdrawals.vec
  have consolidations : (requestsGloas r).consolidations.data.size < 2 ^ 256 :=
    small consolidationRequest r.consolidations.vec
  have builderDeposits : ((requestsGloas r).builderDeposits (by decide)).data.size < 2 ^ 256 :=
    small builderDepositRequest r.builder_deposits.vec
  have builderExits : ((requestsGloas r).builderExits (by decide)).data.size < 2 ^ 256 :=
    small builderExitRequest r.builder_exits.vec
  unfold SszType.Sized SszType.desc SszType.toValue ExecutionRequests.instSszType SszType.forkContainer
  refine .progressiveContainer fun pair mem => ?_
  simp +decide [SszFields.descs, SszFields.toValues] at mem
  casesm* _ ∨ _
  all_goals subst mem
  all_goals first
    | exact sized_forkList _ deposits
    | exact sized_forkList _ withdrawals
    | exact sized_forkList _ consolidations
    | exact sized_limitedList _ builderDeposits
    | exact sized_limitedList _ builderExits

theorem bounded_empty {N : Nat} {T : Type} (xs : Model.BoundedVec N T) :
    xs = ⟨.new T, Nat.zero_le _⟩ ↔ xs.vec.val = [] := by
  constructor
  · rintro rfl; rfl
  · intro empty
    have same : xs.vec = .new T := (alloc.vec.Vec.eq_iff _ _).mpr (empty.trans (by simp))
    obtain ⟨vec, small⟩ := xs
    cases same
    rfl

/-- The comparison with the default value asks if there is no request. -/
theorem requests_empty_ok (r : types.execution.execution_requests.ExecutionRequestsGloas) :
    ∃ none, types.execution.execution_requests.Default.default = ok none ∧
      types.execution.execution_requests.PartialEq.eq r none = ok ((requestsGloas r).isEmpty (by decide)) := by
  refine ⟨⟨⟨.new _, Nat.zero_le _⟩, ⟨.new _, Nat.zero_le _⟩, ⟨.new _, Nat.zero_le _⟩, ⟨.new _, Nat.zero_le _⟩,
    ⟨.new _, Nat.zero_le _⟩⟩, by
      simp only [types.execution.execution_requests.Default.default,
        ssz_types.progressive_variable_list.Default.default.U18446744073709551615,
        ssz_types.progressive_variable_list.Default.default.U16, ssz_types.progressive_variable_list.Default.default.U2,
        ssz_types.progressive_variable_list.Default.default.U64, bind_ok, bind_tc_ok], ?_⟩
  have empty : (requestsGloas r).isEmpty (by decide) = (decide (r.deposits.vec.val = []) &&
      decide (r.withdrawals.vec.val = []) && decide (r.consolidations.vec.val = []) &&
      decide (r.builder_deposits.vec.val = []) && decide (r.builder_exits.vec.val = [])) := by
    rw [Bool.eq_iff_iff]
    simp [ExecutionRequests.isEmpty, requestsGloas, progressive, progressiveVec, limitedVec]
  rw [empty]
  simp only [types.execution.execution_requests.PartialEq.eq, core.cmp.PartialEq.ne.trait_default,
    core.cmp.PartialEq.ne.default,
    ssz_types.progressive_variable_list.ProgressiveVariableList.U18446744073709551615.Insts.CoreCmpPartialEqU18446744073709551615.eq,
    ssz_types.progressive_variable_list.ProgressiveVariableList.U16.Insts.CoreCmpPartialEqU16.eq,
    ssz_types.progressive_variable_list.ProgressiveVariableList.U2.Insts.CoreCmpPartialEqU2.eq,
    ssz_types.progressive_variable_list.ProgressiveVariableList.U64.Insts.CoreCmpPartialEqU64.eq,
    bounded_empty, bind_ok, bind_tc_ok, decide_eq_true_eq]
  by_cases h₁ : r.deposits.vec.val = [] <;> by_cases h₂ : r.withdrawals.vec.val = [] <;>
    by_cases h₃ : r.consolidations.vec.val = [] <;> by_cases h₄ : r.builder_deposits.vec.val = [] <;>
    by_cases h₅ : r.builder_exits.vec.val = [] <;> simp [h₁, h₂, h₃, h₄, h₅]

theorem process_parent_execution_payload_corr (setting : Setting spec config) (v : View .gloas) (ready : RequestsReady v)
    (bits : GloasShaped v)
    (block : MessageOf .gloas) (fit : RequestsFit config v block.body.parent_execution_requests)
    (parent : BidOfLatestBlock v.abs (by decide)) (room : BuilderQueueRoom v.abs (by decide)) :
    StepCorr (state_processing.per_block_processing.process_parent_execution_payload v.state block.ref spec)
      (processParentExecutionPayload config .bls v.abs (by decide) block.abs.body)
      (fun _ w => ParentKeep v w) := by
  have bodyRef : types.block.beacon_block.BeaconBlockRef.body block.ref = ok (.Gloas block.body) := rfl
  have theBid : types.block.beacon_block_body.BeaconBlockBodyRef.execution_payload_bid (.Gloas block.body) =
      ok (.Ok block.body.signed_execution_payload_bid.message) := by
    simp only [types.block.beacon_block_body.BeaconBlockBodyRef.execution_payload_bid,
      types.block.beacon_block_body.BeaconBlockBodyRef.signed_execution_payload_bid, core.result.Result.map, bind_ok, bind_tc_ok,
      types.block.beacon_block_body.BeaconBlockBodyRef.execution_payload_bid.closure.Insts.CoreOpsFunctionFnOnceTupleSignedExecutionPayloadBidExecutionPayloadBid.call_once]
  have theRequests : types.block.beacon_block_body.BeaconBlockBodyRef.parent_execution_requests (.Gloas block.body) =
      ok (.Ok block.body.parent_execution_requests) := rfl
  obtain ⟨r, rootRun, rootSpec⟩ := treeRoot_total (requests_sized setting.h64 block.body.parent_execution_requests)
  simp only [state_processing.per_block_processing.process_parent_execution_payload, processParentExecutionPayload, bodyRef,
    theBid, theRequests, lh, block_hash_ne]
  have sameRequests : block.abs.body.parentExecutionRequests (by decide) = requestsGloas block.body.parent_execution_requests := rfl
  rw [sameRequests]
  refine .ite (fun _ => ?_) fun _ => ?_
  · obtain ⟨none, made, compared⟩ := requests_empty_ok block.body.parent_execution_requests
    simp only [made, compared, lh]
    refine Corr.check Iff.rfl (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
    exact StepCorr.ok (.refl ready bits)
  · have run : types.execution.execution_requests.TreeHash.tree_hash_root block.body.parent_execution_requests = ok r := rootRun
    simp only [run, rootSpec, liftSsz, Except.mapError, lh]
    refine Corr.check Iff.rfl (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
    exact apply_parent_execution_payload_corr setting v ready bits _ fit parent room

end LeanLh.Refines
