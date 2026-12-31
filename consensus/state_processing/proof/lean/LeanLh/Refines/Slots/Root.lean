module

public import LeanLh.Refines.Slots.Defs
public import EthLib.Consensus.Proofs.Containers.State
public import EthLib.Consensus.Proofs.Containers.Bid
public import EthLib.Consensus.Proofs.Containers.Misc

/-!
# The root of a state

The spec returns an error for the root of a list with `2^256` elements or more. From Gloas the types of the
spec do not exclude such a list. Each list of a Lighthouse state has less than `2^64` elements, so the state
of a view always has a root.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

theorem usize_max_lt (h64 : System.Platform.numBits = 64) : Usize.max < 2 ^ 256 := by
  have : Usize.max = 2 ^ 64 - 1 := by simp only [Usize.max, Usize.numBits, UScalarTy.numBits, h64]
  omega

instance : SszType.AlwaysSized PendingDeposit := .of_countsBounded (by decide)
instance : SszType.AlwaysSized PendingPartialWithdrawal := .of_countsBounded (by decide)
instance : SszType.AlwaysSized PendingConsolidation := .of_countsBounded (by decide)
instance : SszType.AlwaysSized Builder := .of_countsBounded (by decide)
instance : SszType.AlwaysSized BuilderPendingWithdrawal := .of_countsBounded (by decide)
instance : SszType.AlwaysSized Withdrawal := .of_countsBounded (by decide)

/-- A list of a type without counts is sized when its length fits. -/
theorem sized_forkList {α : Type} [SszType α] [LawfulSszType α] [SszType.AlwaysSized α] {limit : Nat}
    {later : Option Nat} (xs : ForkList .glamsterdam .glamsterdam α limit later) (count : xs.data.size < 2 ^ 256) : SszType.Sized xs := by
  unfold SszType.Sized SszType.desc SszType.toValue instSszTypeForkList
  simp +decide only []
  refine .progressiveList (by simpa using count) fun value mem => ?_
  obtain ⟨x, -, rfl⟩ := List.mem_map.1 mem
  exact SszType.AlwaysSized.sized x

theorem sized_progressiveList {α : Type} [SszType α] [LawfulSszType α] [SszType.AlwaysSized α]
    (xs : ProgressiveList α) (count : xs.data.size < 2 ^ 256) : SszType.Sized xs := by
  unfold SszType.Sized SszType.desc SszType.toValue instSszTypeProgressiveList
  refine .progressiveList (by simpa using count) fun value mem => ?_
  obtain ⟨x, -, rfl⟩ := List.mem_map.1 mem
  exact SszType.AlwaysSized.sized x

/-- A bid is sized when the number of its blobs fits. -/
theorem sized_limitedList {α : Type} [SszType α] [LawfulSszType α] [SszType.AlwaysSized α] {limit : Nat}
    (xs : LimitedProgressiveList α limit) (count : xs.data.size < 2 ^ 256) : SszType.Sized xs := by
  unfold SszType.Sized SszType.desc SszType.toValue instSszTypeLimitedProgressiveList
  refine .progressiveList (by simpa using count) fun value mem => ?_
  obtain ⟨x, -, rfl⟩ := List.mem_map.1 mem
  exact SszType.AlwaysSized.sized x

theorem sized_bid (bid : ExecutionPayloadBid Preset.mainnet .glamsterdam)
    (count : bid.blobKzgCommitments.data.size < 2 ^ 256) : SszType.Sized bid := by
  unfold SszType.Sized SszType.desc SszType.toValue ExecutionPayloadBid.instSszType SszType.progressiveContainer
  refine .progressiveContainer fun pair mem => ?_
  simp +decide [SszFields.descs, SszFields.toValues] at mem
  casesm* _ ∨ _
  all_goals subst mem
  all_goals first
    | exact SszType.sized_of_countsBounded (by decide) _
    | exact sized_forkList _ count

theorem gloas_sized (h64 : System.Platform.numBits = 64) (v : View .gloas) : SszType.Sized v.abs := by
  have max := usize_max_lt h64
  have builders : (v.abs.builders (by decide)).data.size < 2 ^ 256 := by
    have := v.extra.builders.len_le_max
    show ((v.extra.builders.vals.map StateAbs.builder).toArray).size < _
    rw [List.size_toArray, List.length_map]; omega
  have withdrawals : (v.abs.builderPendingWithdrawals (by decide)).data.size < 2 ^ 256 := by
    have := v.extra.builder_pending_withdrawals.len_le_max
    show ((v.extra.builder_pending_withdrawals.vals.map StateAbs.builderPendingWithdrawal).toArray).size < _
    rw [List.size_toArray, List.length_map]; omega
  have expected : (v.abs.payloadExpectedWithdrawals (by decide)).data.size < 2 ^ 256 := by
    have := (v.abs.payloadExpectedWithdrawals (by decide)).size_le_limit
    have : Preset.mainnet.MAX_WITHDRAWALS_PER_PAYLOAD.toNat = 16 := by decide
    omega
  have blobs : (v.abs.latestExecutionPayloadBid (by decide)).blobKzgCommitments.data.size < 2 ^ 256 := by
    have := v.extra.latest_execution_payload_bid.blob_kzg_commitments.vec.property
    show ((v.extra.latest_execution_payload_bid.blob_kzg_commitments.vec.val.map _).toArray).size < _
    rw [List.size_toArray, List.length_map]; omega
  unfold SszType.Sized SszType.desc SszType.toValue BeaconState.instSszType SszType.forkContainer
  refine .progressiveContainer fun pair mem => ?_
  simp +decide [SszFields.descs, SszFields.toValues] at mem
  casesm* _ ∨ _
  all_goals subst mem
  all_goals first
    | exact SszType.sized_of_countsBounded (by decide) _
    | exact sized_forkList _ (by simpa using Nat.lt_of_le_of_lt (Model.BoundedList.len_le_max _) max)
    | exact sized_progressiveList ⟨v.abs.validators.data⟩
        (by simpa using Nat.lt_of_le_of_lt (Model.BoundedList.len_le_max _) max)
    | exact sized_forkList _ expected
    | exact sized_progressiveList _ builders
    | exact sized_progressiveList _ withdrawals
    | exact sized_bid _ blobs

theorem View.sized (h64 : System.Platform.numBits = 64) {f : Live} (v : View f) : SszType.Sized v.abs := by
  cases f with
  | fulu => exact BeaconState.sized_of_lt (by decide) _
  | gloas => exact gloas_sized h64 v

/-- The state of a view always has a root: its lists hold less than `2^64` values. -/
theorem View.hashTreeRoot_ok (h64 : System.Platform.numBits = 64) {f : Live} (v : View f) :
    ∃ root, SszType.hashTreeRoot v.abs = .ok root := by
  cases f <;> exact SszType.hashTreeRoot_total (View.sized h64 _)

end LeanLh.Refines
