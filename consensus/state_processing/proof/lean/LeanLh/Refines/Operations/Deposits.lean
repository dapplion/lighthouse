module

public import LeanLh.Refines.Registry.Basics
public import LeanLh.Refines.Hashing
public import LeanLh.Refines.Operations.Basics
public import LeanLh.Refines.Access
public import LeanLh.Spec.DepositsEnded

/-!
# The deposits of the eth1 chain

With `DepositsEnded` a block has no deposit, so no deposit ever runs, and `process_deposits` is only a check.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry Operations

variable {f : Live}

theorem Live.takes_deposits (f : Live) : .pectra ≤ f.fork ∧ f.fork < .hegota := by cases f <;> decide

theorem length_zero (h64 : System.Platform.numBits = 64) {T : Type} (deposits : Slice T) :
    (UScalar.cast .U64 deposits.len : U64) = 0#u64 ↔ deposits.val = [] := by
  have value : (UScalar.cast .U64 deposits.len : U64).val = deposits.val.length := by
    rw [Hashing.cast_u64_val h64]; simp
  constructor
  · intro zero
    rw [zero] at value
    exact List.length_eq_zero_iff.mp value.symm
  · intro none
    apply UScalar.eq_of_val_eq
    rw [value, none]; rfl

theorem min_is (a b : UInt64) : min a b = a ∨ min a b = b := by
  show (if a ≤ b then a else b) = a ∨ (if a ≤ b then a else b) = b
  split
  · exact .inl rfl
  · exact .inr rfl

/-- With no deposit the state stays the same. With a deposit the block is rejected. -/
theorem process_deposits_ok (h64 : System.Platform.numBits = 64) (spec : types.core.chain_spec.ChainSpec) (v : View f)
    (ended : DepositsEnded v.abs) (deposits : Slice types.deposit.deposit.Deposit) :
    if deposits.val = [] then
      state_processing.per_block_processing.process_operations.process_deposits v.state deposits spec = ok (.Ok (), v.state)
    else ∃ e, state_processing.per_block_processing.process_operations.process_deposits v.state deposits spec =
      ok (.Err e, v.state) := by
  have reached : u64 v.deposit_requests_start_index ≤ u64 v.eth1_deposit_index := by
    have := ended f.takes_deposits
    rwa [View.abs_deposit_requests_start_index, View.abs_eth1_deposit_index] at this
  have past : ¬ v.eth1_deposit_index < toU64 (min (u64 v.deposit_requests_start_index) (u64 v.eth1_data.deposit_count)) := by
    intro below
    have below : u64 v.eth1_deposit_index < min (u64 v.deposit_requests_start_index) (u64 v.eth1_data.deposit_count) := by
      rw [← u64_toU64 (min _ _)]; exact below
    have limit : min (u64 v.deposit_requests_start_index) (u64 v.eth1_data.deposit_count) ≤ u64 v.deposit_requests_start_index := by
      show (if _ then _ else _) ≤ _
      split
      · exact UInt64.le_refl _
      · rename_i more; exact UInt64.le_of_lt (UInt64.not_le.mp more)
    exact UInt64.lt_irrefl _ (UInt64.lt_of_lt_of_le below (UInt64.le_trans limit reached))
  have count := length_zero h64 deposits
  simp only [state_processing.per_block_processing.process_operations.process_deposits, lh, core.result.Result.unwrap_or]
  rw [ite_eq_right past]
  by_cases none : deposits.val = []
  · rw [ite_eq_left none, ite_eq_left (count.mpr none)]
    have each : rayon.iter.ParallelIterator.try_for_each
        (rayon.iter.enumerate.Enumerate.Insts.RayonIterParallelIteratorPairUsizeClause0_Clause0_Item
          (rayon.slice.Iter.Insts.RayonIterIndexedParallelIterator types.deposit.deposit.Deposit))
        state_processing.per_block_processing.process_operations.process_deposits.closure.Insts.CoreOpsFunctionFnTuplePairUsizeDepositResultTupleBlockProcessingError
        (core.result.Result.Insts.RayonIterPrivateTryTResultNeverE Unit state_processing.per_block_processing.errors.BlockProcessingError)
        ⟨⟨deposits.val⟩⟩ (v.state, spec) = ok (.Ok ()) := by
      rw [none]
      simp only [rayon.iter.ParallelIterator.try_for_each, 
        rayon.iter.enumerate.Enumerate.Insts.RayonIterParallelIteratorPairUsizeClause0_Clause0_Item,
        rayon.iter.enumerate.Enumerate.Insts.RayonIterParallelIteratorPairUsizeClause0_Clause0_Item.drive_unindexed,
        rayon.slice.Iter.Insts.RayonIterIndexedParallelIterator, rayon.slice.Iter.Insts.RayonIterParallelIterator,
        rayon.slice.Iter.Insts.RayonIterParallelIterator.drive_unindexed, Model.collector, Model.consumeAll, Model.enumerate,
        Model.forEach, core.result.Result.Insts.RayonIterPrivateTryTResultNeverE,
        core.result.Result.Insts.RayonIterPrivateTryTResultNeverE.from_output, lh]
    have empty := slice_next_nil (it := ⟨deposits, 0⟩) (by simp [rest, none])
    simp only [rayon.iter.IntoParallelRefIterator.Blanket.par_iter, Slice.Insts.RayonIterIntoParallelIteratorIterT,
      Slice.Insts.RayonIterIntoParallelIteratorIterT.into_par_iter, rayon.iter.IndexedParallelIterator.enumerate, each, lh,
      into_iter_eq, state_processing.per_block_processing.process_operations.process_deposits_loop1]
    rw [loop.eq_1]
    simp only [state_processing.per_block_processing.process_operations.process_deposits_loop1.body, empty, lh]
  · rw [ite_eq_right none, ite_eq_right fun h => none (count.mp h)]
    exact ⟨_, rfl⟩

end LeanLh.Refines
