module

public import LeanLh.Refines.Final.WrongFork
public import LeanLh.Refines.Slots.BlockDefs
public import LeanLh.Refines.Slots.Root
public import LeanLh.Refines.Slots.CacheState
public import LeanLh.Refines.Attestations.Basics

/-!
# The small steps of `state_transition_mainnet`

The new context, and the comparison of the root of the state with the one of the block.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs Hashing lean_entry

variable {f : Live}

/-- `ConsensusContext::new` knows the slot and the epochs, and nothing else. -/
theorem context_new_ok (v : View f) :
    ∃ ctxt, state_processing.consensus_context.ConsensusContext.new v.slot = ok ctxt ∧ FreshContext v ctxt := by
  refine ⟨_, by
    simp only [state_processing.consensus_context.ConsensusContext.new, lh,
      std.collections.hash.map.HashMapKVRandomStateGlobal.new]; rfl, ?_⟩
  have slot : v.abs.slot = u64 v.slot := by cases f <;> rfl
  exact ⟨⟨rfl, by simp only [lh, u64_toU64, getCurrentEpoch, slot],
    by simp only [lh, u64_toU64, getPreviousEpoch, getCurrentEpoch, slot], fun i absurd => nomatch absurd⟩,
    rfl, rfl, rfl, rfl⟩

/-- `canonical_root` is the root of the spec state. -/
theorem canonical_root_ok (h64 : System.Platform.numBits = 64) (v : View f) :
    ∃ b, types.state.beacon_state.BeaconState.canonical_root v.state = ok (.Ok b, v.state) ∧
      SszType.hashTreeRoot v.abs = .ok (root b) := by
  obtain ⟨r, hashed⟩ := View.hashTreeRoot_ok h64 v
  refine ⟨toRoot r, ?_, by rw [root_toRoot, hashed]⟩
  simp only [types.state.beacon_state.BeaconState.canonical_root,
    types.state.beacon_state.BeaconState.update_tree_hash_cache, View.absState_state, treeRoot_ok hashed, lh]

@[lh] theorem message_state_root_eq (block : BlockOf f) :
    ∃ b, types.block.beacon_block.BeaconBlockRef.state_root block.message.ref = ok b ∧
      root b = block.abs.message.stateRoot := by
  cases f <;> exact ⟨_, rfl, rfl⟩

end LeanLh.Refines
