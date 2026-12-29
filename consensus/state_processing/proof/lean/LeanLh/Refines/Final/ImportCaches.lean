module

public import LeanLh.Refines.Final.ImportStart
public import LeanLh.Refines.Operations.Consolidations
public import LeanLh.Refines.Selection.ProposerIndices

/-!
# The two caches that a loaded Gloas state needs

`LoadedKeep` asks for the slashings cache and for the key cache of a Gloas state. Here is what Lighthouse does without each one.
Neither case comes up: the store builds all the caches of a state that it loads, and each block and each epoch end fills them again.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry Operations Selection

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- **With no slashings cache, the last slot of an epoch fails at Gloas.** `process_proposer_lookahead` draws the proposers of the epoch
after the next one, and passes this error on. So the slots fail, and Lighthouse would reject a good block of a later epoch. The spec
reads the flag `slashed` of each validator, and has no such error. -/
theorem slashings_cache_needed (setting : Setting spec config) (v : View .gloas) (unbuilt : ¬ SlashingsBuilt v)
    (epoch : types.core.slot_epoch.Epoch) (later : (u64 epoch).toNat = (getCurrentEpoch v.abs).toNat + 2) :
    types.state.beacon_state.BeaconState.get_beacon_proposer_indices v.state epoch spec =
      ok (.Err (.SlashingsCacheUninitialized v.slashings_cache.latest_block_slot v.latest_block_header.slot)) := by
  have low := getCurrentEpoch_lt v.abs
  have next := next_toNat v.abs
  obtain ⟨active, activeRun, same⟩ := get_active_validator_indices_ok setting v epoch (by rw [← u64_toNat, later]; omega)
  have ge : u64 epoch ≥ getCurrentEpoch v.abs := by rw [ge_iff_le, UInt64.le_iff_toNat_le]; omega
  have sum : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) :=
    ite_eq_left (by show _ + 1 < 2 ^ 64; omega)
  have past : ¬ u64 epoch ≤ getCurrentEpoch v.abs + 1 := by rw [UInt64.le_iff_toNat_le]; omega
  have missing : core.option.Option.Insts.CoreCmpPartialEqOption.eq types.core.slot_epoch.Slot.Insts.CoreCmpPartialEqSlot
      v.slashings_cache.latest_block_slot (some v.latest_block_header.slot) = ok false := by
    unfold SlashingsBuilt at unbuilt
    cases h : v.slashings_cache.latest_block_slot with
    | none => rfl
    | some slot =>
      rw [h] at unbuilt
      have : ¬ slot = v.latest_block_header.slot := fun same => unbuilt (congrArg some same)
      simp only [core.option.Option.Insts.CoreCmpPartialEqOption.eq, lh]
      have apart : ¬ u64 slot = u64 v.latest_block_header.slot := fun same => this (u64_injective same)
      simp [apart]
  unfold types.state.beacon_state.BeaconState.get_beacon_proposer_indices
  simp only [activeRun]
  simp only [lh, ge, sum, u64_toU64, past, ↓reduceIte]
  simp only [bind_ok, ↓reduceIte, types.state.slashings_cache.SlashingsCache.check_initialized,
    types.state.slashings_cache.SlashingsCache.is_initialized, missing, lh, Bool.false_eq_true]

/-- With no key in the cache, no key is found. -/
theorem get_empty {cache : types.state.pubkey_cache.PubkeyCache} (empty : cache.map.entries = [])
    (key : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey) :
    types.state.pubkey_cache.PubkeyCache.get cache key = ok none := by
  simp only [types.state.pubkey_cache.PubkeyCache.get, rpds.map.hash_trie_map.HashTrieMap.get, empty, lh]
  rfl

theorem prefixes_differ : ETH1_ADDRESS_WITHDRAWAL_PREFIX[0] ≠ COMPOUNDING_WITHDRAWAL_PREFIX[0] := by decide

/-- **With an empty key cache, a Gloas block has another result than in the spec.** The case is a request in the payload of the parent
that switches a validator to compounding credentials. `process_parent_execution_payload` runs it first in the block, before a step
that fills the key cache. Lighthouse does not find the key, skips the request and returns no error. The spec finds the validator
and changes its credentials. -/
theorem pubkey_cache_needed (v : View .gloas) (empty : v.pubkey_cache.map.entries = [])
    (request : types.consolidation.consolidation_request.ConsolidationRequest)
    (one : request.source_pubkey = request.target_pubkey) {position : Fin v.abs.validators.data.size}
    (found : findValidatorByPubkey v.abs (pubkey request.source_pubkey) = some position)
    (valid : isValidSwitchToCompoundingRequest v.abs (consolidationRequest request) v.abs.validators.data[position] = true)
    {t : BeaconState Preset.mainnet .glamsterdam}
    (accepted : processConsolidationRequest config v.abs (by decide) (consolidationRequest request) = .ok t) :
    state_processing.per_block_processing.process_operations.process_consolidation_request v.state request spec =
      ok (.Ok (), v.state) ∧ t ≠ v.abs := by
  constructor
  · simp only [state_processing.per_block_processing.process_operations.process_consolidation_request,
      state_processing.per_block_processing.process_operations.is_valid_switch_to_compounding_request, pubkey_ne_eq, one,
      bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpPartialEqGenericPublicKeyBytes.eq, get_empty empty, lh,
      beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, decide_true]
  · have sameKey : ((consolidationRequest request).sourcePubkey == (consolidationRequest request).targetPubkey) = true := by
      show (pubkey request.source_pubkey == pubkey request.target_pubkey) = true
      rw [one]; exact beq_self_eq_true _
    have found' : findValidatorByPubkey v.abs (consolidationRequest request).sourcePubkey = some position := found
    simp only [processConsolidationRequest, sameKey, found', ↓reduceIte, valid, bind_ok_iff] at accepted
    obtain ⟨i, place, switched⟩ := accepted
    have place : i.toNat = position.val := by
      revert place
      cases made : ofNatChecked position.val with
      | ok j => exact fun h => by cases h; exact (ofNatChecked_ok_iff.mp made).2
      | error e => exact fun h => nomatch h
    have switched : switchToCompoundingValidator v.abs (by decide) i = .ok t := by
      revert switched
      cases switchToCompoundingValidator v.abs (by decide) i with
      | ok u => exact fun h => congrArg Except.ok (Except.ok.inj h)
      | error e => exact fun h => nomatch h
    obtain ⟨run, rfl⟩ := switchToCompoundingValidator_steps switched
    obtain ⟨writes, queued⟩ := queueExcessActiveBalance_writes run.queuedOk
    obtain ⟨inside, set⟩ := setValidator_ok run.switchedOk
    intro same
    have validators : run.result.validators = run.switched.validators := by
      show run.queued.validators = _
      rw [queued]
    have new := getValidator_putValidator_self (state := v.abs) inside
      { run.validator with
        withdrawalCredentials := run.validator.withdrawalCredentials.set 0 COMPOUNDING_WITHDRAWAL_PREFIX[0] }
    rw [← set, ← getValidator_of_validators_eq validators, same, run.validatorOk] at new
    have credentials := congrArg (fun x : Validator => x.withdrawalCredentials[0]) (Except.ok.inj new)
    have read := getValidator_eq_ok_iff.mp run.validatorOk
    have here : v.abs.validators.data[position] = run.validator := by
      have : v.abs.validators.data[position.val]? = some run.validator := by rw [← place]; exact read
      exact Option.some.inj ((Array.getElem?_eq_getElem position.isLt).symm.trans this)
    rw [here] at valid
    have eth1 : hasEth1WithdrawalCredential run.validator = true := by
      simp only [isValidSwitchToCompoundingRequest, Bool.and_eq_true] at valid
      exact valid.1.1.2
    have one : run.validator.withdrawalCredentials[0] = ETH1_ADDRESS_WITHDRAWAL_PREFIX[0] := beq_iff_eq.mp eth1
    simp only [Vector.getElem_set_self] at credentials
    rw [one] at credentials
    exact prefixes_differ credentials

end LeanLh.Refines
