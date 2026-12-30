module

public import LeanLh.Refines.Final.Main
public import LeanLh.Refines.Signatures.SyncKeys
import EthLib.Cryptography.Proofs.Bls.KeyValidate
import EthLib.Cryptography.Proofs.Bls.SignaturesCorrect
import LeanLh.Spec.Issuance

/-!
# The conditions of the main theorem hold together

A theorem whose conditions exclude each other says nothing. This file builds one mainnet state of Fulu with one validator, at the last
slot of an epoch, and one block for the next slot, and proves every condition of `lighthouse_mainnet` for them. So the conditions of a
block after an epoch transition hold together.

The block has the withdrawals that the spec expects, nothing else, and no valid signature. So the example says nothing about blocks
that are accepted: the tests run those. The conditions on the block speak of the state after the slots. That the slots succeed here
is not proved. A run of the spec on this state gives a state of Fulu at slot 13164608.

The idea is from `AssumptionsHoldForExample.lean` in https://github.com/eserilev/formalhouse (Apache-2.0).
-/

@[expose] public section

namespace LeanLh.Refines.Example

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines lean_entry

/-! ## A validator with a valid key -/

/-- The secret key 1. -/
def secret : Signatures.SecretKey := ⟨1, by decide +kernel⟩

/-- The bytes of a value of the spec, as an array of Rust. -/
def toArray {k : Nat} (n : Usize) (v : Vector UInt8 k) (same : k = n.val) : Std.Array U8 n :=
  .from (v.toList.map fun b => ⟨b.toBitVec⟩) (by simp [same])

theorem bytes_toArray {k : Nat} {n : Usize} (v : Vector UInt8 k) (same : k = n.val) (h : n.val = k) :
    bytes (toArray n v same) h = v := by
  apply Vector.toArray_inj.mp
  apply Array.toList_inj.mp
  simp [bytes, toArray, byte, Function.comp_def, Vector.toList]

abbrev Key := bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey

def keyOf (key : BLSPubkey) : Key := ⟨toArray 48#usize key.bytes rfl⟩

theorem pubkey_keyOf (key : BLSPubkey) : StateAbs.pubkey (keyOf key) = key := by
  unfold StateAbs.pubkey keyOf
  rw [bytes_toArray]

def zero (n : Usize) : Std.Array U8 n := Array.repeat n 0#u8

/-- 32 ETH, active from epoch 0, with no exit. -/
def validator : types.validator.validator.Validator where
  pubkey := keyOf (Signatures.skToPk secret)
  withdrawal_credentials := zero 32#usize
  effective_balance := 32000000000#u64
  slashed := false
  activation_eligibility_epoch := 0#u64
  activation_epoch := 0#u64
  exit_epoch := 18446744073709551615#u64
  withdrawable_epoch := 18446744073709551615#u64

/-- `n` times the same value. -/
def same {T : Type} (n : Nat) (x : T) (fits : n ≤ Usize.max) : Model.FixedVec n T where
  vec := .from (List.replicate n x) (by rw [List.length_replicate]; exact fits)
  len_eq := by rw [alloc.vec.Vec.from_val, List.length_replicate]

theorem same_map {S T : Type} (f : S → T) {n : Nat} {x : S} {fits : n ≤ Usize.max} :
    (fixedVec f (same n x fits)).toArray = (List.replicate n (f x)).toArray := by
  show ((same n x fits).vec.val.map f).toArray = _
  rw [show (same n x fits).vec.val = List.replicate n x from alloc.vec.Vec.from_val _ _, List.map_replicate]

/-- The same key at all 512 seats. -/
def committee : types.sync_committee.sync_committee.SyncCommittee where
  pubkeys := same 512 (keyOf (Signatures.skToPk secret)) (by scalar_tac)
  aggregate_pubkey := keyOf (Signatures.pointToPubkey (G1.mul G1.generator ((List.replicate 512 secret).map (·.val)).sum))

theorem committee_keys : Signatures.SyncKeysOk (syncCommittee committee) := by
  have sum := Signatures.ethAggregatePubkeys_skToPk (List.replicate 512 secret)
    (fun none => by have := congrArg List.length none; rw [List.length_replicate] at this; cases this)
  have keys : (syncCommittee committee).pubkeys.toArray = ((List.replicate 512 secret).map Signatures.skToPk).toArray :=
    (same_map (fits := (by scalar_tac : 512 ≤ Usize.max)) StateAbs.pubkey).trans
      (congrArg List.toArray ((congrArg (List.replicate 512) (pubkey_keyOf _)).trans List.map_replicate.symm))
  unfold Signatures.SyncKeysOk
  rw [keys, sum]
  exact congrArg Except.ok (pubkey_keyOf _).symm

/-! ## The state -/

def cache : types.state.committee_cache.CommitteeCache where
  initialized_epoch := none
  shuffling := .from [] (by simp)
  shuffling_positions := .from [] (by simp)
  committees_per_slot := 0#u64
  slots_per_epoch := 0#u64

def one {N : Nat} {T : Type} (x : T) (fits : 1 ≤ N) : Model.BoundedList N T := ⟨[x], by simpa using fits, by simp; scalar_tac⟩

def none' {N : Nat} {T : Type} : Model.BoundedList N T := ⟨[], by simp, by simp⟩

def all {N : Nat} {T : Type} (x : T) : Model.FixedList N T := ⟨List.replicate N x, by simp⟩

def noVec {N : Nat} {T : Type} : Model.BoundedVec N T := ⟨.from [] (by simp), by simp⟩

def checkpoint : types.attestation.checkpoint.Checkpoint := ⟨0#u64, zero 32#usize⟩

/-- The header of a payload. No condition reads it. -/
def payloadHeader : types.execution.execution_payload_header.ExecutionPayloadHeaderFulu where
  parent_hash := zero 32#usize
  fee_recipient := zero 20#usize
  state_root := zero 32#usize
  receipts_root := zero 32#usize
  logs_bloom := same 256 0#u8 (by scalar_tac)
  prev_randao := zero 32#usize
  block_number := 0#u64
  gas_limit := 0#u64
  gas_used := 0#u64
  timestamp := 0#u64
  extra_data := noVec
  base_fee_per_gas := ⟨0⟩
  block_hash := zero 32#usize
  transactions_root := zero 32#usize
  withdrawals_root := zero 32#usize
  blob_gas_used := 0#u64
  excess_blob_gas := 0#u64

/-- One validator at the last slot of epoch 411393, the second epoch of Fulu on mainnet. All caches are empty. -/
def view : View .fulu where
  genesis_time := 1606824023#u64
  genesis_validators_root := zero 32#usize
  slot := 13164607#u64
  fork := ⟨Array.make 4#usize [5#u8, 0#u8, 0#u8, 0#u8], Array.make 4#usize [6#u8, 0#u8, 0#u8, 0#u8], 411392#u64⟩
  latest_block_header := ⟨13164606#u64, 0#u64, zero 32#usize, zero 32#usize, zero 32#usize⟩
  block_roots := all (zero 32#usize)
  state_roots := all (zero 32#usize)
  historical_roots := none'
  eth1_data := ⟨zero 32#usize, 0#u64, zero 32#usize⟩
  eth1_data_votes := none'
  eth1_deposit_index := 0#u64
  validators := one validator (by decide)
  balances := one 32000000000#u64 (by decide)
  randao_mixes := all (zero 32#usize)
  slashings := all 0#u64
  previous_epoch_participation := one ⟨0#u8⟩ (by decide)
  current_epoch_participation := one ⟨0#u8⟩ (by decide)
  justification_bits := ⟨[false, false, false, false]⟩
  previous_justified_checkpoint := checkpoint
  current_justified_checkpoint := checkpoint
  finalized_checkpoint := checkpoint
  inactivity_scores := one 0#u64 (by decide)
  current_sync_committee := ⟨committee⟩
  next_sync_committee := ⟨committee⟩
  next_withdrawal_index := 0#u64
  next_withdrawal_validator_index := 0#u64
  historical_summaries := none'
  deposit_requests_start_index := 0#u64
  deposit_balance_to_consume := 0#u64
  exit_balance_to_consume := 0#u64
  earliest_exit_epoch := 0#u64
  consolidation_balance_to_consume := 0#u64
  earliest_consolidation_epoch := 0#u64
  pending_deposits := none'
  pending_partial_withdrawals := none'
  pending_consolidations := none'
  proposer_lookahead := all 0#u64
  total_active_balance := none
  committee_caches := Array.repeat 3#usize ⟨cache⟩
  progressive_balances_cache := ⟨none⟩
  pubkey_cache := ⟨0#usize, ⟨[]⟩⟩
  exit_cache := ⟨false, 0#u64, 0#u64⟩
  slashings_cache := ⟨none, ⟨[]⟩⟩
  epoch_cache := ⟨none⟩
  extra := payloadHeader

/-- The state with its fork. -/
def start : AnyView := ⟨.fulu, view⟩

/-- The caches of Lighthouse are empty, and an empty cache is right. -/
theorem keep : StateKeep view where
  caches :=
    { total := fun _ _ same => by cases same
      committees := fun c member => by
        have sole : c = ⟨cache⟩ := by simpa [view] using member
        subst sole
        intro _ same
        cases same
      progressive := fun _ same => by cases same
      pubkeys := ⟨Nat.zero_le _, fun key index => by simp [view]⟩
      exits := fun same => by cases same
      slashed := fun _ same => by cases same
      epoch := fun _ same => by cases same }
  bits := ⟨rfl, trivial⟩
  total := .inl rfl
  progressive := fun _ same => by cases same
  slashings := fun gloas => by cases gloas

/-! ## The facts about the spec state -/

/-- The validator of the spec state. -/
def specValidator : Validator := StateAbs.validator validator

theorem validators_eq : view.abs.validators.data = #[specValidator] := rfl

theorem balances_eq : view.abs.balances.data = #[32000000000] := rfl

theorem slot_eq : view.abs.slot = 13164607 := rfl

theorem epoch_eq : getCurrentEpoch view.abs = 411393 := by decide +kernel

theorem of_member {property : Validator → Prop} (held : property specValidator) : ∀ v ∈ view.abs.validators.data, property v := by
  intro v member
  rw [validators_eq] at member
  obtain rfl : v = specValidator := by simpa using member
  exact held

theorem key_valid : ∃ point, G1.keyValidatePoint specValidator.pubkey.bytes = .ok point := by
  obtain ⟨point, valid, _⟩ := G1.keyValidatePoint_compress_mul (a := secret.val) secret.property
  refine ⟨point, ?_⟩
  show G1.keyValidatePoint (StateAbs.pubkey (keyOf (Signatures.skToPk secret))).bytes = _
  rw [pubkey_keyOf, Signatures.skToPk_eq]
  exact valid

theorem active_eq {epoch : Epoch} (known : epoch ≠ FAR_FUTURE_EPOCH) : isActiveAt view.abs epoch 0 = true := by
  have below := UInt64.le_iff_toNat_le.mp (UInt64.le_iff_toNat_le.mpr (Nat.le_of_lt_succ epoch.toNat_lt) : epoch ≤ FAR_FUTURE_EPOCH)
  have other : epoch.toNat ≠ FAR_FUTURE_EPOCH.toNat := fun same => known (UInt64.toNat_inj.mp same)
  refine isActiveAt_eq_true_iff.mpr ⟨specValidator, rfl, ?_⟩
  have started : specValidator.activationEpoch = 0 := rfl
  have never : specValidator.exitEpoch = FAR_FUTURE_EPOCH := rfl
  simp only [isActiveValidator, started, never, Bool.and_eq_true, decide_eq_true_eq, UInt64.le_iff_toNat_le, UInt64.lt_iff_toNat_lt]
  exact ⟨Nat.zero_le _, by omega⟩

/-- `Carried` for the example. The facts about Gloas say nothing at Fulu. -/
theorem carried : Carried start.forked where
  shaped := ⟨rfl, fun _ => ⟨rfl, rfl⟩, fun _ => rfl, of_member (by decide +kernel),
    fun _ entry member => absurd member (Array.not_mem_empty entry)⟩
  keys := List.nodup_singleton _
  invariant :=
    { balancesMatch := rfl
      exitsOrdered := of_member (by decide +kernel)
      ordered := ⟨UInt64.le_refl _, UInt64.le_refl _⟩
      settled := UInt64.le_iff_toNat_le.mpr (Nat.zero_le _)
      aligned := fun _ => of_member (by decide +kernel)
      sweepStartInside := fun _ => .inr rfl
      builderSweepStartInside := fun gloas => absurd gloas (by decide)
      partialWithdrawalsInside := fun _ entry member => absurd member (Array.not_mem_empty entry)
      registryIndexable := by unfold BeaconState.RegistryIndexable; decide +kernel }
  window := fun gloas => absurd gloas (by decide)
  effective := by unfold EffectiveFits; decide +kernel
  nonempty := Nat.one_pos
  payments := fun gloas => absurd gloas (by decide)
  queues := fun electra => QueuesFit.of_pre _ electra (by decide)
  lookahead := fun fulu k inside epoch near => by
    have index : (start.forked.state.proposerLookahead fulu)[k]'inside = 0 :=
      (by decide +kernel : ∀ k, (h : k < 64) → (view.abs.proposerLookahead (by decide))[k]'h = 0) k inside
    rw [index]
    refine active_eq fun far => ?_
    have small : k < 2 * 32 := inside
    have near : epoch.toNat = 411393 + k / 32 := near
    have last : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := rfl
    rw [far, last] at near
    omega
  envelope := fun gloas => absurd gloas (by decide)
  header := by decide +kernel
  valid := fun key member => by
    obtain rfl : key = specValidator.pubkey := List.mem_singleton.mp (show key ∈ [specValidator.pubkey] from member)
    exact key_valid
  pending := fun _ _ => (by decide : 0 + 32000000000 < 2 ^ 64)
  votes := fun _ => (by decide : 0 + 1 ≤ 13164607 % 2048 + 1)
  counted := fun _ => Nat.zero_le _

/-- The balance is the effective balance. -/
theorem pair {i : Nat} {v : Validator} {b : Gwei} (found : view.abs.validators.data[i]? = some v)
    (read : view.abs.balances.data[i]? = some b) :
    b.toNat ≤ v.effectiveBalance.toNat + Preset.mainnet.upwardBand ∧
      v.effectiveBalance.toNat ≤ b.toNat + Preset.mainnet.downwardBand := by
  have first := of_member (property := (·.effectiveBalance = 32000000000)) rfl v (Array.mem_of_getElem? found)
  have second : b = 32000000000 := by
    have member := Array.mem_of_getElem? read
    rw [balances_eq] at member
    exact Array.mem_singleton.mp member
  rw [first, second]
  exact ⟨Nat.le_add_right _ _, Nat.le_add_right _ _⟩

theorem facts : CarriedFacts (mainnetWithGloas 505600) start.forked where
  flags := .of_unset fun _ => ⟨fun flags member => Array.mem_singleton.mp (show flags ∈ #[0] from member),
    fun flags member => Array.mem_singleton.mp (show flags ∈ #[0] from member)⟩
  bid := fun gloas => absurd gloas (by decide)
  versions := ⟨fun _ => by decide +kernel, fun same => (by cases same), by decide +kernel⟩
  capped := of_member (by decide +kernel)
  queue := fun gloas => absurd gloas (by decide)
  partials := fun _ entry member => absurd member (Array.not_mem_empty entry)
  committees := fun _ => ⟨committee_keys, committee_keys⟩
  slashed := of_member (by decide +kernel)
  floor := .of_hysteresis (by decide +kernel) rfl
    (of_member ⟨by decide +kernel, fun dated => absurd rfl dated⟩)
    ⟨fun i v b found read _ => (pair found read).1, fun i v b found read => (pair found read).2⟩

theorem chainState : ChainState (mainnetWithGloas 505600) start where
  keep := keep
  spec :=
    { started := by decide +kernel
      previous := ⟨0, active_eq (epoch := getPreviousEpoch view.abs) (by decide +kernel)⟩
      carried := carried
      tracks := ⟨⟨by decide, fun gloas => absurd gloas (by decide)⟩, by decide, fun _ => by decide +kernel⟩
      facts := facts
      deposits := fun _ => UInt64.le_refl _ }

/-! ## The block -/

/-- The withdrawals that the spec expects of the block, if it expects any. -/
noncomputable def expected : List Withdrawal := by
  classical
  exact if found : ∃ (e : ExpectedWithdrawals) (t : BeaconState Preset.mainnet .fusaka),
      processSlotsAcross (mainnetWithGloas 505600) .bls start.forked 13164608 = .ok ⟨.fusaka, t⟩ ∧
        getExpectedWithdrawals t (by decide) = .ok e ∧ e.withdrawals.size ≤ 16
    then found.choose.withdrawals.toList else []

theorem expected_length : expected.length ≤ 16 := by
  unfold expected
  split
  · rename_i found
    exact found.choose_spec.choose_spec.2.2
  · exact Nat.zero_le _

def number (x : UInt64) : Std.U64 := ⟨x.toBitVec⟩

def withdrawal (w : Withdrawal) : types.withdrawal.withdrawal.Withdrawal :=
  ⟨number w.index, number w.validatorIndex, toArray 20#usize w.address rfl, number w.amount⟩

theorem withdrawal_eq (w : Withdrawal) : StateAbs.withdrawal (withdrawal w) = w := by
  obtain ⟨_, _, address, _⟩ := w
  simp only [StateAbs.withdrawal, withdrawal]
  rw [bytes_toArray address]
  rfl

noncomputable def withdrawals : Model.BoundedVec 16 types.withdrawal.withdrawal.Withdrawal :=
  ⟨.from (expected.map withdrawal) (by have := expected_length; simp; scalar_tac), by simpa using expected_length⟩

def noRequests : types.execution.execution_requests.ExecutionRequestsElectra := ⟨noVec, noVec, noVec⟩

/-- A block for the next slot, with the expected withdrawals and nothing else. -/
noncomputable def block : BlockOf .fulu where
  message :=
    { slot := 13164608#u64
      proposer_index := 0#u64
      parent_root := zero 32#usize
      state_root := zero 32#usize
      body :=
        { randao_reveal := ⟨zero 96#usize⟩
          eth1_data := ⟨zero 32#usize, 0#u64, zero 32#usize⟩
          graffiti := zero 32#usize
          proposer_slashings := noVec
          attester_slashings := noVec
          attestations := noVec
          deposits := noVec
          voluntary_exits := noVec
          sync_aggregate := ⟨⟨List.replicate 512 false⟩, ⟨zero 96#usize⟩⟩
          execution_payload := ⟨
            { parent_hash := zero 32#usize
              fee_recipient := zero 20#usize
              state_root := zero 32#usize
              receipts_root := zero 32#usize
              logs_bloom := same 256 0#u8 (by scalar_tac)
              prev_randao := zero 32#usize
              block_number := 0#u64
              gas_limit := 0#u64
              gas_used := 0#u64
              timestamp := 0#u64
              extra_data := noVec
              base_fee_per_gas := ⟨0⟩
              block_hash := zero 32#usize
              transactions := noVec
              withdrawals := withdrawals
              blob_gas_used := 0#u64
              excess_blob_gas := 0#u64 }⟩
          bls_to_execution_changes := noVec
          blob_kzg_commitments := noVec
          execution_requests := noRequests } }
  signature := ⟨zero 96#usize⟩

/-- The one epoch end on the way to the block has the amounts that the theorem assumes. -/
theorem supplies : Supplies (mainnetWithGloas 505600) (2 ^ 57) (2 ^ 23) start.forked 13164608 := by
  intro m f w c altair walked cached last before
  have moved : w.slot.toNat = 13164607 + m := advanceSlotsAcross_slot _ walked
  have same := processSlot_slot cached
  obtain rfl : m = 0 := by rw [same] at before; omega
  simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at walked
  cases walked
  obtain ⟨_, _, _, _, rfl⟩ := processSlot_ok cached
  refine ⟨0, ?_⟩
  exact
    { slashed := (by decide +kernel : slashedBalanceSum view.abs * 3 < 2 ^ 64)
      history := fun _ => (by decide +kernel : 0 < Preset.mainnet.HISTORICAL_ROOTS_LIMIT.toNat)
      summed := (by decide +kernel : effectiveBalanceSum view.abs ≤ min (2 ^ 57) (140 * 10 ^ 15))
      balances := fun b member => by
        obtain rfl : b = 32000000000 := Array.mem_singleton.mp (show b ∈ #[32000000000] from member)
        decide
      scored := fun score member => by
        obtain rfl : score = 0 := Array.mem_singleton.mp (show score ∈ #[0] from member)
        decide
      room := by decide
      fits := by decide
      supplied := supplied_of_stake
        (by unfold BeaconState.RegistryWithinLimit; decide +kernel : view.abs.RegistryWithinLimit)
        (by decide +kernel : balanceSum view.abs + effectiveBalanceSum view.abs + 2 * pendingDepositSum view.abs ≤ 2 ^ 61)
        (.inl (by decide +kernel : effectiveBalanceSum view.abs ≤ 10 ^ 6 * 10 ^ 9)) }

theorem slot_block : block.abs.message.slot = 13164608 := rfl

theorem slotsNeeds : SlotsNeeds (mainnetWithGloas 505600) (2 ^ 57) (2 ^ 23) start.forked block.abs.message.slot := by
  rw [slot_block]
  exact
    { early := by decide +kernel
      time := by decide +kernel
      heze := by decide +kernel
      few := by decide +kernel
      supplies := supplies }

theorem wellFormed (t : BeaconState Preset.mainnet Live.fulu.fork)
    (slots : processSlotsAcross (mainnetWithGloas 505600) .bls start.forked block.abs.message.slot = .ok ⟨Live.fulu.fork, t⟩) :
    BlockWellFormed (mainnetWithGloas 505600) t block where
  body := ⟨fun _ member => (by cases member), List.length_replicate, fun _ member => (by cases member)⟩
  roots := fun _ member => by cases member
  payloadRoots := fun _ member => by cases member
  fork := fun e computed list same _ => by
    have found : ∃ (e : ExpectedWithdrawals) (t : BeaconState Preset.mainnet .fusaka),
        processSlotsAcross (mainnetWithGloas 505600) .bls start.forked 13164608 = .ok ⟨.fusaka, t⟩ ∧
          getExpectedWithdrawals t (by decide) = .ok e ∧ e.withdrawals.size ≤ 16 :=
      ⟨e, t, slots, computed, same ▸ list.bound (by decide)⟩
    have same' : expected = e.withdrawals.toList := by
      unfold expected
      rw [dif_pos found]
      obtain ⟨sameSlots, sameComputed, _⟩ := found.choose_spec.choose_spec
      have states := slots.symm.trans sameSlots
      simp only [Except.ok.injEq, ForkedBeaconState.mk.injEq, heq_eq_eq, true_and] at states
      have values : getExpectedWithdrawals t (by decide) = .ok found.choose := states ▸ sameComputed
      rw [← Except.ok.inj (computed.symm.trans values)]
    rw [same]
    show (withdrawals.vec.val.map StateAbs.withdrawal).toArray = _
    rw [show withdrawals.vec.val = expected.map withdrawal from alloc.vec.Vec.from_val _ _, List.map_map,
      show StateAbs.withdrawal ∘ withdrawal = id from funext withdrawal_eq, List.map_id, same']

/-- **The conditions of `lighthouse_mainnet` hold together**, for a block right after the end of an epoch. -/
theorem lighthouse_mainnet_conditions_hold :
    ∃ (x : AnyView) (block : BlockOf .fulu), ChainState (mainnetWithGloas 505600) x ∧
      SlotsNeeds (mainnetWithGloas 505600) (2 ^ 57) (2 ^ 23) x.forked block.abs.message.slot ∧
      (∀ t, processSlotsAcross (mainnetWithGloas 505600) .bls x.forked block.abs.message.slot = .ok ⟨Live.fulu.fork, t⟩ →
        BlockWellFormed (mainnetWithGloas 505600) t block) ∧
      x.forked.state.slot.toNat % 32 = 31 ∧ block.abs.message.slot.toNat = x.forked.state.slot.toNat + 1 := by
  refine ⟨start, block, chainState, slotsNeeds, wellFormed, by decide +kernel, ?_⟩
  rw [slot_block]
  decide +kernel

end LeanLh.Refines.Example
