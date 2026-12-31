module

public import LeanLh.Refines.Operations.SyncRewards
public import LeanLh.Refines.Registry.PubkeyCache
public import LeanLh.Refines.Operations.Keys
public import LeanLh.Refines.EpochRest.BaseRewards
public import LeanLh.Refines.Signatures.SyncAggregate
public import LeanLh.Refines.Committees.Roots
public import LeanLh.Refines.Committees.Totals
public import LeanLh.Refines.Selection.Collect

/-!
# The sync aggregate of a block
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry Operations

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Operations

/-- The two rewards. -/
theorem compute_sync_aggregate_rewards_corr (setting : Setting spec config) (v : View f) (ready : RegistryReady v) :
    ReadCorr (state_processing.per_block_processing.altair.sync_committee.compute_sync_aggregate_rewards v.state spec)
      (syncParticipantReward v.abs >>= fun reward => syncProposerReward reward >>= fun share => .ok (reward, share))
      (fun x y => (u64 x.1, u64 x.2) = y) := by
  obtain ⟨total, run, spec_total, value⟩ := get_total_active_balance_ok setting v ready.caches ready.total
  obtain ⟨per, run', per_spec, -⟩ := EpochRest.base_reward_per_increment_ok setting total (by rw [value]; exact Nat.le_max_left _ _)
  simp only [state_processing.per_block_processing.altair.sync_committee.compute_sync_aggregate_rewards, run,
    syncParticipantReward, syncProposerReward, spec_total, state_processing.common.altair.BaseRewardPerIncrement.as_u64]
  have reward_weight : u64 types.core.consts.altair.SYNC_REWARD_WEIGHT = SYNC_REWARD_WEIGHT := by
    simp only [global_simps, types.core.consts.altair.SYNC_REWARD_WEIGHT]; rfl
  have denominator : u64 types.core.consts.altair.WEIGHT_DENOMINATOR = WEIGHT_DENOMINATOR := by
    simp only [global_simps, types.core.consts.altair.WEIGHT_DENOMINATOR]; rfl
  have proposer : u64 types.core.consts.altair.PROPOSER_WEIGHT = PROPOSER_WEIGHT := by
    simp only [global_simps, types.core.consts.altair.PROPOSER_WEIGHT]; rfl
  have difference : subChecked WEIGHT_DENOMINATOR PROPOSER_WEIGHT = .ok (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) := by
    rfl
  have slots : u64 32#u64 = Preset.mainnet.SLOTS_PER_EPOCH := rfl
  have members : ∃ n, typenum.uint.Unsigned.to_u64.U256_U0 = ok n ∧ u64 n = Preset.mainnet.SYNC_COMMITTEE_SIZE := by
    exact ⟨_, rfl, rfl⟩
  obtain ⟨n, size, n_eq⟩ := members
  simp only [lh, per_spec, setting.fits.effective_balance_increment, size, reward_weight, denominator, proposer, difference, slots, n_eq]
  cases h1 : divChecked (u64 total) Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT with
  | error e => obtain ⟨e', failed⟩ := checked_error e; simp only [failed, lh]; exact .stop ⟨_, rfl⟩
  | ok increments =>
  simp only [lh, run', u64_toU64]
  cases h2 : mulChecked (u64 per) increments with
  | error e => obtain ⟨e', failed⟩ := checked_error e; simp only [failed, lh]; exact .stop ⟨_, rfl⟩
  | ok base =>
  simp only [lh, u64_toU64]
  cases h3 : mulChecked base SYNC_REWARD_WEIGHT with
  | error e => obtain ⟨e', failed⟩ := checked_error e; simp only [failed, lh]; exact .stop ⟨_, rfl⟩
  | ok weighted =>
  simp only [lh, u64_toU64]
  cases h4 : divChecked weighted WEIGHT_DENOMINATOR with
  | error e => obtain ⟨e', failed⟩ := checked_error e; simp only [failed, lh]; exact .stop ⟨_, rfl⟩
  | ok part =>
  simp only [lh, u64_toU64]
  cases h5 : divChecked part Preset.mainnet.SLOTS_PER_EPOCH with
  | error e => obtain ⟨e', failed⟩ := checked_error e; simp only [failed, lh]; exact .stop ⟨_, rfl⟩
  | ok slot =>
  simp only [lh, u64_toU64]
  cases h6 : divChecked slot Preset.mainnet.SYNC_COMMITTEE_SIZE with
  | error e => obtain ⟨e', failed⟩ := checked_error e; simp only [failed, lh]; exact .stop ⟨_, rfl⟩
  | ok reward =>
  simp only [lh, u64_toU64]
  cases h7 : mulChecked reward PROPOSER_WEIGHT with
  | error e => obtain ⟨e', failed⟩ := checked_error e; simp only [failed, lh]; exact .stop ⟨_, rfl⟩
  | ok scaled =>
  simp only [lh, u64_toU64]
  cases h8 : divChecked scaled (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) with
  | error e => obtain ⟨e', failed⟩ := checked_error e; simp only [failed, lh]; exact .stop ⟨_, rfl⟩
  | ok share =>
  simp only [lh]
  exact .both ⟨_, rfl, by simp only [u64_toU64]⟩

theorem rewards_cases (setting : Setting spec config) (v : View f) (ready : RegistryReady v) :
    (∃ reward share : U64, state_processing.per_block_processing.altair.sync_committee.compute_sync_aggregate_rewards v.state spec =
        ok (.Ok (reward, share)) ∧ syncParticipantReward v.abs = .ok (u64 reward) ∧
        syncProposerReward (u64 reward) = .ok (u64 share)) ∨
    ∃ e, state_processing.per_block_processing.altair.sync_committee.compute_sync_aggregate_rewards v.state spec = ok (.Err e) ∧
      ((∃ err, syncParticipantReward v.abs = .error err) ∨
        ∃ reward err, syncParticipantReward v.abs = .ok reward ∧ syncProposerReward reward = .error err) := by
  have both := compute_sync_aggregate_rewards_corr setting v ready
  cases one : syncParticipantReward v.abs with
  | error err =>
    rw [one] at both
    obtain ⟨_, run, e, rfl⟩ := Corr.of_spec_error both rfl
    exact .inr ⟨e, run, .inl ⟨err, rfl⟩⟩
  | ok reward =>
    rw [one] at both
    cases two : syncProposerReward reward with
    | error err =>
      simp only [lh, two] at both
      obtain ⟨_, run, e, rfl⟩ := Corr.of_spec_error both rfl
      exact .inr ⟨e, run, .inr ⟨reward, err, rfl, two⟩⟩
    | ok share =>
      simp only [lh, two] at both
      obtain ⟨_, run, ⟨x, y⟩, rfl, same⟩ := Corr.of_spec_ok both rfl
      cases same
      exact .inl ⟨x, y, run, rfl, two⟩

theorem yields_same {I A : Type} {inst : core.iter.traits.iterator.Iterator I A} {xs : List A} {it : I}
    (h : Withdrawals.Yields inst xs it) : Selection.Yields inst it xs := by
  induction xs generalizing it with
  | nil => obtain ⟨_, stop⟩ := h; exact .nil stop
  | cons x xs ih => obtain ⟨_, give, rest⟩ := h; exact .cons give (ih rest)

/-- The iterator that owns a vector gives its items. -/
theorem vec_yields {T : Type} (xs : List T) : ∀ v : alloc.vec.Vec T, v.val = xs →
    Withdrawals.Yields (core.iter.traits.iterator.IteratorVecIntoIter T) xs v := by
  induction xs with
  | nil =>
    intro v same
    refine ⟨v, ?_⟩
    show alloc.vec.into_iter.IteratorIntoIter.next v = _
    unfold alloc.vec.into_iter.IteratorIntoIter.next
    split
    · rfl
    · rename_i h; rw [same] at h; cases h
  | cons x xs ih =>
    intro v same
    show ∃ it', alloc.vec.into_iter.IteratorIntoIter.next v = ok (some x, it') ∧ _
    unfold alloc.vec.into_iter.IteratorIntoIter.next
    split
    · rename_i h; rw [same] at h; cases h
    · rename_i y ys h
      rw [same, List.cons.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      exact ⟨_, rfl, ih _ (by simp)⟩

/-- The iterator that owns the vector. -/
def owned {T : Type} (v : alloc.vec.Vec T) : alloc.vec.into_iter.IntoIter T := v

theorem into_iter_owned {T : Type} (v : alloc.vec.Vec T) : alloc.vec.IntoIteratorVec.into_iter v = ok (owned v) := rfl

theorem ready_with_pubkey_cache {v : View f} (ready : RegistryReady v) {cache}
    (caches : CachesOk { v with pubkey_cache := cache }) : RegistryReady { v with pubkey_cache := cache } := by
  refine ⟨caches, Registry.total_congr ready.total rfl rfl, ?_⟩
  have same : View.abs { v with pubkey_cache := cache } = v.abs := by cases f <;> rfl
  rw [same]
  exact ready.shaped

/-- The index of one member. -/
theorem member_index_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (cached : v.pubkey_cache.len.val = v.validators.vals.length)
    (keys : (v.abs.validators.data.toList.map (·.pubkey)).Nodup)
    (key : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey) :
    Corr (types.state.beacon_state.BeaconState.get_sync_committee_indices.closure.Insts.CoreOpsFunctionFnMutTupleGenericPublicKeyBytesPublicKeyResultUsizeBeaconStateError.call_mut v.state key)
      (validatorIndexOfPubkey v.abs (pubkey key)) (fun r s => ∃ i, r = (.Ok i, v.state) ∧ index i = s)
      (fun r => ∃ e, r = (.Err e, v.state)) := by
  simp only [types.state.beacon_state.BeaconState.get_sync_committee_indices.closure.Insts.CoreOpsFunctionFnMutTupleGenericPublicKeyBytesPublicKeyResultUsizeBeaconStateError.call_mut,
    validatorIndexOfPubkey, Array.findIdx?_eq_map_findFinIdx?_val, lh]
  rcases find_key caches cached keys key with ⟨run, none⟩ | ⟨i, x, h, run, -, -, some⟩
  · rw [findValidatorByPubkey] at none
    simp only [run, none, lh, Option.map_none]
    exact .stop ⟨_, rfl⟩
  · rw [findValidatorByPubkey] at some
    simp only [run, some, lh, Option.map_some, place_index setting.h64]
    exact .both ⟨_, rfl, rfl⟩

theorem vec_deref {T : Type} (xs : alloc.vec.Vec T) : xs.deref.val = xs.val := by
  simp [alloc.vec.Vec.deref]

/-- The indices of the members of a sync committee. This fills the key cache. -/
theorem get_sync_committee_indices_corr (setting : Setting spec config) (v : View f) (ready : RegistryReady v)
    (committee : types.sync_committee.sync_committee.SyncCommittee) :
    ∃ cache, cache.len.val = v.validators.vals.length ∧ CachesOk { v with pubkey_cache := cache } ∧
      Corr (types.state.beacon_state.BeaconState.get_sync_committee_indices v.state committee)
        ((syncCommittee committee).pubkeys.toArray.mapM (validatorIndexOfPubkey v.abs))
        (fun r t => ∃ is : alloc.vec.Vec Usize, r = (.Ok is, ({ v with pubkey_cache := cache } : View f).state) ∧ is.val.map index = t.toList)
        (fun r => ∃ e s, r = (.Err e, s)) := by
  obtain ⟨cache, run, len, caches⟩ := update_pubkey_cache_ok setting v ready.caches ready.shaped.keys
  refine ⟨cache, len, caches, ?_⟩
  have same : View.abs { v with pubkey_cache := cache } = v.abs := by cases f <;> rfl
  have items := yields_same (slice_yields committee.pubkeys.vec.deref)
  have collect := Selection.collect_results_corr items (by have := committee.pubkeys.vec.property; simpa using this)
    types.state.beacon_state.BeaconState.get_sync_committee_indices.closure.Insts.CoreOpsFunctionFnMutTupleGenericPublicKeyBytesPublicKeyResultUsizeBeaconStateError
    (View.state { v with pubkey_cache := cache }) (fun key => validatorIndexOfPubkey v.abs (pubkey key)) (fun i s => index i = s)
    (fun key _ => by
      have := member_index_corr setting { v with pubkey_cache := cache } caches len (by rw [same]; exact ready.shaped.keys) key
      rw [same] at this
      exact this)
  simp only [types.state.beacon_state.BeaconState.get_sync_committee_indices, run, lh,
    ssz_types.fixed_vector.Deref.deref.U512, core.slice.Slice.iter, core.iter.traits.iterator.Iterator.map]
  have members : (syncCommittee committee).pubkeys.toArray.toList = committee.pubkeys.vec.val.map pubkey := by
    simp [syncCommittee, fixedVec]
  rw [Array.mapM_eq_mapM_toList, members, List.mapM_map]
  rw [vec_deref] at collect
  rcases collect with ⟨_, l, code, spec_eq, is, rfl, all⟩ | ⟨_, err, code, spec_eq, e, rfl⟩
  · refine .inl ⟨_, l.toArray, by rw [code, bind_ok], ?_, is, rfl, ?_⟩
    · show List.toArray <$> committee.pubkeys.vec.val.mapM (fun key => validatorIndexOfPubkey v.abs (pubkey key)) = _
      rw [show committee.pubkeys.vec.val.mapM (fun key => validatorIndexOfPubkey v.abs (pubkey key)) = .ok l from spec_eq]
      rfl
    · exact List.forall₂_eq_eq_eq ▸ (List.forall₂_map_left_iff.mpr all)
  · refine .inr ⟨_, err, by rw [code, bind_ok], ?_, e, _, rfl⟩
    show List.toArray <$> committee.pubkeys.vec.val.mapM (fun key => validatorIndexOfPubkey v.abs (pubkey key)) = _
    rw [show committee.pubkeys.vec.val.mapM (fun key => validatorIndexOfPubkey v.abs (pubkey key)) = .error err from spec_eq]
    rfl

end Operations

open Operations

/-- The sync aggregate of a block.

`proposer` is the proposer of the slot. The code writes its balance also if no member signs, and that needs a balance. -/
theorem process_sync_aggregate_corr (setting : Setting spec config) (v : View f) (ready : RegistryReady v)
    (aggregate : types.sync_committee.sync_aggregate.SyncAggregate)
    (size : aggregate.sync_committee_bits.bits.length = 512)
    (sums : Signatures.SyncKeysOk (v.abs.currentSyncCommittee f.altair).value) (proposer : U64)
    (proposes : getBeaconProposerIndex v.abs = .ok (u64 proposer)) (known : proposer.val < v.validators.vals.length) :
    StepCorr (state_processing.per_block_processing.altair.sync_committee.process_sync_aggregate v.state aggregate proposer .True spec)
      (processSyncAggregate config .bls v.abs f.altair (syncAggregate aggregate))
      (fun _ w => (∃ balances pubkey_cache, w = { v with balances := balances, pubkey_cache := pubkey_cache }) ∧
        w.pubkey_cache.len.val = w.validators.vals.length ∧ RegistryReady w) := by
  have h64 := setting.h64
  have place := index_cast_usize h64 proposer
  have inside : (UScalar.cast .Usize proposer : Usize).val < v.balances.vals.length := by
    have := ready.shaped.balances
    simp only [View.abs_balances_data, View.abs_validators_data, List.size_toArray, List.length_map] at this
    rw [Hashing.cast_usize_val h64, this]
    exact known
  have block := get_block_root_corr setting v (core.num.U64.saturating_sub v.slot 1#u64)
  rw [u64_saturating_sub, show u64 1#u64 = 1 from rfl] at block
  simp only [state_processing.per_block_processing.altair.sync_committee.process_sync_aggregate, processSyncAggregate,
    alloc.rcs.arc.Arc.Insts.CoreCloneClone.clone, alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref,
    state_processing.per_block_processing.VerifySignatures.is_true,
    state_processing.per_block_processing.VerifySignatures.Insts.CoreCmpPartialEqVerifySignatures.eq]
  rcases block with ⟨_, b', read, read', b, rfl, rfl⟩ | ⟨_, err, read, read', e, rfl⟩
  swap
  · obtain ⟨keys, domain, r, all, domained, -⟩ := Signatures.sync_aggregate_signature_set_corr setting v f.altair aggregate
      (Array.repeat 32#usize 0#u8) size sums
    rw [View.abs_slot] at domained
    simp only [View.abs_slot, all, domained, read, read', lh, ↓reduceIte]
    exact .err
  obtain ⟨keys, domain, r, all, domained, signs, set⟩ :=
    Signatures.sync_aggregate_signature_set_corr setting v f.altair aggregate b size sums
  rw [View.abs_slot] at domained
  have is_valid : ∀ x, state_processing.per_block_processing.altair.sync_committee.process_sync_aggregate.closure_1.Insts.CoreOpsFunctionFnOnceTupleGenericSignatureSetPublicKeyBlstAggregatePublicKeySignatureBlstAggregateSignatureBool.call_once () x =
      ok (!Signatures.valid x) := by
    intro x
    simp only [state_processing.per_block_processing.altair.sync_committee.process_sync_aggregate.closure_1.Insts.CoreOpsFunctionFnOnceTupleGenericSignatureSetPublicKeyBlstAggregatePublicKeySignatureBlstAggregateSignatureBool.call_once, lh]
    rfl
  /- The signature. -/
  have checked_ : syncAggregateVerify .bls keys (bytesOfVector r) (syncAggregate aggregate).syncCommitteeSignature = false →
      ∃ set, state_processing.per_block_processing.signature_sets.sync_aggregate_signature_set
            state_processing.per_block_processing.altair.sync_committee.process_sync_aggregate.closure.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
            () aggregate v.slot b v.state spec = ok (.Ok (some set)) ∧ Signatures.valid set = false := by
    intro no
    rcases set with ⟨-, yes⟩ | ⟨set, built, same⟩
    · rw [no] at yes; cases yes
    · exact ⟨set, built, by rw [← same, no]⟩
  simp only [View.abs_slot, all, domained, read, read', signs, lh, ↓reduceIte]
  cases good : syncAggregateVerify .bls keys (bytesOfVector r) (syncAggregate aggregate).syncCommitteeSignature with
  | false =>
    obtain ⟨set, built, bad⟩ := checked_ good
    simp only [built, core.option.Option.is_some_and, is_valid, bad, Bool.not_false, lh, ↓reduceIte, ensure,
      Bool.false_eq_true]
    exact .err
  | true =>
  /- The code goes on after the signature. -/
  have passed : (state_processing.per_block_processing.signature_sets.sync_aggregate_signature_set
        state_processing.per_block_processing.altair.sync_committee.process_sync_aggregate.closure.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        () aggregate v.slot b v.state spec = ok (.Ok none)) ∨
      ∃ set, state_processing.per_block_processing.signature_sets.sync_aggregate_signature_set
        state_processing.per_block_processing.altair.sync_committee.process_sync_aggregate.closure.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        () aggregate v.slot b v.state spec = ok (.Ok (some set)) ∧ Signatures.valid set = true := by
    rcases set with ⟨built, -⟩ | ⟨set, built, same⟩
    · exact .inl built
    · exact .inr ⟨set, built, by rw [← same, good]⟩
  have committee : (v.abs.currentSyncCommittee f.altair).value = syncCommittee v.current_sync_committee.value := by
    rw [View.abs_current_sync_committee]; rfl
  simp only [ensure, ↓reduceIte, lh, committee]
  rcases rewards_cases setting v ready with ⟨reward, share, code, one, two⟩ | ⟨e, code, fails⟩
  swap
  · have fails' : ∀ k : UInt64 → UInt64 → Except TransitionError (BeaconState Preset.mainnet f.fork),
        ∃ err, (syncParticipantReward v.abs >>= fun reward => syncProposerReward reward >>= k reward) = .error err := by
      intro k
      rcases fails with ⟨err, one⟩ | ⟨reward, err, one, two⟩
      · exact ⟨err, by rw [one]; rfl⟩
      · exact ⟨err, by simp only [one, two, lh]⟩
    obtain ⟨err, same⟩ := fails' _
    rw [same]
    rcases passed with built | ⟨set, built, valid⟩
    · simp only [built, core.option.Option.is_some_and, code, lh, Bool.false_eq_true, ↓reduceIte]
      exact .err
    · simp only [built, core.option.Option.is_some_and, is_valid, valid, Bool.not_true, code, lh, Bool.false_eq_true, ↓reduceIte]
      exact .err
  obtain ⟨cache, len, caches, indices⟩ := get_sync_committee_indices_corr setting v ready v.current_sync_committee.value
  rcases indices with ⟨_, members, found, found', is, rfl, places⟩ | ⟨_, err, found, found', e, s, rfl⟩
  swap
  · rcases passed with built | ⟨set, built, valid⟩
    · simp only [built, core.option.Option.is_some_and, code, one, two, found, found', lh, Bool.false_eq_true, ↓reduceIte]
      exact .err
    · simp only [built, core.option.Option.is_some_and, is_valid, valid, Bool.not_true, code, one, two, found, found', lh,
        Bool.false_eq_true, ↓reduceIte]
      exact .err
  have start := List.getElem?_eq_getElem inside
  generalize v.balances.vals[(UScalar.cast .Usize proposer : Usize).val] = balance at start
  have loop := reward_loop setting { v with pubkey_cache := cache } reward share (UScalar.cast .Usize proposer) inside balance start
    (is.val.zip aggregate.sync_committee_bits.bits) ⟨owned is, ⟨aggregate.sync_committee_bits.bits⟩⟩
    (Signatures.zip_yields _ _ _ _ _ _ (vec_yields _ is rfl) (Signatures.bits_yields _))
  have same_abs : View.abs { v with pubkey_cache := cache } = v.abs := by cases f <;> rfl
  have items : (members.zip (syncAggregate aggregate).syncCommitteeBits.bits.toArray).toList =
      (is.val.zip aggregate.sync_committee_bits.bits).map fun x => (index x.1, x.2) := by
    have bits : (syncAggregate aggregate).syncCommitteeBits.bits.toArray.toList = aggregate.sync_committee_bits.bits :=
      Signatures.bitsOf_toList _ size
    rw [Array.toList_zip, ← places, bits, List.zip_map_left]
    rfl
  rw [same_abs, ← items, Array.foldlM_toList, place] at loop
  have ready' := ready_with_pubkey_cache ready caches
  rcases loop with ⟨_, _, run, run', w, total, rfl, rfl, ⟨_, shape⟩, length⟩ | ⟨_, err, run, run', s, total, e, rfl⟩
  · have there := List.getElem?_eq_getElem (lt_of_lt_of_eq inside length.symm)
    have keep : StepCorr (ok (.Ok (), (w.setBalance (UScalar.cast .Usize proposer : Usize).val total).state) :
          Result (core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError × _))
        (.ok (w.setBalance (UScalar.cast .Usize proposer : Usize).val total).abs : Except TransitionError _)
        (fun _ w => (∃ balances pubkey_cache, w = { v with balances := balances, pubkey_cache := pubkey_cache }) ∧
          w.pubkey_cache.len.val = w.validators.vals.length ∧ RegistryReady w) := by
      subst shape
      exact .ok ⟨⟨_, _, rfl⟩, len, (ready'.with_balances _ length).with_balances _ (setBalance_length _ _ _)⟩
    rcases passed with built | ⟨set, built, valid⟩
    · simp only [built, core.option.Option.is_some_and, code, one, two, found, found', proposes, start,
        into_iter_owned, ssz.bitfield.Bitfield.iter, core.iter.traits.iterator.Iterator.zip.trait_default,
        core.iter.traits.iterator.Iterator.zip.default, core.iter.traits.collect.IntoIterator.Blanket.into_iter, lh,
        Bool.false_eq_true, ↓reduceIte, run, there]
      exact run'.symm ▸ keep
    · simp only [built, core.option.Option.is_some_and, is_valid, valid, Bool.not_true, code, one, two, found, found',
        proposes, start,
        into_iter_owned, ssz.bitfield.Bitfield.iter, core.iter.traits.iterator.Iterator.zip.trait_default,
        core.iter.traits.iterator.Iterator.zip.default, core.iter.traits.collect.IntoIterator.Blanket.into_iter, lh,
        Bool.false_eq_true, ↓reduceIte, run, there]
      exact run'.symm ▸ keep
  · rcases passed with built | ⟨set, built, valid⟩
    · simp only [built, core.option.Option.is_some_and, code, one, two, found, found', proposes, start,
        into_iter_owned, ssz.bitfield.Bitfield.iter, core.iter.traits.iterator.Iterator.zip.trait_default,
        core.iter.traits.iterator.Iterator.zip.default, core.iter.traits.collect.IntoIterator.Blanket.into_iter, lh,
        Bool.false_eq_true, ↓reduceIte, run]
      exact run'.symm ▸ .err
    · simp only [built, core.option.Option.is_some_and, is_valid, valid, Bool.not_true, code, one, two, found, found',
        proposes, start,
        into_iter_owned, ssz.bitfield.Bitfield.iter, core.iter.traits.iterator.Iterator.zip.trait_default,
        core.iter.traits.iterator.Iterator.zip.default, core.iter.traits.collect.IntoIterator.Blanket.into_iter, lh,
        Bool.false_eq_true, ↓reduceIte, run]
      exact run'.symm ▸ .err

end LeanLh.Refines
