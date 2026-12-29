module

public import LeanLh.Refines.EpochQueues.Lookup

/-!
# `get_validator_index` and `add_validator_to_registry`

The deposits to new keys use these after the loop. At that point some caches of the state are old, so the theorems
here ask only for the key cache.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem flags_default :
    types.attestation.participation_flags.ParticipationFlags.Insts.CoreDefaultDefault.default = ok ⟨0#u8⟩ := rfl

abbrev Key := bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey

/-- With a key cache for the whole registry, `update_pubkey_cache` changes nothing. -/
theorem update_pubkey_cache_whole (v : View f) (whole : v.pubkey_cache.len.val = v.validators.vals.length) :
    types.state.beacon_state.BeaconState.update_pubkey_cache v.state = ok (.Ok (), v.state) := by
  have from_ : milhouse.any_list.AnyListRef.iter_from.U1099511627776
      (View.refOf1099511627776 (U := alloc.collections.btree.map.BTreeMap Usize types.validator.validator.Validator alloc.alloc.Global)
        v.validators) v.pubkey_cache.len = ok (.Ok (View.iterOf f [])) := by
    have rest : Model.iterFrom v.validators.vals v.validators.len v.pubkey_cache.len = .Ok ⟨[]⟩ := by
      simp [Model.iterFrom, whole]
    cases f <;> simp only [View.refOf1099511627776, milhouse.any_list.AnyListRef.iter_from.U1099511627776, rest] <;> rfl
  obtain ⟨empty, start⟩ : ∃ c, core.mem.take types.state.pubkey_cache.PubkeyCache.Insts.CoreDefaultDefault v.pubkey_cache =
      ok (v.pubkey_cache, c) := ⟨⟨core.default.DefaultUsize.default, ⟨[]⟩⟩, by
    simp only [core.mem.take, types.state.pubkey_cache.PubkeyCache.Insts.CoreDefaultDefault.default,
      rpds.map.hash_trie_map.HashTrieMap.Insts.CoreDefaultDefault.default, bind_ok]⟩
  simp only [types.state.beacon_state.BeaconState.update_pubkey_cache, lh, start, types.state.pubkey_cache.PubkeyCache.impl.len,
    from_, core.iter.traits.iterator.Iterator.enumerate.trait_default, core.iter.traits.iterator.Iterator.enumerate.default,
    types.state.beacon_state.BeaconState.update_pubkey_cache_loop]
  rw [loop.eq_1]
  simp only [types.state.beacon_state.BeaconState.update_pubkey_cache_loop.body, lh,
    core.iter.adapters.enumerate.IteratorEnumerate.next, milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator]

theorem get_validator_index_whole (v : View f) (whole : v.pubkey_cache.len.val = v.validators.vals.length) (key : Key) :
    types.state.beacon_state.BeaconState.get_validator_index v.state key = (do
      let o ← types.state.pubkey_cache.PubkeyCache.get v.pubkey_cache key
      ok (.Ok o, v.state)) := by
  simp only [types.state.beacon_state.BeaconState.get_validator_index, update_pubkey_cache_whole v whole, lh]

/-- The key cache with one more key. -/
theorem pubkey_cache_insert {t : BeaconState Preset.mainnet f.fork} {cache : types.state.pubkey_cache.PubkeyCache}
    (keys : PubkeysOk t cache) (whole : cache.len.val = t.validators.data.size) (key : Key)
    (fresh : t.validators.data.findIdx? (·.pubkey == pubkey key) = none) (room : t.validators.data.size < 2 ^ 63)
    {t' : BeaconState Preset.mainnet f.fork} {x : Validator} (grown : t'.validators.data = t.validators.data.push x)
    (named : x.pubkey = pubkey key) (h64 : System.Platform.numBits = 64) :
    ∃ cache', types.state.pubkey_cache.PubkeyCache.insert cache key cache.len = ok (true, cache') ∧
      cache'.len.val = t'.validators.data.size ∧ PubkeysOk t' cache' := by
  classical
  have max := Hashing.usize_max h64
  have missing : ¬ ∃ e ∈ cache.map.entries, e.1 = key := by
    rintro ⟨⟨k, i⟩, member, rfl⟩
    obtain ⟨covered, named⟩ := (keys.2 k i).mp member
    have inside : i.val < t.validators.data.size := by omega
    rw [Array.getElem?_eq_getElem inside, Option.map_some, Option.some.injEq] at named
    have := Array.findIdx?_eq_none_iff.mp fresh _ (Array.getElem_mem inside)
    simp [named] at this
  have next : Usize.checked_add cache.len 1#usize = some (usizeOf (cache.len.val + 1)) := by
    have spec := Usize.checked_add_bv_spec cache.len 1#usize
    cases e : Usize.checked_add cache.len 1#usize with
    | none => rw [e] at spec; simp only at spec; scalar_tac
    | some z =>
      rw [e] at spec
      simp only at spec
      exact congrArg some (UScalar.eq_of_val_eq (by rw [usizeOf_val (by rw [h64]; omega)]; exact spec.2.1))
  have value : (usizeOf (cache.len.val + 1)).val = cache.len.val + 1 := usizeOf_val (by rw [h64]; omega)
  refine ⟨⟨usizeOf (cache.len.val + 1), ⟨cache.map.entries ++ [(key, cache.len)]⟩⟩, ?_, ?_, ?_, ?_⟩
  · simp only [types.state.pubkey_cache.PubkeyCache.insert, ↓reduceIte, rpds.map.hash_trie_map.HashTrieMap.insert_mut,
      Model.insertEntry, missing, lift, next, core.option.Option.expect, ofOption, bind_ok]
  · rw [value, grown, Array.size_push, whole]
  · rw [value, grown, Array.size_push, whole]
  · intro k i
    have entries : (k, i) ∈ cache.map.entries ++ [(key, cache.len)] ↔ (k, i) ∈ cache.map.entries ∨ k = key ∧ i = cache.len := by
      simp
    rw [value, grown, entries, keys.2, Array.getElem?_push]
    by_cases last : i.val = t.validators.data.size
    · have : i = cache.len := UScalar.eq_of_val_eq (by omega)
      subst this
      simp only [whole, ↓reduceIte, Nat.lt_irrefl, false_and, false_or, and_true, Option.map_some, Option.some.injEq,
        named, Nat.lt_succ_self, true_and]
      exact ⟨fun h => h ▸ rfl, fun h => (Registry.pubkey_injective h).symm⟩
    · have other : i ≠ cache.len := fun h => last (by rw [h, whole])
      rw [ite_eq_right last]
      simp only [other, and_false, or_false]
      constructor
      · rintro ⟨a, b⟩; exact ⟨by omega, b⟩
      · rintro ⟨a, b⟩; exact ⟨by omega, b⟩

/-- The state with one more validator. -/
structure Added (v w : View f) (x : types.validator.validator.Validator) (amount : U64) : Prop where
  fields : ∃ validators balances previous current scores cache, w = { v with
    validators, balances, previous_epoch_participation := previous, current_epoch_participation := current,
    inactivity_scores := scores, pubkey_cache := cache }
  validators : w.validators.vals = v.validators.vals ++ [x]
  balances : w.balances.vals = v.balances.vals ++ [amount]
  previous : w.previous_epoch_participation.vals = v.previous_epoch_participation.vals ++ [⟨0#u8⟩]
  current : w.current_epoch_participation.vals = v.current_epoch_participation.vals ++ [⟨0#u8⟩]
  scores : w.inactivity_scores.vals = v.inactivity_scores.vals ++ [0#u64]

/-- The four lists beside the registry have its length. -/
structure Aligned (v : View f) : Prop where
  balances : v.balances.vals.length = v.validators.vals.length
  previous : v.previous_epoch_participation.vals.length = v.validators.vals.length
  current : v.current_epoch_participation.vals.length = v.validators.vals.length
  scores : v.inactivity_scores.vals.length = v.validators.vals.length

theorem limit_room (h64 : System.Platform.numBits = 64) {n : Nat} (room : n < 1099511627776) :
    n < f.limit 1099511627776 ∧ n < Usize.max := by
  have : (Usize.max : Nat) = 2 ^ 64 - 1 := by simp [Usize.max, Usize.numBits, h64]
  cases f <;> simp only [Live.limit] <;> omega

theorem add_validator_to_registry_ok (setting : Setting spec config) (v : View f)
    (keys : PubkeysOk v.abs v.pubkey_cache) (whole : v.pubkey_cache.len.val = v.validators.vals.length)
    (aligned : Aligned v) (key : Key) (credentials : alloy_primitives.bits.fixed.FixedBytes 32#usize) (amount : U64)
    (fresh : v.abs.validators.data.findIdx? (·.pubkey == pubkey key) = none)
    (room : v.validators.vals.length < 1099511627776) :
    ∃ (w : View f) (n : Usize) (x : types.validator.validator.Validator),
      types.state.beacon_state.BeaconState.add_validator_to_registry v.state key credentials amount spec = ok (.Ok n, w.state) ∧
      n.val = v.validators.vals.length ∧
      validator x = getValidatorFromDeposit Preset.mainnet f.fork (pubkey key) (root credentials) (u64 amount) ∧
      Added v w x amount ∧ PubkeysOk w.abs w.pubkey_cache ∧ w.pubkey_cache.len.val = w.validators.vals.length := by
  obtain ⟨x, made, value⟩ := from_deposit_ok setting f key credentials amount
  obtain ⟨r1, m1⟩ := limit_room (f := f) setting.h64 room
  obtain ⟨vs, p1, e1⟩ := push_ok (x := x) r1 m1
  obtain ⟨bs, p2, e2⟩ := push_ok (xs := v.balances) (x := amount) (by rw [aligned.balances]; exact r1) (by rw [aligned.balances]; exact m1)
  obtain ⟨ps, p3, e3⟩ := push_ok (xs := v.previous_epoch_participation) (x := ⟨0#u8⟩) (by rw [aligned.previous]; exact r1) (by rw [aligned.previous]; exact m1)
  obtain ⟨cs, p4, e4⟩ := push_ok (xs := v.current_epoch_participation) (x := ⟨0#u8⟩) (by rw [aligned.current]; exact r1) (by rw [aligned.current]; exact m1)
  obtain ⟨ss, p5, e5⟩ := push_ok (xs := v.inactivity_scores) (x := 0#u64) (by rw [aligned.scores]; exact r1) (by rw [aligned.scores]; exact m1)
  have len : v.validators.len = v.pubkey_cache.len := UScalar.eq_of_val_eq (by simp [whole])
  obtain ⟨cache, inserted, whole', keys'⟩ := pubkey_cache_insert keys (by simp [whole]) key fresh (by simp; omega)
    (t' := ({ v with
      validators := vs, balances := bs, previous_epoch_participation := ps, current_epoch_participation := cs,
      inactivity_scores := ss } : View f).abs) (x := validator x) (by simp [e1]) (by rw [value]; rfl) setting.h64
  refine ⟨{ v with
      validators := vs, balances := bs, previous_epoch_participation := ps, current_epoch_participation := cs,
      inactivity_scores := ss, pubkey_cache := cache }, v.validators.len, x, ?_, by simp, value,
    ⟨⟨_, _, _, _, _, _, rfl⟩, e1, e2, e3, e4, e5⟩, ?_, ?_⟩
  · simp only [types.state.beacon_state.BeaconState.add_validator_to_registry, lh, made, p1, p2, p3, p4, p5,
      flags_default, types.state.pubkey_cache.PubkeyCache.impl.len, len, inserted, ↓reduceIte]
    cases f <;> rfl
  · cases f <;> exact keys'
  · rw [whole']; simp

end LeanLh.Refines
