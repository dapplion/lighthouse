module

public import LeanLh.Refines.Registry.ExitCache
public import LeanLh.Refines.Committees.ActiveSet

/-!
# The cache of the keys

`update_pubkey_cache` adds the keys that the cache does not have yet, in the order of the registry. No key is there
twice, so each index goes to its own key, and the lookup finds what the scan of the spec finds.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The position of a key in the registry. -/
def KeyAt (v : View f) (key : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey)
    (found : Option Usize) : Prop :=
  found.map (·.val) = v.abs.validators.data.findIdx? (·.pubkey == pubkey key)

namespace Registry

abbrev PubkeyCache := types.state.pubkey_cache.PubkeyCache
abbrev KeyBytes := bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey

theorem mem_insertEntry {K V : Type} {entries : List (K × V)} {key : K} {value : V} (new : ∀ x, (key, x) ∉ entries) :
    Model.insertEntry entries key value = entries ++ [(key, value)] := by
  classical
  unfold Model.insertEntry
  rw [ite_eq_right]
  rintro ⟨⟨k, x⟩, there, rfl⟩
  exact new x there

/-- One more key, at the length of the cache. The registry can be a longer one than before. -/
theorem insert_ok {fork : Fork} {t t' : BeaconState Preset.mainnet fork} {cache : PubkeyCache} (good : PubkeysOk t cache)
    (key : KeyBytes) (index : Usize) (at_ : index.val = cache.len.val) (small : cache.len.val < Usize.max)
    (same : ∀ j < cache.len.val, (t'.validators.data[j]?).map (·.pubkey) = (t.validators.data[j]?).map (·.pubkey))
    (here : (t'.validators.data[cache.len.val]?).map (·.pubkey) = some (pubkey key))
    (fresh : ∀ j < cache.len.val, (t.validators.data[j]?).map (·.pubkey) ≠ some (pubkey key)) :
    ∃ cache', types.state.pubkey_cache.PubkeyCache.insert cache key index = ok (true, cache') ∧
      cache'.len.val = cache.len.val + 1 ∧ PubkeysOk t' cache' := by
  have equal : index = cache.len := UScalar.eq_equiv _ _ |>.mpr at_
  have more : ∃ n, Usize.checked_add cache.len 1#usize = some n ∧ n.val = cache.len.val + 1 := by
    have := Usize.checked_add_bv_spec cache.len 1#usize
    cases sum : Usize.checked_add cache.len 1#usize with
    | none => rw [sum] at this; simp at this; omega
    | some n => rw [sum] at this; exact ⟨n, rfl, by simpa using this.2.1⟩
  obtain ⟨n, sum, value⟩ := more
  have new : ∀ x, (key, x) ∉ cache.map.entries := fun x there => by
    obtain ⟨inside, named⟩ := (good.2 key x).mp there
    exact fresh _ inside named
  refine ⟨{ len := n, map := ⟨cache.map.entries ++ [(key, index)]⟩ }, ?_, value, ?_, fun k x => ?_⟩
  · simp only [types.state.pubkey_cache.PubkeyCache.insert, equal, ↓reduceIte, sum, lh,
      rpds.map.hash_trie_map.HashTrieMap.insert_mut, mem_insertEntry new, core.option.Option.expect, ofOption]
  · have inside : cache.len.val < t'.validators.data.size := by
      by_contra out
      rw [Array.getElem?_eq_none (by omega)] at here
      cases here
    show n.val ≤ _
    omega
  · show (k, x) ∈ cache.map.entries ++ [(key, index)] ↔ x.val < n.val ∧ _
    rw [List.mem_append, List.mem_singleton, Prod.mk.injEq, value, good.2 k x]
    constructor
    · rintro (⟨inside, named⟩ | ⟨rfl, rfl⟩)
      · exact ⟨by omega, by rw [same _ inside]; exact named⟩
      · exact ⟨by omega, by rw [at_]; exact here⟩
    · rintro ⟨inside, named⟩
      by_cases old : x.val < cache.len.val
      · exact .inl ⟨old, by rw [← same _ old]; exact named⟩
      · have last : x.val = cache.len.val := by omega
        rw [last, here, Option.some.injEq] at named
        exact .inr ⟨(pubkey_injective named).symm, UScalar.eq_equiv _ _ |>.mpr (by omega)⟩

theorem iter_from_eq {T U : Type} (xs : Model.BoundedList (f.limit 1099511627776) T) (i : Usize)
    (inside : i.val ≤ xs.vals.length) :
    milhouse.any_list.AnyListRef.iter_from.U1099511627776
        (View.refOf1099511627776 (U := U) xs) i =
      ok (.Ok (View.iterOf f (xs.vals.drop i.val))) := by
  cases f <;>
    simp only [View.refOf1099511627776, milhouse.any_list.AnyListRef.iter_from.U1099511627776, Model.iterFrom, View.iterOf] <;>
    rw [ite_eq_left inside]

theorem default_ok : types.state.pubkey_cache.PubkeyCache.Insts.CoreDefaultDefault.default = ok ⟨0#usize, ⟨[]⟩⟩ := by
  simp only [types.state.pubkey_cache.PubkeyCache.Insts.CoreDefaultDefault.default,
    rpds.map.hash_trie_map.HashTrieMap.Insts.CoreDefaultDefault.default, lh]
  rfl

/-- One step of the loop: the next validator gets the next index. -/
theorem update_step (v : View f) (self : types.state.beacon_state.BeaconState) (start : Usize) (it) (count : Usize)
    (cache : PubkeyCache) (before after : List types.validator.validator.Validator) (x)
    (whole : before ++ x :: after = v.validators.vals.drop start.val) (counted : count.val = before.length)
    (length : cache.len.val = start.val + before.length) (good : PubkeysOk v.abs cache)
    (keys : (v.abs.validators.data.toList.map (·.pubkey)).Nodup) (iter : it = View.iterOf f (x :: after)) :
    ∃ count' cache', types.state.beacon_state.BeaconState.update_pubkey_cache_loop.body self start ⟨it, count⟩ cache =
        ok (.cont (⟨View.iterOf f after, count'⟩, cache')) ∧ count'.val = before.length + 1 ∧
      cache'.len.val = start.val + (before.length + 1) ∧ PubkeysOk v.abs cache' := by
  subst iter
  have total := congrArg List.length whole
  simp only [List.length_append, List.length_cons, List.length_drop] at total
  have max := v.validators.len_le_max
  have found : v.validators.vals[cache.len.val]? = some x := by
    have := congrArg (·[before.length]?) whole
    simp only [List.getElem?_drop, List.getElem?_append_right (Nat.le_refl _), Nat.sub_self, List.getElem?_cons_zero] at this
    rw [length]; exact this.symm
  obtain ⟨count', next, value⟩ := Hashing.spec_imp_exists
    (Usize.add_spec (x := count) (y := 1#usize) (by simp only [counted]; show _ + 1 ≤ _; omega))
  have same : start.val + count.val = cache.len.val := by omega
  have fits : start.val + count.val < 2 ^ System.Platform.numBits := by rw [same]; exact cache.len.hBounds
  obtain ⟨cache', insert, longer, good'⟩ := insert_ok (t' := v.abs) good x.pubkey (usizeOf (start.val + count.val))
    ((usizeOf_val fits).trans same) (by omega) (fun _ _ => rfl) (by simp [found, validator]) fun j before' same => by
      have here : (v.abs.validators.data.toList.map (·.pubkey))[cache.len.val]? = some (pubkey x.pubkey) := by
        simp [found, validator]
      have there : (v.abs.validators.data.toList.map (·.pubkey))[j]? = some (pubkey x.pubkey) := by
        rw [List.getElem?_map, Array.getElem?_toList]; exact same
      have := (List.nodup_iff_getElem?_ne_getElem?.mp keys) j cache.len.val before' (List.getElem?_eq_some_iff.mp here).1
      exact this (there.trans here.symm)
  refine ⟨count', cache', ?_, by rw [value, counted]; rfl, by omega, good'⟩
  simp only [types.state.beacon_state.BeaconState.update_pubkey_cache_loop.body,
    core.iter.adapters.enumerate.IteratorEnumerate.next, View.iterOf_next_cons, lh, next, fits, insert, ↓reduceIte]

/-- A cache that covers the registry finds what the scan of the spec finds. -/
theorem cache_get_ok {fork : Fork} {t : BeaconState Preset.mainnet fork} {cache : PubkeyCache} (good : PubkeysOk t cache)
    (whole : cache.len.val = t.validators.data.size) (keys : (t.validators.data.toList.map (·.pubkey)).Nodup)
    (key : KeyBytes) :
    ∃ found, types.state.pubkey_cache.PubkeyCache.get cache key = ok found ∧
      found.map (·.val) = t.validators.data.findIdx? (·.pubkey == pubkey key) := by
  classical
  simp only [types.state.pubkey_cache.PubkeyCache.get, rpds.map.hash_trie_map.HashTrieMap.get, lh]
  refine ⟨_, rfl, ?_⟩
  cases search : cache.map.entries.find? fun e => @decide (HEq e.1 key) (Classical.propDecidable _) with
  | none =>
    rw [eq_comm]
    show _ = none
    rw [Array.findIdx?_eq_none_iff]
    intro v member
    obtain ⟨i, inside, here⟩ := Array.mem_iff_getElem.mp member
    refine Bool.eq_false_iff.mpr fun same => ?_
    have small : i < 2 ^ System.Platform.numBits := by have := cache.len.hBounds; simp only [UScalarTy.numBits] at this; omega
    have entry := (good.2 key (usizeOf i)).mpr ⟨by rw [usizeOf_val small]; omega, by
      rw [usizeOf_val small, Array.getElem?_eq_getElem inside, here, Option.map_some, beq_iff_eq.mp same]⟩
    exact List.find?_eq_none.mp search _ entry (by simp)
  | some entry =>
    obtain ⟨k, index⟩ := entry
    obtain rfl : k = key := by simpa using List.find?_some search
    obtain ⟨covered, named⟩ := (good.2 k index).mp (List.mem_of_find?_eq_some search)
    have inside : index.val < t.validators.data.size := by omega
    rw [Array.getElem?_eq_getElem inside, Option.map_some, Option.some.injEq] at named
    show some index.val = _
    rw [eq_comm, Array.findIdx?_eq_some_iff_getElem]
    refine ⟨inside, by simpa using named, fun j before same => ?_⟩
    have here : (t.validators.data.toList.map (·.pubkey))[index.val]? = some (pubkey k) := by simp [inside, named]
    have there : (t.validators.data.toList.map (·.pubkey))[j]? = some (pubkey k) := by
      simp [Nat.lt_trans before inside, beq_iff_eq.mp same]
    exact (List.nodup_iff_getElem?_ne_getElem?.mp keys) j index.val before (List.getElem?_eq_some_iff.mp here).1
      (there.trans here.symm)

end Registry

open Registry

theorem update_pubkey_cache_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (keys : (v.abs.validators.data.toList.map (·.pubkey)).Nodup) :
    ∃ cache, types.state.beacon_state.BeaconState.update_pubkey_cache v.state =
        ok (.Ok (), ({ v with pubkey_cache := cache } : View f).state) ∧
      cache.len.val = v.validators.vals.length ∧ CachesOk { v with pubkey_cache := cache } := by
  have short : v.pubkey_cache.len.val ≤ v.validators.vals.length := by simpa using caches.pubkeys.1
  simp only [types.state.beacon_state.BeaconState.update_pubkey_cache, core.mem.take, default_ok,
    types.state.pubkey_cache.PubkeyCache.impl.len, core.iter.traits.iterator.Iterator.enumerate.trait_default,
    core.iter.traits.iterator.Iterator.enumerate.default, iter_from_eq _ _ short,
    types.state.beacon_state.BeaconState.update_pubkey_cache_loop, lh]
  generalize self : ({ v with pubkey_cache := _ } : View f).state = s
  have run := Committees.loop_prefix (all := v.validators.vals.drop v.pubkey_cache.len.val)
    (body := fun (iter, cache) => types.state.beacon_state.BeaconState.update_pubkey_cache_loop.body s v.pubkey_cache.len
      iter cache)
    (Rel := fun before after (iter, cache) => iter.iter = View.iterOf f after ∧ iter.count.val = before.length ∧
      cache.len.val = v.pubkey_cache.len.val + before.length ∧ PubkeysOk v.abs cache)
    (Fin := fun r => ∃ cache, r = (.Ok (), ({ v with pubkey_cache := cache } : View f).state) ∧
      cache.len.val = v.validators.vals.length ∧ PubkeysOk v.abs cache)
    ?_ ?_ (⟨View.iterOf f (v.validators.vals.drop v.pubkey_cache.len.val), 0#usize⟩, v.pubkey_cache)
    ⟨rfl, rfl, rfl, caches.pubkeys⟩
  · obtain ⟨_, run, cache, rfl, whole, good⟩ := run
    refine ⟨cache, run, whole, ?_⟩
    exact ⟨by cases f <;> exact caches.total, by cases f <;> exact caches.committees, by cases f <;> exact caches.progressive,
      by cases f <;> exact good, by cases f <;> exact caches.exits, by cases f <;> exact caches.slashed,
      by cases f <;> exact caches.epoch⟩
  · rintro ⟨⟨it, count⟩, cache⟩ ⟨rfl, counted, length, good⟩
    refine ⟨_, by
      simp only [types.state.beacon_state.BeaconState.update_pubkey_cache_loop.body,
        core.iter.adapters.enumerate.IteratorEnumerate.next, View.iterOf_next_nil, lh, ← self], cache, rfl, ?_, good⟩
    rw [length, List.length_drop]; omega
  · rintro before x after ⟨⟨it, count⟩, cache⟩ whole ⟨iter, counted, length, good⟩
    obtain ⟨count', cache', run, counted', length', good'⟩ :=
      update_step v s v.pubkey_cache.len it count cache before after x whole counted length good keys iter
    exact ⟨_, run, rfl, by rw [counted']; simp, by rw [length']; simp, good'⟩

theorem get_validator_index_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (keys : (v.abs.validators.data.toList.map (·.pubkey)).Nodup)
    (key : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey) :
    ∃ cache found, types.state.beacon_state.BeaconState.get_validator_index v.state key =
        ok (.Ok found, ({ v with pubkey_cache := cache } : View f).state) ∧
      KeyAt v key found ∧ cache.len.val = v.validators.vals.length ∧
      CachesOk { v with pubkey_cache := cache } := by
  obtain ⟨cache, run, whole, caches'⟩ := update_pubkey_cache_ok setting v caches keys
  obtain ⟨found, get, at_⟩ := cache_get_ok (t := v.abs) (cache := cache) (by cases f <;> exact caches'.pubkeys)
    (by simpa using whole) keys key
  refine ⟨cache, found, ?_, at_, whole, caches'⟩
  simp only [types.state.beacon_state.BeaconState.get_validator_index, run, get, lh]

end LeanLh.Refines
