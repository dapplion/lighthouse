module

public import LeanLh.Refines.Registry.Validator
public import LeanLh.Refines.Operations.Defs
public import LeanLh.Refines.Compare
public import LeanLh.Refines.Hashing
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Transition.Block

/-!
# The validator with a key

The cache of keys gives the position that the spec finds by a scan. This needs a cache that has every validator, and
keys that are all different.
-/

@[expose] public section

namespace LeanLh.Refines.Operations

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem validators_data (v : View f) : v.abs.validators.data = (v.validators.vals.map validator).toArray := by
  simp

/-- Two validators with one key are the same validator. -/
theorem key_once {xs : Array Validator} (keys : (xs.toList.map (·.pubkey)).Nodup) {i j : Nat} (hi : i < xs.size)
    (hj : j < xs.size) (same : xs[i].pubkey = xs[j].pubkey) : i = j := by
  have at_ : ∀ (k : Nat) (hk : k < xs.size), (xs.toList.map (·.pubkey))[k]'(by simpa using hk) = xs[k].pubkey := by
    intro k hk; simp
  exact (List.Nodup.getElem_inj_iff keys (hi := by simpa using hi) (hj := by simpa using hj)).mp
    (by rw [at_ i hi, at_ j hj, same])

/-- A position of the registry as an index of the spec. -/
theorem place_index (h64 : System.Platform.numBits = 64) (i : Usize) : ofNatChecked i.val = .ok (index i) :=
  ofNatChecked_ok_iff.mpr ⟨Hashing.usize_lt h64 i, index_toNat h64 i⟩

theorem index_cast_usize (h64 : System.Platform.numBits = 64) (i : U64) : index (UScalar.cast .Usize i) = u64 i :=
  UInt64.toNat_inj.mp (by rw [index_toNat h64, Hashing.cast_usize_val h64]; rfl)

@[lh] theorem liftSsz_ok {α : Type} (x : α) : liftSsz (.ok x) = .ok x := rfl

/-- The key cache against the scan of the spec. -/
theorem find_key {v : View f} (caches : CachesOk v) (cached : v.pubkey_cache.len.val = v.validators.vals.length)
    (keys : (v.abs.validators.data.toList.map (·.pubkey)).Nodup)
    (key : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey) :
    (types.state.pubkey_cache.PubkeyCache.get v.pubkey_cache key = ok none ∧
      findValidatorByPubkey v.abs (pubkey key) = none) ∨
    (∃ (i : Usize) (x : types.validator.validator.Validator) (h : i.val < v.abs.validators.data.size),
      types.state.pubkey_cache.PubkeyCache.get v.pubkey_cache key = ok (some i) ∧
      v.validators.vals[i.val]? = some x ∧ v.abs.validators.data[i.val] = validator x ∧
      findValidatorByPubkey v.abs (pubkey key) = some ⟨i.val, h⟩) := by
  have size : v.abs.validators.data.size = v.pubkey_cache.len.val := by rw [cached]; simp
  have good := caches.pubkeys.2
  simp only [types.state.pubkey_cache.PubkeyCache.get, rpds.map.hash_trie_map.HashTrieMap.get,
    core.option.OptionShared0T.copied]
  cases entry : v.pubkey_cache.map.entries.find? fun e => @decide (HEq e.1 key) (Classical.propDecidable _) with
  | none =>
    refine .inl ⟨by simp, ?_⟩
    rw [findValidatorByPubkey, Array.findFinIdx?_eq_none_iff]
    intro x inside match_
    obtain ⟨i, hi, rfl⟩ := Array.getElem_of_mem inside
    have big : i < 2 ^ System.Platform.numBits := by
      have := v.pubkey_cache.len.hBounds
      simp only [UScalarTy.numBits] at this
      omega
    have value : (usizeOf i).val = i := usizeOf_val big
    have there := (good key (usizeOf i)).mpr ⟨by rw [value]; omega, by
      rw [value, Array.getElem?_eq_getElem hi, Option.map_some, beq_iff_eq.mp match_]⟩
    exact List.find?_eq_none.mp entry _ there (by simp)
  | some e =>
    obtain ⟨k, i⟩ := e
    have found := List.find?_some entry
    have there := List.mem_of_find?_eq_some entry
    simp only [decide_eq_true_eq, heq_eq_eq] at found
    subst found
    obtain ⟨inside, same⟩ := (good k i).mp there
    have h : i.val < v.abs.validators.data.size := by omega
    rw [Array.getElem?_eq_getElem h, Option.map_some, Option.some.injEq] at same
    have h' : i.val < v.validators.vals.length := by simpa using h
    refine .inr ⟨i, v.validators.vals[i.val], h, by simp, List.getElem?_eq_getElem h', by simp, ?_⟩
    rw [findValidatorByPubkey, Array.findFinIdx?_eq_some_iff]
    refine ⟨by simpa using same, fun j before match_ => ?_⟩
    have := key_once keys j.isLt h (by rw [same]; exact beq_iff_eq.mp match_)
    exact absurd this (Nat.ne_of_lt before)

theorem find_validator {v : View f} (ready : RequestsReady v)
    (key : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey) :
    (types.state.pubkey_cache.PubkeyCache.get v.pubkey_cache key = ok none ∧
      findValidatorByPubkey v.abs (pubkey key) = none) ∨
    (∃ (i : Usize) (x : types.validator.validator.Validator) (h : i.val < v.abs.validators.data.size),
      types.state.pubkey_cache.PubkeyCache.get v.pubkey_cache key = ok (some i) ∧
      v.validators.vals[i.val]? = some x ∧ v.abs.validators.data[i.val] = validator x ∧
      findValidatorByPubkey v.abs (pubkey key) = some ⟨i.val, h⟩) :=
  find_key ready.registry.caches ready.cached ready.registry.shaped.keys key

end LeanLh.Refines.Operations
