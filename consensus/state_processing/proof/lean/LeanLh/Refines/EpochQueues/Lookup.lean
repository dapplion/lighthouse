module

public import LeanLh.Refines.EpochQueues.Credits
public import LeanLh.Refines.Registry.Churn

/-!
# The key of a deposit

`PendingDepositsContext` finds the validator of a deposit in the cache of the keys. The spec searches the registry.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {fork : Base.Fork}

theorem Live.altair' (f : Live) : Fork.altair ≤ f.fork := by cases f <;> decide
theorem Live.electra' (f : Live) : Fork.pectra ≤ f.fork := by cases f <;> decide

@[lh] theorem vec_deref_mut {T : Type} (v : alloc.vec.Vec T) :
    alloc.vec.Vec.deref_mut v = (v.slice, fun s => ⟨s⟩) := rfl

@[lh] theorem vec_get_mut {T : Type} (v : alloc.vec.Vec T) (i : Usize) :
    core.slice.Slice.get_mut (core.slice.index.SliceIndexUsizeSlice T) v.slice i =
      ok (v.val[i.val]?, v.slice.set_opt i) := by
  simp [core.slice.Slice.get_mut]
  rfl

theorem vec_write_back {T : Type} (v : alloc.vec.Vec T) (i : Usize) (x : T) :
    (⟨v.slice.set_opt i (some x)⟩ : alloc.vec.Vec T).val = v.val.set i.val x := by
  have set : ∀ (l : List T) (k : Nat), l.set_opt k (some x) = l.set k x := by
    intro l
    induction l with
    | nil => intro k; simp
    | cons y l ih => intro k; cases k with
      | zero => simp
      | succ k => simp [ih]
  exact (Slice.set_opt_val_eq _ _ _).trans (set _ _)

/-- A push on a `Vec` with room. -/
theorem vec_push_ok {T : Type} (v : alloc.vec.Vec T) (x : T) (room : v.val.length < Usize.max) :
    ∃ w, alloc.vec.Vec.push v x = ok w ∧ w.val = v.val ++ [x] := by
  unfold alloc.vec.Vec.push
  have : v.val.length + 1 ≤ U32.max ∨ v.val.length + 1 ≤ Usize.max := .inr room
  simp only [Bool.or_eq_true, decide_eq_true_eq, this, ↓reduceDIte]
  exact ⟨_, rfl, by simp⟩

/-- One more, with room. -/
theorem usize_inc {n : Usize} (room : n.val + 1 < 2 ^ System.Platform.numBits) {E : Type} (e : E) :
    (if n.val + (1#usize).val < 2 ^ System.Platform.numBits then
      core.result.Result.Ok (usizeOf (n.val + (1#usize).val)) else .Err e) = .Ok (usizeOf (n.val + 1)) := by
  rw [ite_eq_left (by simpa using room)]; rfl

/-- The cache finds the first validator with the key, among those that it covers. -/
theorem pubkey_cache_get_ok {t : BeaconState Preset.mainnet fork} {cache : types.state.pubkey_cache.PubkeyCache}
    (keys : PubkeysOk t cache) (whole : cache.len.val = t.validators.data.size) (distinct : PubkeysDistinct t)
    (key : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey) :
    ∃ found, types.state.pubkey_cache.PubkeyCache.get cache key = ok found ∧
      found.map (·.val) = t.validators.data.findIdx? (·.pubkey == StateAbs.pubkey key) := by
  classical
  unfold types.state.pubkey_cache.PubkeyCache.get rpds.map.hash_trie_map.HashTrieMap.get
  simp only [lh]
  cases search : cache.map.entries.find? fun e => @decide (HEq e.1 key) (Classical.propDecidable _) with
  | none =>
    refine ⟨none, rfl, ?_⟩
    rw [eq_comm, Option.map_none, Array.findIdx?_eq_none_iff]
    intro v member
    obtain ⟨i, inside, here⟩ := Array.mem_iff_getElem.mp member
    by_contra same
    have same : v.pubkey = StateAbs.pubkey key := by simpa using same
    have small : i ≤ Usize.max := by have := cache.len.hBounds; have := UScalar.max; scalar_tac
    have entry := (keys.2 key (Model.usize i small)).mpr ⟨by show i < _; omega, by
      show (t.validators.data[i]?).map _ = _
      rw [Array.getElem?_eq_getElem inside, here, Option.map_some, same]⟩
    have := List.find?_eq_none.mp search _ entry
    simp at this
  | some entry =>
    obtain ⟨key', index⟩ := entry
    have same : key' = key := by
      have := List.find?_some search
      simpa using this
    subst same
    refine ⟨some index, rfl, ?_⟩
    obtain ⟨covered, named⟩ := (keys.2 key' index).mp (List.mem_of_find?_eq_some search)
    rw [Option.map_some, eq_comm, Array.findIdx?_eq_some_iff_getElem]
    have inside : index.val < t.validators.data.size := by omega
    rw [Array.getElem?_eq_getElem inside, Option.map_some, Option.some.injEq] at named
    refine ⟨inside, by simpa using named, fun j before => ?_⟩
    simp only [beq_iff_eq]
    intro other
    have := distinct.index_eq (Array.getElem?_eq_getElem (by omega)) (Array.getElem?_eq_getElem inside)
      (other.trans named.symm)
    omega

end LeanLh.Refines
