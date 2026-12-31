module

public import LeanLh.Refines.Slots.OnboardSpec
public import LeanLh.Refines.Committees.AllCaches
public import LeanLh.Refines.Registry.PubkeyCache
public import LeanLh.Refines.Registry.Slashings
public import LeanLh.Refines.Selection.Defs
public import LeanLh.Refines.Slots.Defs
public import LeanLh.Refines.Attestations.Basics
public import LeanLh.Refines.EpochRest.EpochCache

/-!
# Onboarding: one pending deposit

`Held` is what the loop keeps. The code asks the registry and its two hash collections, the spec scans its lists.
-/

@[expose] public section

namespace LeanLh.Refines.Onboard

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry LeanLh.Refines.Operations

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

@[lh] theorem clone_deposit (d : Deposit) :
    types.deposit.pending_deposit.PendingDeposit.Insts.CoreCloneClone.clone d = ok d := by
  simp only [types.deposit.pending_deposit.PendingDeposit.Insts.CoreCloneClone.clone, lh,
    bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCloneClone.clone,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCloneClone.clone, core.clone.impls.CloneU64.clone,
    bls.generic_signature_bytes.GenericSignatureBytes.Insts.CoreCloneClone.clone]

/-- The keys of the validators, as the spec reads them once. -/
def validatorKeys (v : View .gloas) : List EthLib.Cryptography.Bls.BLSPubkey :=
  (v.abs.validators.data.map (·.pubkey)).toList

/-- The state of the loop. -/
abbrev Loop := core.slice.iter.Iter Deposit × types.state.beacon_state.BeaconState × alloc.vec.Vec Deposit × KeySet ×
  alloc.vec.Vec LhBuilder × KeyMap

/-- What the loop keeps, with the deposits that are left. -/
structure Held (spec : types.core.chain_spec.ChainSpec) (config : Config) (v : View .gloas) (left : List Deposit)
    (kept : List Deposit) (set : KeySet) (builders : List LhBuilder) (map : KeyMap) : Prop where
  staying : Staying spec builders
  indexes : Indexes builders 0 map
  pending : ∀ key : Key, pubkey key ∉ validatorKeys v →
    (set.vals.any fun k => decide (pubkey key = pubkey k)) = pends config kept (pubkey key)
  keptRoom : kept.length + left.length ≤ Usize.max
  buildersRoom : builders.length + left.length ≤ Usize.max

/-- The loop state, and the state of the spec's fold. -/
def Rel (spec : types.core.chain_spec.ChainSpec) (config : Config) (v : View .gloas) (left : List Deposit) (s : Loop)
    (t : BeaconState Preset.mainnet .glamsterdam × Array PendingDeposit) : Prop :=
  ∃ cache, rest s.1 = left ∧ s.2.1 = View.state ({ v with pubkey_cache := cache } : View .gloas) ∧
    CachesOk ({ v with pubkey_cache := cache } : View .gloas) ∧
    t = (hold v.abs s.2.2.2.2.1.val, queue s.2.2.1.val) ∧
    Held spec config v left s.2.2.1.val s.2.2.2.1 s.2.2.2.2.1.val s.2.2.2.2.2

theorem queue_push (kept : List Deposit) (d : Deposit) : (queue kept).push (pendingDeposit d) = queue (kept ++ [d]) := by
  simp [queue]

theorem pends_push (kept : List Deposit) (d : Deposit) (key : EthLib.Cryptography.Bls.BLSPubkey) :
    pends config (kept ++ [d]) key =
      (pends config kept key || (decide (pubkey d.pubkey = key) && valid config (pendingDeposit d))) := by
  simp only [pends, List.any_append, List.any_cons, List.any_nil, Bool.or_false]
  rfl

theorem mem_keys {v : View .gloas} {key : Key} {found : Option Usize} (h : KeyAt v key found) :
    found.isSome = decide (pubkey key ∈ validatorKeys v) := by
  have h' : found.isSome = (v.abs.validators.data.findIdx? (·.pubkey == pubkey key)).isSome := by
    rw [← h]; simp
  rw [h', Array.findIdx?_isSome]
  refine Bool.eq_iff_iff.mpr ?_
  simp [validatorKeys, Array.any_eq_true, Array.mem_iff_getElem]

theorem Indexes.set {builders : List LhBuilder} {map : KeyMap} (h : Indexes builders 0 map) {i : Nat} {b b' : LhBuilder}
    (at_ : builders[i]? = some b) (same : b'.pubkey = b.pubkey) : Indexes (builders.set i b') 0 map := by
  have form : ∀ (xs : List LhBuilder) (n : Nat), (xs.zipIdx n).map (fun x => (pubkey x.1.pubkey, x.2)) =
      (xs.map fun b => pubkey b.pubkey).zipIdx n := by
    intro xs
    induction xs with
    | nil => intro n; rfl
    | cons x xs ih => intro n; simp [ih]
  unfold Indexes at h ⊢
  rw [h, form, form, List.map_set, same]
  congr 1
  obtain ⟨inside, here⟩ := List.getElem?_eq_some_iff.mp at_
  apply List.ext_getElem?
  intro j
  by_cases eq : i = j
  · subst eq; simp [inside, here]
  · rw [List.getElem?_set_ne eq]

/-- The code after one deposit, as a relation of the results. -/
abbrev StepOk (spec : types.core.chain_spec.ChainSpec) (config : Config) (v : View .gloas) (left : List Deposit)
    (run : Result (ControlFlow Loop (types.state.beacon_state.BeaconState × alloc.vec.Vec Deposit × alloc.vec.Vec LhBuilder ×
      Option (core.result.Result Unit types.state.beacon_state.BeaconStateError))))
    (t : Except TransitionError (BeaconState Preset.mainnet .glamsterdam × Array PendingDeposit)) : Prop :=
  Corr run t (fun c t' => ∃ s', c = .cont s' ∧ Rel spec config v left s' t')
    (fun c => ∃ s p b e, c = .done (s, p, b, some (.Err e)))

theorem onboard_step (setting : Setting spec config) (v : View .gloas)
    (keys : (v.abs.validators.data.toList.map (·.pubkey)).Nodup) (cache) (d : Deposit) (left : List Deposit) (s : Loop) (t)
    (rel : Rel spec config v (d :: left) s t) :
    StepOk spec config v left
      (state_processing.upgrade.gloas.onboard_builders_from_pending_deposits_loop.body cache spec s.1 s.2.1 s.2.2.1 s.2.2.2.1
        s.2.2.2.2.1 s.2.2.2.2.2)
      (onboardDeposit config .bls (validatorKeys v) t (pendingDeposit d)) := by
  obtain ⟨iter, state, pending, set, builders, map⟩ := s
  obtain ⟨keyCache, items, rfl, caches, rfl, held⟩ := rel
  dsimp only at items held caches ⊢
  obtain ⟨iter', next, items'⟩ := slice_next_cons items
  have room := held.keptRoom
  have roomB := held.buildersRoom
  rw [List.length_cons] at room roomB
  obtain ⟨pending', pushed, pendingEq⟩ := Attestations.vec_push_ok pending d (by omega)
  obtain ⟨keyCache', found, looked, at_, -, caches'⟩ := get_validator_index_ok setting
    ({ v with pubkey_cache := keyCache } : View .gloas) caches keys d.pubkey
  have isKey := mem_keys (v := v) at_
  -- The state after a deposit that stays.
  have stays : ∀ (kc) (set' : KeySet), CachesOk ({ v with pubkey_cache := kc } : View .gloas) →
      (∀ key : Key, pubkey key ∉ validatorKeys v → (set'.vals.any fun k => decide (pubkey key = pubkey k)) =
        pends config (pending.val ++ [d]) (pubkey key)) →
      Rel spec config v left (iter', View.state ({ v with pubkey_cache := kc } : View .gloas), pending', set', builders, map)
        (hold v.abs builders.val, (queue pending.val).push (pendingDeposit d)) := fun kc set' ok' agree =>
    ⟨kc, items', rfl, ok', by rw [queue_push, ← pendingEq], held.staying, held.indexes, by rw [pendingEq]; exact agree,
      by rw [pendingEq, List.length_append]; simp only [List.length_cons, List.length_nil]; omega,
      by show builders.val.length + _ ≤ _; omega⟩
  unfold onboardDeposit
  simp only [state_processing.upgrade.gloas.onboard_builders_from_pending_deposits_loop.body, next, lh,
    is_builder_withdrawal_credential_eq setting]
  cases prefixed : isBuilderWithdrawalCredential (root d.withdrawal_credentials) with
  | false =>
    have prefixed' : isBuilderWithdrawalCredential (pendingDeposit d).withdrawalCredentials = false := prefixed
    simp only [prefixed', Bool.false_eq_true, ↓reduceIte, pushed, looked, lh]
    cases found with
    | none =>
      simp only [core.option.Option.is_none, Option.isNone_none, ↓reduceIte, signature_ok setting, lh]
      cases right : valid config (pendingDeposit d) with
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        exact .both ⟨_, rfl, stays keyCache' set caches' fun key out => by
          rw [held.pending key out, pends_push, right]; simp⟩
      | true =>
        obtain ⟨new, set', inserted, has⟩ := set_insert set d.pubkey
        simp only [↓reduceIte, inserted, lh]
        exact .both ⟨_, rfl, stays keyCache' set' caches' fun key out => by
          rw [has key, held.pending key out, pends_push, right]; simp⟩
    | some i =>
      have inside : pubkey d.pubkey ∈ validatorKeys v := of_decide_eq_true isKey.symm
      simp only [core.option.Option.is_none, Option.isNone_some, Bool.false_eq_true, ↓reduceIte]
      exact .both ⟨_, rfl, stays keyCache' set caches' fun key out => by
        have other : pubkey d.pubkey ≠ pubkey key := fun same => out (same ▸ inside)
        rw [held.pending key out, pends_push]; simp [other]⟩
  | true =>
    have prefixed' : isBuilderWithdrawalCredential (pendingDeposit d).withdrawalCredentials = true := prefixed
    simp only [prefixed', ↓reduceIte, Bool.true_eq_false]
    obtain ⟨place, got, placeEq⟩ := map_get held.indexes d.pubkey
    have foundEq := find_hold v.abs builders.val (by decide) d.pubkey
    have few : builders.val.length < 2 ^ 64 := by have := usize_big setting; omega
    simp only [got, lh]
    cases place with
    | none =>
      have fresh' : builders.val.findIdx? (fun b => decide (pubkey d.pubkey = pubkey b.pubkey)) = none := placeEq.symm
      have found' : findBuilderByPubkey (hold v.abs builders.val) (by decide) (pendingDeposit d).pubkey = none := by
        rw [fresh'] at foundEq
        exact Option.map_eq_none_iff.mp foundEq
      simp only [found', signature_ok setting, valid_ok setting d, lh]
      cases right : valid config (pendingDeposit d) with
      | true =>
        have last : (UScalar.cast .U64 (alloc.vec.Vec.len builders)).val = builders.val.length := by
          rw [Hashing.cast_u64_val setting.h64]; simp
        obtain ⟨map', inserted, indexes'⟩ := map_insert held.indexes (key := d.pubkey) fresh' last (b := fresh spec d) rfl
        obtain ⟨builders', pushedB, buildersEq⟩ := Attestations.vec_push_ok builders (fresh spec d) (by omega)
        simp only [↓reduceIte, inserted, from_deposit_eq, lh]
        rw [show newBuilder spec d.pubkey types.core.consts.gloas.PAYLOAD_BUILDER_VERSION d.withdrawal_credentials
          d.amount (toU64 (computeEpochAtSlot Preset.mainnet (u64 d.slot))) = fresh spec d from rfl, pushedB]
        rw [add_hold setting v.abs builders.val _ held.staying few d]
        simp only [lh]
        refine .both ⟨_, rfl, keyCache, items', rfl, caches, ?_, ?_, ?_, held.pending, ?_, ?_⟩
        · rw [buildersEq]
        · intro b mem
          rw [buildersEq] at mem
          rcases List.mem_append.mp mem with old | new
          · exact held.staying b old
          · rw [List.mem_singleton.mp new]; rfl
        · rw [buildersEq]; exact indexes'
        · show pending.val.length + _ ≤ _; omega
        · rw [buildersEq, List.length_append]; simp only [List.length_cons, List.length_nil]; omega
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, looked, lh]
        cases found with
        | some i =>
          have inside : (pendingDeposit d).pubkey ∈ validatorKeys v := of_decide_eq_true isKey.symm
          simp only [core.option.Option.is_some, Option.isSome_some, ↓reduceIte, inside, pushed, lh]
          exact .both ⟨_, rfl, stays keyCache' set caches' fun key out => by
            rw [held.pending key out, pends_push, right]; simp⟩
        | none =>
          have outside : (pendingDeposit d).pubkey ∉ validatorKeys v := of_decide_eq_false isKey.symm
          simp only [core.option.Option.is_some, Option.isSome_none, Bool.false_eq_true, ↓reduceIte, outside, set_contains,
            held.pending d.pubkey outside, pends_ok setting, lh]
          have key : (pendingDeposit d).pubkey = pubkey d.pubkey := rfl
          rw [key]
          cases pends config pending.val (pubkey d.pubkey) with
          | true =>
            simp only [↓reduceIte, pushed, lh]
            exact .both ⟨_, rfl, stays keyCache' set caches' fun key out => by
              rw [held.pending key out, pends_push, right]; simp⟩
          | false =>
            simp only [Bool.false_eq_true, ↓reduceIte]
            exact .both ⟨_, rfl, keyCache', items', rfl, caches', rfl, held.staying, held.indexes, held.pending,
              by show pending.val.length + _ ≤ _; omega, by show builders.val.length + _ ≤ _; omega⟩
    | some i =>
      have at' : builders.val.findIdx? (fun b => decide (pubkey d.pubkey = pubkey b.pubkey)) = some i.val := placeEq.symm
      rw [at'] at foundEq
      obtain ⟨index, found', indexEq⟩ := Option.map_eq_some_iff.mp foundEq
      have inside : i.val < builders.val.length := (List.findIdx?_eq_some_iff_findIdx_eq.mp at').1
      have entry : builders.val[i.val]? = some builders.val[i.val] := List.getElem?_eq_getElem inside
      generalize builders.val[i.val] = b at entry
      have there : ((hold v.abs builders.val).builders (by decide)).data[index] = builder b := by
        have : (builders.val.map builder)[index.val]? = some (builder b) := by rw [indexEq, List.getElem?_map, entry]; rfl
        have bound : index.val < (builders.val.map builder).length := by rw [indexEq]; simpa using inside
        rw [List.getElem?_eq_getElem bound] at this
        exact Option.some.inj this
      have fits : ofNatChecked index.val = .ok (u64 i) :=
        ofNatChecked_ok_iff.mpr ⟨by rw [indexEq]; have := i.hBounds; simpa using this, by rw [indexEq]; rfl⟩
      have found'' : findBuilderByPubkey (hold v.abs builders.val) (by decide) (pendingDeposit d).pubkey = some index := found'
      have ask : (builder b).balance = u64 b.balance ∧ (pendingDeposit d).amount = u64 d.amount := ⟨rfl, rfl⟩
      simp only [found'', fits, there, ask, lh, alloc.vec.Vec.deref_mut, EpochRest.vec_get_mut,
        Hashing.cast_usize_val setting.h64, entry]
      cases more : addChecked (u64 b.balance) (u64 d.amount) with
      | error e =>
        obtain ⟨e', failed⟩ := checked_error e
        simp only [failed, lh]
        exact .stop ⟨_, _, _, _, rfl⟩
      | ok total =>
        simp only [lh, okOr_ok]
        have written : ∀ b' : LhBuilder, (⟨builders.slice.set_opt (UScalar.cast .Usize i) (some b')⟩ : alloc.vec.Vec LhBuilder).val =
            builders.val.set i.val b' := fun b' => by
          rw [EpochRest.vec_write_back, Hashing.cast_usize_val setting.h64]
        have new : ({ builder b with balance := total } : Builder) = builder { b with balance := toU64 total } := by
          simp only [builder, u64_toU64]
        rw [new, put_hold]
        refine .both ⟨_, rfl, keyCache, items', rfl, caches, ?_, ?_, ?_, held.pending, ?_, ?_⟩
        · rw [indexEq]; exact congrArg (fun bs => (hold v.abs bs, _)) (written _).symm
        · intro x mem
          rw [written] at mem
          rcases List.mem_or_eq_of_mem_set mem with old | rfl
          · exact held.staying x old
          · exact held.staying b (List.mem_of_getElem? entry)
        · rw [written]; exact held.indexes.set entry rfl
        · show pending.val.length + _ ≤ _; omega
        · rw [written, List.length_set]; omega

end LeanLh.Refines.Onboard
