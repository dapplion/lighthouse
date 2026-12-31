module

public import LeanLh.Refines.EpochQueues.Lookup

/-!
# The loop that makes the plan of the deposits
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

@[lh] theorem fulu_enabled_eq : types.fork.fork_name.ForkName.fulu_enabled f.forkName = ok true := by
  cases f <;> (
    simp only [types.fork.fork_name.ForkName.fulu_enabled, Live.forkName,
      core.cmp.PartialOrd.ge.trait_default, core.cmp.PartialOrd.ge.default, core.cmp.PartialOrd.ge_body,
      types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName,
      types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp,
      types.fork.fork_name.ForkName.Insts.CoreCmpOrd.cmp, core.cmp.impls.OrdIsize.cmp, bind_ok, bind_tc_ok]
    simp [compare_gt_iff_gt, compare_eq_iff_eq, types.fork.fork_name.ForkName.read_discriminant])

@[lh] theorem pending_deposit_clone (d : types.deposit.pending_deposit.PendingDeposit) :
    types.deposit.pending_deposit.PendingDeposit.Insts.CoreCloneClone.clone d = ok d := by
  cases d
  simp only [types.deposit.pending_deposit.PendingDeposit.Insts.CoreCloneClone.clone, lh,
    bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCloneClone.clone,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCloneClone.clone, core.clone.impls.CloneU64.clone,
    bls.generic_signature_bytes.GenericSignatureBytes.Insts.CoreCloneClone.clone,
    types.core.slot_epoch.Slot.Insts.CoreCloneClone.clone]

/-- The reading of the epochs of a validator. -/
theorem flags_run {A B C : Type} (spec : A) (conf : B) (it : C) (active far : Prop) [Decidable active] [Decidable far]
    (low withdrawn : Bool) {E : Type} :
    (do
      let (iter, will) ← (do
        let will ← if active then ok low else ok false
        ok (it, will))
      let exits ← if far then ok true else ok will
      ok (spec, conf, iter, exits, withdrawn, (none : Option E))) =
    ok (spec, conf, it, decide far || (decide active && low), withdrawn, none) := by
  by_cases active <;> by_cases far <;> simp_all only [↓reduceIte, lh, decide_true, decide_false, Bool.true_or,
    Bool.false_or, Bool.true_and, Bool.false_and]

/-- What the cache finds, and what it says of the target of a deposit. -/
theorem early_lookup (setting : Setting spec config) (v : View f) (keys : PubkeysOk v.abs v.pubkey_cache)
    (whole : v.pubkey_cache.len.val = v.validators.vals.length) (distinct : PubkeysDistinct v.abs)
    (d : types.deposit.pending_deposit.PendingDeposit) {target : Option DepositTarget}
    (is : earlyTarget config v.abs (pendingDeposit d).pubkey = target) :
    (types.state.pubkey_cache.PubkeyCache.get v.pubkey_cache d.pubkey = ok none ∧ target = none) ∨
    ∃ i x withdrawn, types.state.pubkey_cache.PubkeyCache.get v.pubkey_cache d.pubkey = ok (some i) ∧
      v.validators.vals[i.val]? = some x ∧ decide (u64 x.withdrawable_epoch < getCurrentEpoch v.abs + 1) = withdrawn ∧
      target = some ⟨i.val, decide (u64 x.exit_epoch < u64 spec.far_future_epoch) ||
        (decide (isActiveValidator (validator x) (getCurrentEpoch v.abs) = true) &&
          decide (x.effective_balance ≤ spec.ejection_balance)), withdrawn⟩ := by
  subst is
  obtain ⟨found, run, search⟩ := pubkey_cache_get_ok keys (by simpa using whole) distinct d.pubkey
  cases found with
  | none => exact .inl ⟨run, by rw [earlyTarget, depositTarget, show (pendingDeposit d).pubkey = StateAbs.pubkey d.pubkey from rfl, ← search]; rfl⟩
  | some i =>
    obtain ⟨inside, -⟩ := Array.findIdx?_eq_some_iff_getElem.mp search.symm
    have inside : i.val < v.validators.vals.length := by simpa using inside
    refine .inr ⟨i, v.validators.vals[i.val], _, run, List.getElem?_eq_getElem inside, rfl, ?_⟩
    rw [earlyTarget, depositTarget, show (pendingDeposit d).pubkey = StateAbs.pubkey d.pubkey from rfl, ← search]
    simp only [Option.map_some, Option.bind_some, View.abs_validators_data, List.getElem?_toArray, List.getElem?_map,
      List.getElem?_eq_getElem inside, setting.fits.far_future_epoch, Bool.decide_eq_true, willExit,
      ← setting.fits.ejection_balance]
    rfl

section Body

variable (setting : Setting spec config) (v : View f) (keys : PubkeysOk v.abs v.pubkey_cache)
    (whole : v.pubkey_cache.len.val = v.validators.vals.length) (distinct : PubkeysDistinct v.abs)
    (conf : SinglePassConfig) (registry : conf.registry_updates = true)
    (available : U64) (current next : types.core.slot_epoch.Epoch) (currentEq : u64 current = getCurrentEpoch v.abs)
    (nextEq : u64 next = getCurrentEpoch v.abs + 1) (finalized : types.core.slot_epoch.Slot)

include setting keys whole distinct registry currentEq nextEq

theorem new_loop_body_withdrawn {d : types.deposit.pending_deposit.PendingDeposit} (rest)
    (p : U64) (n : Usize) (map : CreditMap) (post created) (reached : Bool)
    {i : Nat} {exits : Bool} (target : earlyTarget config v.abs (pendingDeposit d).pubkey = some ⟨i, exits, true⟩)
    (early : ¬ u64 finalized < u64 d.slot) (few : ¬ 16 ≤ n.val)
    (fits : creditAt map i + (u64 d.amount).toNat < 2 ^ 64) :
    ∃ n' map', PendingDepositsContext.new_loop.body v.state available current next finalized (View.iterOf f (d :: rest))
        spec conf p n map post created reached = ok (.cont (View.iterOf f rest, spec, conf, p, n', map', post, created, reached)) ∧
      n'.val = n.val + 1 ∧ ∀ j, creditAt map' j = (if j = i then (u64 d.amount).toNat else 0) + creditAt map j := by
  have room : n.val + 1 < 2 ^ System.Platform.numBits := by rw [setting.h64]; omega
  rcases early_lookup setting v keys whole distinct d target with ⟨run, missing⟩ | ⟨i', x, w, run, here, withdrawn, found⟩
  · simp at missing
  obtain ⟨rfl, exits, rfl⟩ := DepositTarget.mk.inj (Option.some.inj found)
  obtain ⟨entry, entryBack, value, insertBack, enter, insert, valueEq, after⟩ := creditMap_entry map i'
  have add : addChecked (u64 value) (u64 d.amount) = .ok (u64 value + u64 d.amount) := by
    rw [addChecked, ite_eq_left]; rw [u64_toNat, valueEq]; exact fits
  refine ⟨usizeOf (n.val + 1), entryBack (insertBack (toU64 (u64 value + u64 d.amount))), ?_, usizeOf_val room, fun j => ?_⟩
  · unfold PendingDepositsContext.new_loop.body
    have late : ¬ u64 d.slot > u64 finalized := early
    have few' : ¬ n ≥ 16#usize := few
    simp only [lh, run, here, registry, currentEq, nextEq, late, few', withdrawn, enter, insert, add,
      usize_inc room, ↓reduceIte, flags_run]
  · rw [after]
    split
    · next same =>
      subst same
      rw [toU64_val, UInt64.toNat_add, u64_toNat, valueEq, Nat.mod_eq_of_lt fits]; omega
    · simp

/-- A deposit that the validator gets later: it exits, and its stake is not withdrawable. -/
theorem new_loop_body_postponed {d : types.deposit.pending_deposit.PendingDeposit} (rest)
    (p : U64) (n : Usize) (map : CreditMap) (post created : alloc.vec.Vec types.deposit.pending_deposit.PendingDeposit)
    (reached : Bool) {i : Nat}
    (target : earlyTarget config v.abs (pendingDeposit d).pubkey = some ⟨i, true, false⟩)
    (early : ¬ u64 finalized < u64 d.slot) (few : ¬ 16 ≤ n.val) (small : post.val.length < Usize.max) :
    ∃ n' post', PendingDepositsContext.new_loop.body v.state available current next finalized (View.iterOf f (d :: rest))
        spec conf p n map post created reached = ok (.cont (View.iterOf f rest, spec, conf, p, n', map, post', created, reached)) ∧
      n'.val = n.val + 1 ∧ post'.val = post.val ++ [d] := by
  have room : n.val + 1 < 2 ^ System.Platform.numBits := by rw [setting.h64]; omega
  rcases early_lookup setting v keys whole distinct d target with ⟨run, missing⟩ | ⟨i', x, w, run, here, withdrawn, found⟩
  · simp at missing
  obtain ⟨-, exits, rfl⟩ := DepositTarget.mk.inj (Option.some.inj found)
  obtain ⟨post', push, content⟩ := vec_push_ok post d small
  refine ⟨usizeOf (n.val + 1), post', ?_, usizeOf_val room, content⟩
  unfold PendingDepositsContext.new_loop.body
  have late : ¬ u64 d.slot > u64 finalized := early
  have few' : ¬ n ≥ 16#usize := few
  simp only [lh, run, here, registry, currentEq, nextEq, late, few', withdrawn, push, Bool.false_eq_true,
    usize_inc room, ↓reduceIte, flags_run, ← exits]

/-- A deposit that does not fit in the churn: the walk stops. -/
theorem new_loop_body_full {d : types.deposit.pending_deposit.PendingDeposit} (rest)
    (p : U64) (n : Usize) (map : CreditMap) (post created) (reached : Bool)
    (target : earlyTarget config v.abs (pendingDeposit d).pubkey = none ∨
      ∃ i, earlyTarget config v.abs (pendingDeposit d).pubkey = some ⟨i, false, false⟩)
    (early : ¬ u64 finalized < u64 d.slot) (few : ¬ 16 ≤ n.val)
    (fits : p.val + (u64 d.amount).toNat < 2 ^ 64) (full : available.val < p.val + (u64 d.amount).toNat) :
    PendingDepositsContext.new_loop.body v.state available current next finalized (View.iterOf f (d :: rest))
        spec conf p n map post created reached = ok (.done (p, n, map, post, created, true, none)) := by
  have late : ¬ u64 d.slot > u64 finalized := early
  have few' : ¬ n ≥ 16#usize := few
  have add : addChecked (u64 p) (u64 d.amount) = .ok (u64 p + u64 d.amount) := by
    rw [addChecked, ite_eq_left]; exact fits
  have over : toU64 (u64 p + u64 d.amount) > available := by
    show available.val < (u64 p + u64 d.amount).toNat
    rw [UInt64.toNat_add]; exact (Nat.mod_eq_of_lt fits).symm ▸ full
  unfold PendingDepositsContext.new_loop.body
  rcases target with target | ⟨i, target⟩ <;>
    rcases early_lookup setting v keys whole distinct d target with ⟨run, missing⟩ | ⟨i', x, w, run, here, withdrawn, found⟩
  · simp only [lh, run, late, few', add, over, Bool.false_eq_true, ↓reduceIte, decide_true]
  · simp at found
  · simp at missing
  · obtain ⟨-, exits, rfl⟩ := DepositTarget.mk.inj (Option.some.inj found)
    simp only [lh, run, here, registry, currentEq, nextEq, late, few', withdrawn, add, over, Bool.false_eq_true,
      ↓reduceIte, flags_run, ← exits, decide_true]

/-- A deposit to a validator, within the churn. -/
theorem new_loop_body_credit {d : types.deposit.pending_deposit.PendingDeposit} (rest)
    (p : U64) (n : Usize) (map : CreditMap) (post created) (reached : Bool)
    {i : Nat} (target : earlyTarget config v.abs (pendingDeposit d).pubkey = some ⟨i, false, false⟩)
    (early : ¬ u64 finalized < u64 d.slot) (few : ¬ 16 ≤ n.val)
    (within : ¬ available.val < p.val + (u64 d.amount).toNat)
    (fits : creditAt map i + (u64 d.amount).toNat < 2 ^ 64) :
    ∃ p' n' map', PendingDepositsContext.new_loop.body v.state available current next finalized (View.iterOf f (d :: rest))
        spec conf p n map post created reached = ok (.cont (View.iterOf f rest, spec, conf, p', n', map', post, created, false)) ∧
      p'.val = p.val + (u64 d.amount).toNat ∧ n'.val = n.val + 1 ∧
      ∀ j, creditAt map' j = (if j = i then (u64 d.amount).toNat else 0) + creditAt map j := by
  have room : n.val + 1 < 2 ^ System.Platform.numBits := by rw [setting.h64]; omega
  have small : p.val + (u64 d.amount).toNat < 2 ^ 64 := by have := (u64 available).toNat_lt; rw [u64_toNat] at this; omega
  rcases early_lookup setting v keys whole distinct d target with ⟨run, missing⟩ | ⟨i', x, w, run, here, withdrawn, found⟩
  · simp at missing
  obtain ⟨rfl, exits, rfl⟩ := DepositTarget.mk.inj (Option.some.inj found)
  obtain ⟨entry, entryBack, value, insertBack, enter, insert, valueEq, after⟩ := creditMap_entry map i'
  have add : addChecked (u64 value) (u64 d.amount) = .ok (u64 value + u64 d.amount) := by
    rw [addChecked, ite_eq_left]; rw [u64_toNat, valueEq]; exact fits
  have add' : addChecked (u64 p) (u64 d.amount) = .ok (u64 p + u64 d.amount) := by
    rw [addChecked, ite_eq_left]; exact small
  have sum : (u64 p + u64 d.amount).toNat = p.val + (u64 d.amount).toNat := by
    rw [UInt64.toNat_add]; exact Nat.mod_eq_of_lt small
  have under : ¬ toU64 (u64 p + u64 d.amount) > available := by
    show ¬ available.val < (u64 p + u64 d.amount).toNat
    rw [sum]; exact within
  refine ⟨toU64 (u64 p + u64 d.amount), usizeOf (n.val + 1),
    entryBack (insertBack (toU64 (u64 value + u64 d.amount))), ?_, sum, usizeOf_val room, fun j => ?_⟩
  · unfold PendingDepositsContext.new_loop.body
    have late : ¬ u64 d.slot > u64 finalized := early
    have few' : ¬ n ≥ 16#usize := few
    simp only [lh, run, here, registry, currentEq, nextEq, late, few', withdrawn, enter, insert, add, add', under,
      usize_inc room, ↓reduceIte, flags_run, ← exits, Bool.false_eq_true, decide_false]
  · rw [after]
    split
    · next same =>
      subst same
      rw [toU64_val, UInt64.toNat_add, u64_toNat, valueEq, Nat.mod_eq_of_lt fits]; omega
    · simp

omit registry currentEq nextEq in
/-- A deposit to a new key, within the churn. -/
theorem new_loop_body_created {d : types.deposit.pending_deposit.PendingDeposit} (rest)
    (p : U64) (n : Usize) (map : CreditMap) (post created : alloc.vec.Vec types.deposit.pending_deposit.PendingDeposit)
    (reached : Bool) (target : earlyTarget config v.abs (pendingDeposit d).pubkey = none)
    (early : ¬ u64 finalized < u64 d.slot) (few : ¬ 16 ≤ n.val)
    (within : ¬ available.val < p.val + (u64 d.amount).toNat) (small : created.val.length < Usize.max) :
    ∃ p' n' created', PendingDepositsContext.new_loop.body v.state available current next finalized (View.iterOf f (d :: rest))
        spec conf p n map post created reached = ok (.cont (View.iterOf f rest, spec, conf, p', n', map, post, created', false)) ∧
      p'.val = p.val + (u64 d.amount).toNat ∧ n'.val = n.val + 1 ∧ created'.val = created.val ++ [d] := by
  have room : n.val + 1 < 2 ^ System.Platform.numBits := by rw [setting.h64]; omega
  have small' : p.val + (u64 d.amount).toNat < 2 ^ 64 := by have := (u64 available).toNat_lt; rw [u64_toNat] at this; omega
  rcases early_lookup setting v keys whole distinct d target with ⟨run, -⟩ | ⟨i', x, w, run, here, withdrawn, found⟩
  swap
  · simp at found
  obtain ⟨created', push, content⟩ := vec_push_ok created d small
  have add' : addChecked (u64 p) (u64 d.amount) = .ok (u64 p + u64 d.amount) := by
    rw [addChecked, ite_eq_left]; exact small'
  have sum : (u64 p + u64 d.amount).toNat = p.val + (u64 d.amount).toNat := by
    rw [UInt64.toNat_add]; exact Nat.mod_eq_of_lt small'
  have under : ¬ toU64 (u64 p + u64 d.amount) > available := by
    show ¬ available.val < (u64 p + u64 d.amount).toNat
    rw [sum]; exact within
  refine ⟨toU64 (u64 p + u64 d.amount), usizeOf (n.val + 1), created', ?_, sum, usizeOf_val room, content⟩
  unfold PendingDepositsContext.new_loop.body
  have late : ¬ u64 d.slot > u64 finalized := early
  have few' : ¬ n ≥ 16#usize := few
  simp only [lh, run, late, few', add', under, push, usize_inc room, ↓reduceIte, Bool.false_eq_true, decide_false]

omit setting keys whole distinct registry currentEq nextEq in
/-- A deposit that waits, or the limit of the epoch: the walk stops. -/
theorem new_loop_body_waits {d : types.deposit.pending_deposit.PendingDeposit} (rest)
    (p : U64) (n : Usize) (map : CreditMap) (post created) (reached : Bool)
    (waits : u64 finalized < u64 d.slot ∨ 16 ≤ n.val) :
    PendingDepositsContext.new_loop.body v.state available current next finalized (View.iterOf f (d :: rest))
        spec conf p n map post created reached = ok (.done (p, n, map, post, created, reached, none)) := by
  unfold PendingDepositsContext.new_loop.body
  by_cases late : u64 d.slot > u64 finalized
  · simp only [lh, late, ↓reduceIte]
  · have many : n ≥ 16#usize := waits.resolve_left late
    simp only [lh, late, many, ↓reduceIte]

omit setting keys whole distinct registry currentEq nextEq in
theorem new_loop_body_nil (p : U64) (n : Usize) (map : CreditMap) (post created) (reached : Bool) :
    PendingDepositsContext.new_loop.body v.state available current next finalized (View.iterOf f [])
        spec conf p n map post created reached = ok (.done (p, n, map, post, created, reached, none)) := by
  unfold PendingDepositsContext.new_loop.body
  simp only [lh]

end Body

end LeanLh.Refines
