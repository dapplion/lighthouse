module

public import LeanLh.Refines.EpochQueues.AddedSpec
public import LeanLh.Refines.EpochQueues.Moves
public import LeanLh.Refines.EpochQueues.Effective
public import LeanLh.Refines.Attestations.Lists
public import LeanLh.Refines.Signatures.Deposit

/-!
# The deposits to new keys

The loop after the queue is written. A deposit whose key is still unknown makes a validator if its signature is
good. A later deposit to the same key adds to the balance. This is `applyPendingDeposit` of the spec, in order.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- What the code after the loop needs of the state: `deposits` more validators and `ether` more Gwei fit. -/
structure TailFits (v : View f) (deposits ether : Nat) : Prop where
  aligned : Aligned v
  keys : PubkeysOk v.abs v.pubkey_cache
  whole : v.pubkey_cache.len.val = v.validators.vals.length
  distinct : PubkeysDistinct v.abs
  room : v.validators.vals.length + deposits < 1099511627776
  funds : v.funds + v.staked + 2 * ether < 2 ^ 63

/-- A validator that no deposit has activated. -/
structure Fresh (x : types.validator.validator.Validator) : Prop where
  slashed : (validator x).slashed = false
  activation : (validator x).activationEpoch = FAR_FUTURE_EPOCH
  exit : (validator x).exitEpoch = FAR_FUTURE_EPOCH

abbrev AddedList := alloc.vec.Vec (Key × Usize)

/-- One deposit: nothing, or more balance for a validator, or a new validator. -/
inductive DepositDone (v : View f) (added : AddedList) (amount : U64) : View f → AddedList → Prop
  | dropped : DepositDone v added amount v added
  | known {i : Usize} {old new : U64} (here : v.balances.vals[i.val]? = some old) (value : new.val = old.val + amount.val) :
      DepositDone v added amount (v.setBalance i.val new) added
  | created {w : View f} {x} {added' : AddedList} {key : Key} {n : Usize} (one : Added v w x amount) (fresh : Fresh x)
      (small : x.effective_balance.val ≤ amount.val) (place : n.val = v.validators.vals.length)
      (pushed : added'.val = added.val ++ [(key, n)]) : DepositDone v added amount w added'

theorem heze_enabled_eq : types.fork.fork_name.ForkName.heze_enabled f.forkName = ok false := by
  cases f <;> (
    simp only [types.fork.fork_name.ForkName.heze_enabled, Live.forkName,
      core.cmp.PartialOrd.ge.trait_default, core.cmp.PartialOrd.ge.default, core.cmp.PartialOrd.ge_body,
      types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName,
      types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp,
      types.fork.fork_name.ForkName.Insts.CoreCmpOrd.cmp, core.cmp.impls.OrdIsize.cmp, bind_ok, bind_tc_ok]
    simp [compare_gt_iff_gt, compare_eq_iff_eq, types.fork.fork_name.ForkName.read_discriminant])

theorem created_fresh {x : types.validator.validator.Validator} {key : EthLib.Cryptography.Bls.BLSPubkey} {credentials : Bytes32}
    {amount : U64} (value : validator x = getValidatorFromDeposit Preset.mainnet f.fork key credentials (u64 amount)) :
    Fresh x ∧ x.effective_balance.val ≤ amount.val := by
  refine ⟨⟨by rw [value]; rfl, by rw [value]; rfl, by rw [value]; rfl⟩, ?_⟩
  have effective : (validator x).effectiveBalance.toNat ≤ (u64 amount).toNat := by
    rw [value, getValidatorFromDeposit]
    dsimp only
    rw [Registry.toNat_min']
    have := rounded_toNat_le (u64 amount) Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT
    omega
  exact effective

theorem TailFits.created {v w : View f} {x} {amount : U64} {more ether : Nat}
    (fits : TailFits v (more + 1) (ether + amount.val)) (one : Added v w x amount)
    (keys : PubkeysOk w.abs w.pubkey_cache) (whole : w.pubkey_cache.len.val = w.validators.vals.length)
    (small : x.effective_balance.val ≤ amount.val)
    (missing : v.abs.validators.data.findIdx? (·.pubkey == (validator x).pubkey) = none) : TailFits w more ether := by
  obtain ⟨aligned, -, -, distinct, room, funds⟩ := fits
  obtain ⟨-, e1, e2, e3, e4, e5⟩ := one
  refine ⟨⟨by simp [e1, e2, aligned.balances], by simp [e1, e3, aligned.previous], by simp [e1, e4, aligned.current],
    by simp [e1, e5, aligned.scores]⟩, keys, whole, ?_, by simp [e1]; omega, ?_⟩
  · unfold PubkeysDistinct validatorKeys at distinct ⊢
    have grown : w.abs.validators.data.toList = v.abs.validators.data.toList ++ [validator x] := by
      simp [e1]
    rw [grown, List.map_append, List.nodup_append]
    refine ⟨distinct, by simp, fun a old b new same => ?_⟩
    obtain ⟨y, member, rfl⟩ := List.mem_map.mp old
    simp only [List.map_cons, List.map_nil, List.mem_singleton] at new
    have := Array.findIdx?_eq_none_iff.mp missing y (Array.mem_toList_iff.mp member)
    simp [same.trans new] at this
  · have : w.funds = v.funds + amount.val := by simp [View.funds, e2]
    have : w.staked = v.staked + x.effective_balance.val := by simp [View.staked, e1]
    omega

theorem deposit_body (setting : Setting spec config) (v : View f) (d : types.deposit.pending_deposit.PendingDeposit)
    {more ether : Nat} (fits : TailFits v (more + 1) (ether + d.amount.val)) (added : AddedList)
    (space : added.val.length < 1099511627776)
    {iter iter' : alloc.vec.into_iter.IntoIter types.deposit.pending_deposit.PendingDeposit}
    (next : alloc.vec.into_iter.IteratorIntoIter.next iter = ok (some d, iter')) :
    ∃ w added', process_epoch_single_pass_loop2.body spec f.forkName iter v.state added = ok (.cont (iter', w.state, added')) ∧
      applyPendingDeposit config .bls v.abs (pendingDeposit d) = .ok w.abs ∧
      DepositDone v added d.amount w added' ∧ TailFits w more ether := by
  obtain ⟨found, lookup, same⟩ := pubkey_cache_get_ok fits.keys (by rw [fits.whole]; simp) fits.distinct d.pubkey
  have key : (pendingDeposit d).pubkey = pubkey d.pubkey := rfl
  cases found with
  | some i =>
    rw [Option.map_some] at same
    have inside : i.val < v.validators.vals.length := by
      have := (Array.findIdx?_eq_some_iff_getElem.mp same.symm).1
      simpa using this
    obtain ⟨old, here⟩ : ∃ old, v.balances.vals[i.val]? = some old :=
      ⟨_, List.getElem?_eq_getElem (by rw [fits.aligned.balances]; exact inside)⟩
    have := le_funds here
    have := fits.funds
    obtain ⟨total, value, sum⟩ := sum_fits (a := old) (b := d.amount) (by omega)
    refine ⟨v.setBalance i.val total, added, ?_, ?_, .known here value, ?_⟩
    · simp only [process_epoch_single_pass_loop2.body, next, get_validator_index_whole v fits.whole, lookup, lh, here, sum,
        toU64_u64]
    · unfold applyPendingDeposit
      rw [key, ← same]
      have place : ofNatChecked i.val = .ok (index i) := by
        rw [ofNatChecked_ok_iff]
        exact ⟨by have := fits.room; omega, index_toNat setting.h64 i⟩
      have run := increaseBalance_ok setting v i here sum
      simp only [place, liftArith, Except.mapError, Bind.bind, Except.bind, liftAccessor]
      exact congrArg (Except.mapError TransitionError.accessor) run
    · obtain ⟨aligned, keys, whole, distinct, room, funds⟩ := fits
      have moved := funds_setBalance (new := total) here
      have registry : (v.setBalance i.val total).abs.validators = v.abs.validators := by
        rw [View.setBalance, View.abs_with_balances]
      refine ⟨⟨by simpa [View.setBalance] using aligned.balances, aligned.previous, aligned.current, aligned.scores⟩,
        ?_, whole, ?_, by show v.validators.vals.length + more < _; omega, ?_⟩
      · unfold PubkeysOk; rw [registry]; exact keys
      · unfold PubkeysDistinct validatorKeys; rw [registry]; exact distinct
      · have : (v.setBalance i.val total).staked = v.staked := rfl
        omega
  | none =>
    rw [Option.map_none] at same
    obtain ⟨b, checked, signature⟩ := Signatures.is_valid_deposit_signature_corr setting
      ⟨d.pubkey, d.withdrawal_credentials, d.amount, d.signature⟩
    have checked' : isValidDepositSignature config .bls (pubkey d.pubkey) (pendingDeposit d).withdrawalCredentials
        (pendingDeposit d).amount (pendingDeposit d).signature = .ok b := checked
    have old : ¬ (Fork.hegota ≤ f.fork ∧ (pendingDeposit d).withdrawalCredentials[0] = BLS_WITHDRAWAL_PREFIX[0]) :=
      fun h => absurd h.1 (by cases f <;> decide)
    have early : types.fork.fork_name.ForkName.heze_enabled f.forkName = ok false := heze_enabled_eq
    rcases signature with ⟨good, rfl⟩ | ⟨e, bad, rfl⟩
    · obtain ⟨w, n, x, run, place, value, one, keys, whole⟩ := add_validator_to_registry_ok setting v fits.keys fits.whole
        fits.aligned d.pubkey d.withdrawal_credentials d.amount same.symm (by have := fits.room; omega)
      obtain ⟨added', push, pushed⟩ := vec_push_ok added (d.pubkey, n) (by have := Hashing.usize_max setting.h64; omega)
      refine ⟨w, added', ?_, ?_, .created one ?_ ?_ place pushed, ?_⟩
      · simp only [process_epoch_single_pass_loop2.body, next, get_validator_index_whole v fits.whole, lookup, lh, early,
          Bool.false_eq_true, ↓reduceIte, good, core.result.Result.is_ok, run, push]
      · unfold applyPendingDeposit
        rw [key, ← same]
        simp only [old, ↓reduceIte, checked', Bind.bind, Except.bind]
        exact addValidatorToRegistry_added fits.aligned (by have := fits.room; omega) one value
      · exact (created_fresh value).1
      · exact (created_fresh value).2
      · exact fits.created one keys whole (created_fresh value).2 (by rw [value]; exact same.symm)
    · refine ⟨v, added, ?_, ?_, .dropped, ?_⟩
      · simp only [process_epoch_single_pass_loop2.body, next, get_validator_index_whole v fits.whole, lookup, lh, early,
          Bool.false_eq_true, ↓reduceIte, bad, core.result.Result.is_ok]
      · unfold applyPendingDeposit
        rw [key, ← same]
        simp only [old, ↓reduceIte, checked', Bind.bind, Except.bind, Bool.false_eq_true]
        rfl
      · exact ⟨fits.aligned, fits.keys, fits.whole, fits.distinct, by have := fits.room; omega, by have := fits.funds; omega⟩

/-! ## The loop -/

/-- The validators that the deposits add, and the lists that grow with them. -/
structure Grown (v w : View f) (added added' : AddedList) : Prop where
  fields : ∃ validators balances previous current scores cache, w = { v with
    validators, balances, previous_epoch_participation := previous, current_epoch_participation := current,
    inactivity_scores := scores, pubkey_cache := cache }
  new : ∃ xs : List types.validator.validator.Validator, w.validators.vals = v.validators.vals ++ xs ∧ (∀ x ∈ xs, Fresh x) ∧
    w.previous_epoch_participation.vals = v.previous_epoch_participation.vals ++ List.replicate xs.length ⟨0#u8⟩ ∧
    w.current_epoch_participation.vals = v.current_epoch_participation.vals ++ List.replicate xs.length ⟨0#u8⟩ ∧
    added'.val.map (·.2.val) = added.val.map (·.2.val) ++ List.range' v.validators.vals.length xs.length

theorem Grown.refl (v : View f) (added : AddedList) : Grown v v added added :=
  ⟨⟨_, _, _, _, _, _, rfl⟩, [], by simp, by simp, by simp, by simp, by simp⟩

theorem Grown.step {u v w : View f} {first second third : AddedList} {amount : U64} (before : Grown u v first second)
    (one : DepositDone v second amount w third) : Grown u w first third := by
  obtain ⟨⟨_, _, _, _, _, _, rfl⟩, xs, e1, fresh, e3, e4, e5⟩ := before
  cases one with
  | dropped => exact ⟨⟨_, _, _, _, _, _, rfl⟩, xs, e1, fresh, e3, e4, e5⟩
  | known here value => exact ⟨⟨_, _, _, _, _, _, rfl⟩, xs, e1, fresh, e3, e4, e5⟩
  | @created _ x _ _ _ one fresh' small place pushed =>
    obtain ⟨⟨_, _, _, _, _, _, rfl⟩, a1, -, a3, a4, -⟩ := one
    dsimp only at e1 e3 e4 e5 a1 a3 a4 place
    refine ⟨⟨_, _, _, _, _, _, rfl⟩, xs ++ [x], by simp [a1, e1], ?_, ?_, ?_, ?_⟩
    · intro y member
      rcases List.mem_append.mp member with old | new
      · exact fresh y old
      · rw [List.mem_singleton] at new; exact new ▸ fresh'
    · simp [a3, e3, List.replicate_succ']
    · simp [a4, e4, List.replicate_succ']
    · simp [pushed, e5, place, e1, List.range'_concat]

theorem Grown.trans {u v w : View f} {first second third : AddedList} (before : Grown u v first second)
    (after : Grown v w second third) : Grown u w first third := by
  obtain ⟨⟨_, _, _, _, _, _, rfl⟩, xs, e1, fresh, e3, e4, e5⟩ := before
  obtain ⟨⟨_, _, _, _, _, _, rfl⟩, ys, a1, fresh', a3, a4, a5⟩ := after
  dsimp only at e1 e3 e4 e5 a1 a3 a4 a5
  refine ⟨⟨_, _, _, _, _, _, rfl⟩, xs ++ ys, by simp [a1, e1], ?_, ?_, ?_, ?_⟩
  · intro y member
    exact (List.mem_append.mp member).elim (fresh y) (fresh' y)
  · rw [a3, e3, List.append_assoc, List.replicate_append_replicate, List.length_append]
  · rw [a4, e4, List.append_assoc, List.replicate_append_replicate, List.length_append]
  · simp [a5, e5, e1, List.range'_append_1]

theorem deposits_loop (setting : Setting spec config) (ds : List types.deposit.pending_deposit.PendingDeposit) :
    ∀ (v : View f) (added : AddedList) (iter : alloc.vec.into_iter.IntoIter types.deposit.pending_deposit.PendingDeposit),
      iter.val = ds → TailFits v ds.length (ds.map (·.amount.val)).sum → added.val.length + ds.length < 1099511627776 →
      ∃ w added', process_epoch_single_pass_loop2 iter v.state spec f.forkName added = ok (w.state, added', none) ∧
        (ds.map pendingDeposit).foldlM (applyPendingDeposit config .bls) v.abs = .ok w.abs ∧
        Grown v w added added' ∧ TailFits w 0 0 := by
  unfold process_epoch_single_pass_loop2
  induction ds with
  | nil =>
    intro v added iter same fits space
    refine ⟨v, added, ?_, rfl, .refl v added, fits⟩
    rw [loop.eq_1]
    simp only [process_epoch_single_pass_loop2.body, Attestations.into_iter_none same, lh]
  | cons d ds ih =>
    intro v added iter same fits space
    obtain ⟨iter', next, same'⟩ := Attestations.into_iter_some same
    simp only [List.map_cons, List.sum_cons, List.length_cons] at fits space
    obtain ⟨w, added', run, step, one, fits'⟩ := deposit_body setting v d (more := ds.length) (ether := (ds.map (·.amount.val)).sum)
      (by rw [Nat.add_comm (List.sum _)]; exact fits) added (by omega) next
    have longer : added'.val.length ≤ added.val.length + 1 := by
      cases one with
      | dropped => omega
      | known => omega
      | created _ _ _ _ pushed => simp [pushed]
    obtain ⟨x, last, runs, steps, rest, fits''⟩ := ih w added' iter' same' fits' (by omega)
    refine ⟨x, last, ?_, ?_, ?_, fits''⟩
    · rw [loop.eq_1]
      simp only [run, bind_ok]
      exact runs
    · rw [List.map_cons, List.foldlM_cons, step]
      exact steps
    · exact ((Grown.refl v added).step one).trans rest

end LeanLh.Refines
