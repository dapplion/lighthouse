module

public import LeanLh.Refines.EpochQueues.RefreshStep
public import LeanLh.Refines.EpochQueues.Iterators
public import LeanLh.Refines.EpochQueues.NewValidator

/-!
# The two loops that update effective balances after the main loop

The first takes the new validators, the second the validators in a consolidation. They borrow the fields of the state,
and write them back at the end.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View LeanLh.Refines.Withdrawals
open state_processing.per_epoch_processing.single_pass state_processing.epoch_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The indices are new, and each one is in the cache or just after its end. -/
def InTurn (size : Nat) : (Nat → Bool) → Nat → List Usize → Prop
  | _, _, [] => True
  | done, covered, i :: is => i.val < size ∧ done i.val = false ∧ i.val ≤ covered ∧
      InTurn size (fun j => done j || j == i.val) (max covered (i.val + 1)) is

/-- What the cache covers after the updates. -/
def coveredAfter (covered : Nat) (is : List Usize) : Nat := is.foldl (fun c i => max c (i.val + 1)) covered

/-- The validators with a new effective balance after the updates. -/
def doneAfter (done : Nat → Bool) (is : List Usize) : Nat → Bool := fun j => done j || is.any fun i => j == i.val

theorem doneAfter_nil (done : Nat → Bool) : doneAfter done [] = done := by funext j; simp [doneAfter]

theorem doneAfter_cons (done : Nat → Bool) (i : Usize) (is : List Usize) :
    doneAfter done (i :: is) = doneAfter (fun j => done j || j == i.val) is := by funext j; simp [doneAfter, Bool.or_assoc]

/-- The values that the loops do not change. -/
structure LoopView (v : View f) (ctxt : StateContext) (band : EffectiveBalancesContext) (registry : Array Validator)
    (balances : Model.BoundedList (f.limit 1099511627776) U64)
    (flags : Model.BoundedList (f.limit 1099511627776) types.attestation.participation_flags.ParticipationFlags) : Prop where
  context : StateContextOk v ctxt
  banded : BandOk band
  fits : RefreshFits registry (balances.vals.map u64).toArray (flags.vals.map participation) (getCurrentEpoch v.abs)

set_option hygiene false in
/-- The reads of one turn. -/
local macro "one_turn" : tactic => `(tactic| (
  obtain ⟨inside, fresh, reached, turns⟩ := turn
  try dsimp only at inside fresh reached turns
  obtain ⟨b, funds⟩ : ∃ b, balances.vals[i.val]? = some b := by
    have := view.fits.sizes
    simp only [List.size_toArray, List.length_map] at this
    exact ⟨_, List.getElem?_eq_getElem (by omega)⟩
  obtain ⟨p, flag⟩ : ∃ p, flags.vals[i.val]? = some p := by
    have := view.fits.flagged
    simp only [List.length_map] at this
    exact ⟨_, List.getElem?_eq_getElem (by omega)⟩
  obtain ⟨x, y, cache', progressive', found, run, state', key⟩ := refresh_step setting v view.context view.banded view.fits
    state i inside fresh reached (balance := b) (by simp [funds]) (p := p) (by simp [flag])
  obtain ⟨vs', cache'', progressive'', runs, state'', key'⟩ := ih it' (setAt vs i.val y) cache' progressive' _ _ rest turns state'))

abbrev Values (T : Type) := milhouse.update_map.MaxMap (vec_map.VecMap T)
abbrev FlagsRef := milhouse.any_list.AnyListRef.U1099511627776 types.attestation.participation_flags.ParticipationFlags
  (Values types.attestation.participation_flags.ParticipationFlags)
abbrev AmountsMut := milhouse.any_list.AnyListMut.U1099511627776 U64 (Values U64)

/-- The fields that the loops borrow. -/
abbrev Borrowed := core.result.Result
  (milhouse.any_list.AnyListMut.U1099511627776 types.validator.validator.Validator
      (alloc.collections.btree.map.BTreeMap Usize types.validator.validator.Validator alloc.alloc.Global) ×
    AmountsMut × FlagsRef × FlagsRef × AmountsMut × types.state.progressive_balances_cache.ProgressiveBalancesCache ×
    types.state.exit_cache.ExitCache × types.state.epoch_cache.EpochCache) types.state.beacon_state.BeaconStateError

theorem consolidated_loop (setting : Setting spec config) (v : View f) {ctxt : StateContext} {band : EffectiveBalancesContext}
    {registry : Array Validator} {balances flags} (view : LoopView v ctxt band registry balances flags)
    (back : Borrowed → types.state.beacon_state.BeaconState) (u u1 ec ec1) (is : List Usize) :
    ∀ (it : alloc.collections.btree.set.Iter Usize) (vs : Model.BoundedList (f.limit 1099511627776) types.validator.validator.Validator)
      (cache : PreEpochCache) (progressive : types.state.progressive_balances_cache.ProgressiveBalancesCache) (done : Nat → Bool) (covered : Nat),
      Yields (alloc.collections.btree.set.Iter.Insts.CoreIterTraitsIteratorIterator Usize) is it → InTurn registry.size done covered is →
      Refreshing registry (balances.vals.map u64).toArray (flags.vals.map participation) (getCurrentEpoch v.abs) f.fork done covered
        vs.vals cache progressive →
      ∃ (vs' : Model.BoundedList (f.limit 1099511627776) types.validator.validator.Validator) (cache' : PreEpochCache)
          (progressive' : types.state.progressive_balances_cache.ProgressiveBalancesCache),
        process_pending_consolidations_loop1 back u (refOf1099511627776 flags) u1 ec ec1 it cache band ctxt spec
          (mutOf1099511627776 vs) (mutOf1099511627776 balances) (refOf1099511627776 flags) progressive =
          ok (back (.Ok (mutOf1099511627776 vs', mutOf1099511627776 balances, u, refOf1099511627776 flags, u1, progressive', ec, ec1)),
            cache', none) ∧
        Refreshing registry (balances.vals.map u64).toArray (flags.vals.map participation) (getCurrentEpoch v.abs) f.fork
          (doneAfter done is) (coveredAfter covered is) vs'.vals cache' progressive' ∧ cache'.epoch_key = cache.epoch_key := by
  unfold process_pending_consolidations_loop1
  induction is with
  | nil =>
    rintro it vs cache progressive done covered ⟨it', next⟩ - state
    refine ⟨vs, cache, progressive, ?_, by rw [doneAfter_nil]; exact state, rfl⟩
    have next : alloc.collections.btree.set.Iter.Insts.CoreIterTraitsIteratorIterator.next it = ok (none, it') := next
    rw [loop.eq_1]
    simp only [process_pending_consolidations_loop1.body, next, lh]
  | cons i is ih =>
    rintro it vs cache progressive done covered ⟨it', next, rest⟩ turn state
    have next : alloc.collections.btree.set.Iter.Insts.CoreIterTraitsIteratorIterator.next it = ok (some i, it') := next
    one_turn
    refine ⟨vs', cache'', progressive'', ?_, by rw [doneAfter_cons]; exact state'', key'.trans key⟩
    have step : process_pending_consolidations_loop1.body back u (refOf1099511627776 flags) u1 ec ec1 band ctxt spec
        (mutOf1099511627776 balances) (refOf1099511627776 flags) it cache (mutOf1099511627776 vs) progressive =
        ok (.cont (it', cache', mutOf1099511627776 (setAt vs i.val y), progressive')) := by
      simp only [process_pending_consolidations_loop1.body, next, lh, funds, flag, found, run, Option.map_some,
        setVals_writeBack_some]
    rw [loop.eq_1]
    simp only [step, bind_ok]
    exact runs

theorem created_loop (setting : Setting spec config) (v : View f) {ctxt : StateContext} {band : EffectiveBalancesContext}
    {registry : Array Validator} {balances flags} (view : LoopView v ctxt band registry balances flags)
    (back : Borrowed → types.state.beacon_state.BeaconState) (u u1 ec ec1) (ps : List (Key × Usize)) :
    ∀ (it : core.slice.iter.Iter (Key × Usize)) (vs : Model.BoundedList (f.limit 1099511627776) types.validator.validator.Validator)
      (cache : PreEpochCache) (progressive : types.state.progressive_balances_cache.ProgressiveBalancesCache) (done : Nat → Bool) (covered : Nat),
      Yields (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator (Key × Usize)) ps it →
      InTurn registry.size done covered (ps.map (·.2)) →
      Refreshing registry (balances.vals.map u64).toArray (flags.vals.map participation) (getCurrentEpoch v.abs) f.fork done covered
        vs.vals cache progressive →
      ∃ (vs' : Model.BoundedList (f.limit 1099511627776) types.validator.validator.Validator) (cache' : PreEpochCache)
          (progressive' : types.state.progressive_balances_cache.ProgressiveBalancesCache),
        process_epoch_single_pass_loop3 back u (refOf1099511627776 flags) u1 ec ec1 it spec ctxt.current_epoch ctxt.next_epoch
          ctxt.finalized_checkpoint ctxt.is_in_inactivity_leak ctxt.total_active_balance ctxt.churn_limit ctxt.fork_name cache band
          (mutOf1099511627776 vs) (mutOf1099511627776 balances) (refOf1099511627776 flags) progressive =
          ok (back (.Ok (mutOf1099511627776 vs', mutOf1099511627776 balances, u, refOf1099511627776 flags, u1, progressive', ec, ec1)),
            cache', none) ∧
        Refreshing registry (balances.vals.map u64).toArray (flags.vals.map participation) (getCurrentEpoch v.abs) f.fork
          (doneAfter done (ps.map (·.2))) (coveredAfter covered (ps.map (·.2))) vs'.vals cache' progressive' ∧
        cache'.epoch_key = cache.epoch_key := by
  unfold process_epoch_single_pass_loop3
  induction ps with
  | nil =>
    rintro it vs cache progressive done covered ⟨it', next⟩ - state
    refine ⟨vs, cache, progressive, ?_, by rw [List.map_nil, doneAfter_nil]; exact state, rfl⟩
    have next : core.slice.iter.IteratorSliceIter.next it = ok (none, it') := next
    rw [loop.eq_1]
    simp only [process_epoch_single_pass_loop3.body, next, lh]
  | cons p ps ih =>
    obtain ⟨key_, i⟩ := p
    rintro it vs cache progressive done covered ⟨it', next, rest⟩ turn state
    have next : core.slice.iter.IteratorSliceIter.next it = ok (some (key_, i), it') := next
    one_turn
    refine ⟨vs', cache'', progressive'', ?_, by rw [List.map_cons, doneAfter_cons]; exact state'', key'.trans key⟩
    have step : process_epoch_single_pass_loop3.body back u (refOf1099511627776 flags) u1 ec ec1 spec ctxt.current_epoch
        ctxt.next_epoch ctxt.finalized_checkpoint ctxt.is_in_inactivity_leak ctxt.total_active_balance ctxt.churn_limit
        ctxt.fork_name band (mutOf1099511627776 balances) (refOf1099511627776 flags) it cache (mutOf1099511627776 vs) progressive =
        ok (.cont (it', cache', mutOf1099511627776 (setAt vs i.val y), progressive')) := by
      simp only [process_epoch_single_pass_loop3.body, next, lh, funds, flag, found, run, Option.map_some,
        setVals_writeBack_some]
    rw [loop.eq_1]
    simp only [step, bind_ok]
    exact runs

end LeanLh.Refines
