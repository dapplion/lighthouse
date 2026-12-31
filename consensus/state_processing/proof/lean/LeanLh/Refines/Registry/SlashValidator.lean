module

public import LeanLh.Refines.Registry.SlashReady
public import LeanLh.Refines.Registry.Payments
public import LeanLh.Refines.Selection.ProposerIndex
public import LeanLh.Refines.Block

/-!
# Registry: `slash_validator`

The steps of the code are those of the spec in the same order, except that the code also updates its caches, and
tests the index of the whistleblower before it pays the proposer.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Registry LeanLh.Refines.Hashing
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Registry

@[lh] theorem get_min_slashing_penalty_quotient_eq (v : View f) :
    BeaconState.get_min_slashing_penalty_quotient v.state spec = ok spec.min_slashing_penalty_quotient_electra := by
  simp only [BeaconState.get_min_slashing_penalty_quotient, lh]
  cases f <;> rfl

@[lh] theorem get_whistleblower_reward_quotient_eq (v : View f) :
    BeaconState.get_whistleblower_reward_quotient v.state spec = ok spec.whistleblower_reward_quotient_electra := by
  simp only [BeaconState.get_whistleblower_reward_quotient, lh]
  cases f <;> rfl

theorem parameters_eq (f : Live) :
    (parameters Preset.mainnet f.fork).MIN_SLASHING_PENALTY_QUOTIENT = 4096 ∧
      (parameters Preset.mainnet f.fork).WHISTLEBLOWER_REWARD_QUOTIENT = 4096 := by cases f <;> decide

theorem index_eq_cast (h64 : System.Platform.numBits = 64) (i : U64) : index (UScalar.cast .Usize i) = u64 i := by
  apply UInt64.toNat_inj.mp
  rw [index_toNat h64, cast_usize_val h64, u64_toNat]

/-- The context reads the slot and the proposers of the state only. -/
theorem context_congr {v w : View f} {ctxt : state_processing.consensus_context.ConsensusContext} (good : ContextOk v ctxt)
    (slot : w.slot = v.slot) (proposers : w.proposer_lookahead = v.proposer_lookahead) : ContextOk w ctxt := by
  have fulu : Fork.fusaka ≤ f.fork := by cases f <;> decide
  have same : getBeaconProposerIndex w.abs = getBeaconProposerIndex v.abs := by
    unfold getBeaconProposerIndex
    simp only [dite_eq_left fulu, View.abs_slot, View.abs_proposer_lookahead, slot, proposers]
  refine ⟨by rw [good.slot, slot], ?_, ?_, fun i cached => by rw [same]; exact good.proposer i cached⟩
  · rw [good.current]; simp only [getCurrentEpoch, View.abs_slot, slot]
  · rw [good.previous]; simp only [getPreviousEpoch, getCurrentEpoch, View.abs_slot, slot]

/-- `increase_balance` keeps everything that an operation needs. -/
theorem increase_balance_ready (setting : Setting spec config) (v : View f) (ready : BlockReady v) (i : Usize) (delta : U64) :
    StepCorr (state_processing.common.increase_balance v.state i delta) (increaseBalance v.abs (index i) (u64 delta))
      (fun _ w => (∃ balances, w = { v with balances }) ∧ BlockReady w) := by
  simp only [state_processing.common.increase_balance, increaseBalance, getBalance_abs setting.h64, lh]
  cases entry : v.balances.vals[i.val]? with
  | none =>
    simp only [lh]
    exact .err
  | some balance =>
    have inside : i.val < v.balances.vals.length := (List.getElem?_eq_some_iff.mp entry).1
    simp only [state_processing.common.increase_balance_directly, lh]
    cases sum : addChecked (u64 balance) (u64 delta) with
    | error err =>
      obtain ⟨err', failed⟩ := checked_error err
      simp only [failed, lh]
      exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
    | ok total =>
      have write := setBalance_abs setting.h64 v i (toU64 total) inside
      rw [u64_toU64] at write
      simp only [lh, write]
      exact .ok ⟨⟨_, rfl⟩, ready.with_balances _ (by simp)⟩

/-- The spec pays the proposer first, and then rejects a whistleblower outside of the registry. -/
theorem pay_outside (h64 : System.Platform.numBits = 64) {v : View f} (ready : BlockReady v) {i j : Usize} (a b : Gwei)
    (outside : v.validators.vals[j.val]? = none) :
    ∃ err, (increaseBalance v.abs (index i) a >>= fun t => increaseBalance t (index j) b) = .error err := by
  have size := ready.shaped.balances
  simp only [View.abs_balances_data, View.abs_validators_data, List.size_toArray, List.length_map] at size
  have far : v.balances.vals.length ≤ j.val := by rw [size]; exact List.getElem?_eq_none_iff.mp outside
  simp only [increaseBalance, getBalance_abs h64]
  cases entry : v.balances.vals[i.val]? with
  | none => exact ⟨_, rfl⟩
  | some balance =>
    have inside : i.val < v.balances.vals.length := (List.getElem?_eq_some_iff.mp entry).1
    cases sum : addChecked (u64 balance) a with
    | error err => exact ⟨_, by simp only [lh, sum]; rfl⟩
    | ok total =>
      have write := setBalance_abs h64 v i (toU64 total) inside
      rw [u64_toU64] at write
      have gone : (v.setBalance i.val (toU64 total)).balances.vals[j.val]? = none :=
        List.getElem?_eq_none (by simp [View.setBalance]; exact far)
      refine ⟨.indexOutOfRange (index j), ?_⟩
      simp only [lh, sum, write, getBalance_abs h64, gone]

/-- The share of the proposer never overflows, and leaves a rest. -/
theorem share_ok (amount : UInt64) :
    ∃ product share rest, mulChecked (amount / 4096) PROPOSER_WEIGHT = .ok product ∧
      divChecked product WEIGHT_DENOMINATOR = .ok share ∧
      subChecked (amount / 4096) share = .ok rest ∧ product / WEIGHT_DENOMINATOR = share ∧ amount / 4096 - share = rest := by
  have small : (amount / 4096).toNat * PROPOSER_WEIGHT.toNat < 2 ^ 64 := by
    have := amount.toNat_lt
    rw [UInt64.toNat_div]
    show amount.toNat / 4096 * 8 < 2 ^ 64
    omega
  refine ⟨amount / 4096 * PROPOSER_WEIGHT, _, _, ite_eq_left small, ite_eq_right (by decide), ite_eq_left ?_, rfl, rfl⟩
  rw [UInt64.le_iff_toNat_le, UInt64.toNat_div, UInt64.toNat_mul, Nat.mod_eq_of_lt small]
  show (amount / 4096).toNat * 8 / 64 ≤ _
  omega

end Registry

theorem slash_validator_corr (setting : Setting spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f) (ready : BlockReady v) (i : Usize)
    (whistleblower : Option Usize) (ctxt : state_processing.consensus_context.ConsensusContext)
    (context : ContextOk v ctxt) (fresh : ∀ x, v.validators.vals[i.val]? = some x → x.slashed = false) :
    BlockStepCorr (state_processing.common.slash_validator.slash_validator v.state i whistleblower ctxt spec)
      (slashValidator config v.abs (index i) (whistleblower.map index))
      (fun _ w ctxt' => (∃ validators balances slashings exit_cache slashings_cache progressive_balances_cache
            left epoch,
          w = { v with
            validators, balances, slashings, exit_cache, slashings_cache, progressive_balances_cache,
            exit_balance_to_consume := left, earliest_exit_epoch := epoch, extra := withoutPayments f v.extra i }) ∧
        BlockReady w ∧ ContextOk w ctxt' ∧ ∃ proposer, ctxt' = { ctxt with proposer_index := proposer }) := by
  have h64 := setting.h64
  have exit := initiate_validator_exit_kept setting delay v ready.registry i
  simp only [state_processing.common.slash_validator.slash_validator, slashValidator, lh]
  refine Corr.step exit (fun _ w ⟨shape, ready1, unslashed⟩ => ?_) fun e s => ⟨_, by simp only [lh]; rfl, _, rfl⟩
  obtain ⟨validators, exit_cache, left, exitEpoch, shape⟩ := shape
  have readyW : BlockReady w := .of_registry ready1 (by
    subst shape; exact ready.ready.congr rfl rfl rfl rfl rfl)
  have epochSame : w.currentEpoch = v.currentEpoch := by subst shape; exact View.currentEpoch_congr rfl
  have headerSame : w.latest_block_header = v.latest_block_header := by subst shape; rfl
  have extraSame : w.extra = v.extra := by subst shape; rfl
  simp only [lh, getValidator_abs h64]
  cases found : w.validators.vals[i.val]? with
  | none =>
    simp only [lh]
    exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
  | some x =>
    have inside : i.val < w.validators.vals.length := (List.getElem?_eq_some_iff.mp found).1
    have freshW : x.slashed = false := by
      rw [found] at unslashed
      cases old : v.validators.vals[i.val]? with
      | none => rw [old] at unslashed; cases unslashed
      | some x' =>
        rw [old] at unslashed
        simp only [Option.map_some, Option.some.injEq] at unslashed
        rw [unslashed]; exact fresh x' old
    have low := getCurrentEpoch_lt v.abs
    have sum : addChecked (getCurrentEpoch v.abs) (u64 8192#u64) = .ok (getCurrentEpoch v.abs + u64 8192#u64) := by
      simp only [addChecked]; exact ite_eq_left (by show _ + 8192 < _; omega)
    obtain ⟨progressive, p, q, atP, atQ, cacheRun, readyS⟩ := slashed_ready readyW found freshW
      (toU64 (u64 x.withdrawable_epoch ⊔ (getCurrentEpoch v.abs + u64 8192#u64)))
    have sum' : addChecked (getCurrentEpoch v.abs) Preset.mainnet.EPOCHS_PER_SLASHINGS_VECTOR =
        .ok (getCurrentEpoch v.abs + u64 8192#u64) := sum
    have written := setValidator_abs h64 w i
      (punished x (toU64 (u64 x.withdrawable_epoch ⊔ (getCurrentEpoch v.abs + u64 8192#u64)))) inside
    have written' : w.abs.setValidator (index i) { validator x with
        slashed := true, withdrawableEpoch := max (validator x).withdrawableEpoch (getCurrentEpoch v.abs + u64 8192#u64) } =
        .ok (w.setValidator i.val (punished x (toU64 (u64 x.withdrawable_epoch ⊔ (getCurrentEpoch v.abs + u64 8192#u64))))).abs := by
      rw [← written]
      simp only [validator, u64_toU64]
    simp only [sum, sum', lh, u64_toU64, written']
    generalize withdrawable : (toU64 (u64 x.withdrawable_epoch ⊔ (getCurrentEpoch v.abs + u64 8192#u64))) = e at *
    have here1 : (w.setValidator i.val (punished x e)).currentEpoch = v.currentEpoch := by
      rw [← epochSame]; exact View.currentEpoch_congr rfl
    have here2 : getCurrentEpoch (w.setValidator i.val (punished x e)).abs = getCurrentEpoch v.abs := by
      rw [← u64_currentEpoch, here1, u64_currentEpoch]
    obtain ⟨old, read, readSpec⟩ := get_slashings_ok setting (w.setValidator i.val (punished x e))
    rw [here1] at read; rw [here2] at readSpec
    have balance : (validator x).effectiveBalance = u64 x.effective_balance := rfl
    simp only [read, readSpec, lh, balance]
    cases total : addChecked (u64 old) (u64 x.effective_balance) with
    | error err =>
      obtain ⟨err', failed⟩ := checked_error err
      simp only [failed, lh]
      exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
    | ok new =>
      obtain ⟨slashings, write, writeSpec⟩ := set_slashings_ok setting (w.setValidator i.val (punished x e)) (toU64 new)
      rw [here1] at write; rw [here2, u64_toU64] at writeSpec
      obtain ⟨w2, hw2⟩ : ∃ w2 : View f, w2 = { w.setValidator i.val (punished x e) with slashings := slashings } := ⟨_, rfl⟩
      have abs2 : { (w.setValidator i.val (punished x e)).abs with slashings := rooted u64 slashings } = w2.abs := by
        rw [hw2]; exact (View.abs_with_slashings _ _).symm
      rw [← hw2] at write
      have inside2 : i.val < w2.balances.vals.length := by
        have := readyW.shaped.balances
        simp only [View.abs_balances_data, View.abs_validators_data, List.size_toArray, List.length_map] at this
        rw [hw2]; show i.val < w.balances.vals.length
        rw [this]; exact inside
      have penalty : divChecked (u64 x.effective_balance) (u64 spec.min_slashing_penalty_quotient_electra) =
          .ok (u64 x.effective_balance / 4096) := by
        rw [setting.fits.min_slashing_penalty_quotient_electra]; exact ite_eq_right (by decide)
      have quarter : divChecked (u64 x.effective_balance) 4096 = .ok (u64 x.effective_balance / 4096) := ite_eq_right (by decide)
      have reward : divChecked (u64 x.effective_balance) (u64 spec.whistleblower_reward_quotient_electra) =
          .ok (u64 x.effective_balance / 4096) := by
        rw [setting.fits.whistleblower_reward_quotient_electra]; exact ite_eq_right (by decide)
      obtain ⟨b, lowerRun, lowerSpec⟩ := decrease_balance_ok h64 w2 i (toU64 (u64 x.effective_balance / 4096)) inside2
      obtain ⟨w3, hw3⟩ : ∃ w3 : View f, w3 = w2.setBalance i.val b := ⟨_, rfl⟩
      rw [← hw3] at lowerRun lowerSpec
      rw [u64_toU64] at lowerSpec
      have progressiveRun := update_progressive_balances_on_slashing_ok w3 i x.effective_balance (p := p) (q := q)
        (cache := progressive) (by rw [hw3, hw2]; exact atP) (by rw [hw3, hw2]; exact atQ) (by rw [hw3, hw2]; exact cacheRun)
      obtain ⟨w4, hw4⟩ : ∃ w4 : View f, w4 = { w3 with progressive_balances_cache := progressive } := ⟨_, rfl⟩
      rw [← hw4] at progressiveRun
      have record := record_validator_slashing_ok (cache := w4.slashings_cache) (slot := v.latest_block_header.slot) i (by
        rw [hw4, hw3, hw2, ← headerSame]; exact readyW.ready.slashings)
      obtain ⟨w5, hw5⟩ : ∃ w5 : View f, w5 = { w4 with slashings_cache := slashedToo w4.slashings_cache i } := ⟨_, rfl⟩
      have abs5 : w3.abs = w5.abs := by rw [hw5, hw4]; cases f <;> rfl
      have ready5 : BlockReady w5 := by
        have := (readyS slashings).with_balances (setAt w.balances i.val b) (by simp)
        rw [hw5, hw4, hw3, hw2]; exact this
      have context5 : ContextOk w5 ctxt :=
        context_congr context (by rw [hw5, hw4, hw3, hw2, shape]; rfl) (by rw [hw5, hw4, hw3, hw2, shape]; rfl)
      obtain ⟨proposer, askRun, askSpec, contextNew⟩ := get_proposer_index_ok setting w5 ctxt context5
      simp only [write, writeSpec, lh, abs2, penalty, quarter, Consensus.whistleblowerReward, balance,
        (parameters_eq f).1, (parameters_eq f).2, lowerRun, lowerSpec,
        progressiveRun, record, ← hw5, abs5, askRun, askSpec, reward, f.altair, ↓reduceIte, u64_toU64]
      generalize whole : core.option.Option.unwrap_or whistleblower (UScalar.cast UScalarTy.Usize proposer) = j
      have named : (whistleblower.map index).getD (u64 proposer) = index j := by
        rw [← whole]
        cases whistleblower with
        | none => exact (index_eq_cast h64 proposer).symm
        | some j => rfl
      obtain ⟨product, share, rest, mulRun, divRun, subRun, shareSpec, restSpec⟩ := share_ok (u64 x.effective_balance)
      have weight : u64 types.core.consts.altair.PROPOSER_WEIGHT = PROPOSER_WEIGHT := by
        simp only [types.core.consts.altair.PROPOSER_WEIGHT]; rfl
      have denominator : u64 types.core.consts.altair.WEIGHT_DENOMINATOR = WEIGHT_DENOMINATOR := by
        simp only [types.core.consts.altair.WEIGHT_DENOMINATOR]; rfl
      have validators5 : w4.validators = w5.validators := by rw [hw5]
      simp only [weight, denominator, mulRun, divRun, lh, u64_toU64, named, proposerShare, f.altair, ↓reduceIte, shareSpec,
        restSpec, validators5]
      have cast : index (UScalar.cast UScalarTy.Usize proposer) = u64 proposer := index_eq_cast h64 proposer
      cases payee : w5.validators.vals[j.val]? with
      | none =>
        obtain ⟨err, fail⟩ := pay_outside h64 ready5 (i := UScalar.cast UScalarTy.Usize proposer) share rest payee
        rw [cast] at fail
        simp only [core.option.Option.is_none, ↓reduceIte]
        refine .inr ⟨_, err, rfl, ?_, _, rfl⟩
        rw [← bind_assoc, fail]; rfl
      | some _ =>
        simp only [core.option.Option.is_none, Bool.false_eq_true, ↓reduceIte, subRun, lh]
        have pay1 := increase_balance_ready setting w5 ready5 (UScalar.cast UScalarTy.Usize proposer) (toU64 share)
        rw [cast, u64_toU64] at pay1
        refine Corr.step pay1 (fun _ w6 ⟨⟨balances6, shape6⟩, ready6⟩ => ?_) fun e s => ⟨_, by simp only [lh]; rfl, _, rfl⟩
        have pay2 := increase_balance_ready setting w6 ready6 j (toU64 rest)
        rw [u64_toU64] at pay2
        simp only [lh]
        refine Corr.step pay2 (fun _ w7 ⟨⟨balances7, shape7⟩, ready7⟩ => ?_) fun e s => ⟨_, by simp only [lh]; rfl, _, rfl⟩
        simp only [lh]
        have shapeAll : w7 = { v with
            validators := w7.validators, balances := w7.balances, slashings := w7.slashings, exit_cache := w7.exit_cache,
            slashings_cache := w7.slashings_cache, progressive_balances_cache := w7.progressive_balances_cache,
            exit_balance_to_consume := w7.exit_balance_to_consume, earliest_exit_epoch := w7.earliest_exit_epoch } := by
          rw [shape7, shape6, hw5, hw4, hw3, hw2, shape]; rfl
        have context7 : ContextOk w7 { ctxt with proposer_index := some proposer } :=
          context_congr contextNew (by rw [shape7, shape6]) (by rw [shape7, shape6])
        have extra7 : w7.extra = v.extra := by rw [shape7, shape6, hw5, hw4, hw3, hw2, shape]; rfl
        clear pay1 pay2 shape6 shape7 contextNew ready5 ready6 readyS readyW exit context5 askRun askSpec
        cases f with
        | fulu =>
          simp only [show ¬ Fork.glamsterdam ≤ Live.fulu.fork by decide, ↓reduceIte, ↓reduceDIte]
          exact .inl ⟨_, _, rfl, rfl, (), w7, _, rfl, rfl, ⟨_, _, _, _, _, _, _, _, shapeAll⟩, ready7, context7, ⟨_, rfl⟩⟩
        | gloas =>
          simp only [show Fork.glamsterdam ≤ Live.gloas.fork by decide, ↓reduceIte, ↓reduceDIte, lh]
          obtain ⟨iter, back, start, loop⟩ := payments_loop_ok h64 i w7.extra.builder_pending_payments
          simp only [start, lh]
          rw [loop _ _ fun _ => rfl]
          simp only [lh]
          have final : ({ w7 with extra := withoutPayments .gloas w7.extra i } : View .gloas).abs = _ :=
            withoutPayments_abs h64 w7 i
          refine .inl ⟨_, _, rfl, rfl, (), { w7 with extra := withoutPayments .gloas w7.extra i }, _, rfl, final,
            ⟨w7.validators, w7.balances, w7.slashings, w7.exit_cache, w7.slashings_cache, w7.progressive_balances_cache,
              w7.exit_balance_to_consume, w7.earliest_exit_epoch, ?_⟩, ready7.with_extra _, context_congr context7 rfl rfl, ⟨_, rfl⟩⟩
          rw [extra7]
          exact congrArg (fun u : View .gloas => ({ u with extra := withoutPayments .gloas v.extra i } : View .gloas)) shapeAll

end LeanLh.Refines
