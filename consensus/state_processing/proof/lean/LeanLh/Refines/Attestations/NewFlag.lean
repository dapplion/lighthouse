module

public import LeanLh.Refines.Attestations.Reads
public import LeanLh.Refines.Registry.Ready
public import LeanLh.Refines.Access
public import LeanLh.Spec.AttestationSpec

/-!
# One new flag of an attester

`new_flag`: the code writes the flag into the list of the epoch, reads the base reward, and adds the balance to the totals
of the attesting balances. The caches agree with the state again after it.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec Attestations
open types.state.beacon_state types.state.progressive_balances_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The flags of an epoch -/

/-- The flags of the current epoch (`true`) or of the previous one. -/
def View.flagsOf (v : View f) : Bool → Model.BoundedList (f.limit 1099511627776) types.attestation.participation_flags.ParticipationFlags
  | true => v.current_epoch_participation
  | false => v.previous_epoch_participation

/-- The view with other flags for one epoch and other totals. -/
def View.withFlags (v : View f) (flags : Model.BoundedList (f.limit 1099511627776) types.attestation.participation_flags.ParticipationFlags)
    (progressive : ProgressiveBalancesCache) : Bool → View f
  | true => { v with current_epoch_participation := flags, progressive_balances_cache := progressive }
  | false => { v with previous_epoch_participation := flags, progressive_balances_cache := progressive }

namespace View

variable (v : View f) (flags : Model.BoundedList (f.limit 1099511627776) types.attestation.participation_flags.ParticipationFlags)
  (progressive : ProgressiveBalancesCache) (current : Bool)

@[simp] theorem withFlags_flagsOf : (v.withFlags flags progressive current).flagsOf current = flags := by cases current <;> rfl

@[simp] theorem withFlags_self : v.withFlags (v.flagsOf current) v.progressive_balances_cache current = v := by cases current <;> rfl

@[simp] theorem withFlags_withFlags (flags') (progressive') :
    (v.withFlags flags progressive current).withFlags flags' progressive' current = v.withFlags flags' progressive' current := by
  cases current <;> rfl

@[simp] theorem withFlags_progressive : (v.withFlags flags progressive current).progressive_balances_cache = progressive := by
  cases current <;> rfl

@[simp] theorem withFlags_epoch_cache : (v.withFlags flags progressive current).epoch_cache = v.epoch_cache := by cases current <;> rfl
@[simp] theorem withFlags_slashings_cache : (v.withFlags flags progressive current).slashings_cache = v.slashings_cache := by cases current <;> rfl
@[simp] theorem withFlags_slot : (v.withFlags flags progressive current).slot = v.slot := by cases current <;> rfl
@[simp] theorem withFlags_validators : (v.withFlags flags progressive current).validators = v.validators := by cases current <;> rfl
@[simp] theorem withFlags_header : (v.withFlags flags progressive current).latest_block_header = v.latest_block_header := by cases current <;> rfl
@[simp] theorem withFlags_extra : (v.withFlags flags progressive current).extra = v.extra := by cases current <;> rfl
@[simp] theorem withFlags_committees : (v.withFlags flags progressive current).committee_caches = v.committee_caches := by cases current <;> rfl
@[simp] theorem withFlags_total : (v.withFlags flags progressive current).total_active_balance = v.total_active_balance := by cases current <;> rfl
@[simp] theorem withFlags_balances : (v.withFlags flags progressive current).balances = v.balances := by cases current <;> rfl

@[simp] theorem withFlags_abs_validators : (v.withFlags flags progressive current).abs.validators = v.abs.validators := by
  rw [View.abs_validators, View.abs_validators, withFlags_validators]

@[simp] theorem withFlags_currentEpoch : getCurrentEpoch (v.withFlags flags progressive current).abs = getCurrentEpoch v.abs := by
  simp only [getCurrentEpoch, View.abs_slot, withFlags_slot]

@[simp] theorem withFlags_previousEpoch : getPreviousEpoch (v.withFlags flags progressive current).abs = getPreviousEpoch v.abs := by
  simp only [getPreviousEpoch, withFlags_currentEpoch]

/-- The flags of the epoch, in the spec. -/
theorem flagsOf_abs : (participationFor v.abs f.altair current).data = ((v.flagsOf current).vals.map participation).toArray := by
  cases current
  · exact View.abs_previous_epoch_participation_data v _
  · exact View.abs_current_epoch_participation_data v _

end View

/-- `get_epoch_participation_mut` at the previous or the current epoch. -/
theorem get_epoch_participation_mut_eq (v : View f) (e previous now : types.core.slot_epoch.Epoch) (current : Bool)
    (named : if current then u64 e = u64 now else u64 e ≠ u64 now ∧ u64 e = u64 previous) :
    BeaconState.get_epoch_participation_mut v.state e previous now = ok (.Ok (View.mutOf1099511627776 (v.flagsOf current)),
      fun x => (v.withFlags (View.ofMut1099511627776 (v.flagsOf current) (okOr x (View.mutOf1099511627776 (v.flagsOf current))))
        v.progressive_balances_cache current).state) := by
  cases current with
  | true =>
    simp only [↓reduceIte] at named
    simp only [BeaconState.get_epoch_participation_mut, lh, named, decide_true, ↓reduceIte]
    rfl
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte] at named
    simp only [BeaconState.get_epoch_participation_mut, lh, named.2 ▸ named.1, named.2, decide_true, decide_false, Bool.false_eq_true, ↓reduceIte]
    rfl

/-! ## What the loop over the attesters keeps -/

namespace Attestations

/-- The state between two flags: it is ready for the next step of the block, and `e` is the epoch of the flags. -/
structure Flagging (config : Config) (v : View f) (e : types.core.slot_epoch.Epoch) (current : Bool) : Prop where
  ready : BlockReady v
  votes : VotesReady config v
  epoch : if current then u64 e = getCurrentEpoch v.abs else u64 e ≠ getCurrentEpoch v.abs ∧ u64 e = getPreviousEpoch v.abs

/-- An attester: it is active in the epoch of the flags. -/
structure Attester (v : View f) (e : types.core.slot_epoch.Epoch) (i : Usize) (x : Validator) : Prop where
  here : v.abs.validators.data[i.val]? = some x
  active : isActiveValidator x (u64 e) = true

namespace Flagging

variable {v : View f} {e : types.core.slot_epoch.Epoch} {current : Bool}

theorem le (h : Flagging config v e current) : u64 e ≤ getCurrentEpoch v.abs := by
  have := h.epoch
  cases current with
  | true => exact Nat.le_of_eq (congrArg UInt64.toNat (by simpa using this))
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte] at this
    rw [this.2, UInt64.le_iff_toNat_le, getPreviousEpoch_toNat]
    omega

theorem joined (h : Flagging config v e current) {i : Usize} {x : Validator} (a : Attester v e i x) : Joined v i x := by
  obtain ⟨inner, built, epoch⟩ := h.votes.epoch
  refine ⟨⟨inner.value, built, epoch⟩, a.here, ?_⟩
  have := a.active
  simp only [isActiveValidator, Bool.and_eq_true, decide_eq_true_eq] at this
  exact UInt64.le_trans this.1 h.le

theorem epochBefore_eq (_ : Flagging config v e current) : epochBefore (getCurrentEpoch v.abs) = getPreviousEpoch v.abs := by
  apply UInt64.toNat_inj.mp
  rw [getPreviousEpoch_toNat]
  unfold epochBefore
  split
  · rename_i zero
    rw [zero]
    rfl
  · rename_i some_
    have : (getCurrentEpoch v.abs).toNat ≠ 0 := fun zero => some_ (UInt64.toNat_inj.mp zero)
    have one : (1 : UInt64) ≤ getCurrentEpoch v.abs := by
      rw [UInt64.le_iff_toNat_le]
      have : (1 : UInt64).toNat = 1 := rfl
      omega
    rw [UInt64.toNat_sub_of_le _ _ one]
    rfl

/-- The totals of the epoch of the flags, and those of the other epoch. -/
theorem totals (h : Flagging config v e current) :
    ∃ inner, v.progressive_balances_cache = ⟨some inner⟩ ∧ u64 inner.current_epoch = getCurrentEpoch v.abs ∧
      FlagTotalsOk v.abs.validators.data.toList (v.previous_epoch_participation.vals.map participation) (getPreviousEpoch v.abs)
        inner.previous_epoch_cache ∧
      FlagTotalsOk v.abs.validators.data.toList (v.current_epoch_participation.vals.map participation) (getCurrentEpoch v.abs)
        inner.current_epoch_cache := by
  obtain ⟨inner, built, epoch⟩ := h.ready.ready.progressive
  have now : u64 inner.current_epoch = getCurrentEpoch v.abs := by rw [epoch, View.currentEpoch, u64_toU64]
  have holds := (h.ready.caches.progressive inner built).2 (.inl (by rw [now]))
  have before := h.epochBefore_eq
  rw [now, before, View.abs_previous_epoch_participation_data, View.abs_current_epoch_participation_data] at holds
  exact ⟨inner, by cases h : v.progressive_balances_cache; simpa [h] using built, now, holds⟩

end Flagging

end Attestations

/-! ## A new flag -/

/-- The shape of the registry when an active attester gets other flags. -/
theorem Attestations.shaped_with_flags {v : View f} {current : Bool} {e : types.core.slot_epoch.Epoch} {i : Usize} {x : Validator}
    (h : RegistryShaped v.abs f.altair) (a : Attester v e i x)
    (epoch : u64 e = if current then getCurrentEpoch v.abs else getPreviousEpoch v.abs) (raw progressive) :
    RegistryShaped (v.withFlags (setAt (v.flagsOf current) i.val raw) progressive current).abs f.altair := by
  have at_ : ∀ (l : List types.attestation.participation_flags.ParticipationFlags) (j : Nat) p,
      ((l.set i.val raw).map participation)[j]? = some p → (j = i.val ∨ (l.map participation)[j]? = some p) := by
    intro l j p found
    by_cases same : j = i.val
    · exact .inl same
    · refine .inr ?_
      rwa [List.getElem?_map, List.getElem?_set_ne (Ne.symm same), ← List.getElem?_map] at found
  cases current with
  | true =>
    simp only [↓reduceIte] at epoch
    have size : ((View.withFlags v (setAt (v.flagsOf true) i.val raw) progressive true).abs.currentEpochParticipation f.altair).data.size =
        v.abs.validators.data.size := by
      rw [← h.current, View.abs_current_epoch_participation_data, View.abs_current_epoch_participation_data]
      simp [View.withFlags, View.flagsOf]
    have flags := h.flags
    refine ⟨by cases f <;> exact h.balances, by cases f <;> exact h.previous, by rw [View.withFlags_abs_validators]; exact size,
      by cases f <;> exact h.scores, by cases f <;> exact h.keys, ?_, ?_⟩
    · intro j y p present found some_
      rw [View.withFlags_abs_validators] at present
      rw [View.withFlags_currentEpoch]
      rw [View.abs_current_epoch_participation_data, List.getElem?_toArray] at found
      rcases at_ _ j p found with rfl | old
      · rw [a.here] at present
        cases present
        rw [← epoch]
        exact a.active
      · exact flags.current j y p present (by rw [View.abs_current_epoch_participation_data, List.getElem?_toArray]; exact old) some_
    · intro j y p present found some_
      rw [View.withFlags_abs_validators] at present
      rw [View.withFlags_previousEpoch]
      exact flags.previous j y p present (by cases f <;> exact found) some_
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte] at epoch
    have size : ((View.withFlags v (setAt (v.flagsOf false) i.val raw) progressive false).abs.previousEpochParticipation f.altair).data.size =
        v.abs.validators.data.size := by
      rw [← h.previous, View.abs_previous_epoch_participation_data, View.abs_previous_epoch_participation_data]
      simp [View.withFlags, View.flagsOf]
    have flags := h.flags
    refine ⟨by cases f <;> exact h.balances, by rw [View.withFlags_abs_validators]; exact size, by cases f <;> exact h.current,
      by cases f <;> exact h.scores, by cases f <;> exact h.keys, ?_, ?_⟩
    · intro j y p present found some_
      rw [View.withFlags_abs_validators] at present
      rw [View.withFlags_currentEpoch]
      exact flags.current j y p present (by cases f <;> exact found) some_
    · intro j y p present found some_
      rw [View.withFlags_abs_validators] at present
      rw [View.withFlags_previousEpoch]
      rw [View.abs_previous_epoch_participation_data, List.getElem?_toArray] at found
      rcases at_ _ j p found with rfl | old
      · rw [a.here] at present
        cases present
        rw [← epoch]
        exact a.active
      · exact flags.previous j y p present (by rw [View.abs_previous_epoch_participation_data, List.getElem?_toArray]; exact old) some_

/-- The caches with other flags and totals that agree with them. -/
theorem Attestations.caches_with_flags {v : View f} (h : CachesOk v) (current : Bool) (flags progressive)
    (new : ProgressiveOk (v.withFlags flags progressive current).abs f.altair progressive) :
    CachesOk (v.withFlags flags progressive current) := by
  cases current <;> cases f <;> exact ⟨h.total, h.committees, new, h.pubkeys, h.exits, h.slashed, h.epoch⟩

/-- The totals after a new flag, and `on_new_attestation`. -/
theorem Attestations.new_totals {v : View f} {e : types.core.slot_epoch.Epoch} {current : Bool} (h : Flagging config v e current)
    {i : Usize} {x : Validator} (a : Attester v e i x) {raw raw' : types.attestation.participation_flags.ParticipationFlags}
    (flagged : (v.flagsOf current).vals[i.val]? = some raw) {k : Usize} (inside : k.val < 3)
    (fresh : hasFlag (participation raw) k.val.toUInt64 = false)
    (more : participation raw' = addFlag (participation raw) k.val.toUInt64) {b : U64} (balance : u64 b = x.effectiveBalance) :
    ∃ progressive, ProgressiveBalancesCache.on_new_attestation v.progressive_balances_cache e x.slashed k b =
        ok (.Ok (), progressive) ∧
      (∃ inner, progressive.inner = some inner ∧ u64 inner.current_epoch = getCurrentEpoch v.abs) ∧
      ProgressiveOk (v.withFlags (setAt (v.flagsOf current) i.val raw') progressive current).abs f.altair progressive := by
  obtain ⟨inner, built, now, previousOk, currentOk⟩ := h.totals
  have fits : ∀ epoch, activeSum v.abs.validators.data.toList epoch < 2 ^ 64 := fun epoch =>
    Nat.lt_of_le_of_lt (activeSum_le _ _) h.votes.fit.total
  have here : v.abs.validators.data.toList[i.val]? = some x := by rw [Array.getElem?_toList]; exact a.here
  have epoch := h.epoch
  have written : ∀ l : List types.attestation.participation_flags.ParticipationFlags,
      (l.set i.val raw').map participation = (l.map participation).set i.val (addFlag (participation raw) k.val.toUInt64) := by
    intro l; rw [List.map_set, more]
  have before : epochBefore (getCurrentEpoch v.abs) = getPreviousEpoch v.abs := h.epochBefore_eq
  cases current with
  | true =>
    simp only [↓reduceIte] at epoch
    have same : inner.current_epoch = e := u64_injective (now.trans epoch.symm)
    obtain ⟨totals, run, held⟩ := progressive_on_new_attestation_current_ok (inner := inner) (by rw [now]; exact currentOk) here
      (p := participation raw) (by rw [List.getElem?_map]; exact congrArg (Option.map participation) flagged)
      (by rw [now, ← epoch]; exact a.active) inside fresh b balance (fits _)
    refine ⟨⟨some { inner with current_epoch_cache := totals }⟩, by rw [built, ← same]; exact run, ⟨_, rfl, now⟩, ?_⟩
    rintro _ ⟨⟩
    simp only [now, NotAhead, View.withFlags_currentEpoch, before]
    refine ⟨Nat.le_succ _, fun _ => ⟨?_, ?_⟩⟩
    · rw [View.withFlags_abs_validators, View.abs_previous_epoch_participation_data]
      exact previousOk
    · rw [View.withFlags_abs_validators, View.abs_current_epoch_participation_data]
      rw [now, ← written] at held
      exact held
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte] at epoch
    have next : e.val + 1 = inner.current_epoch.val := by
      have one := congrArg UInt64.toNat epoch.2
      have two := congrArg UInt64.toNat now
      rw [getPreviousEpoch_toNat] at one
      have : (u64 e).toNat ≠ (getCurrentEpoch v.abs).toNat := fun same => epoch.1 (UInt64.toNat_inj.mp same)
      rw [u64_toNat] at one two this
      omega
    obtain ⟨totals, run, held⟩ := progressive_on_new_attestation_previous_ok (inner := inner) previousOk e epoch.2 next here
      (p := participation raw) (by rw [List.getElem?_map]; exact congrArg (Option.map participation) flagged)
      (by rw [← epoch.2]; exact a.active) inside fresh b balance (fits _)
    refine ⟨⟨some { inner with previous_epoch_cache := totals }⟩, by rw [built]; exact run, ⟨_, rfl, now⟩, ?_⟩
    rintro _ ⟨⟩
    simp only [now, NotAhead, View.withFlags_currentEpoch, before]
    refine ⟨Nat.le_succ _, fun _ => ⟨?_, ?_⟩⟩
    · rw [View.withFlags_abs_validators, View.abs_previous_epoch_participation_data]
      rw [← written] at held
      exact held
    · rw [View.withFlags_abs_validators, View.abs_current_epoch_participation_data]
      exact currentOk

/-- Another view with the same slot, registry, committees, epoch cache and bits is ready too. -/
theorem Attestations.Flagging.with_flags {v : View f} {e : types.core.slot_epoch.Epoch} {current : Bool} (h : Flagging config v e current)
    {i : Usize} {x : Validator} (a : Attester v e i x) (raw) {progressive : ProgressiveBalancesCache}
    (built : ∃ inner, progressive.inner = some inner ∧ u64 inner.current_epoch = getCurrentEpoch v.abs)
    (new : ProgressiveOk (v.withFlags (setAt (v.flagsOf current) i.val raw) progressive current).abs f.altair progressive) :
    Flagging config (v.withFlags (setAt (v.flagsOf current) i.val raw) progressive current) e current := by
  have epoch := h.epoch
  have slot : (v.withFlags (setAt (v.flagsOf current) i.val raw) progressive current).slot = v.slot := View.withFlags_slot ..
  refine ⟨⟨caches_with_flags h.ready.caches _ _ _ new, ⟨?_, ?_, ?_⟩, ?_⟩, ?_, ?_⟩
  · exact Registry.total_congr h.ready.ready.total slot (View.withFlags_total ..)
  · obtain ⟨inner, built, now⟩ := built
    refine ⟨inner, by rw [View.withFlags_progressive]; exact built, ?_⟩
    rw [View.currentEpoch_congr slot, View.currentEpoch, ← now, toU64_u64]
  · rw [View.withFlags_slashings_cache, View.withFlags_header]
    exact h.ready.ready.slashings
  · exact shaped_with_flags h.ready.shaped a (by cases current <;> simp_all) _ _
  · refine h.votes.congr slot (View.withFlags_validators ..) (View.withFlags_committees ..) (View.withFlags_epoch_cache ..) ?_
    intro sized
    cases f with
    | fulu => trivial
    | gloas => simpa only [AvailabilitySized, View.withFlags_extra] using sized
  · simpa only [View.withFlags_currentEpoch, View.withFlags_previousEpoch] using epoch

end LeanLh.Refines
