module

public import LeanLh.Refines.EpochRest.NextCaches
public import LeanLh.Refines.Committees.AllCaches

/-!
# The caches move to the next epoch

The last steps of the code: the committee caches move one place, the committees that the single pass built take the free
place, and the totals of the flags move to the previous epoch.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.types.state.beacon_state
open lean_entry.types.state.committee_cache
open lean_entry.state_processing.common.update_progressive_balances_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace EpochRest

/-- `set_committee_cache` writes the cache, whatever it holds. -/
theorem set_next_ok (v : View f) (cache : alloc.rcs.arc.Arc CommitteeCache) :
    ∃ caches, BeaconState.set_committee_cache v.state .Next cache =
        ok (.Ok (), View.state { v with committee_caches := caches }) ∧
      caches.val[0]? = v.committee_caches.val[0]? ∧ caches.val[1]? = v.committee_caches.val[1]? ∧
      caches.val[2]? = some cache := by
  obtain ⟨i, at_, value⟩ := Committees.committee_cache_index_ok .Next
  replace value : i.val = 2 := value
  obtain ⟨old, back, borrowed, written⟩ := Committees.committee_cache_at_index_mut_ok v i (by omega)
  refine ⟨(Committees.putCache v i cache).committee_caches, ?_, ?_, ?_, ?_⟩
  · simp only [BeaconState.set_committee_cache, lh, at_, borrowed, written]
    rfl
  · rw [Committees.putCache_at v i _ _ (by omega), ite_eq_right (by omega)]
  · rw [Committees.putCache_at v i _ _ (by omega), ite_eq_right (by omega)]
  · rw [Committees.putCache_at v i _ _ (by omega), ite_eq_left value.symm]

/-- The caches of the state after the resets, but for the committees and the progressive balances. They are right at the
end of the epoch, and so when the slot has moved on. -/
theorem moved_caches {w y : View f} (total : TotalOk w.abs w.total_active_balance) (pubkeys : PubkeysOk w.abs w.pubkey_cache)
    (exits : ExitsOk w.abs w.exit_cache) (slashed : SlashedOk w.abs w.slashings_cache) (epoch : EpochCacheOk w.abs w.epoch_cache)
    (slot : y.slot = w.slot) (header : y.latest_block_header = w.latest_block_header) (validators : y.validators = w.validators)
    (totalSame : y.total_active_balance = w.total_active_balance) (pubkeysSame : y.pubkey_cache = w.pubkey_cache)
    (exitsSame : y.exit_cache = w.exit_cache) (slashedSame : y.slashings_cache = w.slashings_cache)
    (epochSame : y.epoch_cache = w.epoch_cache) (progressive : ProgressiveOk y.abs f.altair y.progressive_balances_cache)
    {next : types.core.slot_epoch.Slot} (later : w.slot.val ≤ next.val)
    (committees : ∀ cache ∈ y.committee_caches.val, CommitteesOk ({ y with slot := next } : View f).abs cache.value) :
    CachesOk ({ y with slot := next } : View f) := by
  obtain ⟨none_, -, empty⟩ := Committees.default_cache_ok
  have nows : getCurrentEpoch y.abs = getCurrentEpoch w.abs := by simp only [getCurrentEpoch, View.abs_slot, slot]
  have same : y.abs.validators = w.abs.validators := by rw [View.abs_validators, View.abs_validators, validators]
  have head : y.abs.latestBlockHeader = w.abs.latestBlockHeader := by
    rw [View.abs_latest_block_header, View.abs_latest_block_header, header]
  let x : View f := { y with committee_caches := Array.repeat 3#usize ⟨none_⟩ }
  have ok : CachesOk x := by
    have a : TotalOk y.abs y.total_active_balance := by
      rw [totalSame]; simpa only [TotalOk, NotAhead, CacheEpoch, nows, same] using total
    have b : PubkeysOk y.abs y.pubkey_cache := by rw [pubkeysSame]; simpa only [PubkeysOk, same] using pubkeys
    have c : ExitsOk y.abs y.exit_cache := by rw [exitsSame]; simpa only [ExitsOk, same] using exits
    have d : SlashedOk y.abs y.slashings_cache := by rw [slashedSame]; simpa only [SlashedOk, same, head] using slashed
    have e : EpochCacheOk y.abs y.epoch_cache := by
      rw [epochSame]; simpa only [EpochCacheOk, NotAhead, CacheEpoch, nows, same] using epoch
    have g : ∀ cache ∈ x.committee_caches.val, CommitteesOk y.abs cache.value := by
      intro cache member
      have : cache = ⟨none_⟩ := by simpa [x] using member
      subst this
      exact Committees.empty_ok _ empty
    cases f <;> exact ⟨a, g, progressive, b, c, d, e⟩
  have moved := (ok.with_slot (slot := next) (by show y.slot.val ≤ _; rw [slot]; exact later))
  exact moved.with_committees (caches := y.committee_caches) (total := y.total_active_balance)
    (by cases f <;> exact committees) moved.total

/-- The place of a cache among the three. -/
theorem cache_cases {caches : Array (alloc.rcs.arc.Arc CommitteeCache) 3#usize} {cache} (member : cache ∈ caches.val) :
    caches.val[0]? = some cache ∨ caches.val[1]? = some cache ∨ caches.val[2]? = some cache := by
  obtain ⟨j, place⟩ := List.getElem?_of_mem member
  have low : j < 3 := by
    have := (List.getElem?_eq_some_iff.mp place).1
    simpa using this
  have : j = 0 ∨ j = 1 ∨ j = 2 := by omega
  rcases this with rfl | rfl | rfl
  · exact .inl place
  · exact .inr (.inl place)
  · exact .inr (.inr place)

/-- What the last steps need: `u` is the state before the single pass, `w` the one after it, and `z` the one after the
resets and the sync committees. -/
structure TurnReady (u w z : View f) (r : state_processing.per_epoch_processing.single_pass.SinglePassEpochResult) : Prop where
  caches : CachesOk u
  last : LastSlot u.abs
  through : Through u.abs w.abs
  done : SinglePass.Done u r w
  rest : Rest w z

/-- What the committees read in the state with other caches and the slot moved on. -/
theorem TurnReady.ahead {u w z : View f} {r} (h : TurnReady u w z r) {next : types.core.slot_epoch.Slot}
    (later : next.val = u.slot.val + 1) {caches progressive} :
    Ahead u.abs ({ z with committee_caches := caches, progressive_balances_cache := progressive, slot := next } : View f).abs ∧
      Ahead w.abs ({ z with committee_caches := caches, progressive_balances_cache := progressive, slot := next } : View f).abs := by
  generalize made : ({ z with committee_caches := caches, progressive_balances_cache := progressive, slot := next } : View f) = y
  have validators : y.abs.validators = w.abs.validators := by
    rw [View.abs_validators, View.abs_validators, ← h.rest.validators, ← made]
  have mixes : y.abs.randaoMixes = z.abs.randaoMixes := by
    rw [View.abs_randao_mixes, View.abs_randao_mixes, ← made]
  have now : getCurrentEpoch w.abs = getCurrentEpoch u.abs := SinglePass.step_epoch h.through.active
  have epoch : (getCurrentEpoch y.abs).toNat = (getCurrentEpoch u.abs).toNat + 1 := by
    have last := h.last
    rw [LastSlot, View.abs_slot] at last
    have last : (u.slot.val + 1) % 32 = 0 := last
    rw [getCurrentEpoch_val, getCurrentEpoch_val, show y.slot = next by rw [← made], later]
    omega
  have fromW : ActiveKept (activityFixedEpoch w.abs) w.abs y.abs := .of_validators (congrArg (·.data) validators) _
  have wrote : MixesKeptBut (getCurrentEpoch w.abs + 1) w.abs y.abs := fun e apart => by
    rw [mixes]; exact h.rest.mixes e apart
  refine ⟨⟨epoch, h.through.active.2.trans ?_, fun e apart => ?_⟩, ⟨by rw [now]; exact epoch, fromW, wrote⟩⟩
  · rw [← activityFixedEpoch_eq_of_slot h.through.active.1]; exact fromW
  · rw [wrote e (by rw [now]; exact apart), h.through.mixes]

/-- The caches of the committees after the last steps are right in the next epoch. -/
theorem TurnReady.committees {u w z : View f} {r} (h : TurnReady u w z r) {next : types.core.slot_epoch.Slot}
    (later : next.val = u.slot.val + 1) {caches progressive}
    (first : caches.val[0]? = z.committee_caches.val[1]?) (second : caches.val[1]? = z.committee_caches.val[2]?)
    (third : ∀ cache, caches.val[2]? = some cache →
      cache.value.initialized_epoch = none ∨ CacheFor w.abs (getCurrentEpoch w.abs + 2) cache.value) :
    ∀ cache ∈ caches.val, CommitteesOk ({ z with
      committee_caches := caches, progressive_balances_cache := progressive, slot := next } : View f).abs cache.value := by
  obtain ⟨fromU, fromW⟩ := h.ahead later (caches := caches) (progressive := progressive)
  obtain ⟨v', builds, -, -, same⟩ := h.done.committees
  have old : ∀ cache ∈ z.committee_caches.val, CommitteesOk u.abs cache.value := by
    intro cache member
    rw [h.rest.caches.committees, same] at member
    obtain ⟨caches', total', rfl⟩ := builds.same
    have := (builds.caches h.caches).committees cache member
    cases f <;> exact this
  intro cache member
  rcases cache_cases member with place | place | place
  · exact fromU.committees (old cache (List.mem_of_getElem? (first.symm.trans place)))
  · exact fromU.committees (old cache (List.mem_of_getElem? (second.symm.trans place)))
  · rcases third cache place with empty | ahead
    · exact Committees.empty_ok _ empty
    · exact fromW.lookahead ahead

/-- The state after the last steps. -/
def turned (z : View f) (caches : Array (alloc.rcs.arc.Arc CommitteeCache) 3#usize)
    (inner : types.state.progressive_balances_cache.Inner) : View f :=
  { z with committee_caches := caches, progressive_balances_cache := ⟨some inner⟩ }

theorem turned_abs (z : View f) (caches inner) : (turned z caches inner).abs = z.abs := by cases f <;> rfl

/-- The totals move to the next epoch, and all is ready for the next slot. -/
theorem TurnReady.finish (setting : Setting spec config) {u w z : View f} {r} (h : TurnReady u w z r) (bits : BitsShaped u)
    {caches} (first : caches.val[0]? = z.committee_caches.val[1]?) (second : caches.val[1]? = z.committee_caches.val[2]?)
    (third : ∀ cache, caches.val[2]? = some cache →
      cache.value.initialized_epoch = none ∨ CacheFor w.abs (getCurrentEpoch w.abs + 2) cache.value) :
    ∃ inner, update_progressive_balances_on_epoch_transition (View.state { z with committee_caches := caches }) spec =
        ok (.Ok (), (turned z caches inner).state) ∧ EpochKeep u (turned z caches inner) := by
  obtain ⟨inner, built, epoch, totals⟩ := h.done.totals
  let x : View f := { z with committee_caches := caches }
  have abs : x.abs = z.abs := by cases f <;> rfl
  have now : getCurrentEpoch z.abs = getCurrentEpoch w.abs := by simp only [getCurrentEpoch, View.abs_slot, h.rest.slot]
  have now' : getCurrentEpoch w.abs = getCurrentEpoch u.abs := SinglePass.step_epoch h.through.active
  obtain ⟨inner', run, moved, right⟩ := progressive_moved setting x (inner := inner)
    (h.rest.caches.progressive ▸ built) (u64_injective (by rw [epoch, u64_currentEpoch, abs, now]))
    (by
      rw [abs, now]
      have flags : (z.abs.previousEpochParticipation f.altair).data = (w.abs.currentEpochParticipation f.altair).data := by
        rw [View.abs_previous_epoch_participation_data, View.abs_current_epoch_participation_data, h.rest.previous]
      rw [flags, View.abs_validators, h.rest.validators, ← View.abs_validators]
      exact totals)
    ⟨w.validators.vals.length, by
      rw [abs, View.abs_current_epoch_participation_data, h.rest.current]
      simp only [fresh, List.map_replicate]
      rfl⟩
  have progressive : ProgressiveOk (turned z caches inner').abs f.altair ⟨some inner'⟩ := by
    rw [turned_abs, ← abs]; exact right
  have slot : z.slot = u.slot := h.rest.slot.trans h.done.slot
  refine ⟨inner', run, ?_⟩
  exact {
    caches := fun next later => moved_caches (y := turned z caches inner') h.done.total h.done.pubkeys h.done.exits h.done.slashed.2 h.done.epoch
      h.rest.slot h.rest.header h.rest.validators h.rest.caches.total h.rest.caches.pubkeys h.rest.caches.exits
      h.rest.caches.slashed h.rest.caches.epoch progressive (by rw [h.done.slot, later]; omega)
      (h.committees later first second third)
    bits := by
      have kept := h.rest.bits (h.done.bits bits)
      cases f <;> exact ⟨kept.justification, kept.availability⟩
    slot
    header := h.rest.header.trans h.done.header
    slashings := h.rest.caches.slashed.trans h.done.slashed.1
    progressive := ⟨inner', rfl, by rw [moved, abs, now, now']⟩
    total := by
      obtain ⟨epoch, balance, built, next⟩ := h.done.totalNext
      exact ⟨epoch, balance, h.rest.caches.total.trans built, next⟩
    epoch := by
      obtain ⟨inner, built, next⟩ := h.done.epochNext
      exact ⟨inner, (congrArg _ h.rest.caches.epoch).trans built, next⟩ }

/-- The last steps of the code, with the committees that the single pass returned. -/
theorem TurnReady.run (setting : Setting spec config) {u w z : View f} {r} (h : TurnReady u w z r) (bits : BitsShaped u) :
    ∃ a y : View f, BeaconState.advance_caches z.state = ok (.Ok (), a.state) ∧ y.abs = z.abs ∧ EpochKeep u y ∧
      match r.lookahead_committee_cache with
      | none => update_progressive_balances_on_epoch_transition a.state spec = ok (.Ok (), y.state)
      | some cache => ∃ b : View f, BeaconState.set_committee_cache a.state .Next cache = ok (.Ok (), b.state) ∧
          update_progressive_balances_on_epoch_transition b.state spec = ok (.Ok (), y.state) := by
  obtain ⟨a, caches, advance, rfl, -, first, second, empty, third, none_⟩ := advance_caches_ok z
  have look := h.done.lookahead
  cases found : r.lookahead_committee_cache with
  | none =>
    obtain ⟨inner, run, keep⟩ := h.finish setting bits first second fun cache place =>
      .inl (Option.some.inj (third.symm.trans place) ▸ none_)
    exact ⟨_, turned z caches inner, advance, turned_abs .., keep, run⟩
  | some cache =>
    have right : CacheFor w.abs (getCurrentEpoch w.abs + 2) cache.value := by
      cases f with
      | fulu => exact nomatch look.symm.trans found
      | gloas =>
        obtain ⟨cache', found', right⟩ := look
        obtain rfl := Option.some.inj (found'.symm.trans found)
        exact right
    obtain ⟨caches', set_, first', second', third'⟩ := set_next_ok ({ z with committee_caches := caches } : View f) cache
    obtain ⟨inner, run, keep⟩ := h.finish setting bits (first'.trans first) (second'.trans second) fun cache' place =>
      .inr (Option.some.inj (third'.symm.trans place) ▸ right)
    exact ⟨_, turned z caches' inner, advance, turned_abs .., keep, _, set_, run⟩

end EpochRest

end LeanLh.Refines
