module

public import LeanLh.Spec.Inactivity
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.RewardsSilver
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Transition.StateTransition

/-!
# Rewards and penalties of one validator

`BaseRewardsFunded` says that each eligible validator holds at least its base reward.
The spec stops a balance at zero after each flag, so the sum of all deltas in one step gives the same balance only under this condition.

Source: `Refines/Rewards.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

theorem applyStep_toNat {b r p x : UInt64}
    (h : (addChecked b r).map (fun raised => saturatingSub raised p) = .ok x) :
    x.toNat = b.toNat + r.toNat - p.toNat := by
  cases hadd : addChecked b r with
  | error e => rw [hadd] at h; cases h
  | ok c =>
    rw [hadd] at h
    simp only [Except.map, Except.ok.injEq] at h
    subst h
    rw [toNat_saturatingSub, (addChecked_ok_iff.1 hadd).2]

theorem foldlM_apply_toNat (i : Nat) : ∀ (ds : List RewardsAndPenalties) (b x : UInt64),
    ds.foldlM (fun bal d => (addChecked bal (d.rewards.getD i 0)).map
      fun raised => saturatingSub raised (d.penalties.getD i 0)) b = .ok x →
    x.toNat = ds.foldl (fun n d => n + (d.rewards.getD i 0).toNat - (d.penalties.getD i 0).toNat) b.toNat
  | [], b, x, h => by
    simp only [List.foldlM_nil, pure, Except.pure, Except.ok.injEq] at h
    subst h
    rfl
  | d :: ds, b, x, h => by
    rw [List.foldlM_cons, bind_ok_iff] at h
    obtain ⟨y, hy, h⟩ := h
    rw [List.foldl_cons, foldlM_apply_toNat i ds y x h, applyStep_toNat hy]

theorem mapM_finRange_flags {ε β : Type} {f : Fin PARTICIPATION_FLAG_WEIGHTS.length → Except ε β} {l : List β}
    (h : (List.finRange PARTICIPATION_FLAG_WEIGHTS.length).mapM f = .ok l) :
    ∃ a b c, f ⟨0, by decide⟩ = .ok a ∧ f ⟨1, by decide⟩ = .ok b ∧ f ⟨2, by decide⟩ = .ok c ∧ l = [a, b, c] := by
  have hr : List.finRange PARTICIPATION_FLAG_WEIGHTS.length = [⟨0, by decide⟩, ⟨1, by decide⟩, ⟨2, by decide⟩] := by
    decide
  rw [hr] at h
  simp only [List.mapM_cons, List.mapM_nil, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at h
  obtain ⟨a, ha, _, ⟨b, hb, _, ⟨c, hc, _, rfl, rfl⟩, rfl⟩, rfl⟩ := h
  exact ⟨a, b, c, ha, hb, hc, rfl⟩

theorem sum_zip_eq_range {α β : Type} (g : α → β → Nat) : ∀ (V : List α) (pp : List β), pp.length = V.length →
    ((V.zip pp).map fun x => g x.1 x.2).sum =
      ((List.range V.length).map fun j => match V[j]?, pp[j]? with
        | some v, some p => g v p
        | _, _ => 0).sum
  | [], _, _ => by simp
  | _ :: _, [], h => by simp at h
  | v :: V, p :: pp, h => by
    simp only [List.length_cons, Nat.add_right_cancel_iff] at h
    rw [List.zip_cons_cons, List.map_cons, List.sum_cons, sum_zip_eq_range g V pp h, List.length_cons,
      List.range_succ_eq_map, List.map_cons, List.sum_cons, List.map_map]
    rfl

theorem nat_le_sum_of_mem {x : Nat} : ∀ {l : List Nat}, x ∈ l → x ≤ l.sum
  | _ :: _, .head _ => by simp
  | y :: _, .tail _ h => by have := nat_le_sum_of_mem h; simp; omega

theorem weight_toNat (i : Fin PARTICIPATION_FLAG_WEIGHTS.length) :
    PARTICIPATION_FLAG_WEIGHTS[i].toNat = flagWeight i.val := by
  obtain ⟨k, hk⟩ := i
  have hk : k < 3 := hk
  have : k = 0 ∨ k = 1 ∨ k = 2 := by omega
  rcases this with rfl | rfl | rfl <;> rfl

theorem head_index_iff (k : Nat) (hk : k < 3) : (k.toUInt64 = TIMELY_HEAD_FLAG_INDEX) ↔ k = 2 := by
  have : k = 0 ∨ k = 1 ∨ k = 2 := by omega
  rcases this with rfl | rfl | rfl <;> decide

/-- For an eligible validator that is unslashed, eligibility is activity in the previous epoch. -/
theorem active_of_eligible {prev : Epoch} {v : Validator} (h : eligibleAt prev v = true) (hs : v.slashed = false) :
    isActiveValidator v prev = true := by
  simpa [eligibleAt, hs] using h

theorem reward_or_penalty_zero (base F A : Nat) (part leak : Bool) (k : Nat) :
    rewardTerm base F A part leak k = 0 ∨ penaltyTerm base part k = 0 := by
  cases part <;> simp [rewardTerm, penaltyTerm]

theorem penaltyTerm_le (base : Nat) (part : Bool) (k : Nat) : penaltyTerm base part k ≤ base * flagWeight k / 64 := by
  unfold penaltyTerm
  split <;> omega

theorem penaltyTerm_two (base : Nat) (part : Bool) : penaltyTerm base part 2 = 0 := by
  simp [penaltyTerm]

/-- Each eligible validator holds at least its base reward.

EthLib stops a balance at zero after each flag, while Silver nets the flags first.
The source and target penalties sum to under the base reward, so this keeps them apart. -/
def BaseRewardsFunded {fork : Fork} (s : BeaconState Preset.mainnet fork) : Prop :=
  ∀ total, getTotalActiveBalance s = .ok total → ∀ j (inside : j < s.validators.data.size),
    isEligibleValidator (getPreviousEpoch s) s.validators.data[j] = .ok true → ∀ base,
      getBaseReward s total j.toUInt64 = .ok base → ∀ balance, s.balances.data[j]? = some balance → base ≤ balance

theorem inactivityPenaltyQuotient_ge {fork : Fork} :
    2 ^ 24 ≤ (parameters Preset.mainnet fork).INACTIVITY_PENALTY_QUOTIENT.toNat := by
  simp only [parameters]
  split
  · decide
  split <;> decide

end LeanLh.Spec
