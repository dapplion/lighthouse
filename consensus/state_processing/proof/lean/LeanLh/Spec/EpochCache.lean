module

public import LeanLh.Spec.EffectiveBalance
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Shuffling
public import LeanLh.Spec.TargetTotal
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochParticipation
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochReads
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The target weight across an epoch

The stages after the effective balance updates keep the registry, and rotate the flags.

Source: `Refines/EpochCache.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Consensus.Models

variable {fork : Fork}

theorem sum_filter_le {α : Type} (l : List α) (p : α → Bool) (f : α → Nat) :
    ((l.filter p).map f).sum ≤ (l.map f).sum := by
  induction l with
  | nil => simp
  | cons x xs ih =>
    rw [List.filter_cons]
    split <;> simp only [List.map_cons, List.sum_cons] <;> omega

theorem sum_filter_eq {α : Type} (l : List α) (p : α → Bool) (f : α → Nat) :
    ((l.filter p).map f).sum = (l.map fun x => if p x then f x else 0).sum := by
  induction l with
  | nil => rfl
  | cons x xs ih =>
    rw [List.filter_cons]
    split <;> simp [*]

theorem rawTarget_le (t : BeaconState Preset.mainnet fork) (flags : Array ParticipationFlags) (ep : Epoch) :
    rawTarget t flags ep ≤ effectiveBalanceSum t := by
  unfold rawTarget effectiveBalanceSum
  rw [sum_map_eq_rangeSum, Array.length_toList]
  refine rangeSum_le fun i _ => ?_
  split
  · rw [Array.getElem?_toList]
    exact Nat.le_refl _
  · exact Nat.zero_le _

theorem rawTarget_of_validators {t u : BeaconState Preset.mainnet fork} (h : u.validators = t.validators) :
    rawTarget u = rawTarget t := by
  funext flags ep
  unfold rawTarget inTarget EthLib.Consensus.balanceAt
  rw [h]

theorem rawTarget_unset (t : BeaconState Preset.mainnet fork) (n : Nat) (ep : Epoch) :
    rawTarget t (Array.replicate n 0) ep = 0 := by
  have h0 : hasFlag (0 : ParticipationFlags) TIMELY_TARGET_FLAG_INDEX = false := by decide
  have zero : ∀ i, (Array.replicate n (0 : ParticipationFlags)).getD i 0 = 0 := by
    intro i
    rw [Array.getD_eq_getD_getElem?, Array.getElem?_replicate]
    split <;> rfl
  have unset : ∀ i, inTarget t (Array.replicate n 0) ep i = false := by
    intro i
    unfold inTarget
    split
    · simp [zero, h0]
    · rfl
  simp [rawTarget, unset, rangeSum]

theorem trace_rest {σ ε : Type} {action : EpochStage → σ → Except ε σ} {xs ys : List EpochStage} {s m t : σ}
    (first : EpochTrace action xs s m) (whole : EpochTrace action (xs ++ ys) s t) : EpochTrace action ys m t := by
  obtain ⟨m', h1, h2⟩ := EpochTrace.append_iff.mp whole
  have same := (EpochTrace.run_ok_iff.mpr first).symm.trans (EpochTrace.run_ok_iff.mpr h1)
  cases same
  exact h2

/-- Each stage after the effective balance updates, but the flag rotation, keeps the registry and the flags. -/
theorem keeps_flags {config : Config} {k : EpochStage} {t u : BeaconState Preset.mainnet fork}
    (fusaka : .fusaka ≤ fork)
    (hk : k ∈ [.slashingsReset, .randaoReset, .history, .syncCommittees, .proposerLookahead, .ptcWindow])
    (h : EpochAction config k t = .ok u) :
    u.validators = t.validators ∧ u.previousEpochParticipation = t.previousEpochParticipation ∧
      u.currentEpochParticipation = t.currentEpochParticipation := by
  have altair : .altair ≤ fork := Nat.le_trans (by decide) fusaka
  have capella : .shapella ≤ fork := Nat.le_trans (by decide) fusaka
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hk
  rcases hk with rfl | rfl | rfl | rfl | rfl | rfl
  · simp only [EpochAction, EpochStage.action] at h
    obtain ⟨_, _, _, _, rfl⟩ := processSlashingsReset_eq h
    exact ⟨rfl, rfl, rfl⟩
  · simp only [EpochAction, EpochStage.action] at h
    obtain ⟨_, _, _, _, _, _, rfl⟩ := processRandaoMixesReset_eq h
    exact ⟨rfl, rfl, rfl⟩
  · simp only [EpochAction, EpochStage.action, capella, ↓reduceDIte] at h
    obtain ⟨-, -, h⟩ := processHistoricalSummariesUpdate_eq h
    split at h
    · obtain ⟨_, _, -, -, -, h⟩ := h
      exact ⟨congrArg (·.validators) h, congrArg (·.previousEpochParticipation) h,
        congrArg (·.currentEpochParticipation) h⟩
    · subst h
      exact ⟨rfl, rfl, rfl⟩
  · simp only [EpochAction, EpochStage.action, altair, ↓reduceDIte] at h
    unfold EthLib.Consensus.processSyncCommitteeUpdates at h
    simp only [bind, Except.bind, pure, Except.pure] at h
    repeat' (split at h <;> try cases h)
    all_goals exact ⟨rfl, rfl, rfl⟩
  · simp only [EpochAction, EpochStage.action, fusaka, ↓reduceDIte, liftAccessor_ok,
      EthLib.Consensus.processProposerLookahead, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at h
    obtain ⟨_, _, _, _, rfl⟩ := h
    exact ⟨rfl, rfl, rfl⟩
  · simp only [EpochAction, EpochStage.action] at h
    split at h
    · simp only [liftAccessor_ok, EthLib.Consensus.processPtcWindow, bind_ok_iff, pure, Except.pure,
        Except.ok.injEq] at h
      obtain ⟨_, _, _, _, rfl⟩ := h
      exact ⟨rfl, rfl, rfl⟩
    · cases h
      exact ⟨rfl, rfl, rfl⟩

/-- The stages after the effective balance updates keep the registry, and rotate the flags. -/
theorem late_stages {config : Config} {t u : BeaconState Preset.mainnet fork} (fusaka : .fusaka ≤ fork)
    (h : EpochTrace (EpochAction config)
      [.slashingsReset, .randaoReset, .history, .participation, .syncCommittees, .proposerLookahead, .ptcWindow] t u) :
    u.validators = t.validators ∧ ∀ altair, u.previousEpochParticipation altair = t.currentEpochParticipation altair ∧
      (u.currentEpochParticipation altair).data = Array.replicate t.validators.data.size 0 := by
  have altair : .altair ≤ fork := Nat.le_trans (by decide) fusaka
  obtain _ | ⟨h1, h⟩ := h
  obtain _ | ⟨h2, h⟩ := h
  obtain _ | ⟨h3, h⟩ := h
  obtain _ | ⟨h4, h⟩ := h
  obtain _ | ⟨h5, h⟩ := h
  obtain _ | ⟨h6, h⟩ := h
  obtain _ | ⟨h7, h⟩ := h
  obtain _ | _ := h
  have k1 := keeps_flags fusaka (by decide) h1
  have k2 := keeps_flags fusaka (by decide) h2
  have k3 := keeps_flags fusaka (by decide) h3
  have k5 := keeps_flags fusaka (by decide) h5
  have k6 := keeps_flags fusaka (by decide) h6
  have k7 := keeps_flags fusaka (by decide) h7
  simp only [EpochAction, EpochStage.action, altair, ↓reduceDIte, pure, Except.pure, Except.ok.injEq] at h4
  subst h4
  refine ⟨?_, fun altair => ⟨?_, ?_⟩⟩
  · rw [k7.1, k6.1, k5.1]
    exact k3.1.trans (k2.1.trans k1.1)
  · rw [k7.2.1, k6.2.1, k5.2.1, processParticipationFlagUpdates_previous, k3.2.2, k2.2.2, k1.2.2]
  · rw [k7.2.2, k6.2.2, k5.2.2, processParticipationFlagUpdates_current, k3.1, k2.1, k1.1]

end LeanLh.Spec
