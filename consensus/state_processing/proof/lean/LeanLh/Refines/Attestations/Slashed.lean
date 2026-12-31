module

public import LeanLh.Refines.Attestations.Context
public import LeanLh.Refines.Registry.SlashValidator
public import LeanLh.Spec.StepKept

/-!
# What a slashing keeps

A slashing writes one validator, and not its effective balance. So `VotesReady` stays, the map of the context stays right, and
the other validators of an attester slashing are the same before and after.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec
open state_processing.consensus_context

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {fork : Fork}

namespace Attestations

/-! ## The spec -/

/-- The effective balances. -/
def effectives (s : BeaconState Preset.mainnet fork) : Array Gwei := s.validators.data.map (·.effectiveBalance)

theorem effectives_set {s t : BeaconState Preset.mainnet fork} {i : ValidatorIndex} {x y : Validator}
    (found : getValidator s i = .ok x) (same : y.effectiveBalance = x.effectiveBalance) (set : s.setValidator i y = .ok t) :
    effectives t = effectives s := by
  obtain ⟨inside, rfl⟩ := setValidator_ok set
  have here : s.validators.data[i.toNat] = x := by
    unfold getValidator at found
    simpa [inside] using found
  have data : (s.putValidator i.toNat inside y).validators.data = s.validators.data.set i.toNat y inside := rfl
  unfold effectives
  rw [data]
  refine Array.ext (by simp) fun j low high => ?_
  simp only [Array.getElem_map, Array.getElem_set]
  split
  · rename_i h
    subst h
    rw [same, here]
  · rfl

theorem slash_validators {s t : BeaconState Preset.mainnet fork} {i : ValidatorIndex} {whistleblower : Option ValidatorIndex}
    (slashed : slashValidator config s i whistleblower = .ok t) :
    effectives t = effectives s ∧ ∀ j, j ≠ i → getValidator t j = getValidator s j := by
  obtain ⟨run, done⟩ := slashValidator_ok slashed
  have same : t.validators = run.marked.validators := by
    rw [done, run.validators_result, increaseBalance_validators run.whistleblowerPaidOk, increaseBalance_validators run.raisedOk,
      decreaseBalance_validators run.loweredOk]
  have marked := effectives_set run.validatorOk (by rfl) run.markedOk
  constructor
  · refine (show effectives t = effectives run.marked by unfold effectives; rw [same]).trans (marked.trans ?_)
    obtain ⟨x, found, ⟨_, exited⟩ | ⟨_, _, _, _, queue, _, set⟩⟩ := initiateValidatorExit_ok run.exitedOk
    · rw [exited]
    · have queued := (exitEpochAndUpdateChurnAtFork_validators queue).1
      refine (effectives_set (by rw [getValidator_of_validators_eq queued]; exact found) (by rfl) set).trans ?_
      unfold effectives
      rw [queued]
  · intro j distinct
    rw [getValidator_of_validators_eq same, getValidator_setValidator_of_ne run.markedOk distinct]
    obtain ⟨_, _, ⟨_, exited⟩ | ⟨_, _, _, _, queue, _, set⟩⟩ := initiateValidatorExit_ok run.exitedOk
    · rw [exited]
    · rw [getValidator_setValidator_of_ne set distinct, getValidator_of_validators_eq (exitEpochAndUpdateChurnAtFork_validators queue).1]

/-! ## The code -/

theorem withoutPayments_only (extra : f.Extra) (i : Usize) : PaymentsOnly extra (withoutPayments f extra i) := by
  cases f with
  | fulu => rfl
  | gloas => exact ⟨_, rfl⟩

theorem SlashingsKeep.slot {v w : View f} (keep : SlashingsKeep v w) : w.slot = v.slot := by
  obtain ⟨_, _, _, _, _, _, _, _, _, rfl, _⟩ := keep
  rfl

/-- A slashing keeps what the attestations need. -/
theorem votes_slashed {v w : View f} (votes : VotesReady config v) (keep : SlashingsKeep v w)
    (effective : effectives w.abs = effectives v.abs) : VotesReady config w := by
  have slots : w.abs.slot = v.abs.slot := by rw [View.abs_slot, View.abs_slot, SlashingsKeep.slot keep]
  have now : getCurrentEpoch w.abs = getCurrentEpoch v.abs := by simp only [getCurrentEpoch, slots]
  have before : getPreviousEpoch w.abs = getPreviousEpoch v.abs := by simp only [getPreviousEpoch, now]
  have capped : ∀ x ∈ w.abs.validators.data, x.effectiveBalance.toNat ≤ 2048 * 10 ^ 9 := by
    intro x member
    have : x.effectiveBalance ∈ effectives v.abs := by
      rw [← effective]
      exact Array.mem_map_of_mem member
    obtain ⟨y, inside, same⟩ := Array.mem_map.mp this
    rw [← same]
    exact votes.fit.capped y inside
  have total : effectiveBalanceSum w.abs = effectiveBalanceSum v.abs := by
    have list : ∀ s : BeaconState Preset.mainnet f.fork, effectiveBalanceSum s = ((effectives s).toList.map (·.toNat)).sum := by
      intro s
      simp [effectiveBalanceSum, effectives, Function.comp_def]
    rw [list, list, effective]
  obtain ⟨committees, epoch, payments⟩ : w.committee_caches = v.committee_caches ∧ w.epoch_cache = v.epoch_cache ∧
      PaymentsOnly v.extra w.extra := by
    obtain ⟨_, _, _, _, _, _, _, _, _, rfl, payments⟩ := keep
    exact ⟨rfl, rfl, payments⟩
  have built : ∀ relative, relative ≠ .Next → CommitteesBuilt v relative → CommitteesBuilt w relative := by
    intro relative near ⟨cache, place, key⟩
    refine ⟨cache, by rw [committees]; exact place, ?_⟩
    rw [key]
    cases relative with
    | Previous => simp only [epochOf, before]
    | Current => simp only [epochOf, now]
    | Next => exact absurd rfl near
  obtain ⟨inner, some, key⟩ := votes.epoch
  refine ⟨payments.availability votes.availability, ⟨by rw [slots]; exact votes.fit.slot, by rw [now]; exact votes.fit.schedule, capped,
    by rw [total]; exact votes.fit.total⟩, built _ (by simp) votes.previous, built _ (by simp) votes.current, inner, by rw [epoch, some], ?_⟩
  rw [key]
  simp only [View.currentEpoch, now]

/-- What holds of the state and of the context after a slashing. -/
structure SlashAfter (config : Config) (v w : View f) (ctxt ctxt' : ConsensusContext) : Prop where
  keep : SlashingsKeep v w
  ready : BlockReady w
  votes : VotesReady config w
  context : ContextOk w ctxt'
  proposer : ∃ proposer, ctxt' = { ctxt with proposer_index := proposer }

theorem SlashAfter.refl {v : View f} {ctxt : ConsensusContext} (ready : BlockReady v) (votes : VotesReady config v)
    (context : ContextOk v ctxt) : SlashAfter config v v ctxt ctxt :=
  ⟨.refl v, ready, votes, context, ctxt.proposer_index, rfl⟩

theorem SlashAfter.trans {u v w : View f} {a b c : ConsensusContext} (one : SlashAfter config u v a b) (two : SlashAfter config v w b c) :
    SlashAfter config u w a c := by
  obtain ⟨p, rfl⟩ := one.proposer
  obtain ⟨q, rfl⟩ := two.proposer
  exact ⟨one.keep.trans two.keep, two.ready, two.votes, two.context, q, rfl⟩

/-- One slashing, with the facts that the next step needs. The other validators stay the same. -/
theorem slash_corr (setting : Setting spec config) (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f)
    (ready : BlockReady v) (votes : VotesReady config v) (i : Usize) (ctxt : ConsensusContext) (context : ContextOk v ctxt)
    (fresh : ∀ x, v.validators.vals[i.val]? = some x → x.slashed = false) :
    BlockStepCorr (state_processing.common.slash_validator.slash_validator v.state i none ctxt spec) (slashValidator config v.abs (index i) none)
      (fun _ w ctxt' => SlashAfter config v w ctxt ctxt' ∧ ∀ j, j ≠ index i → getValidator w.abs j = getValidator v.abs j) := by
  rcases slash_validator_corr setting delay v ready i none ctxt context fresh with
    ⟨r, t, run, eth, u, w, ctxt', rfl, rfl, shape, ready', context', proposer⟩ | ⟨r, e, run, eth, stop⟩
  · obtain ⟨effective, others⟩ := slash_validators eth
    have keep : SlashingsKeep v w := by
      obtain ⟨_, _, _, _, _, _, _, _, same⟩ := shape
      exact ⟨_, _, _, _, _, _, _, _, _, same, withoutPayments_only _ _⟩
    exact .inl ⟨_, _, run, eth, u, w, ctxt', rfl, rfl, ⟨keep, ready', votes_slashed votes keep effective, context', proposer⟩, others⟩
  · exact .inr ⟨r, e, run, eth, stop⟩

end Attestations

/-- The slashings do not change what the maps of the context hold. -/
theorem SlashingsKeep.indexedOk {v w : View f} (keep : SlashingsKeep v w) {ctxt : ConsensusContext}
    {attestations : List (AttestationOf f)} (indexed : IndexedOk v ctxt attestations) (proposer) :
    IndexedOk w { ctxt with proposer_index := proposer } attestations := by
  obtain ⟨_, _, _, _, _, _, _, _, _, rfl, _⟩ := keep
  exact indexed.congr rfl rfl rfl

end LeanLh.Refines
