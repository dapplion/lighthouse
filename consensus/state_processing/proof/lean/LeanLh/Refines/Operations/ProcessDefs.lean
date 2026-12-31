module

public import LeanLh.Refines.Slots.BlockDefs
public import LeanLh.Refines.Operations.Exits
public import LeanLh.Refines.Operations.Keep
public import LeanLh.Refines.Signatures.ForkAt
public import LeanLh.Spec.RequestsTotal

/-!
# `process_operations`: the conditions, and what it keeps

`OperationsFit` is what the operations of a block need of the state of the spec, the block and the configuration.
`OperationsKeep` names the fields that they can change.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live}

/-- What the operations of a block need, besides the caches. Each state that a chain reaches has it. -/
structure OperationsFit (config : Config) (v : View f) (body : BodyOf f) : Prop where
  /-- 256 on mainnet. With 0 an exit epoch could be `FAR_FUTURE_EPOCH`, which means that the validator does not exit. -/
  delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0
  /-- The lengths of the bitfields that the spec's types give. The model of a bitfield keeps no length. -/
  shaped : BodyShaped body
  /-- The deposits of the eth1 chain have ended, as on mainnet. -/
  deposits : DepositsEnded v.abs
  /-- The pending partial withdrawals of one validator sum to less than `2^64` Gwei. For a larger sum Lighthouse lets the
  validator exit, and the spec rejects the exit. -/
  sums : PartialsSum v.abs
  /-- The pending partial withdrawals and consolidations are within their limits. At Fulu the types give it. -/
  queues : ∀ electra, QueuesFit v.abs electra
  /-- The fork versions of the state are those of the schedule, in the current and in the previous epoch. Lighthouse
  takes the version for the signature of a payload attestation from the schedule, and the spec from the state. -/
  versions : Signatures.VersionsOk config v.abs
  /-- Lighthouse finds an indexed attestation by its root. Two attestations with one root are a collision of SHA-256. -/
  roots : RootsDiffer (body.attestations.map AttestationOf.abs)
  payloadRoots : RootsDiffer (body.payloadVotes.map payloadAttestation)

/-- What the operations of a block leave as it was: every field that is not named here. The builder payments are the
only field of Gloas that can change. -/
def OperationsKeep (v w : View f) : Prop :=
  ∃ validators balances slashings previous current left exitEpoch consolidationBalance consolidationEpoch deposits partials
      consolidations progressive pubkeys exitCache slashingsCache extra,
    w = { v with
      validators := validators, balances := balances, slashings := slashings, previous_epoch_participation := previous,
      current_epoch_participation := current, exit_balance_to_consume := left, earliest_exit_epoch := exitEpoch,
      consolidation_balance_to_consume := consolidationBalance, earliest_consolidation_epoch := consolidationEpoch,
      pending_deposits := deposits, pending_partial_withdrawals := partials, pending_consolidations := consolidations,
      progressive_balances_cache := progressive, pubkey_cache := pubkeys, exit_cache := exitCache,
      slashings_cache := slashingsCache, extra := extra } ∧
    PaymentsOnly v.extra extra

theorem OperationsKeep.trans {u v w : View f} (one : OperationsKeep u v) (two : OperationsKeep v w) :
    OperationsKeep u w := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, rfl, extra⟩ := one
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, rfl, extra'⟩ := two
  exact ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, rfl, extra.trans extra'⟩

/-- The operations keep the slot and the fork versions. -/
theorem OperationsKeep.versions {config : Config} {v w : View f} (keep : OperationsKeep v w)
    (h : Signatures.VersionsOk config v.abs) : Signatures.VersionsOk config w.abs := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, rfl, -⟩ := keep
  cases f <;> exact h

theorem SlashingsKeep.operations {v w : View f} (keep : SlashingsKeep v w) : OperationsKeep v w := by
  obtain ⟨_, _, _, _, _, _, _, _, _, rfl, extra⟩ := keep
  exact ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, rfl, extra⟩

theorem AttestationsKeep.operations {v w : View f} (keep : AttestationsKeep v w) : OperationsKeep v w := by
  obtain ⟨_, _, _, _, _, rfl, extra⟩ := keep
  exact ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, rfl, extra⟩

/-- At Gloas the requests also change the builders, but there they do not run with the operations. -/
theorem RequestsKeep.operations {v w : View .fulu} (keep : RequestsKeep v w) : OperationsKeep v w := by
  have extra := keep.extra
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, rfl⟩ := keep.same
  exact ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, rfl, extra⟩

/-- The slashings keep the queues and the two deposit indices. -/
theorem SlashingsKeep.queues {v w : View f} (keep : SlashingsKeep v w) :
    w.pending_partial_withdrawals = v.pending_partial_withdrawals ∧ w.pending_consolidations = v.pending_consolidations ∧
      w.eth1_deposit_index = v.eth1_deposit_index ∧ w.deposit_requests_start_index = v.deposit_requests_start_index := by
  obtain ⟨_, _, _, _, _, _, _, _, _, rfl, -⟩ := keep
  exact ⟨rfl, rfl, rfl, rfl⟩

theorem AttestationsKeep.queues {v w : View f} (keep : AttestationsKeep v w) :
    w.pending_partial_withdrawals = v.pending_partial_withdrawals ∧ w.pending_consolidations = v.pending_consolidations ∧
      w.eth1_deposit_index = v.eth1_deposit_index ∧ w.deposit_requests_start_index = v.deposit_requests_start_index := by
  obtain ⟨_, _, _, _, _, rfl, -⟩ := keep
  exact ⟨rfl, rfl, rfl, rfl⟩

theorem depositsEnded_congr {v w : View f} (index : w.eth1_deposit_index = v.eth1_deposit_index)
    (start : w.deposit_requests_start_index = v.deposit_requests_start_index) (h : DepositsEnded v.abs) :
    DepositsEnded w.abs := by
  intro during
  have := h during
  rw [View.abs_deposit_requests_start_index, View.abs_eth1_deposit_index] at this ⊢
  rw [index, start]
  exact this

theorem partialsSum_congr {v w : View f} (partials : w.pending_partial_withdrawals = v.pending_partial_withdrawals)
    (h : PartialsSum v.abs) : PartialsSum w.abs := by
  refine h.congr ?_
  rw [View.abs_pending_partial_withdrawals, View.abs_pending_partial_withdrawals, partials]

/-- `PendingFits` is the invariant of the chain that gives the sums. -/
theorem PartialsSum.of_pending {t : BeaconState Preset.mainnet f.fork} (pending : PendingFits t f.electra) :
    PartialsSum t := fun index => by
  obtain ⟨owed, computed⟩ := getPendingBalanceToWithdraw_total pending index
  exact ⟨owed, computed⟩

end LeanLh.Refines
