module

public import LeanLh.Refines.Balances
public import LeanLh.Refines.Epochs
public import EthLib.Consensus.Transition.Withdrawals

/-!
# Withdrawals: the conditions and what a step keeps
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

/-- Each queued partial withdrawal names a validator whose credentials hold an address.

Lighthouse returns an error for an entry without an address, where the spec pays 20 bytes of the credentials.
It follows from `LeanLh.Spec.PartialsCompound`, which every step of the transition keeps from Fulu on: see
`PartialsHaveAddress.of_compound`. -/
def PartialsHaveAddress {fork : Fork} (t : BeaconState Preset.mainnet fork) : Prop :=
  ∀ (electra : .pectra ≤ fork), ∀ pending ∈ (t.pendingPartialWithdrawals electra).data, ∀ validator,
    getValidator t pending.validatorIndex = .ok validator → hasExecutionWithdrawalCredential validator = true

/-- Two different lists of withdrawals do not have the same root: the one of the payload, and the expected one.

Lighthouse compares the roots, and the spec compares the lists. A difference is a collision of SHA-256. -/
def WithdrawalsBound (t : BeaconState Preset.mainnet .fusaka)
    (carried : Withdrawals Preset.mainnet .fusaka) : Prop :=
  ∀ expected, getExpectedWithdrawals t (by decide) = .ok expected →
    ∀ list : Withdrawals Preset.mainnet .fusaka,
      list.data = expected.withdrawals →
      SszType.hashTreeRoot carried = SszType.hashTreeRoot list → carried.data = list.data

/-- The fields that only one fork has, after the withdrawals. The next payload has at most 16 withdrawals. -/
def WithdrawalsExtra : {f : Live} → View f → View f → Prop
  | .fulu, v, w => w.extra = v.extra
  | .gloas, v, w => ∃ builders nextBuilder queue expected,
      w.extra = { v.extra with
        builders := builders, next_withdrawal_builder_index := nextBuilder,
        builder_pending_withdrawals := queue, payload_expected_withdrawals := expected } ∧
      (v.extra.payload_expected_withdrawals.vals.length ≤ 16 → expected.vals.length ≤ 16)

/-- What the withdrawals leave as it was: every field that is not named here. -/
structure WithdrawalsKeep {f : Live} (v w : View f) : Prop where
  same : ∃ balances nextIndex nextValidator partials extra,
    w = { v with
      balances := balances, next_withdrawal_index := nextIndex, next_withdrawal_validator_index := nextValidator,
      pending_partial_withdrawals := partials, extra := extra }
  extra : WithdrawalsExtra v w
  caches : CachesOk w

end LeanLh.Refines
