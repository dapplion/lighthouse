module

public import LeanLh.Refines.Withdrawals.Defs
public import LeanLh.Spec.PartialsCompound

/-!
# Withdrawals: each queued partial withdrawal has an address to pay

`PartialsCompound` holds along every run from Fulu on. Compounding credentials name an address, so the condition of
the theorems of this area follows.
-/

@[expose] public section

namespace LeanLh.Refines

open EthLib EthLib.Base EthLib.Consensus

theorem PartialsHaveAddress.of_compound {fork : Fork} {t : BeaconState Preset.mainnet fork}
    (compound : LeanLh.Spec.PartialsCompound t) : PartialsHaveAddress t := by
  intro electra pending member validator found
  obtain ⟨named, there, compounding⟩ := compound electra pending member
  simp only [getValidator, there, Except.ok.injEq] at found
  subst found
  simp [hasExecutionWithdrawalCredential, compounding]

end LeanLh.Refines
