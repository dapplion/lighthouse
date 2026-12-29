module

public import LeanLh.Refines.Final.Defs

/-!
# The configuration of mainnet

It has the conditions of the theorem, with up to `2^57` Gwei of stake. Gloas has no date there yet, so the second
theorem is for each Gloas epoch after Fulu.
-/

@[expose] public section

namespace LeanLh.Refines

open EthLib EthLib.Base EthLib.Consensus

theorem configReady_mainnet : ConfigReady Config.mainnet (2 ^ 57) (2 ^ 23) where
  constants := ⟨Config.divisorsPositive_mainnet, rewardsFit_mainnet, by decide, by decide⟩
  ordered := Config.forkEpochsOrdered_mainnet
  electra := by decide
  apart := by decide
  schedule := by decide
  electraBlobs := by decide
  seconds := by decide

/-- Mainnet with Gloas at the epoch `gloas`. -/
def mainnetWithGloas (gloas : Epoch) : Config := { Config.mainnet with GLOAS_FORK_EPOCH := gloas }

theorem configReady_mainnetWithGloas {gloas : Epoch} (after : Config.mainnet.FULU_FORK_EPOCH < gloas) :
    ConfigReady (mainnetWithGloas gloas) (2 ^ 57) (2 ^ 23) where
  constants := by
    have base := configReady_mainnet.constants
    exact ⟨⟨base.divisors.1, base.divisors.2, base.divisors.3, base.divisors.4⟩, ⟨base.rewards.1, base.rewards.2, base.rewards.3, base.rewards.4,
      base.rewards.5, base.rewards.6⟩, base.ejection, base.delay⟩
  ordered := by
    obtain ⟨a, b, c, d, e, -, -⟩ := configReady_mainnet.ordered
    refine ⟨a, b, c, d, e, UInt64.le_of_lt after, ?_⟩
    show gloas ≤ FAR_FUTURE_EPOCH
    have := gloas.toNat_lt
    have far : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := by decide
    rw [UInt64.le_iff_toNat_le]
    omega
  electra := configReady_mainnet.electra
  apart := after
  schedule := configReady_mainnet.schedule
  electraBlobs := configReady_mainnet.electraBlobs
  seconds := configReady_mainnet.seconds

end LeanLh.Refines
