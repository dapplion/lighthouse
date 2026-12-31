module

public import LeanLh.Refines.Final.Defs

/-!
# The configuration of mainnet

It has the conditions of the theorem, with up to `2^57` Gwei of stake.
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

end LeanLh.Refines
