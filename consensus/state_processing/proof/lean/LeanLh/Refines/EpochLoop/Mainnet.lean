module

public import LeanLh.Refines.EpochLoop.Ready
import EthLib.Consensus.Proofs.Transition.Totality.Bound
import EthLib.Consensus.Proofs.Transition.Totality.Rewards

/-!
# The constants of mainnet

`ConfigReady` holds for mainnet, with a budget of `2^57` Gwei for the effective balances and scores up to `2^23`.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open EthLib EthLib.Base EthLib.Consensus

theorem configReady_mainnet : ConfigReady Config.mainnet (2 ^ 57) (2 ^ 23) where
  divisors := Config.divisorsPositive_mainnet
  rewards := rewardsFit_mainnet
  ejection := by decide
  delay := by decide

end LeanLh.Refines.SinglePass
