module

public import LeanLh.Spec.KeysValid
public import EthLib.Consensus.Proofs.Transition.RegisteredDeposits
public import EthLib.Consensus.Proofs.Transition.ValidatorKeys

/-!
# The key facts of `Carried` along a run from genesis

`Carried` holds two facts about the registry keys: they are distinct, and each passes key validation.
EthLib proves both of every state that a `Run` reaches from a `Genesis` built from deposits.
So neither is an assumption about a chain that starts at such a genesis.

Source: `Refines/GenesisKeys.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {preset : Preset} {config : Config}

/-- Along a run from genesis, no two validators share a key. -/
theorem keys_of_genesis_run {checks : SignatureChecks} {g x : ForkedBeaconState preset}
    (genesis : Genesis config checks g) (run : Run config checks g x) : (validatorKeys x.state).Nodup := by
  obtain ⟨_, _, _, _, initialized⟩ := genesis
  exact (validatorKeys_prefix_and_distinct_of_genesis_chainSteps initialized run.chainSteps).2

/-- Along a run from genesis under the BLS checks, every key passes key validation.

Each key came with a deposit whose signature the deposit check accepted. -/
theorem keysValid_of_genesis_run {g x : ForkedBeaconState preset}
    (genesis : Genesis config SignatureChecks.bls g) (run : Run config SignatureChecks.bls g x) :
    KeysValid x.state := by
  obtain ⟨_, _, _, _, initialized⟩ := genesis
  intro key member
  obtain ⟨data, -, rfl, accepted⟩ := (Run.depositsWitnessed initialized run).keys key member
  exact keyValid_of_depositSignature accepted

end LeanLh.Spec
