module

public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Transition.StateTransition

/-!
# A change of BLS credentials whose checks pass

Source: `Refines/BlsChanges.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

theorem processBlsToExecutionChange_of_checks {fork : Fork} {config : Config}
    {state : BeaconState Preset.mainnet fork} {signed : SignedBLSToExecutionChange} {validator : Validator}
    (found : getValidator state signed.message.validatorIndex = .ok validator)
    (blsPrefix : validator.withdrawalCredentials[0] = BLS_WITHDRAWAL_PREFIX[0])
    (keyCommitted : ∀ i : Fin 31, validator.withdrawalCredentials[i.val + 1] =
      (Cryptography.Hash.Sha256.hash32 ⟨signed.message.fromBlsPubkey.bytes.toArray⟩)[i.val + 1]) :
    processBlsToExecutionChange config .acceptAll state signed =
      liftAccessor (state.setValidator signed.message.validatorIndex
        { validator with withdrawalCredentials := eth1WithdrawalCredentials signed.message.toExecutionAddress }) := by
  obtain ⟨domain, hdomain⟩ := computeDomain_total config DOMAIN_BLS_TO_EXECUTION_CHANGE config.GENESIS_FORK_VERSION
    state.genesisValidatorsRoot
  obtain ⟨root, hroot⟩ := computeSigningRoot_total signed.message (SszType.sized_of_countsBounded (by decide) _) domain
  unfold processBlsToExecutionChange
  simp only [found, blsPrefix, keyCommitted, liftAccessor, liftSsz, hdomain, hroot, mapError_ok, except_ok_bind,
    ensure_of, implies_true, SignatureChecks.acceptAll]

/-- The SSZ encoding of a signed change: the index in 8 little-endian bytes, the key, the address, then the
signature. -/
def signedBlsChangeBytes (x : SignedBLSToExecutionChange) : List UInt8 :=
  (ByteOrder.toLE 8 x.message.validatorIndex.toNat).toList ++ x.message.fromBlsPubkey.bytes.toList ++
    x.message.toExecutionAddress.toList ++ x.signature.toList

end LeanLh.Spec
