module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Transition.StateTransition

/-!
# `processRandao` is a check, then a write

Source: `Refines/Randao.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

/-- The check of `processRandao`: the reveal is the proposer's signature of the epoch. -/
def randaoRevealChecked {preset : Preset} {fork : Fork} (config : Config) (checks : SignatureChecks)
    (state : BeaconState preset fork) (body : BeaconBlockBody preset fork) :
    Except TransitionError Unit := do
  let epoch := getCurrentEpoch state
  let index ← liftAccessor (getBeaconProposerIndex state)
  let proposer ← liftAccessor (getValidator state index)
  let domain ← liftAccessor (getDomain config state DOMAIN_RANDAO)
  let signingRoot ← liftSsz (computeSigningRoot epoch domain)
  ensure (checks.verify proposer.pubkey (bytesOfVector signingRoot) body.randaoReveal = true)
    (.invalidRandaoReveal index epoch)

/-- With every signature accepted, the check passes once the proposer is in the registry. -/
theorem randaoRevealChecked_acceptAll {preset : Preset} {fork : Fork} (config : Config)
    (state : BeaconState preset fork) (body : BeaconBlockBody preset fork) {index : ValidatorIndex}
    {proposer : Validator} (hindex : getBeaconProposerIndex state = .ok index)
    (hproposer : getValidator state index = .ok proposer) :
    randaoRevealChecked config .acceptAll state body = .ok () := by
  obtain ⟨domain, hdomain⟩ := getDomain_total config state DOMAIN_RANDAO none
  obtain ⟨signingRoot, hroot⟩ := computeSigningRoot_total (getCurrentEpoch state) (SszType.AlwaysSized.sized _) domain
  simp [randaoRevealChecked, liftAccessor, liftSsz, hindex, hproposer, hdomain, hroot, SignatureChecks.acceptAll,
    ensure, Except.mapError]

/-- The update of `processRandao`: the epoch's mix takes its XOR with the hash of the reveal. -/
def randaoMixed {preset : Preset} {fork : Fork} (state : BeaconState preset fork)
    (body : BeaconBlockBody preset fork) : Except TransitionError (BeaconState preset fork) := do
  let epoch := getCurrentEpoch state
  let mix ← liftAccessor (getRandaoMix state epoch)
  let mix :=
    Vector.zipWith (· ^^^ ·) mix (Cryptography.Hash.Sha256.hash32 (bytesOfVector body.randaoReveal))
  let randaoMixes ← liftAccessor (writeCircularRooted state.randaoMixes epoch mix)
  return { state with randaoMixes }

theorem processRandao_split {preset : Preset} {fork : Fork} (config : Config) (checks : SignatureChecks)
    (state : BeaconState preset fork) (body : BeaconBlockBody preset fork) :
    processRandao config checks state body =
      randaoRevealChecked config checks state body >>= fun _ => randaoMixed state body := by
  simp only [processRandao, randaoRevealChecked, randaoMixed, bind_assoc]

end LeanLh.Spec
