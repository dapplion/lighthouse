module

public import EthLib.Consensus.Containers.State

/-!
# The keys of a sync committee
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open EthLib EthLib.Base EthLib.Consensus

/-- The aggregate key of a sync committee is the sum of the keys of its members.

`get_next_sync_committee` of the spec makes each committee so. The spec verifies with the aggregate key when more than
half of the members sign, and Lighthouse always sums the keys of the signers. -/
def SyncKeysOk (committee : SyncCommittee Preset.mainnet) : Prop :=
  Cryptography.Bls.Signatures.ethAggregatePubkeys committee.pubkeys.toArray = .ok committee.aggregatePubkey

end LeanLh.Refines.Signatures
