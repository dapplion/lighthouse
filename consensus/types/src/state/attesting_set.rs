use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use ssz_types::ProgressiveVariableList;
use tree_hash_derive::TreeHash;

use crate::{
    core::{Epoch, EthSpec},
    fork::ForkName,
};

/// The validators that attest during `epoch`.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[serde(bound = "E: EthSpec")]
#[context_deserialize(ForkName)]
pub struct AttestingSet<E: EthSpec> {
    pub epoch: Epoch,
    /// Sorted by validator index.
    #[serde(with = "ssz_types::serde_utils::quoted_u64_var_list")]
    pub core: ProgressiveVariableList<u64, E::AttestingSetLimit>,
    /// Sorted by validator index.
    #[serde(with = "ssz_types::serde_utils::quoted_u64_var_list")]
    pub orbit: ProgressiveVariableList<u64, E::AttestingSetLimit>,
    #[serde(with = "serde_utils::quoted_u64")]
    pub orbit_candidate_count: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Spec;

    ssz_and_tree_hash_tests!(AttestingSet<Spec>);
}
