use account_utils::validator_definitions::{CONFIG_FILENAME, ValidatorDefinitions};
use eth2_keystore::PqKeystore;
use signing_method::VrfKey;
use std::fs;
use std::path::Path;
use types::{ChainSpec, Domain, Epoch, Hash256, SignedRoot, ValidatorPubkey};
use xmss::XmssSignature;

const KEYSTORE: &str =
    include_str!("../../../validator_client/initialized_validators/tests/xmss_keystore.json");

const PUBLIC_KEY: &str =
    "0x339e9836c5d85a099cd0f35afe9e64f0831975cd310a2085e2f7215762566dbb1bd38cd14a458361";

/// The start of the tree cache: version, level, and the node of the first leaves.
const TREE_CACHE_START: [u8; 22] = [
    1, 10, 92, 152, 186, 226, 221, 221, 108, 139, 212, 214, 248, 90, 166, 28, 188, 104, 222, 240,
    3, 188,
];

/// Whether `signature` is one of `pubkey` for `message`, on a network with a zero genesis root.
pub fn verify_xmss(
    pubkey: &ValidatorPubkey,
    message: &impl SignedRoot,
    domain: Domain,
    epoch: Epoch,
    spec: &ChainSpec,
    signature: &XmssSignature,
) -> bool {
    let domain = spec.get_domain(epoch, domain, &spec.fork_at_epoch(epoch), Hash256::ZERO);
    let mut padded_root = [0; 40];
    padded_root[..32].copy_from_slice(message.signing_root(domain).as_slice());
    xmss::verify(pubkey.as_xmss().unwrap(), &padded_root, signature)
}

/// Writes the files of a local XMSS validator into `dir`, and returns its definition.
///
/// It can sign with the first 1024 leaves, and make the RANDAO reveals of the first 64 slots. The
/// other nodes of the trees are made up: the real ones take hours to compute.
pub fn write_xmss_validator(dir: &Path) -> ValidatorDefinitions {
    let mut tree_cache = vec![0; 2 + (20 << 22)];
    tree_cache[..22].copy_from_slice(&TREE_CACHE_START);
    let keystore = PqKeystore::from_json_str(KEYSTORE).unwrap();
    let vrf_seed = keystore.decrypt(b"password").unwrap().vrf_seed();
    let vrf_key = lean_vrf::VrfKey::pruned(*vrf_seed, 0..=63).unwrap();

    let definitions = format!(
        "
- enabled: true
  voting_public_key: \"{PUBLIC_KEY}\"
  type: local_keystore
  voting_keystore_path: {}/xmss.json
  voting_keystore_password: password
",
        dir.display()
    );
    fs::write(dir.join(CONFIG_FILENAME), definitions).unwrap();
    fs::write(dir.join("xmss.json"), KEYSTORE).unwrap();
    fs::write(dir.join("xmss.treecache"), tree_cache).unwrap();
    fs::write(dir.join("xmss.vrfcache"), VrfKey::cache_file(&vrf_key)).unwrap();
    ValidatorDefinitions::open(dir).unwrap()
}
