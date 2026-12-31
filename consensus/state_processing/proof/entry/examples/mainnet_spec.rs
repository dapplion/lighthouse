//! Prints the constants of `ChainSpec::mainnet()`. `lean/gen/mainnet_spec.py` turns them into Lean.

use types::ChainSpec;

fn main() {
    println!("{:#?}", ChainSpec::mainnet());
}
