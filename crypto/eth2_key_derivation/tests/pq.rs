//! Test cases taken from ERC-8517 at commit c431c065.

#![cfg(test)]

use eth2_key_derivation::PqAccountSeed;

#[test]
fn erc8517_seeds() {
    for (account_seed, xmss_seed, vrf_seed) in [
        (
            "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1",
            "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e",
            "e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42",
        ),
        (
            "6f2f82f43e691d722ec3b2c3c6acd4e27e171089c32147e5b9287d18be9c34c1",
            "635f163bd9e56ed4bfd6728a222848d9b165dc239f14addaa92f0831549555bb",
            "8d3511f06d95a8e1a6ec04693bb5ad23c6315981472872529f70ef95795f528b",
        ),
    ] {
        let bytes = hex::decode(account_seed).unwrap().try_into().unwrap();
        let seed = PqAccountSeed::from_bytes(bytes);
        assert_eq!(hex::encode(seed.xmss_seed()), xmss_seed);
        assert_eq!(hex::encode(seed.vrf_seed()), vrf_seed);
    }
}
