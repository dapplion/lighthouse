//! The Rust side of the differential test against EthLib (`fuzz.py`).
//!
//! It reads cases from stdin. A case is a state and a block, in SSZ. With a seed it first changes both at random and signs
//! the block again. Then it runs the block in two ways: the plain transition and the route of block import.
mod conditions;
mod mutate;
mod routes;

use serde_json::{Value, json};
use std::io::{BufReader, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use types::{BeaconState, ChainSpec, Epoch, EthSpec, MainnetEthSpec, SignedBeaconBlock};

type E = MainnetEthSpec;

fn chain_spec(gloas: u64) -> ChainSpec {
    let mut spec = E::default_spec();
    spec.altair_fork_epoch = Some(Epoch::new(0));
    spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    spec.capella_fork_epoch = Some(Epoch::new(0));
    spec.deneb_fork_epoch = Some(Epoch::new(0));
    spec.electra_fork_epoch = Some(Epoch::new(0));
    spec.fulu_fork_epoch = Some(Epoch::new(0));
    spec.gloas_fork_epoch = Some(Epoch::new(gloas));
    spec.heze_fork_epoch = None;
    spec.izar_fork_epoch = None;
    spec
}

fn read_bytes(input: &mut impl Read, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    input.read_exact(&mut bytes).expect("input ends too early");
    bytes
}

/// A panic is a result too: the proof says that there is none.
fn guarded(run: impl FnOnce() -> Result<Vec<u8>, String>) -> (Value, Vec<u8>) {
    match catch_unwind(AssertUnwindSafe(run)) {
        Ok(Ok(state)) => (json!({"ok": true}), state),
        Ok(Err(error)) => (json!({"ok": false, "error": error}), vec![]),
        Err(_) => (json!({"ok": false, "panic": true}), vec![]),
    }
}

fn main() {
    let mut input = BufReader::new(std::io::stdin().lock());
    let mut output = std::io::stdout().lock();
    let keys = mutate::Keys::new(8192);
    let mut head = [0u8; 4];
    while input.read_exact(&mut head).is_ok() {
        let request: Value =
            serde_json::from_slice(&read_bytes(&mut input, u32::from_le_bytes(head) as usize))
                .expect("request is JSON");
        let number = |name: &str| request[name].as_u64().expect("a number");
        let old = chain_spec(number("gloas"));
        let mut mainnet = request["mainnet"].as_bool().expect("a flag");
        let mut spec = if mainnet {
            E::default_spec()
        } else {
            old.clone()
        };
        let mut pre = read_bytes(&mut input, number("pre") as usize);
        let mut block = read_bytes(&mut input, number("block") as usize);
        let mut log = vec![];
        if let Some(seed) = request["seed"].as_u64() {
            let changed = catch_unwind(AssertUnwindSafe(|| {
                mutate::case(&pre, seed, &keys, &old, &spec)
            }));
            match changed {
                Ok(Ok(case)) => (pre, block, log) = case,
                Ok(Err(error)) => log = vec![format!("not changed: {error}")],
                Err(_) => log = vec!["not changed: panic".to_string()],
            }
            if log
                .first()
                .is_some_and(|line| line.starts_with("not changed"))
            {
                // The state is still the official one.
                (mainnet, spec) = (false, old);
            }
        }
        let decoded = BeaconState::<E>::from_ssz_bytes(&pre, &spec)
            .map_err(|e| format!("state: {e:?}"))
            .and_then(|state| {
                SignedBeaconBlock::<E>::from_ssz_bytes(&block, &spec)
                    .map(|block| (state, block))
                    .map_err(|e| format!("block: {e:?}"))
            });
        let mut results = vec![];
        let broken = match &decoded {
            Err(error) => {
                results.push((json!({"ok": false, "decode": error}), vec![]));
                vec![]
            }
            Ok((state, block)) => {
                results.push(guarded(|| routes::plain(state.clone(), block, &spec)));
                results.push(guarded(|| routes::import(state.clone(), block, &spec)));
                conditions::broken(state, &spec)
            }
        };
        let answer = json!({
            "log": log, "broken": broken, "mainnet": mainnet, "pre": pre.len(), "block": block.len(),
            "runs": results.iter().map(|(v, s)| { let mut v = v.clone(); v["post"] = json!(s.len()); v }).collect::<Vec<_>>(),
        })
        .to_string();
        output
            .write_all(&(answer.len() as u32).to_le_bytes())
            .and_then(|_| output.write_all(answer.as_bytes()))
            .and_then(|_| output.write_all(&pre))
            .and_then(|_| output.write_all(&block))
            .expect("output is open");
        for (_, state) in &results {
            output.write_all(state).expect("output is open");
        }
        output.flush().expect("output is open");
    }
}
