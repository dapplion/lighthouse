//! The heap that a loaded key holds and that a signature takes for a while, and the time of a
//! signature, by the height of the key:
//!
//! `cargo test --release -p xmss --test key_memory -- --ignored --nocapture`

use lean_xmss::internals::{node, pk_public_param, pk_root, sig_chain_values, sig_path};
use lean_xmss::internals::{sig_randomizer, wots_leaf};
use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};
use xmss::{XmssPublicKey, XmssSecretKey, XmssSignature, verify};

/// Counts the bytes asked of the system's allocator.
struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn count(added: usize, freed: usize) {
    let held = HELD.fetch_add(added, Relaxed) + added;
    PEAK.fetch_max(held, Relaxed);
    HELD.fetch_sub(freed, Relaxed);
}

// SAFETY: every call goes to `System` unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size(), 0);
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size(), 0);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(0, layout.size());
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size, layout.size());
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The heap that `f` leaves behind, the most it held over what there was before, and its result.
fn heap<T>(f: impl FnOnce() -> T) -> (usize, usize, T) {
    let before = HELD.load(Relaxed);
    PEAK.store(before, Relaxed);
    let result = f();
    let held = HELD.load(Relaxed) - before;
    (held, PEAK.load(Relaxed) - before, result)
}

/// The digests of a loaded key of 2^`log2_leaves` leaves: each level from 10 up is half of the one
/// below it, and has at least one node, up to the root at level 32.
fn expected_nodes(log2_leaves: u32) -> usize {
    (10..=32)
        .map(|level| 1usize << log2_leaves.saturating_sub(level))
        .sum()
}

struct Loaded {
    name: String,
    key: XmssSecretKey,
    leaves: Vec<u32>,
}

fn load(name: String, seed: &[u8; 32], public_key: XmssPublicKey, tree: &[u8]) -> Loaded {
    let start = Instant::now();
    let (held, peak, key) =
        heap(|| XmssSecretKey::from_cache_bytes(seed, public_key, tree).unwrap());
    let time = start.elapsed();
    let log2_leaves = key.leaf_indices().end().count_ones();
    let digests = 20 * expected_nodes(log2_leaves);
    println!(
        "{name}: tree file {} B (8 + 20 x {}), heap {held} B (digests {digests} B + {} B), \
         peak of the load {peak} B, struct {} B, load {time:?}",
        tree.len(),
        (tree.len() - 8) / 20,
        held - digests,
        size_of::<XmssSecretKey>(),
    );
    let last = *key.leaf_indices().end();
    Loaded {
        name,
        key,
        leaves: (0..100)
            .map(|i: u32| i.wrapping_mul(0x9E37_79B9) & last)
            .collect(),
    }
}

/// The full key of leanVM's known answer. Hashing 2^32 leaves takes hours, so the fixture's key has
/// a made-up level 10: node `j` holds `j`, except the seed's own node above the known leaf.
/// Every other step is a real key's.
fn known_full_key() -> Loaded {
    let mut lines = include_str!("../test_vectors/known_answer.hex")
        .lines()
        .map(|line| hex::decode(line).unwrap());
    let public_key = XmssPublicKey::from_bytes(&lines.next().unwrap()).unwrap();
    let signature = XmssSignature::from_bytes(&lines.next().unwrap()).unwrap();
    let message = std::array::from_fn(|i| (7 * i + 3) as u8);
    assert!(verify(&public_key, &message, &signature));

    let lean_key = LeanXmssPublicKey::from_bytes(public_key.as_bytes());
    let lean_signature = LeanXmssSignature::from_bytes(signature.as_bytes());
    let (pp, leaf) = (pk_public_param(&lean_key), signature.leaf_index());
    let mut above_leaf = wots_leaf(
        pp,
        pk_root(&lean_key),
        leaf,
        &message,
        sig_randomizer(&lean_signature),
        sig_chain_values(&lean_signature),
    )
    .unwrap();
    for (level, sibling) in sig_path(&lean_signature)[..10].iter().enumerate() {
        let children = if (leaf >> level).is_multiple_of(2) {
            [above_leaf, *sibling]
        } else {
            [*sibling, above_leaf]
        };
        above_leaf = node(pp, level + 1, leaf >> (level + 1), &children);
    }

    let mut tree = [0u32.to_le_bytes(), u32::MAX.to_le_bytes()].concat();
    for j in 0..1u32 << 22 {
        tree.extend(j.to_le_bytes());
        tree.extend([0; 16]);
    }
    let at = 8 + 20 * (leaf >> 10) as usize;
    tree[at..at + 20].copy_from_slice(&above_leaf);
    let seed = std::array::from_fn(|i| (37 * i + 11) as u8);
    let mut loaded = load(
        "2^32 leaves (made-up level 10)".into(),
        &seed,
        public_key,
        &tree,
    );
    assert_eq!(loaded.key.sign(&message, leaf).unwrap(), signature);
    // Only the known leaf verifies, and its subtree is as any other.
    loaded.leaves = vec![leaf; 100];
    loaded
}

/// The heap of a key from the system's side. Runs first: later, the allocator has freed memory to use.
fn print_resident_bytes_per_key() {
    let seed = [16; 32];
    let key = XmssSecretKey::from_seed_pruned(&seed, 16).unwrap();
    let (public_key, tree) = (key.public_key(), key.cache_to_bytes());
    let before = resident_bytes();
    let many: Vec<_> = (0..20_000)
        .map(|_| Box::new(XmssSecretKey::from_cache_bytes(&seed, public_key, &tree).unwrap()))
        .collect();
    let per_key = (resident_bytes() - before) / many.len();
    println!(
        "resident memory over {} keys of 2^16 leaves: {per_key} B a key",
        many.len()
    );
}

#[test]
#[ignore = "prints numbers"]
fn heap_and_time_by_height() {
    print_resident_bytes_per_key();
    let mut keys = vec![];
    for log2_leaves in [10, 12, 16, 18, 20] {
        let seed = [log2_leaves as u8; 32];
        let start = Instant::now();
        let key = XmssSecretKey::from_seed_pruned(&seed, log2_leaves).unwrap();
        println!("2^{log2_leaves} leaves: hashed in {:?}", start.elapsed());
        let (public_key, tree) = (key.public_key(), key.cache_to_bytes());
        drop(key);
        let name = format!("2^{log2_leaves} leaves");
        keys.push(load(name, &seed, public_key, &tree));
    }
    keys.push(known_full_key());

    let mut times: Vec<Vec<Duration>> = keys.iter().map(|_| vec![]).collect();
    let message = std::array::from_fn(|i| (7 * i + 3) as u8);
    for i in 0..100 {
        for (loaded, times) in keys.iter().zip(&mut times) {
            let start = Instant::now();
            let signature = loaded.key.sign(&message, loaded.leaves[i]).unwrap();
            times.push(start.elapsed());
            assert!(verify(&loaded.key.public_key(), &message, &signature));
        }
    }
    for (loaded, mut times) in keys.iter().zip(times) {
        times.sort();
        let (held, peak, _) = heap(|| loaded.key.sign(&message, loaded.leaves[0]).unwrap());
        println!(
            "{}: sign median {:?}, p10 {:?}, p90 {:?} (n = {}), heap while it signs {peak} B, \
             after {held} B",
            loaded.name,
            times[50],
            times[10],
            times[90],
            times.len(),
        );
    }
}

fn resident_bytes() -> usize {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    let pages: usize = statm.split(' ').nth(1).unwrap().parse().unwrap();
    pages * 4096
}
