use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use xmss::{XmssSecretKey, verify};

fn benchmark(c: &mut Criterion) {
    let seed = [1; 32];
    let message = [2; 40];
    let secret_key = XmssSecretKey::from_seed_pruned(&seed, 10).unwrap();
    let public_key = secret_key.public_key();
    let signature = secret_key.sign(&message, 0).unwrap();

    // Key generation hashes every one-time key: the time is linear in the number of leaves.
    let mut key_gen = c.benchmark_group("key_gen");
    key_gen.sample_size(10);
    for log2_leaves in [10, 16, 20] {
        key_gen.bench_function(format!("2^{log2_leaves} leaves"), |b| {
            b.iter(|| XmssSecretKey::from_seed_pruned(black_box(&seed), log2_leaves).unwrap())
        });
    }
    key_gen.finish();

    c.bench_function("sign", |b| {
        b.iter(|| secret_key.sign(black_box(&message), 0).unwrap())
    });

    // A 2^16-leaf key: each leaf after the last, as a validator signs, then leaves far apart.
    let key_16 = XmssSecretKey::from_seed_pruned(&seed, 16).unwrap();
    let mut sign_16 = c.benchmark_group("sign_2^16");
    sign_16.sample_size(60);
    let mut leaf = 1000u32;
    sign_16.bench_function("sequential leaves", |b| {
        b.iter(|| {
            leaf += 1;
            let mut message = message;
            message[..4].copy_from_slice(&leaf.to_le_bytes());
            key_16.sign(black_box(&message), leaf).unwrap()
        })
    });
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    sign_16.bench_function("random leaves", |b| {
        b.iter(|| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let mut message = message;
            message[..8].copy_from_slice(&x.to_le_bytes());
            key_16.sign(black_box(&message), x as u16 as u32).unwrap()
        })
    });
    sign_16.finish();

    c.bench_function("verify", |b| {
        b.iter(|| {
            assert!(verify(
                black_box(&public_key),
                black_box(&message),
                black_box(&signature)
            ))
        })
    });
}

criterion_group!(benches, benchmark);
criterion_main!(benches);
