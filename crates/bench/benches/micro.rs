//! Micro-benchmarks for the two hot paths: k-of-N threshold authorisation (the
//! per-operation cost of the FROST protocol across a quorum) and content encryption.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use criterion::{criterion_group, criterion_main, Criterion};
use secmem::SecretBytes;

fn bench_threshold_authorize(c: &mut Criterion) {
    let (fed, mut parties) = cloud::setup_federation(2, 3).unwrap();
    c.bench_function("threshold_authorize_2of3", |b| {
        b.iter(|| {
            let sig = cloud::authorize(&fed, &mut parties[0..2], b"mint op").unwrap();
            assert!(fed.verifies(b"mint op", &sig));
        });
    });
}

fn bench_content_encrypt(c: &mut Criterion) {
    let key = SecretBytes::from_slice(&[0x11u8; 32]);
    let plaintext = vec![0xABu8; 4096];
    c.bench_function("content_encrypt_4kib", |b| {
        b.iter(|| {
            let enc = token::encrypt_content(&key, &[7u8; 12], &plaintext, b"aad").unwrap();
            assert_eq!(enc.commitment.len(), 32);
        });
    });
}

criterion_group!(benches, bench_threshold_authorize, bench_content_encrypt);
criterion_main!(benches);
