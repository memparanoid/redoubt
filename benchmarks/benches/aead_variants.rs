// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! The AEADs this workspace ships, side by side, at the sizes of a small
//! secret.
//!
//! Each number is a whole call as a caller makes it: the wipe of the registers
//! and of the frame is inside the routine, so it is inside the measurement.

use criterion::{BenchmarkId, Criterion, Throughput, black_box, criterion_group, criterion_main};

use redoubt_aead_aegis128l::Aegis128L;
use redoubt_aead_aegis256::Aegis256;
use redoubt_aead_core::consts::{aegis128l, aegis256, chacha, poly1305};
use redoubt_aead_core::{AeadDecrypt, AeadEncrypt};
use redoubt_aead_xchachapoly1305::XChaCha20Poly1305;

const SIZES: [usize; 4] = [64, 256, 1024, 16384];

fn bench_encrypt<A: AeadEncrypt>(
    c: &mut Criterion,
    name: &str,
    mut aead: A,
    key: A::Key,
    nonce: A::Nonce,
    mut tag: A::Tag,
) {
    let mut group = c.benchmark_group(format!("aead_variants/{name}/encrypt"));

    for of in SIZES {
        let mut data = vec![0xAB_u8; of];

        group.throughput(Throughput::Bytes(of as u64));

        group.bench_with_input(BenchmarkId::from_parameter(of), &of, |b, _| {
            b.iter(|| {
                aead.encrypt(
                    black_box(&key),
                    black_box(&nonce),
                    black_box(b""),
                    black_box(&mut data),
                    &mut tag,
                );
            });
        });
    }

    group.finish();
}

/// The ciphertext is put back before each iteration: deciphering it leaves the
/// plaintext where it was, and a second pass would be refused.
fn bench_decrypt<A: AeadEncrypt + AeadDecrypt>(
    c: &mut Criterion,
    name: &str,
    mut aead: A,
    key: A::Key,
    nonce: A::Nonce,
    mut tag: A::Tag,
) {
    let mut group = c.benchmark_group(format!("aead_variants/{name}/decrypt"));

    for of in SIZES {
        let mut data = vec![0xAB_u8; of];

        aead.encrypt(&key, &nonce, b"", &mut data, &mut tag);

        let sealed = data.clone();

        group.throughput(Throughput::Bytes(of as u64));

        group.bench_with_input(BenchmarkId::from_parameter(of), &of, |b, _| {
            b.iter(|| {
                data.copy_from_slice(&sealed);

                aead.decrypt(
                    black_box(&key),
                    black_box(&nonce),
                    black_box(b""),
                    black_box(&mut data),
                    black_box(&tag),
                )
                .expect("the tag should be the one encrypt just wrote");
            });
        });
    }

    group.finish();
}

fn bench_aegis128l(c: &mut Criterion) {
    let key = [0x42; aegis128l::KEY_SIZE];
    let nonce = [0x17; aegis128l::NONCE_SIZE];
    let tag = [0; aegis128l::TAG_SIZE];

    let aegis = Aegis128L::new().expect("this machine should have aes");

    bench_encrypt(c, "aegis128l", aegis, key, nonce, tag);
    bench_decrypt(c, "aegis128l", aegis, key, nonce, tag);
}

fn bench_aegis256(c: &mut Criterion) {
    let key = [0x42; aegis256::KEY_SIZE];
    let nonce = [0x17; aegis256::NONCE_SIZE];
    let tag = [0; aegis256::TAG_SIZE];

    let aegis = Aegis256::new().expect("this machine should have aes");

    bench_encrypt(c, "aegis256", aegis, key, nonce, tag);
    bench_decrypt(c, "aegis256", aegis, key, nonce, tag);
}

fn bench_xchachapoly1305(c: &mut Criterion) {
    let key = [0x42; chacha::KEY_SIZE];
    let nonce = [0x17; chacha::XNONCE_SIZE];
    let tag = [0; poly1305::TAG_SIZE];

    bench_encrypt(
        c,
        "xchachapoly1305",
        XChaCha20Poly1305::new(),
        key,
        nonce,
        tag,
    );
    bench_decrypt(
        c,
        "xchachapoly1305",
        XChaCha20Poly1305::new(),
        key,
        nonce,
        tag,
    );
}

criterion_group!(
    benches,
    bench_aegis128l,
    bench_aegis256,
    bench_xchachapoly1305
);
criterion_main!(benches);
