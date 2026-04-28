//! Benchmark McEliece operations and database sizes.
//!
//! Usage: cargo run --release --bin bench

use classic_mceliece_rust::{keypair_boxed, encapsulate_boxed, decapsulate_boxed, CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES, CRYPTO_CIPHERTEXTBYTES, CRYPTO_BYTES};
use std::time::Instant;

fn main() {
    println!("Classic McEliece-348864 Benchmarks");
    println!("==================================");
    println!();

    let mut rng = rand::thread_rng();

    // Keygen
    print!("Keygen... ");
    let start = Instant::now();
    let (pk, sk) = keypair_boxed(&mut rng);
    let keygen_time = start.elapsed();
    println!("{:.1}ms", keygen_time.as_secs_f64() * 1000.0);

    // Encapsulate
    print!("Encapsulate... ");
    let start = Instant::now();
    let (ct, ss1) = encapsulate_boxed(&pk, &mut rng);
    let encaps_time = start.elapsed();
    println!("{:.3}ms", encaps_time.as_secs_f64() * 1000.0);

    // Decapsulate
    print!("Decapsulate... ");
    let start = Instant::now();
    let ss2 = decapsulate_boxed(&ct, &sk);
    let decaps_time = start.elapsed();
    println!("{:.3}ms", decaps_time.as_secs_f64() * 1000.0);

    assert_eq!(ss1.as_ref(), ss2.as_ref(), "shared secrets must match");

    println!();
    println!("Sizes:");
    println!("  Public key:    {:>8} bytes ({:.1} KB)", CRYPTO_PUBLICKEYBYTES, CRYPTO_PUBLICKEYBYTES as f64 / 1024.0);
    println!("  Secret key:    {:>8} bytes ({:.1} KB)", CRYPTO_SECRETKEYBYTES, CRYPTO_SECRETKEYBYTES as f64 / 1024.0);
    println!("  Ciphertext:    {:>8} bytes", CRYPTO_CIPHERTEXTBYTES);
    println!("  Shared secret: {:>8} bytes", CRYPTO_BYTES);
    println!("  PK → CT ratio: {:.0}x reduction", CRYPTO_PUBLICKEYBYTES as f64 / CRYPTO_CIPHERTEXTBYTES as f64);

    println!();
    println!("Database sizes (pubkeys only):");
    for n in [100, 1_000, 10_000, 100_000, 1_000_000] {
        let size = n as u64 * CRYPTO_PUBLICKEYBYTES as u64;
        if size < 1_073_741_824 {
            println!("  N={:>9}: {:>8.1} MB", n, size as f64 / 1_048_576.0);
        } else {
            println!("  N={:>9}: {:>8.1} GB", n, size as f64 / 1_073_741_824.0);
        }
    }

    println!();
    println!("Trivial PIR baseline (download entire DB):");
    for n in [1_000u64, 10_000, 100_000] {
        let size = n * CRYPTO_PUBLICKEYBYTES as u64;
        let at_100mbps = size as f64 / (100_000_000.0 / 8.0);
        println!("  N={:>6}: {:.1} MB, download at 100Mbps: {:.1}s", n, size as f64 / 1_048_576.0, at_100mbps);
    }

    println!();
    println!("For PIR expert:");
    println!("  Database = N records × {} bytes each", CRYPTO_PUBLICKEYBYTES);
    println!("  Client retrieves one record without server learning the index.");
}
