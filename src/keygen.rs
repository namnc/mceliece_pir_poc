//! Generate N Classic McEliece keypairs and write pubkeys to a flat binary database.
//!
//! Usage: cargo run --release --bin keygen -- --count 100 --output keys.db

use classic_mceliece_rust::{keypair_boxed, CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let count: usize = args
        .iter()
        .position(|a| a == "--count")
        .map(|i| args[i + 1].parse().expect("invalid count"))
        .unwrap_or(100);
    let output = args
        .iter()
        .position(|a| a == "--output")
        .map(|i| args[i + 1].clone())
        .unwrap_or_else(|| "keys.db".to_string());

    println!("Classic McEliece-348864 Key Generation");
    println!("  Public key: {} bytes ({:.1} KB)", CRYPTO_PUBLICKEYBYTES, CRYPTO_PUBLICKEYBYTES as f64 / 1024.0);
    println!("  Generating {} keypairs...", count);

    let mut rng = rand::thread_rng();
    let db_file = File::create(&output).expect("cannot create output file");
    let mut writer = BufWriter::new(db_file);
    let sk_file = File::create(format!("{}.sk", output)).expect("cannot create sk file");
    let mut sk_writer = BufWriter::new(sk_file);

    let start = Instant::now();
    for i in 0..count {
        let (pk, sk) = keypair_boxed(&mut rng);
        writer.write_all(pk.as_ref()).expect("write pk failed");
        sk_writer.write_all(sk.as_ref()).expect("write sk failed");

        if (i + 1) % 10 == 0 || i + 1 == count {
            let elapsed = start.elapsed();
            let rate = (i + 1) as f64 / elapsed.as_secs_f64();
            print!("\r  [{}/{}] {:.1} keys/sec", i + 1, count, rate);
            std::io::stdout().flush().ok();
        }
    }

    let elapsed = start.elapsed();
    let db_size = count as u64 * CRYPTO_PUBLICKEYBYTES as u64;
    println!("\n\nDone: {} keys in {:.1}s ({:.1} MB database)", count, elapsed.as_secs_f64(), db_size as f64 / 1_048_576.0);

    let meta = format!(
        r#"{{"count":{}, "pubkey_bytes":{}, "seckey_bytes":{}, "variant":"mceliece348864"}}"#,
        count, CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES
    );
    std::fs::write(format!("{}.meta", output), meta).expect("write meta failed");
}
