//! Encapsulate using a retrieved McEliece public key.
//!
//! Usage: cargo run --release --bin encaps -- --db keys.db --index 42 [--verify]

use classic_mceliece_rust::{encapsulate_boxed, decapsulate_boxed, PublicKey, SecretKey, CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES, CRYPTO_CIPHERTEXTBYTES, CRYPTO_BYTES};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let db_path = args
        .iter()
        .position(|a| a == "--db")
        .map(|i| args[i + 1].clone())
        .unwrap_or_else(|| "keys.db".to_string());
    let index: usize = args
        .iter()
        .position(|a| a == "--index")
        .map(|i| args[i + 1].parse().expect("invalid index"))
        .unwrap_or(0);
    let verify = args.iter().any(|a| a == "--verify");

    println!("Classic McEliece-348864 Encapsulation");
    println!("  Pubkey: {} bytes → Ciphertext: {} bytes", CRYPTO_PUBLICKEYBYTES, CRYPTO_CIPHERTEXTBYTES);

    // Read pubkey
    let mut db = File::open(&db_path).expect("cannot open db");
    db.seek(SeekFrom::Start(index as u64 * CRYPTO_PUBLICKEYBYTES as u64)).expect("seek failed");
    let mut pk_buf = vec![0u8; CRYPTO_PUBLICKEYBYTES];
    db.read_exact(&mut pk_buf).expect("read pk failed");
    println!("  Retrieved pubkey[{}] ({} bytes)", index, pk_buf.len());

    // Encapsulate
    let mut rng = rand::thread_rng();
    let mut pk_arr = [0u8; CRYPTO_PUBLICKEYBYTES];
    pk_arr.copy_from_slice(&pk_buf);
    let pk = PublicKey::from(&mut pk_arr);

    let start = Instant::now();
    let (ct, ss1) = encapsulate_boxed(&pk, &mut rng);
    let t = start.elapsed();
    println!("  Encapsulated in {:.3}ms", t.as_secs_f64() * 1000.0);
    println!("  Ciphertext: {} bytes", CRYPTO_CIPHERTEXTBYTES);
    println!("  Shared secret: {} bytes", CRYPTO_BYTES);

    if verify {
        let mut sk_file = File::open(format!("{}.sk", db_path)).expect("cannot open sk file");
        sk_file.seek(SeekFrom::Start(index as u64 * CRYPTO_SECRETKEYBYTES as u64)).expect("seek failed");
        let mut sk_buf = vec![0u8; CRYPTO_SECRETKEYBYTES];
        sk_file.read_exact(&mut sk_buf).expect("read sk failed");
        let mut sk_arr = [0u8; CRYPTO_SECRETKEYBYTES];
        sk_arr.copy_from_slice(&sk_buf);
        let sk = SecretKey::from(&mut sk_arr);

        let ss2 = decapsulate_boxed(&ct, &sk);
        println!("  Shared secrets match: {}", ss1.as_ref() == ss2.as_ref());
    }
}
