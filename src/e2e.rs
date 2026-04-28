//! End-to-end McEliece + PIR demo.
//!
//! Full pipeline: register → index → PIR query → verify → encapsulate.
//! Uses two-server XOR PIR (simplest correct scheme).
//!
//! Usage: cargo run --release --bin e2e -- --count 100 --target 42

use classic_mceliece_rust::{
    keypair_boxed, encapsulate_boxed, CRYPTO_PUBLICKEYBYTES, CRYPTO_CIPHERTEXTBYTES, CRYPTO_BYTES,
};
use sha2::{Sha256, Digest};
use std::time::Instant;

const RECORD_SIZE: usize = CRYPTO_PUBLICKEYBYTES;

/// XOR two byte slices: dst ^= src
fn xor_bytes(dst: &mut [u8], src: &[u8]) {
    let chunks = dst.len() / 8;
    let dst_u64 = unsafe { std::slice::from_raw_parts_mut(dst.as_mut_ptr() as *mut u64, chunks) };
    let src_u64 = unsafe { std::slice::from_raw_parts(src.as_ptr() as *const u64, chunks) };
    for i in 0..chunks {
        dst_u64[i] ^= src_u64[i];
    }
    for i in (chunks * 8)..dst.len() {
        dst[i] ^= src[i];
    }
}

/// Compute id = SHA256(pubkey) → 32 bytes
fn compute_id(pubkey: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(pubkey);
    let result = hasher.finalize();
    let mut id = [0u8; 32];
    id.copy_from_slice(&result);
    id
}

/// Two-server XOR PIR: retrieve record at index from database
fn pir_query(db: &[Vec<u8>], target: usize) -> Vec<u8> {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let n = db.len();

    // Client generates random selection for server 1
    let r: Vec<bool> = (0..n).map(|_| rng.gen()).collect();
    // Server 2 gets r with target bit flipped
    let mut r_prime = r.clone();
    r_prime[target] = !r_prime[target];

    // Server 1 response
    let mut resp1 = vec![0u8; RECORD_SIZE];
    for (j, record) in db.iter().enumerate() {
        if r[j] { xor_bytes(&mut resp1, record); }
    }

    // Server 2 response
    let mut resp2 = vec![0u8; RECORD_SIZE];
    for (j, record) in db.iter().enumerate() {
        if r_prime[j] { xor_bytes(&mut resp2, record); }
    }

    // Client recovers
    xor_bytes(&mut resp1, &resp2);
    resp1
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let count: usize = args.iter().position(|a| a == "--count")
        .map(|i| args[i + 1].parse().expect("invalid count"))
        .unwrap_or(100);
    let target: usize = args.iter().position(|a| a == "--target")
        .map(|i| args[i + 1].parse().expect("invalid target"))
        .unwrap_or(42);

    println!("McEliece + PIR: End-to-End Demo");
    println!("===============================");
    println!("  Users: {}", count);
    println!("  Target recipient: user #{}", target);
    println!();

    let mut rng = rand::thread_rng();

    // =========================================================================
    // PHASE 1: REGISTRATION (simulated L2)
    // Each user generates McEliece keypair, posts id=hash(pk) + full pk
    // =========================================================================
    println!("Phase 1: Registration ({} users)", count);
    let start = Instant::now();

    let mut pubkeys: Vec<Vec<u8>> = Vec::with_capacity(count);
    let mut seckeys: Vec<Vec<u8>> = Vec::with_capacity(count);
    let mut ids: Vec<[u8; 32]> = Vec::with_capacity(count);

    for i in 0..count {
        let (pk, sk) = keypair_boxed(&mut rng);
        let id = compute_id(pk.as_ref());
        pubkeys.push(pk.as_ref().to_vec());
        seckeys.push(sk.as_ref().to_vec());
        ids.push(id);

        if (i + 1) % 10 == 0 || i + 1 == count {
            print!("\r  Registered [{}/{}]", i + 1, count);
            std::io::Write::flush(&mut std::io::stdout()).ok();
        }
    }

    let reg_time = start.elapsed();
    println!("\n  Time: {:.1}s", reg_time.as_secs_f64());
    println!("  On-chain per user: 32B id + 261KB pubkey calldata");
    println!();

    // =========================================================================
    // PHASE 2: INDEXING (PIR server builds database)
    // Indexer reads events, verifies hash, builds ordered database
    // =========================================================================
    println!("Phase 2: Indexing");
    let start = Instant::now();

    // Verify all ids match (indexer validation)
    for i in 0..count {
        let recomputed = compute_id(&pubkeys[i]);
        assert_eq!(recomputed, ids[i], "id mismatch at index {}", i);
    }

    let index_time = start.elapsed();
    println!("  Verified {} id↔pubkey bindings in {:.1}ms", count, index_time.as_secs_f64() * 1000.0);
    println!("  PIR database: {} records × {} bytes = {:.1} MB",
        count, RECORD_SIZE, (count * RECORD_SIZE) as f64 / 1_048_576.0);
    println!();

    // =========================================================================
    // PHASE 3: CLIENT PREPARES QUERY
    // Sender knows recipient's id (32B), looks up index in mapping
    // =========================================================================
    println!("Phase 3: Client prepares query");
    let recipient_id = ids[target];
    println!("  Recipient id: {}...", hex::encode(&recipient_id[..8]));

    // Client downloads full id→index mapping (small)
    let mapping_size = count * 32;
    println!("  Downloaded id mapping: {} entries, {:.1} KB", count, mapping_size as f64 / 1024.0);

    // Look up index
    let start = Instant::now();
    let index = ids.iter().position(|id| id == &recipient_id).expect("recipient not found");
    let lookup_time = start.elapsed();
    println!("  Found index {} in {:.3}ms", index, lookup_time.as_secs_f64() * 1000.0);
    println!();

    // =========================================================================
    // PHASE 4: PIR QUERY (two-server XOR PIR)
    // Client retrieves pubkey without server learning which index
    // =========================================================================
    println!("Phase 4: PIR query (two-server XOR)");
    let start = Instant::now();
    let retrieved_pubkey = pir_query(&pubkeys, index);
    let pir_time = start.elapsed();
    println!("  Retrieved {} bytes in {:.1}ms", retrieved_pubkey.len(), pir_time.as_secs_f64() * 1000.0);
    println!("  Upload: {} bytes per server (selection vector)", (count + 7) / 8);
    println!("  Download: {} bytes per server (XOR'd response)", RECORD_SIZE);
    println!();

    // =========================================================================
    // PHASE 5: VERIFY
    // Client checks hash(retrieved_pubkey) == recipient_id
    // =========================================================================
    println!("Phase 5: Verify retrieved key");
    let start = Instant::now();
    let verified_id = compute_id(&retrieved_pubkey);
    let verify_time = start.elapsed();
    let authentic = verified_id == recipient_id;
    println!("  hash(pubkey) == id: {}", authentic);
    println!("  Verified in {:.3}ms", verify_time.as_secs_f64() * 1000.0);
    if !authentic {
        eprintln!("  ERROR: key authentication failed!");
        std::process::exit(1);
    }
    println!();

    // =========================================================================
    // PHASE 6: ENCAPSULATE
    // Client encrypts to the authenticated pubkey → 96B ciphertext
    // =========================================================================
    println!("Phase 6: Encapsulate");
    let mut pk_arr = [0u8; CRYPTO_PUBLICKEYBYTES];
    pk_arr.copy_from_slice(&retrieved_pubkey);
    let pk = classic_mceliece_rust::PublicKey::from(&mut pk_arr);

    let start = Instant::now();
    let (ct, ss) = encapsulate_boxed(&pk, &mut rng);
    let encaps_time = start.elapsed();
    println!("  261KB pubkey → {} byte ciphertext in {:.3}ms", CRYPTO_CIPHERTEXTBYTES, encaps_time.as_secs_f64() * 1000.0);
    println!("  Shared secret: {} bytes", CRYPTO_BYTES);
    println!();

    // =========================================================================
    // SUMMARY
    // =========================================================================
    println!("Pipeline Summary");
    println!("================");
    println!("  Registration:   {:.1}s ({} users × keygen)", reg_time.as_secs_f64(), count);
    println!("  Indexing:        {:.1}ms (verify {} bindings)", index_time.as_secs_f64() * 1000.0, count);
    println!("  ID lookup:       {:.3}ms (in {}-entry mapping)", lookup_time.as_secs_f64() * 1000.0, count);
    println!("  PIR query:       {:.1}ms (two-server XOR, {} records)", pir_time.as_secs_f64() * 1000.0, count);
    println!("  Key verification: {:.3}ms (SHA-256 of 261KB)", verify_time.as_secs_f64() * 1000.0);
    println!("  Encapsulation:   {:.3}ms", encaps_time.as_secs_f64() * 1000.0);
    println!();
    println!("  Total query time: {:.1}ms (lookup + PIR + verify + encaps)",
        (lookup_time + pir_time + verify_time + encaps_time).as_secs_f64() * 1000.0);
    println!();
    println!("Communication:");
    println!("  Sender → PIR server: {} bytes (selection vector)", 2 * ((count + 7) / 8));
    println!("  PIR server → sender: {} bytes (2 × 261KB)", 2 * RECORD_SIZE);
    println!("  Sender → chain:      {} bytes (ciphertext)", CRYPTO_CIPHERTEXTBYTES);
    println!();
    println!("On-chain footprint:");
    println!("  Registration (L2):   32B id + 261KB pubkey (one-time)");
    println!("  Payment (L1):        {} byte ciphertext (per payment)", CRYPTO_CIPHERTEXTBYTES);
}
