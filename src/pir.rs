//! Basic two-server XOR PIR for McEliece public keys.
//!
//! Demonstrates PIR with 261KB records. Not production -- requires two non-colluding servers.
//!
//! Protocol:
//!   Client wants record[i] from database of N records.
//!   1. Client generates random bit vector r (N bits)
//!   2. Client computes r' = r XOR e_i (flip bit i)
//!   3. Server 1 computes: XOR of all records where r[j] = 1
//!   4. Server 2 computes: XOR of all records where r'[j] = 1
//!   5. Client XORs both responses → record[i]
//!
//! Why it works: response_1 XOR response_2 = record[i]
//!   because r and r' differ only at position i.
//!
//! Privacy: each server sees a uniformly random bit vector. Neither learns i.
//!
//! Usage: cargo run --release --bin pir -- --db keys.db --index 42

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::time::Instant;

use classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES;

const RECORD_SIZE: usize = CRYPTO_PUBLICKEYBYTES; // 261,120 bytes

fn load_db_inner(path: &str, count: usize) -> (Vec<Vec<u8>>, usize) {
    let mut file = File::open(path).expect("open db");
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let mut buf = vec![0u8; RECORD_SIZE];
        file.read_exact(&mut buf).expect("read record");
        records.push(buf);
    }
    (records, count)
}

/// Parse count from meta file
fn read_count(path: &str) -> usize {
    let raw = std::fs::read_to_string(format!("{}.meta", path)).expect("read meta");
    let count_str = raw.split("\"count\":").nth(1).unwrap()
        .split(&[',', '}'][..]).next().unwrap().trim();
    count_str.parse().unwrap()
}

/// XOR two byte slices in place: dst ^= src
fn xor_bytes(dst: &mut [u8], src: &[u8]) {
    // Process 8 bytes at a time for speed
    let chunks = dst.len() / 8;
    let dst_u64 = unsafe { std::slice::from_raw_parts_mut(dst.as_mut_ptr() as *mut u64, chunks) };
    let src_u64 = unsafe { std::slice::from_raw_parts(src.as_ptr() as *const u64, chunks) };
    for i in 0..chunks {
        dst_u64[i] ^= src_u64[i];
    }
    // Handle remaining bytes
    for i in (chunks * 8)..dst.len() {
        dst[i] ^= src[i];
    }
}

/// Server computation: XOR all records where selection[j] = true
fn server_respond(db: &[Vec<u8>], selection: &[bool]) -> Vec<u8> {
    let mut response = vec![0u8; RECORD_SIZE];
    for (j, record) in db.iter().enumerate() {
        if selection[j] {
            xor_bytes(&mut response, record);
        }
    }
    response
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let db_path = args.iter().position(|a| a == "--db")
        .map(|i| args[i + 1].clone())
        .unwrap_or_else(|| "keys.db".to_string());
    let target: usize = args.iter().position(|a| a == "--index")
        .map(|i| args[i + 1].parse().expect("invalid index"))
        .unwrap_or(0);

    let count = read_count(&db_path);
    println!("Two-Server XOR PIR for McEliece Keys");
    println!("====================================");
    println!("  Records: {}", count);
    println!("  Record size: {} bytes ({:.1} KB)", RECORD_SIZE, RECORD_SIZE as f64 / 1024.0);
    println!("  Database: {:.1} MB", (count * RECORD_SIZE) as f64 / 1_048_576.0);
    println!("  Target index: {}", target);
    println!();

    // Load database (both "servers" hold the same data)
    print!("Loading database... ");
    let start = Instant::now();
    let (db, _) = load_db_inner(&db_path, count);
    println!("{:.1}ms", start.elapsed().as_secs_f64() * 1000.0);

    // Also load the target record directly for verification
    let expected = db[target].clone();

    // === CLIENT: generate queries ===
    print!("Client: generating queries... ");
    let start = Instant::now();
    let mut rng = rand::thread_rng();
    use rand::Rng;

    // Random bit vector for server 1
    let r: Vec<bool> = (0..count).map(|_| rng.gen()).collect();

    // r' = r XOR e_target (flip bit at target position)
    let mut r_prime = r.clone();
    r_prime[target] = !r_prime[target];

    let query_time = start.elapsed();
    println!("{:.3}ms", query_time.as_secs_f64() * 1000.0);
    println!("  Query size per server: {} bits ({} bytes)", count, (count + 7) / 8);

    // === SERVER 1: respond ===
    print!("Server 1: computing response... ");
    let start = Instant::now();
    let response_1 = server_respond(&db, &r);
    let server1_time = start.elapsed();
    println!("{:.1}ms", server1_time.as_secs_f64() * 1000.0);

    // === SERVER 2: respond ===
    print!("Server 2: computing response... ");
    let start = Instant::now();
    let response_2 = server_respond(&db, &r_prime);
    let server2_time = start.elapsed();
    println!("{:.1}ms", server2_time.as_secs_f64() * 1000.0);

    println!("  Response size per server: {} bytes ({:.1} KB)", RECORD_SIZE, RECORD_SIZE as f64 / 1024.0);

    // === CLIENT: recover record ===
    print!("Client: recovering record... ");
    let start = Instant::now();
    let mut recovered = response_1.clone();
    xor_bytes(&mut recovered, &response_2);
    let recover_time = start.elapsed();
    println!("{:.3}ms", recover_time.as_secs_f64() * 1000.0);

    // Verify
    let correct = recovered == expected;
    println!();
    println!("  Correct: {}", correct);
    if !correct {
        eprintln!("  ERROR: recovered record does not match!");
        std::process::exit(1);
    }

    // Summary
    println!();
    println!("Performance Summary");
    println!("-------------------");
    println!("  Query generation:    {:.3}ms", query_time.as_secs_f64() * 1000.0);
    println!("  Server 1 compute:    {:.1}ms", server1_time.as_secs_f64() * 1000.0);
    println!("  Server 2 compute:    {:.1}ms", server2_time.as_secs_f64() * 1000.0);
    println!("  Client recovery:     {:.3}ms", recover_time.as_secs_f64() * 1000.0);
    println!();
    println!("Communication:");
    println!("  Client → each server: {} bytes (selection vector)", (count + 7) / 8);
    println!("  Each server → client: {} bytes (XOR'd response)", RECORD_SIZE);
    println!("  Total upload:         {} bytes", 2 * ((count + 7) / 8));
    println!("  Total download:       {} bytes ({:.1} KB)", 2 * RECORD_SIZE, 2.0 * RECORD_SIZE as f64 / 1024.0);
    println!();
    println!("  Overhead vs raw record: {:.1}x download ({} vs {} bytes)",
        (2 * RECORD_SIZE) as f64 / RECORD_SIZE as f64,
        2 * RECORD_SIZE, RECORD_SIZE);
    println!();
    println!("Trust model: two non-colluding servers.");
    println!("Server work: O(N × record_size) XOR per query.");
    println!("SimplePIR would reduce to single-server with similar server work but more complex crypto.");
}
