# McEliece + PIR Proof of Concept

**Question:** Is private retrieval of 261KB Classic McEliece public keys practical via PIR?

## What this demonstrates

The full pipeline for post-quantum private key retrieval:

1. **Register:** Users generate McEliece keypairs, post `id = hash(pubkey)` + full 261KB pubkey on-chain (L2)
2. **Index:** PIR indexer reads events, verifies hash bindings, builds PIR database (append-only, index = registration order)
3. **Map:** Client downloads full id→index mapping (32B × N, small). Checks recipient exists locally.
4. **Query:** Client PIR-queries the indexer for the 261KB pubkey by index. Server doesn't learn which key.
5. **Verify:** Client checks `hash(retrieved_pubkey) == id`. Authenticated.
6. **Encapsulate:** `261KB pubkey → 96 byte ciphertext`. Ready for on-chain stealth payment.

## Binaries

```bash
# Benchmarks: McEliece sizes, keygen/encaps timing, database sizes
cargo run --release --bin bench

# Generate test database (100 McEliece keys, ~25MB)
cargo run --release --bin keygen -- --count 100 --output keys.db

# Encapsulate with a specific key (with verification)
cargo run --release --bin encaps -- --db keys.db --index 42 --verify

# Two-server XOR PIR demo (simplest baseline)
cargo run --release --bin pir -- --db keys.db --index 42

# End-to-end pipeline (Rust, XOR PIR)
cargo run --release --bin e2e -- --count 50 --target 42

# End-to-end with VIA-C FHE PIR (Python, requires via-spec)
python3 e2e_via.py --users 4 --target 2
```

## Key numbers (measured)

| Metric | Value |
|---|---|
| McEliece-348864 pubkey | 261,120 bytes (255 KB) |
| McEliece-348864 ciphertext | 96 bytes |
| Pubkey → ciphertext ratio | 2,720x reduction |
| Keygen time | ~99ms |
| Encapsulate time | ~0.02ms |
| XOR PIR (100 records) | 0.6ms server, 522KB download |
| VIA-C FHE PIR (1 chunk) | 9.3s server (Python ref, toy params) |
| Full e2e query time (50 users, XOR) | 1.1ms |

## The big-entry problem

Most PIR research benchmarks small records (32B-1KB). McEliece keys are 261KB each. See `PIR_BRIEF.md` for the detailed analysis, including:
- Normal PIR vs big-entry PIR distinction
- Realistic scale analysis (77K → 10M users)
- Sharding strategy (epoch + key-type + sidecar)
- Authentication via hash-based ID
- Full pipeline architecture
- Specific questions for PIR experts

## Dependencies

- Rust (edition 2021)
- `classic-mceliece-rust` v3 (McEliece-348864 variant)
- Python 3 + `via-spec` (for VIA-C FHE PIR demo, in `via-spec/` subdir)

## Related

- [Tiptoe (ePrint 2023/1438)](https://eprint.iacr.org/2023/1438) -- private web search using PIR + LHE at scale (360M docs)
- [VIA-C (ePrint 2025/2074)](https://eprint.iacr.org/2025/2074) -- communication-efficient single-server PIR
- [SimplePIR (Henzinger et al.)](https://eprint.iacr.org/2022/949) -- breakthrough server-efficient PIR
- [Sharded PIR for Ethereum (Atiia & Lee)](https://ethresear.ch/t/sharded-pir-design-for-the-ethereum-state/24552) -- epoch sharding, sidecar pattern
- [zkDragon: How We Go PQ Private](https://x.com/zkDragon/status/2024078012652687535) -- hash-ID + SimplePIR for Zcash
