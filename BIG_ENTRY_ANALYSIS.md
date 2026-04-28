# Why Standard PIR Fails for 261KB Records

*Detailed technical analysis of the big-entry problem.*

---

## The mismatch

RLWE-based PIR schemes (VIA-C, Spiral, SealPIR, YPIR) encrypt data inside polynomial rings. Each response ciphertext carries one polynomial of degree `n2` with coefficients mod `p`. The response capacity is:

```
response_capacity = n2 × log2(p) bits per ciphertext
```

**VIA-C realistic params:** n2=512, p=16 → 512 × 4 = 2,048 bits = **256 bytes per ciphertext**

**McEliece pubkey:** 261,120 bytes = 2,089,960 bits

**Chunks needed:** 261,120 / 256 = **1,020 ciphertexts** to carry one McEliece key.

Standard PIR returns ONE ciphertext per query. To get a full key: 1,020 queries.

## Why not increase n2?

n2 is the response ring dimension. Making it larger increases response capacity but:

1. **Ring operations scale O(n2 × log n2).** NTT (the core operation) at n2=512 is fast. At n2=261,120 it's ~500x slower per operation.
2. **Ciphertext size grows with n2.** Each RLWE ciphertext = 2 × n2 × ceil(log2(q)) bits. At n2=512, q~2^23: ciphertext ≈ 3KB. At n2=261,120: ciphertext ≈ 1.5MB. The communication advantage of PIR vanishes.
3. **Security parameters are tied to n2.** The RLWE hardness assumption requires n2 to be a power of 2 (for NTT). The nearest power of 2 above 261,120 is 262,144 = 2^18. Possible but the noise budget and modulus chain must be redesigned.
4. **Memory:** Server-side polynomial multiplication at n2=2^18 uses significant RAM per operation.

**Bottom line:** You can't just set n2=261,120. The ring dimension is a security and efficiency parameter, not a capacity knob.

## Why not increase p?

p is the plaintext modulus. Larger p = more bits per coefficient.

| p | Bits/coeff | Bytes/record (n2=512) | Chunks per McEliece key |
|---|---|---|---|
| 16 | 4 | 256 | 1,020 |
| 256 | 8 | 512 | 510 |
| 65,536 | 16 | 1,024 | 255 |
| 2^32 | 32 | 2,048 | 128 |

Even at p=2^32, you still need 128 ciphertexts per key. And increasing p:
1. **Increases noise growth.** Each homomorphic operation adds noise proportional to p. Larger p → faster noise growth → need larger modulus q → larger ciphertexts → more communication.
2. **Reduces the number of homomorphic operations possible.** The "depth" of the computation is limited by the noise budget. Larger p eats into that budget.
3. **Increases server computation.** Polynomial arithmetic mod q grows with q, which must grow with p.

**Bottom line:** Increasing p helps (128 vs 1,020 chunks) but doesn't eliminate the problem. And it increases server cost per chunk.

## The fundamental constraint

In RLWE-based PIR, the response is bounded by the ring:

```
max_response_per_query ≈ n2 × log2(p) / 8 bytes
```

For any reasonable security parameters (n2 ≤ 4096, p ≤ 2^32):

```
max_response ≤ 4096 × 32 / 8 = 16,384 bytes = 16KB per query
```

McEliece key = 261KB. Even at maximum parameters: **at least 16 queries per key.**

This is not a VIA-C limitation. It's fundamental to RLWE-based PIR.

## Server work is irreducible

Regardless of how we structure the database, the server must process:

```
server_work = N_records × record_size per query
```

For N=77K stealth meta-addresses × 261KB each:

```
server_work = 77,000 × 261,120 = ~19 GB of data per query
```

If the server processes at 10 GB/s (memory bandwidth limited), that's **~2 seconds per query**. This is for ONE query. If we need 16-1,020 queries per key, it's 32s-2,040s.

**With batch/row retrieval** (retrieving all chunks in one pass), the server work stays at ~19GB per query but produces all chunks at once. The total work is the same, the communication increases (16+ ciphertexts in the response), but the client gets the full key in one round.

## What could work

### 1. Row retrieval (most promising)

Restructure the database as N rows × M columns, where each row = one full McEliece key split across M cells. The PIR query selects a row. The server returns all M cells (as M ciphertexts).

```
Database layout:
  Row 0: [chunk_0_0, chunk_0_1, ..., chunk_0_M]  ← user 0's key
  Row 1: [chunk_1_0, chunk_1_1, ..., chunk_1_M]  ← user 1's key
  ...
  Row N: [chunk_N_0, chunk_N_1, ..., chunk_N_M]  ← user N's key

Query: "give me row i" → server returns M ciphertexts
```

Server work: still O(N × 261KB). But done in ONE query, not 1,020.

Communication: M × ciphertext_size. At M=128, ciphertext=3KB: **384KB response**. Reasonable.

**Status:** Not a standard mode in most PIR implementations. Needs custom implementation or scheme modification. But architecturally sound.

### 2. Multiple parallel queries

Send 1,020 independent PIR queries (one per chunk). Each query hides which row it targets. The server processes all 1,020 queries.

Server work: 1,020 × O(N × 256B) = O(N × 261KB). Same total work as row retrieval.

Communication: 1,020 × query_size + 1,020 × response_size. Much more than row retrieval.

**Status:** Works with any PIR scheme out of the box. Expensive in communication. Server can pipeline the queries.

### 3. Hybrid: download shard + PIR within shard

With epoch sharding (monthly), each shard has ~6.5K records × 261KB = ~1.6GB.

At 1.6GB, downloading the entire shard takes ~13s at 100Mbps. PIR within the shard takes ~0.16s (our XOR PIR measurement, linear scaling). PIR wins.

But: client must PIR-query the right shard. If the sharding is by registration time, and the client knows when the recipient registered (from the id mapping), the client knows which shard to query.

**Status:** Works today with our existing XOR PIR. For FHE-based single-server PIR, the shard reduces server work from 19GB to 1.6GB per query.

### 4. Preprocessing + frozen shards

For frozen historical shards: precompute hints (SimplePIR-style). The hint is large but downloaded once. Per-query server work becomes a matrix-vector multiply, which is GPU-friendly.

The hint size for a 1.6GB shard with n=2048 LWE dimension: ~n × shard_size = 2048 × 1.6GB = 3.2TB. **Way too large.**

With smarter schemes (Spiral, YPIR): hint is smaller but still proportional to database size.

**Status:** Hint size is the blocker for large-record databases. Needs a hintless scheme for our use case.

## Summary

| Approach | Server work per key | Communication | Rounds | Status |
|---|---|---|---|---|
| Standard PIR (per-chunk) | O(N × 261KB) × 1,020 queries | 1,020 × (query + response) | 1,020 | Works but very expensive |
| Row retrieval PIR | O(N × 261KB) × 1 query | 1 query + M responses | 1 | Needs custom implementation |
| Sharded + XOR PIR | O(N_shard × 261KB) × 1 query | 2 × 261KB per server | 1 | Works today, needs 2 servers |
| Sharded + hintless FHE PIR | O(N_shard × 261KB) × 1 query | 1 query + ~few MB response | 1 | Needs FHE PIR expert |

## What the PIR expert needs to evaluate

1. **Row retrieval mode:** Can VIA-C (or Spiral, YPIR) be modified to return a full row (M ciphertexts) in one query? What's the cost?
2. **Hintless schemes for large records:** SimplePIR hints are impractical at 261KB records. Which hintless scheme works best?
3. **GPU acceleration:** The server work is a matrix-vector multiply over the database. How much does GPU help at 1.6GB (sharded) and 19GB (full)?
4. **The break-even:** At what shard size is it cheaper to just download the whole shard rather than PIR-query it?

## Measured data from our PoC

| Experiment | Result |
|---|---|
| XOR PIR, 100 records × 261KB | 0.6ms server (per server) |
| XOR PIR, extrapolated 77K records | ~460ms per server |
| XOR PIR, extrapolated 1M records | ~6s per server |
| VIA-C toy, 1 chunk (8 bytes) | 9.3s server (Python, unoptimized) |
| VIA-C realistic extrapolation | C++ would be 100-1000x faster → ~10-100ms per chunk |
| VIA-C, 1,020 chunks serial | ~10-100s (C++, estimated) |
| VIA-C, row retrieval (if supported) | ~10-100ms (same server work, one round) |
