# For PIR Expert

## The problem

We want to privately retrieve Classic McEliece public keys (261KB each) from a database. The client should get one key without the server learning which key was requested.

## Numbers from our benchmarks

| N (keys) | DB size | Record size |
|---|---|---|
| 1,000 | 249 MB | 261,120 bytes |
| 10,000 | 2.4 GB | 261,120 bytes |
| 100,000 | 24.3 GB | 261,120 bytes |

## What we need to know

1. Can SimplePIR (or Spiral, FrodoPIR, etc.) handle 261KB records at 10K-100K scale?
2. Server computation per query? (seconds? milliseconds?)
3. Query size (client → server)?
4. Response size and overhead vs raw record size?
5. Client preprocessing / hint download cost?
6. Is GPU acceleration practical for this record size?
7. Does the PIR scheme's performance change significantly with 261KB vs the typical 1-256 byte records most PIR papers benchmark?

## This is NOT normal PIR

Most PIR research benchmarks small records (32B-1KB) with millions of records. The bottleneck is record count. Our problem is the opposite:

| | Normal PIR | Our problem |
|---|---|---|
| Record size | 32B - 1KB | **261,120 bytes** |
| Record count | 1M+ | 10K - 100K |
| Bottleneck | Number of records | Record size per query |
| Packing | Many records per FHE slot | Record >> slot size, must chunk |
| Server work scaling | O(N × small) | O(N × 261KB) |

**Most published PIR benchmarks are irrelevant to us.** We need benchmarks specifically with large (>100KB) records. This appears to be a gap in the literature -- no scheme has published numbers at 261KB record size.

Key questions specific to big-entry PIR:
- How does FHE ciphertext expansion scale with 261KB plaintext? (2x? 10x?)
- Can records be chunked across multiple ciphertext slots efficiently?
- Does server computation become memory-bound rather than compute-bound at this record size?
- Is there a scheme that's specifically designed or optimized for large records?

## Realistic scale

Stealth meta-addresses are the user base. Each registered user has one McEliece public key.

| Scale | N (users) | DB size | Notes |
|---|---|---|---|
| Today (Umbra) | 77K | ~19 GB | Current SA adoption |
| Near-term (wallet default) | 1M | ~243 GB | Kohaku/ERC-5564 becomes default |
| Long-term (ENS-scale) | 10M | ~2.4 TB | Mass adoption |

Not all users need McEliece. If only privacy-conscious users register McEliece (others use ML-KEM with 1.2KB keys), the McEliece PIR database may be a fraction of total registrations.

## Sharding considerations

A single monolithic PIR database at 243GB-2.4TB is impractical. Following the sharded PIR design (Atiia & Lee, ethresear.ch March 2026):

**Sidecar pattern:**
- Main engine: bulk of registered keys, preprocessed (updated periodically, e.g., daily)
- Sidecar: newly registered keys since last preprocessing (small, queried with a lighter scheme)
- Client queries both in parallel

**Sharding by registration epoch:**
- Shard 0: keys registered before epoch T0 (frozen, fully preprocessed, cheapest queries)
- Shard 1: keys registered T0-T1 (preprocessed, stable)
- Shard N: recent registrations (sidecar, no preprocessing)
- Client queries the right shard based on when the recipient registered

**Sharding by key type:**
- McEliece shard: 261KB records (our problem)
- ML-KEM shard: 1.2KB records (standard PIR, well-benchmarked)
- Clients query both with decoy queries to hide which shard they actually need

**Our preliminary analysis (needs expert validation):**

*Preprocessing threshold:* Our two-server XOR PIR (no preprocessing) scales linearly: 0.6ms for 100 records, ~460ms for 77K, ~6s for 1M, ~60s for 10M. Beyond ~1M records, preprocessing or sharding appears necessary for sub-second queries.

*Epoch sharding:* At current growth (~77K registrations/year), monthly shards = ~6.5K records = ~1.6GB each. Manageable. Annual shards = ~19GB. The effective DB per query is one shard, not the whole history.

*Frozen vs live shards:* Frozen (historical) shards benefit from preprocessing -- hint/setup cost paid once, amortized over many queries. Live shard (sidecar) changes too fast for preprocessing; use a server-stateless scheme there.

*Decoy cost:* Each additional shard queried = one full PIR query. For 3 shards (McEliece + ML-KEM + recent): 3x server compute. Communication overhead is small (~1KB per shard). Server compute is the bottleneck.

*FHE ciphertext expansion:* VIA-C toy demo: 68-byte answer for 8-byte record = 8.5x. For 261KB across ~1,020 FHE slots, expansion depends on batching strategy. Expert should estimate.

*PIR vs download break-even:* Downloading a 1.6GB monthly shard at 100Mbps = ~13s. Our XOR PIR at 6.5K records = ~40ms server compute. PIR wins comfortably at monthly shard size. Break-even: PIR stops being worthwhile when server compute > download time. For XOR PIR this happens at ~2M records (~500GB). For FHE-PIR (slower per query), the threshold is lower -- need expert estimate.

## Authentication of retrieved keys

**Critical:** The PIR server must not be able to substitute a fake public key. If the client encrypts to a wrong key, funds are lost.

**Our proposed approach:** Hash commitment on-chain. When a user registers their McEliece key, they post `id = hash(pubkey)` on-chain (32 bytes). After PIR retrieval, client verifies `hash(retrieved_key) == id`. This is the same hash-based ID that zkDragon proposes.

The PIR hides WHICH key the client requested. The on-chain hash lets the client verify the response is authentic. No Merkle proofs needed in the PIR response itself.

The hash ID serves triple duty: short address (32B), PIR query key, and authentication. On-chain registry: `id = hash(pubkey) → registered`. PIR server: `id → 261KB pubkey`. Client: retrieve by ID, verify hash.

**Note:** This is keyword-based PIR (query by key, not index). Some schemes support this natively (e.g., ChalametPIR with Binary Fuse Filters). Others need an index lookup first. 

**Question for expert:** Does authenticated PIR add value over hash-check? And: keyword-based vs index-based PIR for this use case -- which is more efficient at 261KB records?

**Remaining questions for the expert:**
- For 261KB records at 1.6GB per shard: what's the actual server compute with a lattice-based FHE scheme (not our toy XOR baseline)?
- Is the epoch-sharded approach standard, or are there better sharding strategies for append-only key registries?
- What's the minimum number of records per shard to make FHE-PIR worthwhile vs just downloading the shard?
- For McEliece specifically: is there a way to exploit the algebraic structure of the public key to compress it within the PIR scheme?

## Context

Classic McEliece has the smallest ciphertext (96 bytes) of any PQ KEM but the largest public key (261KB). If PIR makes key retrieval practical, McEliece becomes viable for post-quantum privacy on Ethereum -- saving 6x per on-chain payment vs ML-KEM (1,088 bytes).

Three independent groups are converging on PIR for PQ key retrieval: us (PSE/EF), Tachyon (Zcash), and the Zcash team (zkDragon's hash-ID + SimplePIR proposal).

## Test database

`keys.db` contains 100 McEliece-348864 public keys (24.9 MB). Format: flat binary, each record is exactly 261,120 bytes. `keys.db.meta` has the metadata.

Run `cargo run --release --bin bench` to reproduce the numbers.

## Basic PIR demo included

`cargo run --release --bin pir -- --db keys.db --index 42` runs a two-server XOR PIR demo. N=100: server compute ~0.6ms, 2x download overhead. This is the simplest baseline -- your scheme should beat it on trust model (single server) while staying competitive on performance.
