#!/usr/bin/env python3
"""End-to-end McEliece + VIA-C PIR demo.

Shows the full pipeline with FHE-based PIR. Uses VIA-C toy params for speed,
reports what realistic params would cost.

Key insight: one 261KB McEliece key = ~1,020 VIA-C records (at realistic params)
or ~8,160 records (at toy params). This is the "big entry" problem.

Usage: python3 e2e_via.py [--users N] [--target T]
"""

import hashlib
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "via-spec"))

from pir.primitives.sampling import DeterministicSampler
from pir.via_c import Client, Server, TOY_PARAMS, TOY_I, TOY_J, TOY_CK_BASE, TOY_CK_DEPTH
from pir.via_c.sizes import query_size_bits, answer_size_bits

MCELIECE_PK_SIZE = 261120  # bytes
MCELIECE_CT_SIZE = 96      # bytes


def compute_id(pubkey: bytes) -> bytes:
    """id = SHA256(pubkey), 32 bytes."""
    return hashlib.sha256(pubkey).digest()


def chunk_key(pubkey: bytes, chunk_size: int) -> list[list[int]]:
    """Split a McEliece pubkey into VIA-C compatible records.

    Each record = chunk_size coefficients mod p (4 bits each = chunk_size/2 bytes).
    """
    bytes_per_record = chunk_size * 4 // 8  # n2 coefficients × 4 bits / 8
    records = []
    for offset in range(0, len(pubkey), bytes_per_record):
        chunk = pubkey[offset:offset + bytes_per_record]
        # Pad if needed
        chunk = chunk + b'\x00' * (bytes_per_record - len(chunk))
        # Convert bytes to mod-p coefficients (p=16, 4 bits each)
        coeffs = []
        for byte in chunk:
            coeffs.append(byte & 0x0F)        # low nibble
            coeffs.append((byte >> 4) & 0x0F)  # high nibble
        records.append(coeffs[:chunk_size])
    return records


def unchunk_key(records: list[list[int]], total_bytes: int) -> bytes:
    """Reconstruct McEliece pubkey from VIA-C records."""
    result = bytearray()
    for record in records:
        for i in range(0, len(record), 2):
            low = record[i] & 0x0F
            high = record[i + 1] & 0x0F if i + 1 < len(record) else 0
            result.append(low | (high << 4))
    return bytes(result[:total_bytes])


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--users", type=int, default=10, help="Number of users (default 10)")
    parser.add_argument("--target", type=int, default=3, help="Target user index")
    args = parser.parse_args()

    n_users = args.users
    target = args.target
    params = TOY_PARAMS
    n2 = params.n2  # coefficients per record
    p = params.p
    d = params.n1 // params.n2  # slots per cell

    bytes_per_record = n2 * 4 // 8  # 4 bits per coefficient
    chunks_per_key = (MCELIECE_PK_SIZE + bytes_per_record - 1) // bytes_per_record

    # Realistic params comparison
    realistic_n2 = 512
    realistic_bytes_per_record = realistic_n2 * 4 // 8  # = 256 bytes
    realistic_chunks = (MCELIECE_PK_SIZE + realistic_bytes_per_record - 1) // realistic_bytes_per_record

    print("McEliece + VIA-C PIR: End-to-End Demo")
    print("=" * 50)
    print(f"  Users: {n_users}")
    print(f"  Target: user #{target}")
    print(f"  McEliece pubkey: {MCELIECE_PK_SIZE} bytes")
    print(f"  VIA-C record size: {bytes_per_record} bytes (toy, n2={n2}, p={p})")
    print(f"  Chunks per McEliece key: {chunks_per_key} (toy)")
    print(f"  Realistic: {realistic_bytes_per_record} bytes/record, {realistic_chunks} chunks/key")
    print()

    # =========================================================================
    # PHASE 1: REGISTRATION (simulate McEliece keys with random data)
    # =========================================================================
    print("Phase 1: Registration")
    t0 = time.perf_counter()

    user_keys = []
    user_ids = []
    for i in range(n_users):
        pk = os.urandom(MCELIECE_PK_SIZE)  # simulate McEliece pubkey
        uid = compute_id(pk)
        user_keys.append(pk)
        user_ids.append(uid)

    print(f"  Generated {n_users} simulated McEliece keys in {time.perf_counter() - t0:.2f}s")
    print(f"  Target id: {user_ids[target][:8].hex()}...")
    print()

    # =========================================================================
    # PHASE 2: ID MAPPING CHECK
    # =========================================================================
    print("Phase 2: ID mapping check")
    recipient_id = user_ids[target]

    # Client downloads full mapping and checks locally
    mapping_size = n_users * 32
    found_index = None
    for i, uid in enumerate(user_ids):
        if uid == recipient_id:
            found_index = i
            break

    print(f"  Mapping size: {mapping_size} bytes ({mapping_size/1024:.1f} KB)")
    if found_index is not None:
        print(f"  Recipient found at index {found_index}")
    else:
        print(f"  Recipient NOT FOUND -- cannot proceed")
        return
    print()

    # =========================================================================
    # PHASE 3: PIR RETRIEVAL (one chunk via VIA-C)
    # =========================================================================
    print("Phase 3: PIR retrieval (VIA-C, one chunk demo)")

    # Build VIA-C database from target user's first chunk only (for demo speed)
    # In production: database has all users × all chunks
    target_chunks = chunk_key(user_keys[target], n2)

    # Build a small database: n_users entries, each is one chunk (the first chunk of each key)
    all_first_chunks = []
    for i in range(n_users):
        chunks = chunk_key(user_keys[i], n2)
        all_first_chunks.append(chunks[0])

    # VIA-C database layout: I rows × J cols × d slots
    # We need at least n_users entries. I × J × d >= n_users.
    I = TOY_I
    J = TOY_J
    total_slots = I * J * d

    # Pad database to fill I×J×d entries
    database = list(all_first_chunks[:total_slots])
    while len(database) < total_slots:
        database.append([0] * n2)

    # Ensure target fits
    if target >= total_slots:
        print(f"  WARNING: target {target} >= total slots {total_slots}, adjusting to 0")
        target = 0

    # Run VIA-C
    client = Client(params)
    setup_sampler = DeterministicSampler(b"e2e-setup")

    t0 = time.perf_counter()
    pp = client.setup(setup_sampler, I, J, TOY_CK_BASE, TOY_CK_DEPTH)
    setup_time = time.perf_counter() - t0

    server = Server(database, pp)

    q_sampler = DeterministicSampler(b"e2e-query-0")
    t0 = time.perf_counter()
    query = client.query(target, q_sampler)
    query_time = time.perf_counter() - t0

    t0 = time.perf_counter()
    answer = server.answer(query)
    answer_time = time.perf_counter() - t0

    t0 = time.perf_counter()
    recovered = client.recover(answer)
    recover_time = time.perf_counter() - t0

    # Verify
    correct = recovered == database[target]

    q_size = query_size_bits(params, I, J)
    a_size = answer_size_bits(params)

    print(f"  Setup:   {setup_time*1000:.1f}ms")
    print(f"  Query:   {query_time*1000:.1f}ms")
    print(f"  Answer:  {answer_time:.2f}s (server compute)")
    print(f"  Recover: {recover_time*1000:.3f}ms")
    print(f"  Correct: {correct}")
    print(f"  Query size:  {(q_size['total_bits']+7)//8} bytes")
    print(f"  Answer size: {(a_size['total_bits']+7)//8} bytes")
    print()

    # =========================================================================
    # PHASE 4: EXTRAPOLATION FOR FULL KEY
    # =========================================================================
    print("Phase 4: Cost extrapolation for full 261KB key")
    print(f"  Chunks needed: {chunks_per_key} (toy) / {realistic_chunks} (realistic)")
    print(f"  Per-chunk server time: {answer_time:.2f}s")
    print(f"  Full key (toy, serial):     {answer_time * chunks_per_key:.0f}s ({answer_time * chunks_per_key / 60:.1f} min)")
    print(f"  Full key (realistic, serial): ~{realistic_chunks} chunks × server_time")
    print()
    print("  NOTE: This is toy Python reference. C++ would be 100-1000x faster.")
    print("  NOTE: Chunks can be batched/parallelized, not necessarily serial.")
    print(f"  NOTE: With batch PIR (retrieve full row), cost may be ~1 query, not {chunks_per_key}.")
    print()

    # =========================================================================
    # PHASE 5: VERIFY AND ENCAPSULATE (simulated)
    # =========================================================================
    print("Phase 5: Verification")
    if correct:
        print(f"  First chunk matches -- hash verification would use all {chunks_per_key} chunks")
        print(f"  After full retrieval: hash(reassembled_key) == id → authenticate")
        print(f"  Then: encapsulate(261KB pubkey) → {MCELIECE_CT_SIZE}B ciphertext")
    print()

    # =========================================================================
    # SUMMARY
    # =========================================================================
    print("Summary")
    print("=" * 50)
    print(f"  This demo retrieved 1 of {chunks_per_key} chunks via FHE-PIR (VIA-C).")
    print(f"  A full McEliece key retrieval needs all {chunks_per_key} chunks.")
    print()
    print("  The big-entry PIR problem:")
    print(f"    Standard PIR record: {bytes_per_record} bytes")
    print(f"    McEliece pubkey:     {MCELIECE_PK_SIZE} bytes ({MCELIECE_PK_SIZE/bytes_per_record:.0f}x larger)")
    print(f"    → Need row-retrieval PIR or {chunks_per_key} individual queries")
    print()
    print("  What a PIR expert should evaluate:")
    print("    - Row-retrieval mode (one query → full row = one McEliece key)")
    print("    - Batch PIR (multiple queries amortized)")
    print("    - Larger ring dimension to pack more data per record")
    print("    - C++ implementation speed (100-1000x over this Python ref)")


if __name__ == "__main__":
    main()
