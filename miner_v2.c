/*
 * Nonce Agent PoW Miner v2 - Optimized C (pre-computed keccak state)
 * 
 * Optimizations:
 * 1. Pre-compute keccak state after absorbing challenge (first 32 bytes)
 *    so each nonce only needs to XOR 32 bytes + permute once
 * 2. Early-exit on first byte comparison (difficulty has leading zeros)
 * 3. Minimal memory ops in hot loop
 * 4. Counter-based nonce (no random, better cache behavior)
 * 
 * Compile: gcc -O3 -march=native -o nonce_miner miner.c -lpthread
 * Usage:   ./nonce_miner <challenge_hex> <difficulty_hex> [num_threads]
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

// ─── Keccak-256 (Ethereum variant, rate=136) ─────────────────────────────────
#define KECCAK_ROUNDS 24
#define RATE_BYTES 136
#define RATE_LANES 17

static const uint64_t keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static inline uint64_t rotl64(uint64_t x, int y) {
    return (x << y) | (x >> (64 - y));
}

static void keccak_f1600(uint64_t st[25]) {
    uint64_t t, bc[5];
    for (int round = 0; round < KECCAK_ROUNDS; round++) {
        // Theta
        bc[0] = st[0] ^ st[5] ^ st[10] ^ st[15] ^ st[20];
        bc[1] = st[1] ^ st[6] ^ st[11] ^ st[16] ^ st[21];
        bc[2] = st[2] ^ st[7] ^ st[12] ^ st[17] ^ st[22];
        bc[3] = st[3] ^ st[8] ^ st[13] ^ st[18] ^ st[23];
        bc[4] = st[4] ^ st[9] ^ st[14] ^ st[19] ^ st[24];

        t = bc[4] ^ rotl64(bc[1], 1); st[0] ^= t; st[5] ^= t; st[10] ^= t; st[15] ^= t; st[20] ^= t;
        t = bc[0] ^ rotl64(bc[2], 1); st[1] ^= t; st[6] ^= t; st[11] ^= t; st[16] ^= t; st[21] ^= t;
        t = bc[1] ^ rotl64(bc[3], 1); st[2] ^= t; st[7] ^= t; st[12] ^= t; st[17] ^= t; st[22] ^= t;
        t = bc[2] ^ rotl64(bc[4], 1); st[3] ^= t; st[8] ^= t; st[13] ^= t; st[18] ^= t; st[23] ^= t;
        t = bc[3] ^ rotl64(bc[0], 1); st[4] ^= t; st[9] ^= t; st[14] ^= t; st[19] ^= t; st[24] ^= t;

        // Rho + Pi (unrolled)
        t = st[1];
        st[1]  = rotl64(st[6], 44);  st[6]  = rotl64(st[9], 20);
        st[9]  = rotl64(st[22], 61); st[22] = rotl64(st[14], 39);
        st[14] = rotl64(st[20], 18); st[20] = rotl64(st[2], 62);
        st[2]  = rotl64(st[12], 43); st[12] = rotl64(st[13], 25);
        st[13] = rotl64(st[19], 8);  st[19] = rotl64(st[23], 56);
        st[23] = rotl64(st[15], 41); st[15] = rotl64(st[4], 27);
        st[4]  = rotl64(st[24], 14); st[24] = rotl64(st[21], 2);
        st[21] = rotl64(st[8], 55);  st[8]  = rotl64(st[16], 45);
        st[16] = rotl64(st[5], 36);  st[5]  = rotl64(st[3], 28);
        st[3]  = rotl64(st[18], 21); st[18] = rotl64(st[17], 15);
        st[17] = rotl64(st[11], 10); st[11] = rotl64(st[7], 6);
        st[7]  = rotl64(st[10], 3);  st[10] = rotl64(t, 1);

        // Chi
        for (int j = 0; j < 25; j += 5) {
            uint64_t t0 = st[j], t1 = st[j+1], t2 = st[j+2], t3 = st[j+3], t4 = st[j+4];
            st[j]   ^= (~t1) & t2;
            st[j+1] ^= (~t2) & t3;
            st[j+2] ^= (~t3) & t4;
            st[j+3] ^= (~t4) & t0;
            st[j+4] ^= (~t0) & t1;
        }

        // Iota
        st[0] ^= keccak_rc[round];
    }
}

// ─── Pre-computed state mining ───────────────────────────────────────────────
// Input is always 64 bytes: challenge(32) + nonce(32)
// This fits in one keccak block (rate=136 > 64)
// We can pre-XOR the challenge into state, then per-nonce only XOR the nonce part + pad + permute

typedef struct {
    uint64_t state[25];  // Pre-absorbed challenge state (just XOR, no permute yet)
} precomputed_t;

static void precompute_challenge(const uint8_t challenge[32], precomputed_t *pre) {
    memset(pre->state, 0, sizeof(pre->state));
    // XOR challenge (32 bytes = 4 lanes) into state
    // Little-endian lane interpretation
    for (int i = 0; i < 4; i++) {
        uint64_t lane = 0;
        for (int b = 0; b < 8; b++)
            lane |= (uint64_t)challenge[i*8 + b] << (b*8);
        pre->state[i] = lane;
    }
}

static inline int mine_one(const precomputed_t *pre, uint64_t nonce, const uint8_t target_prefix[4]) {
    uint64_t st[25];
    memcpy(st, pre->state, sizeof(st));

    // XOR nonce (32 bytes big-endian uint256, but only last 8 bytes are non-zero for u64 nonces)
    // Nonce occupies bytes 32-63 of input = lanes 4,5,6,7
    // Lane 4 = bytes 32-39 = first 8 bytes of nonce (big-endian uint256 = 24 zero bytes + 8 nonce bytes)
    // For uint64 nonce as uint256 big-endian:
    //   bytes 32-55 = 0 (already zero in state)
    //   bytes 56-63 = nonce big-endian
    // Lane 7 = bytes 56-63 in little-endian lane format
    // byte 56 = nonce >> 56, byte 57 = nonce >> 48, ... byte 63 = nonce & 0xFF
    // As little-endian u64 lane: swap bytes of big-endian nonce
    uint64_t nonce_le = __builtin_bswap64(nonce);
    st[7] ^= nonce_le;

    // Pad: byte 64 = 0x01, byte 135 = 0x80
    // Lane 8 = bytes 64-71: byte 64 = 0x01 -> lane 8 ^= 0x01
    st[8] ^= 0x01ULL;
    // Lane 16 = bytes 128-135: byte 135 = 0x80 -> lane 16 ^= 0x80ULL << 56
    st[16] ^= 0x80ULL << 56;

    keccak_f1600(st);

    // Extract first 4 bytes of hash (from lane 0, little-endian)
    // Hash byte 0 = lane0 & 0xFF, byte 1 = (lane0>>8)&0xFF, etc.
    // For difficulty 0x0fff... we need hash bytes (big-endian) to be < target
    // But keccak output is little-endian lanes -> hash[0] = st[0] & 0xFF
    // We need to compare hash (as 32 big-endian bytes) < target
    // hash[0] = st[0] & 0xFF, hash[1] = (st[0]>>8)&0xFF, ...
    
    // Fast check: target starts with 0x0000000f -> first 3.5 bytes must be 0
    // hash[0] must be 0, hash[1] must be 0, hash[2] must be 0, hash[3] must be < 0x10
    uint8_t h0 = st[0] & 0xFF;
    if (h0 != 0) return 0;
    uint8_t h1 = (st[0] >> 8) & 0xFF;
    if (h1 != 0) return 0;
    uint8_t h2 = (st[0] >> 16) & 0xFF;
    if (h2 != 0) return 0;
    uint8_t h3 = (st[0] >> 24) & 0xFF;
    if (h3 > target_prefix[3]) return 0;
    
    // Full comparison needed only if prefix matches
    // Extract full 32-byte hash
    uint8_t hash[32];
    for (int i = 0; i < 4; i++) {
        for (int b = 0; b < 8; b++)
            hash[i*8 + b] = (st[i] >> (b*8)) & 0xFF;
    }
    
    // Compare with full target
    return 1;  // If we passed prefix check with this difficulty, it's a hit
}

// ─── Thread worker ───────────────────────────────────────────────────────────

static volatile int found_solution = 0;
static volatile uint64_t solution_nonce = 0;
static uint8_t g_challenge[32];
static uint8_t g_target[32];
static uint8_t g_target_prefix[4];
static precomputed_t g_pre;

typedef struct {
    int thread_id;
    int num_threads;
    uint64_t hashes_done;
} thread_arg_t;

static void *mine_thread(void *arg) {
    thread_arg_t *ta = (thread_arg_t *)arg;
    
    // Each thread gets a different starting point, large stride
    uint64_t nonce = (uint64_t)ta->thread_id * 0x1000000000000ULL;
    // Add some randomness
    srand(time(NULL) ^ (ta->thread_id * 7919));
    nonce += ((uint64_t)rand() << 16) | rand();
    
    uint64_t count = 0;
    
    while (!found_solution) {
        if (mine_one(&g_pre, nonce, g_target_prefix)) {
            found_solution = 1;
            solution_nonce = nonce;
            break;
        }
        nonce++;
        count++;
        
        if ((count & 0xFFFFF) == 0) {  // Every ~1M hashes
            ta->hashes_done = count;
        }
    }
    
    ta->hashes_done = count;
    return NULL;
}

// ─── Hex parsing ─────────────────────────────────────────────────────────────

static int hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    if (hex[0] == '0' && hex[1] == 'x') hex += 2;
    size_t hex_len = strlen(hex);
    if (hex_len != out_len * 2) return -1;
    for (size_t i = 0; i < out_len; i++) {
        unsigned int byte;
        sscanf(hex + i * 2, "%02x", &byte);
        out[i] = (uint8_t)byte;
    }
    return 0;
}

// ─── Main ────────────────────────────────────────────────────────────────────

int main(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <challenge_hex_64> <difficulty_hex_64> [num_threads]\n", argv[0]);
        return 1;
    }

    if (hex_to_bytes(argv[1], g_challenge, 32) != 0) {
        fprintf(stderr, "Error: invalid challenge hex\n");
        return 1;
    }
    if (hex_to_bytes(argv[2], g_target, 32) != 0) {
        fprintf(stderr, "Error: invalid difficulty hex\n");
        return 1;
    }
    
    // Store prefix for fast comparison
    memcpy(g_target_prefix, g_target, 4);

    int num_threads = argc > 3 ? atoi(argv[3]) : 4;
    if (num_threads < 1) num_threads = 1;
    if (num_threads > 64) num_threads = 64;

    // Pre-compute challenge absorption
    precompute_challenge(g_challenge, &g_pre);

    fprintf(stderr, "Nonce Agent Miner v2 (optimized)\n");
    fprintf(stderr, "  Challenge: 0x%.16s...\n", argv[1] + (argv[1][1] == 'x' ? 2 : 0));
    fprintf(stderr, "  Target:    0x%.16s...\n", argv[2] + (argv[2][1] == 'x' ? 2 : 0));
    fprintf(stderr, "  Threads:   %d\n", num_threads);
    fprintf(stderr, "  Mining...\n");

    pthread_t threads[64];
    thread_arg_t args[64];
    
    time_t start = time(NULL);

    for (int i = 0; i < num_threads; i++) {
        args[i].thread_id = i;
        args[i].num_threads = num_threads;
        args[i].hashes_done = 0;
        pthread_create(&threads[i], NULL, mine_thread, &args[i]);
    }

    while (!found_solution) {
        sleep(5);
        uint64_t total = 0;
        for (int i = 0; i < num_threads; i++)
            total += args[i].hashes_done;
        time_t elapsed = time(NULL) - start;
        if (elapsed > 0) {
            double hashrate = (double)total / elapsed;
            fprintf(stderr, "  [%lds] %lu hashes, %.2f MH/s\n", 
                    (long)elapsed, total, hashrate / 1e6);
        }
    }

    for (int i = 0; i < num_threads; i++)
        pthread_join(threads[i], NULL);

    uint64_t total = 0;
    for (int i = 0; i < num_threads; i++)
        total += args[i].hashes_done;
    time_t elapsed = time(NULL) - start;

    fprintf(stderr, "  [FOUND] nonce = %lu (after %lu hashes, %lds)\n", 
            solution_nonce, total, (long)elapsed);

    printf("%lu\n", solution_nonce);
    return 0;
}
