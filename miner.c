/*
 * Nonce Agent PoW Miner - Native C (keccak256 brute-force)
 * 
 * Compile: gcc -O3 -march=native -o nonce_miner miner.c -lpthread
 * Usage:   ./nonce_miner <challenge_hex> <difficulty_hex> <num_threads>
 * 
 * Outputs winning nonce to stdout on success.
 * 
 * Mining formula:
 *   keccak256(challenge[32] || nonce[32]) < difficulty
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <time.h>
#include <signal.h>
#include <unistd.h>

// ─── Keccak-256 implementation (FIPS 202 / Ethereum variant) ─────────────────
#define KECCAK_ROUNDS 24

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

static const int keccak_rotc[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
};

static const int keccak_piln[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
};

static inline uint64_t rotl64(uint64_t x, int y) {
    return (x << y) | (x >> (64 - y));
}

static void keccak_f1600(uint64_t st[25]) {
    uint64_t t, bc[5];
    for (int round = 0; round < KECCAK_ROUNDS; round++) {
        // Theta
        for (int i = 0; i < 5; i++)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5)
                st[j + i] ^= t;
        }
        // Rho Pi
        t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = keccak_piln[i];
            bc[0] = st[j];
            st[j] = rotl64(t, keccak_rotc[i]);
            t = bc[0];
        }
        // Chi
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++)
                bc[i] = st[j + i];
            for (int i = 0; i < 5; i++)
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        // Iota
        st[0] ^= keccak_rc[round];
    }
}

static void keccak256(const uint8_t *input, size_t len, uint8_t output[32]) {
    uint64_t st[25];
    memset(st, 0, sizeof(st));

    // Absorb (rate = 136 bytes for keccak-256)
    size_t rate = 136;
    size_t offset = 0;

    while (len >= rate) {
        for (size_t i = 0; i < rate / 8; i++)
            st[i] ^= ((uint64_t *)&input[offset])[i];
        keccak_f1600(st);
        offset += rate;
        len -= rate;
    }

    // Pad
    uint8_t temp[136];
    memset(temp, 0, rate);
    memcpy(temp, &input[offset], len);
    temp[len] = 0x01;  // Keccak padding (NOT SHA3 which uses 0x06)
    temp[rate - 1] |= 0x80;

    for (size_t i = 0; i < rate / 8; i++)
        st[i] ^= ((uint64_t *)temp)[i];
    keccak_f1600(st);

    // Squeeze
    memcpy(output, st, 32);
}

// ─── Mining ──────────────────────────────────────────────────────────────────

static volatile int found_solution = 0;
static uint64_t solution_nonce = 0;
static uint8_t g_challenge[32];
static uint8_t g_target[32];

typedef struct {
    int thread_id;
    int num_threads;
    uint64_t hashes_done;
} thread_arg_t;

// Compare hash < target (big-endian)
static inline int hash_lt_target(const uint8_t hash[32], const uint8_t target[32]) {
    for (int i = 0; i < 32; i++) {
        if (hash[i] < target[i]) return 1;
        if (hash[i] > target[i]) return 0;
    }
    return 0;
}

static void *mine_thread(void *arg) {
    thread_arg_t *ta = (thread_arg_t *)arg;
    uint8_t input[64];  // challenge(32) + nonce(32)
    uint8_t hash[32];
    
    memcpy(input, g_challenge, 32);
    
    // Each thread starts at a random offset, steps by num_threads
    srand(time(NULL) ^ (ta->thread_id * 1337));
    uint64_t nonce = ((uint64_t)rand() << 32) | rand();
    nonce = nonce * ta->num_threads + ta->thread_id;  // spread
    
    uint64_t count = 0;
    uint64_t report_interval = 1000000;
    
    while (!found_solution) {
        // Encode nonce as uint256 big-endian (first 24 bytes = 0, last 8 = nonce)
        memset(input + 32, 0, 24);
        for (int i = 0; i < 8; i++)
            input[56 + i] = (nonce >> (56 - i * 8)) & 0xFF;
        
        keccak256(input, 64, hash);
        
        if (hash_lt_target(hash, g_target)) {
            found_solution = 1;
            solution_nonce = nonce;
            break;
        }
        
        nonce += ta->num_threads;
        count++;
        
        if (count % report_interval == 0) {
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
        fprintf(stderr, "  challenge: 32-byte hex (64 chars, with or without 0x)\n");
        fprintf(stderr, "  difficulty: 32-byte hex target (hash must be < this)\n");
        fprintf(stderr, "  num_threads: default = CPU cores\n");
        return 1;
    }

    if (hex_to_bytes(argv[1], g_challenge, 32) != 0) {
        fprintf(stderr, "Error: invalid challenge hex (need 64 hex chars)\n");
        return 1;
    }
    if (hex_to_bytes(argv[2], g_target, 32) != 0) {
        fprintf(stderr, "Error: invalid difficulty hex (need 64 hex chars)\n");
        return 1;
    }

    int num_threads = argc > 3 ? atoi(argv[3]) : 4;
    if (num_threads < 1) num_threads = 1;
    if (num_threads > 64) num_threads = 64;

    fprintf(stderr, "Nonce Agent Miner (C native)\n");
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

    // Progress reporter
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

    // Output ONLY the nonce to stdout (for script consumption)
    printf("%lu\n", solution_nonce);
    return 0;
}
