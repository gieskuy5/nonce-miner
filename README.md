# Nonce Agent Miner (ERC-8004)

PoW miner for the Nonce Agent token on Base (chainId 8453).

**Contract:** `0xE7bADd12bdf070e925A55A98c981f3aBAB4f20cc`

## Mining Formula

```
keccak256(challenge || abi.encode(uint256(nonce))) < currentDifficulty
```

- `challenge` = `getChallenge(wallet)` — per-wallet, unstealable from mempool
- `currentDifficulty` = retargets every 2,016 mints (±4x clamped)
- Reward halves every 100,000 mints (currently 100 NONCE/mine)

## Setup

```bash
# Compile C miner (optimized)
gcc -O3 -march=native -o nonce_miner_v2 miner_v2.c -lpthread

# Install Python deps
pip install web3 eth-abi

# Configure wallet
cp config.example.json config.json
# Edit config.json with your wallet details

# Run
python3 mine.py
```

## Performance

| Threads | v1 (basic) | v2 (optimized) |
|---------|-----------|----------------|
| 2       | 0.9 MH/s  | 2.3 MH/s       |
| 4       | 1.6 MH/s  | 5.0 MH/s       |

v2 optimizations:
- Pre-computed keccak state (challenge absorbed once)
- Early-exit byte comparison on leading zeros
- Unrolled Rho+Pi permutation
- Counter-based nonce (better cache behavior)

## Architecture

- `miner_v2.c` — Native C keccak256 brute-force (multi-threaded)
- `mine.py` — Python wrapper: reads on-chain state, runs C miner, submits `mine(uint256)` tx
- `miner.c` — v1 (slower, kept for reference)

## Token Info

- Total supply: 21,000,000 NONCE
- Genesis: 5% (1.05M) · LP: 5% (1.05M) · Mining: 90% (18.9M)
- Halving: every 100,000 mints
- Swap fee: 1% to controller (Uniswap V4 hook)
- Soulbound Miner Agent NFT (tier based on NONCE balance)
