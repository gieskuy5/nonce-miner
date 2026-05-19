#!/usr/bin/env python3
"""
Nonce Agent (ERC-8004) PoW Miner on Base
Contract: 0xE7bADd12bdf070e925A55A98c981f3aBAB4f20cc
Chain: Base (8453)

Mining formula:
  keccak256(challenge || abi.encode(uint256(nonce))) < currentDifficulty

challenge = getChallenge(wallet) -> bytes32 (per-wallet, unstealable)
target = currentDifficulty -> uint256
"""

import sys
import os
import json
import time
import random
import struct
import multiprocessing
from concurrent.futures import ProcessPoolExecutor, as_completed
from web3 import Web3
from eth_abi import encode

sys.stdout.reconfigure(line_buffering=True)

# ─── Config ───────────────────────────────────────────────────────────────────
CONTRACT = "0xE7bADd12bdf070e925A55A98c981f3aBAB4f20cc"
WALLET = "0x69083D13C7767231EF2eAa0676F04F61b6F08a13"

with open("/root/BOT/documents/nft_wallet.json") as f:
    _wallet_data = json.load(f)
    PRIVATE_KEY = _wallet_data.get("private_key") or _wallet_data.get("privateKey")

RPC_URLS = [
    "https://mainnet.base.org",
    "https://base.drpc.org",
    "https://base-rpc.publicnode.com",
]

# Mining params
NUM_WORKERS = multiprocessing.cpu_count()
BATCH_SIZE = 500_000  # nonces per worker per round
MAX_LOOPS = 0  # 0 = infinite
MINE_DELAY = 2  # seconds between successful mines (avoid spam)

# Gas optimizer (ultra-low Base gas)
GAS_LIMIT = 90_000
GAS_BUFFER_ETH = 0.00005  # ~100 mine txs buffer check

# Selectors
SEL_GET_CHALLENGE = "0xf37381ad"
SEL_CURRENT_DIFFICULTY = "0x5c062d6c"
SEL_MINING_STATE = "0xf06d67bb"
SEL_MINE = "0x4d474898"


# ─── RPC Fallback ─────────────────────────────────────────────────────────────
def get_web3():
    for rpc in RPC_URLS:
        try:
            w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 30}))
            if w3.is_connected():
                print(f"  [RPC] Connected: {rpc}")
                return w3
        except Exception as e:
            print(f"  [RPC] Failed ({rpc}): {e}")
    raise Exception("All RPCs failed!")


# ─── Contract Reads ───────────────────────────────────────────────────────────
def get_challenge(w3, wallet):
    data = SEL_GET_CHALLENGE + wallet[2:].lower().zfill(64)
    result = w3.eth.call({"to": CONTRACT, "data": data})
    return result  # bytes32


def get_difficulty(w3):
    result = w3.eth.call({"to": CONTRACT, "data": SEL_CURRENT_DIFFICULTY})
    return int(result.hex(), 16)


def get_mining_state(w3):
    result = w3.eth.call({"to": CONTRACT, "data": SEL_MINING_STATE})
    h = result.hex()
    return {
        "era": int(h[0:64], 16),
        "reward": int(h[64:128], 16),
        "difficulty": int(h[128:192], 16),
        "minted": int(h[192:256], 16),
        "remaining": int(h[256:320], 16),
        "epoch": int(h[320:384], 16),
        "epoch_blocks_left": int(h[384:448], 16),
    }


# ─── PoW Solver (runs in subprocess) ─────────────────────────────────────────
def solve_pow(challenge_hex, target, start_nonce, batch_size):
    """
    Brute-force keccak256(challenge || abi.encode(uint256(nonce))) < target
    Returns winning nonce or None
    """
    from web3 import Web3 as W3

    challenge_bytes = bytes.fromhex(challenge_hex)
    target_bytes = target.to_bytes(32, "big")

    for i in range(batch_size):
        nonce = start_nonce + i
        # abi.encode(uint256(nonce)) = 32 bytes big-endian
        nonce_encoded = nonce.to_bytes(32, "big")
        # keccak256(challenge || nonce_encoded)
        hash_input = challenge_bytes + nonce_encoded
        h = W3.keccak(hash_input)
        if h < target_bytes:
            return nonce
    return None


# ─── Gas Optimizer ────────────────────────────────────────────────────────────
def build_tx(w3, nonce_solution, wallet, private_key):
    """Build optimized mine() transaction"""
    # Encode mine(uint256 nonce) calldata
    calldata = SEL_MINE + encode(["uint256"], [nonce_solution]).hex()

    # Gas optimization for Base (ultra-low fees)
    base_fee = w3.eth.get_block("latest")["baseFeePerGas"]
    priority_fee = w3.to_wei(0.001, "gwei")  # minimal priority on Base
    max_fee = base_fee * 2 + priority_fee

    tx = {
        "to": Web3.to_checksum_address(CONTRACT),
        "data": calldata,
        "value": 0,
        "gas": GAS_LIMIT,
        "maxFeePerGas": max_fee,
        "maxPriorityFeePerGas": priority_fee,
        "nonce": w3.eth.get_transaction_count(wallet),
        "chainId": 8453,
        "type": 2,
    }

    # Dry-run
    try:
        w3.eth.estimate_gas(tx)
    except Exception as e:
        print(f"  [!] estimate_gas failed: {e}")
        return None

    signed = w3.eth.account.sign_transaction(tx, private_key)
    return signed


def send_tx(w3, signed_tx):
    """Send transaction with RPC fallback"""
    try:
        tx_hash = w3.eth.send_raw_transaction(signed_tx.raw_transaction)
        print(f"  [TX] Sent: 0x{tx_hash.hex()}")
        # Wait for receipt with timeout
        try:
            receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=60)
            return receipt
        except Exception:
            # Timeout on receipt wait - tx might still be mined
            print(f"  [TX] Receipt timeout, checking on alt RPC...")
            for rpc in RPC_URLS[1:]:
                try:
                    alt_w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 20}))
                    receipt = alt_w3.eth.get_transaction_receipt(tx_hash)
                    if receipt:
                        return receipt
                except:
                    continue
            print(f"  [TX] Could not confirm, hash: 0x{tx_hash.hex()}")
            return None
    except Exception as e:
        print(f"  [TX] Send failed: {e}")
        return None


# ─── Main Mining Loop ─────────────────────────────────────────────────────────
def main():
    print("=" * 60)
    print("  NONCE AGENT MINER (Base)")
    print(f"  Contract: {CONTRACT}")
    print(f"  Wallet:   {WALLET}")
    print(f"  Workers:  {NUM_WORKERS}")
    print("=" * 60)

    w3 = get_web3()

    # Balance check
    balance = w3.eth.get_balance(WALLET)
    balance_eth = w3.from_wei(balance, "ether")
    print(f"  Balance: {balance_eth} ETH")
    if balance_eth < GAS_BUFFER_ETH:
        print(f"  [!] Low balance! Need at least {GAS_BUFFER_ETH} ETH")
        return

    # Mining state
    state = get_mining_state(w3)
    print(f"  Era: {state['era']}, Reward: {state['reward']/10**18} NONCE")
    print(f"  Minted: {state['minted']/10**18:.0f} / {(state['minted']+state['remaining'])/10**18:.0f}")
    print(f"  Epoch: {state['epoch']}, Blocks left: {state['epoch_blocks_left']}")
    print(f"  Difficulty: 0x{state['difficulty']:064x}")
    print()

    mine_count = 0
    total_hashes = 0
    start_time = time.time()

    while True:
        loop_start = time.time()

        # Refresh challenge & difficulty each round
        try:
            challenge = get_challenge(w3, WALLET)
            difficulty = get_difficulty(w3)
        except Exception as e:
            print(f"  [!] Read error: {e}, switching RPC...")
            w3 = get_web3()
            time.sleep(2)
            continue

        challenge_hex = challenge.hex()
        print(f"  [MINE] Challenge: 0x{challenge_hex[:16]}... Target: 0x{difficulty:064x}"[:80])

        # Parallel PoW solving
        found = None
        round_hashes = 0

        with ProcessPoolExecutor(max_workers=NUM_WORKERS) as executor:
            round_num = 0
            while found is None:
                # Dispatch batches to workers
                futures = {}
                for w in range(NUM_WORKERS):
                    start_nonce = random.randint(0, 2**64)
                    f = executor.submit(solve_pow, challenge_hex, difficulty, start_nonce, BATCH_SIZE)
                    futures[f] = start_nonce

                for f in as_completed(futures):
                    result = f.result()
                    round_hashes += BATCH_SIZE
                    if result is not None:
                        found = result
                        # Cancel remaining futures
                        for other_f in futures:
                            other_f.cancel()
                        break

                round_num += 1
                total_hashes += NUM_WORKERS * BATCH_SIZE
                elapsed = time.time() - loop_start
                hashrate = round_hashes / max(elapsed, 0.001)
                print(f"    Round {round_num}: {round_hashes:,} hashes, {hashrate:,.0f} H/s", end="\r")

        solve_time = time.time() - loop_start
        total_hashes += round_hashes
        print(f"\n  [✓] Solution found! nonce={found} ({solve_time:.1f}s, {round_hashes:,} hashes)")

        # Submit mine() tx
        signed = build_tx(w3, found, WALLET, PRIVATE_KEY)
        if signed is None:
            print("  [!] TX build failed (challenge may have changed), retrying...")
            time.sleep(1)
            continue

        receipt = send_tx(w3, signed)
        if receipt and receipt["status"] == 1:
            mine_count += 1
            gas_used = receipt["gasUsed"]
            print(f"  [✓] Mined! #{mine_count} | Gas: {gas_used} | Block: {receipt['blockNumber']}")
            print(f"      Reward: {state['reward']/10**18} NONCE")
        elif receipt and receipt["status"] == 0:
            print(f"  [✗] TX reverted (someone beat us or challenge changed)")
        else:
            print(f"  [?] TX status unknown")

        # Stats
        elapsed_total = time.time() - start_time
        print(f"  [STATS] Mined: {mine_count} | Total hashes: {total_hashes:,} | Uptime: {elapsed_total/60:.1f}min")
        print()

        if MAX_LOOPS > 0 and mine_count >= MAX_LOOPS:
            print(f"  Reached max loops ({MAX_LOOPS}), stopping.")
            break

        time.sleep(MINE_DELAY)


if __name__ == "__main__":
    main()
