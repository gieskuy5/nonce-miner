#!/usr/bin/env python3
"""
Nonce Agent (ERC-8004) PoW Miner - Python wrapper for C native miner
Contract: 0xE7bADd12bdf070e925A55A98c981f3aBAB4f20cc
Chain: Base (8453)

Uses compiled C miner for fast keccak256 brute-force (~0.8 MH/s per 4 threads)
Then submits mine(uint256 nonce) on-chain.
"""

import sys
import os
import json
import time
import subprocess
import multiprocessing
from web3 import Web3
from eth_abi import encode

sys.stdout.reconfigure(line_buffering=True)

# ─── Config ───────────────────────────────────────────────────────────────────
CONTRACT = "0xE7bADd12bdf070e925A55A98c981f3aBAB4f20cc"
WALLET = "0x69083D13C7767231EF2eAa0676F04F61b6F08a13"
MINER_BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nonce_miner")

with open("/root/BOT/documents/nft_wallet.json") as f:
    _wallet_data = json.load(f)
    PRIVATE_KEY = _wallet_data.get("private_key") or _wallet_data.get("privateKey")

RPC_URLS = [
    "https://mainnet.base.org",
    "https://base.drpc.org",
    "https://base-rpc.publicnode.com",
]

NUM_THREADS = multiprocessing.cpu_count()
MAX_MINES = 0  # 0 = infinite
MINE_DELAY = 3  # seconds between mines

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
def get_challenge(w3):
    data = SEL_GET_CHALLENGE + WALLET[2:].lower().zfill(64)
    result = w3.eth.call({"to": CONTRACT, "data": data})
    return result.hex()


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


# ─── C Miner Subprocess ──────────────────────────────────────────────────────
def run_c_miner(challenge_hex, difficulty_hex, num_threads):
    """Run native C miner, returns nonce solution or None"""
    cmd = [MINER_BIN, challenge_hex, difficulty_hex, str(num_threads)]
    print(f"  [MINER] Starting C miner ({num_threads} threads)...")

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    # Stream stderr for progress
    import select
    import fcntl

    # Make stderr non-blocking
    fd = proc.stderr.fileno()
    fl = fcntl.fcntl(fd, fcntl.F_GETFL)
    fcntl.fcntl(fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)

    while proc.poll() is None:
        try:
            line = proc.stderr.readline()
            if line:
                print(f"    {line.rstrip()}")
        except (IOError, BlockingIOError):
            pass
        time.sleep(1)

    # Read remaining stderr
    remaining_err = proc.stderr.read()
    if remaining_err:
        for line in remaining_err.strip().split("\n"):
            print(f"    {line}")

    # Read stdout (the nonce)
    stdout = proc.stdout.read().strip()
    if proc.returncode == 0 and stdout:
        return int(stdout)
    return None


# ─── Gas Optimizer & TX ───────────────────────────────────────────────────────
def submit_mine(w3, nonce_solution):
    """Build and send mine(uint256) transaction with gas optimization"""
    calldata = SEL_MINE + encode(["uint256"], [nonce_solution]).hex()

    # Ultra-low gas on Base
    base_fee = w3.eth.get_block("latest")["baseFeePerGas"]
    priority_fee = w3.to_wei(0.001, "gwei")
    max_fee = base_fee * 2 + priority_fee

    tx = {
        "to": Web3.to_checksum_address(CONTRACT),
        "data": calldata,
        "value": 0,
        "gas": 90000,
        "maxFeePerGas": max_fee,
        "maxPriorityFeePerGas": priority_fee,
        "nonce": w3.eth.get_transaction_count(WALLET),
        "chainId": 8453,
        "type": 2,
    }

    # Dry-run
    try:
        est = w3.eth.estimate_gas(tx)
        tx["gas"] = int(est * 1.2)
        print(f"  [TX] Gas estimate: {est}")
    except Exception as e:
        print(f"  [!] estimate_gas failed: {e}")
        print(f"  [!] Challenge may have changed (someone mined first)")
        return None

    signed = w3.eth.account.sign_transaction(tx, PRIVATE_KEY)
    try:
        tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
        print(f"  [TX] Sent: 0x{tx_hash.hex()}")

        receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=60)
        return receipt
    except Exception as e:
        if "timeout" in str(e).lower():
            print(f"  [TX] Receipt timeout, tx may still be mined")
            return {"status": -1, "transactionHash": tx_hash}
        print(f"  [TX] Error: {e}")
        return None


# ─── Main Loop ────────────────────────────────────────────────────────────────
def main():
    print("=" * 60)
    print("  NONCE AGENT MINER (Base) - C Native Backend")
    print(f"  Contract: {CONTRACT}")
    print(f"  Wallet:   {WALLET}")
    print(f"  Threads:  {NUM_THREADS}")
    print(f"  Binary:   {MINER_BIN}")
    print("=" * 60)

    if not os.path.exists(MINER_BIN):
        print("[!] C miner binary not found! Compile first:")
        print(f"    gcc -O3 -march=native -o {MINER_BIN} miner.c -lpthread")
        return

    w3 = get_web3()

    # Balance check
    balance = w3.eth.get_balance(WALLET)
    balance_eth = float(w3.from_wei(balance, "ether"))
    print(f"  Balance: {balance_eth:.8f} ETH")
    if balance_eth < 0.00002:
        print("  [!] Balance too low for mining txs!")
        return

    # Mining state
    state = get_mining_state(w3)
    reward_nonce = state["reward"] / 10**18
    print(f"  Era: {state['era']}, Reward: {reward_nonce} NONCE/mine")
    print(f"  Minted: {state['minted']/10**18:.0f} NONCE")
    print(f"  Difficulty: 0x{state['difficulty']:064x}")
    expected_hashes = 2**256 // state["difficulty"] if state["difficulty"] > 0 else 0
    hashrate_est = 800000 * NUM_THREADS / 4  # ~0.8MH/s per 4 threads
    est_time = expected_hashes / hashrate_est if hashrate_est > 0 else 0
    print(f"  Expected: ~{expected_hashes:,.0f} hashes (~{est_time/3600:.1f}h at {hashrate_est/1e6:.1f} MH/s)")
    print()

    mine_count = 0

    while True:
        print(f"─── Mine attempt #{mine_count + 1} ───")

        # Refresh on-chain state
        try:
            challenge_hex = get_challenge(w3)
            difficulty = get_difficulty(w3)
        except Exception as e:
            print(f"  [!] Read error: {e}")
            w3 = get_web3()
            time.sleep(2)
            continue

        difficulty_hex = f"{difficulty:064x}"
        print(f"  Challenge: 0x{challenge_hex[:16]}...")
        print(f"  Difficulty: 0x{difficulty_hex[:16]}...")

        # Run C miner
        nonce = run_c_miner(challenge_hex, difficulty_hex, NUM_THREADS)

        if nonce is None:
            print("  [!] Miner failed to find solution")
            time.sleep(5)
            continue

        print(f"  [✓] Solution: {nonce}")

        # Submit on-chain
        receipt = submit_mine(w3, nonce)

        if receipt is None:
            print("  [✗] TX failed, retrying with fresh challenge...")
            time.sleep(2)
            continue
        elif isinstance(receipt, dict) and receipt.get("status") == -1:
            print("  [?] TX pending (timeout on receipt)")
            mine_count += 1
        elif receipt["status"] == 1:
            mine_count += 1
            print(f"  [✓] MINED! #{mine_count} | Gas: {receipt['gasUsed']} | Block: {receipt['blockNumber']}")
            print(f"      +{reward_nonce} NONCE")
        else:
            print(f"  [✗] TX reverted (race condition - someone mined first)")

        if MAX_MINES > 0 and mine_count >= MAX_MINES:
            print(f"\n  Reached {MAX_MINES} mines, stopping.")
            break

        print()
        time.sleep(MINE_DELAY)

    print("\n  Mining complete!")


if __name__ == "__main__":
    main()
