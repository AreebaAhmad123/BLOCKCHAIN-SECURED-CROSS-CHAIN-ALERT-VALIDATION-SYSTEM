"""Simple blockchain primitives for demo."""
import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
import hashlib
import json
import time
from typing import List, Dict

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

class Block:
    def __init__(self, index: int, previous_hash: str, timestamp: float, data: Dict, nonce: int = 0):
        self.index = index
        self.previous_hash = previous_hash
        self.timestamp = timestamp
        self.data = data  # full alert(s)
        self.nonce = nonce
        self.hash = self.compute_hash()

    def compute_hash(self) -> str:
        block_string = json.dumps({
            "index": self.index,
            "previous_hash": self.previous_hash,
            "timestamp": self.timestamp,
            "data": self.data,
            "nonce": self.nonce
        }, sort_keys=True).encode()
        return sha256_hex(block_string)

    def to_dict(self):
        return {
            "index": self.index,
            "previous_hash": self.previous_hash,
            "timestamp": self.timestamp,
            "data": self.data,
            "nonce": self.nonce,
            "hash": self.hash
        }

class SimpleBlockchain:
    def __init__(self, chain_name="chain"):
        self.chain_name = chain_name
        self.chain: List[Block] = []
        self.create_genesis_block()

    def create_genesis_block(self):
        genesis = Block(0, "0", time.time(), {"genesis": True})
        self.chain.append(genesis)

    def get_last_block(self) -> Block:
        return self.chain[-1]

    def add_block(self, data: Dict) -> Block:
        last = self.get_last_block()
        new_block = Block(index=last.index + 1,
                          previous_hash=last.hash,
                          timestamp=time.time(),
                          data=data)
        # In this simple demo we do not perform PoW; block is accepted immediately.
        self.chain.append(new_block)
        return new_block

    def is_valid_chain(self) -> bool:
        for i in range(1, len(self.chain)):
            cur = self.chain[i]
            prev = self.chain[i - 1]
            if cur.previous_hash != prev.hash:
                return False
            if cur.compute_hash() != cur.hash:
                return False
        return True

    def to_list(self):
        return [b.to_dict() for b in self.chain]
