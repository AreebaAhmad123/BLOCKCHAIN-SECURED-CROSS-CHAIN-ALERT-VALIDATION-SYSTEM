
"""
Block dataclass for simple chain. Stored as JSON files in data/blocks/.
"""
from dataclasses import dataclass, asdict
from typing import List, Any
import time, json, hashlib
from src.chains.merkle import MerkleTree

@dataclass
class Block:
    index: int
    timestamp: float
    prev_hash: str
    merkle_root: str
    transactions: List[Any]
    block_hash: str = ""

    def to_dict(self):
        return asdict(self)

def compute_block_hash(block_dict) -> str:
    """
    Deterministic SHA256 over canonical JSON of block fields excluding block_hash.
    """
    payload = {k: block_dict[k] for k in sorted(block_dict.keys()) if k != "block_hash"}
    canonical = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(canonical).hexdigest()

def make_block(index: int, prev_hash: str, transactions: List[dict]) -> Block:
    ts = time.time()
    # compute merkle root from transactions (serialize each tx deterministically)
    leaves = [json.dumps(tx, sort_keys=True, separators=(',', ':')).encode('utf-8') for tx in transactions]
    merkle = MerkleTree(leaves)
    merkle_root = merkle.root().hex()
    blk = Block(index=index, timestamp=ts, prev_hash=prev_hash, merkle_root=merkle_root, transactions=transactions)
    blk.block_hash = compute_block_hash(blk.to_dict())
    return blk
