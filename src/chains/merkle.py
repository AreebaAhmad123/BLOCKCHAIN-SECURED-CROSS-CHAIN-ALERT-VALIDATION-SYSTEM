
"""
Simple Merkle tree using SHA256.
Provides building, root, inclusion proof, and verification.
"""
import hashlib
import math
from typing import List, Tuple

def _leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b'\x00' + data).digest()

def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b'\x01' + left + right).digest()

class MerkleTree:
    def __init__(self, leaves: List[bytes]):
        self.leaves = leaves[:]
        self.levels = []
        if not leaves:
            self.levels = [[b'']]
        else:
            self._build()

    def _build(self):
        level = [_leaf_hash(l) for l in self.leaves]
        self.levels = [level]
        while len(level) > 1:
            next_level = []
            for i in range(0, len(level), 2):
                left = level[i]
                right = level[i+1] if i+1 < len(level) else level[i]
                next_level.append(_node_hash(left, right))
            level = next_level
            self.levels.append(level)

    def root(self) -> bytes:
        if not self.levels or not self.levels[0]:
            return b''
        return self.levels[-1][0]

    def get_proof(self, index: int) -> List[Tuple[bytes, str]]:
        """
        Returns list of (sibling_hash, 'left'|'right') from leaf to root.
        """
        if index < 0 or index >= len(self.leaves):
            raise IndexError("Leaf index out of range")
        proof = []
        idx = index
        for level in self.levels[:-1]:
            sibling_idx = idx ^ 1
            sibling = level[sibling_idx] if sibling_idx < len(level) else level[idx]
            pos = 'left' if sibling_idx < idx else 'right'
            proof.append((sibling, pos))
            idx = idx // 2
        return proof

def verify_proof(leaf: bytes, proof: List[Tuple[bytes, str]], root: bytes) -> bool:
    h = _leaf_hash(leaf)
    for sibling, pos in proof:
        if pos == 'left':
            h = _node_hash(sibling, h)
        else:
            h = _node_hash(h, sibling)
    return h == root
