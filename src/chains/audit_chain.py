import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
from src.core.blockchain import SimpleBlockchain
import time

class AuditChain(SimpleBlockchain):
    def __init__(self):
        super().__init__(chain_name="AuditChain")

    def anchor_edge_block(self, edge_chain_name: str, edge_block_hash: str, edge_block_index: int):
        # store minimal anchor information
        anchor = {
            "edge_chain": edge_chain_name,
            "edge_block_index": edge_block_index,
            "edge_block_hash": edge_block_hash,
            "anchored_at": time.time()
        }
        block = self.add_block({"type": "anchor", "anchor": anchor})
        return block
