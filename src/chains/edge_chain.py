import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
from src.core.blockchain import SimpleBlockchain
import time

class EdgeChain(SimpleBlockchain):
    def __init__(self, region_id: str):
        super().__init__(chain_name=f"EdgeChain-{region_id}")
        self.region_id = region_id

    def append_alert(self, alert_obj: dict):
        # Wrap alert with metadata
        block_data = {
            "type": "alert",
            "region_id": self.region_id,
            "alert": alert_obj,
            "received_at": time.time()
        }
        block = self.add_block(block_data)
        return block
