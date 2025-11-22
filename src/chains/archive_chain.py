import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
from src.core.blockchain import SimpleBlockchain
import time
import hashlib
import json

def make_compressed_proof(alert_obj: dict) -> dict:
    # For demo: use a compressed JSON fingerprint (hash) and a small summary
    text = json.dumps(alert_obj, sort_keys=True).encode()
    fingerprint = hashlib.sha256(text).hexdigest()
    summary = {
        "device_id": alert_obj.get("device_id"),
        "event_type": alert_obj.get("event_type"),
        "timestamp": alert_obj.get("timestamp")
    }
    return {"fingerprint": fingerprint, "summary": summary}

class ArchiveChain(SimpleBlockchain):
    def __init__(self):
        super().__init__(chain_name="ArchiveChain")

    def store_proof(self, alert_obj: dict):
        proof = make_compressed_proof(alert_obj)
        block = self.add_block({"type": "proof", "proof": proof, "stored_at": time.time()})
        return block
