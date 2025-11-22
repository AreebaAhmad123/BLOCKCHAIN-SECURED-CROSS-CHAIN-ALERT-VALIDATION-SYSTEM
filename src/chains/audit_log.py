
"""
Signed audit log: signs block hashes with a server-side Ed25519 key and appends to log file.
"""
import os, json, time
from src.security import keys

class AuditLog:
    def __init__(self, log_file="/tmp/securechain_audit.log", server_priv_b64=None):
        self.log_file = log_file
        self.server_priv_b64 = server_priv_b64

    def sign_and_append(self, block_hash: str):
        entry = {
            "timestamp": time.time(),
            "block_hash": block_hash
        }
        payload = json.dumps(entry, sort_keys=True, separators=(',', ':')).encode('utf-8')
        if self.server_priv_b64:
            sig = keys.sign_ed25519(keys.import_key_base64(self.server_priv_b64), payload)
            entry["signature_b64"] = keys.export_key_base64(sig) if sig is not None else None
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        return entry
