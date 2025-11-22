
"""
secure_replay.py

Provides a secure file-backed replay cache that:
- Writes atomically
- Uses file perms 0o600
- Stores an HMAC over the content for tamper detection
- API: add(entry_id), exists(entry_id)
"""
import os, json, hmac, hashlib
from typing import Set

class SecureReplayCache:
    def __init__(self, path: str, mac_key: bytes):
        self.path = path
        self.mac_key = mac_key
        self._entries = set()
        if os.path.exists(self.path):
            try:
                self._load()
            except Exception:
                # corrupt or tampered; start fresh but log
                print("Warning: replay cache file corrupted or tampered; starting fresh")
                self._entries = set()
                self._write()

    def _load(self):
        with open(self.path, "rb") as fh:
            raw = fh.read()
        if len(raw) < 32:
            raise ValueError("too small")
        mac = raw[:32]
        payload = raw[32:]
        if not hmac.compare_digest(mac, hmac.new(self.mac_key, payload, hashlib.sha256).digest()[:32]):
            raise ValueError("MAC mismatch")
        data = json.loads(payload.decode("utf-8"))
        self._entries = set(data.get("entries", []))

    def _write(self):
        data = json.dumps({"entries": sorted(list(self._entries))}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        mac = hmac.new(self.mac_key, data, hashlib.sha256).digest()[:32]
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(mac + data)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)

    def add(self, entry_id: str):
        self._entries.add(entry_id)
        self._write()

    def exists(self, entry_id: str) -> bool:
        return entry_id in self._entries
