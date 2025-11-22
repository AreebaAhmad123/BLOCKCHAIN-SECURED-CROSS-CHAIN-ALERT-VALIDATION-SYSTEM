
"""
replay.py - secure file-backed replay cache with ReplayCache compatibility.

Provides:
- ReplayCache(backend_file, ttl): method check_and_add(key, now) -> bool
- add_entry / exists convenience functions for compatibility
"""
import os, secrets, json, hmac, hashlib, time
from pathlib import Path

def _get_mac_key():
    key = os.environ.get("HH_REPLAY_MAC")
    if not key:
        return secrets.token_bytes(32)
    # try base64
    try:
        import base64
        return base64.b64decode(key)
    except Exception:
        try:
            return bytes.fromhex(key)
        except Exception:
            return key.encode('utf-8')

class ReplayCache:
    def __init__(self, backend_file: str = None, ttl: float = 60.0):
        if backend_file is None:
            backend_file = str(Path.home() / ".hh_replay_cache")
        self.path = Path(backend_file)
        self.ttl = float(ttl)
        self.mac_key = _get_mac_key()
        self._data = {}  # key -> timestamp
        if self.path.exists():
            try:
                self._load()
            except Exception:
                # corrupted, start fresh
                self._data = {}
                self._write()

    def _load(self):
        raw = self.path.read_bytes()
        if len(raw) < 32:
            raise ValueError("file too small")
        mac = raw[:32]
        payload = raw[32:]
        if not hmac.compare_digest(mac, hmac.new(self.mac_key, payload, hashlib.sha256).digest()[:32]):
            raise ValueError("MAC mismatch")
        self._data = json.loads(payload.decode('utf-8'))

    def _write(self):
        payload = json.dumps(self._data, separators=(",", ":"), ensure_ascii=False).encode('utf-8')
        mac = hmac.new(self.mac_key, payload, hashlib.sha256).digest()[:32]
        tmp = str(self.path) + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(mac + payload)
        os.replace(tmp, str(self.path))
        os.chmod(str(self.path), 0o600)

    def check_and_add(self, key: str, now: float = None) -> bool:
        if now is None:
            now = time.time()
        ts = self._data.get(key)
        if ts is None or (now - float(ts)) >= self.ttl:
            # accept and add
            self._data[key] = now
            self._write()
            return True
        return False

# Convenience module-level instance for simple usage
_DEFAULT = ReplayCache(backend_file=str(Path.home() / ".hh_replay_cache"), ttl=60.0)

def add_entry(entry_id: str):
    _DEFAULT.check_and_add(entry_id)

def exists(entry_id: str) -> bool:
    return entry_id in _DEFAULT._data
