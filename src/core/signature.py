
"""
Signature compatibility layer:
- keeps existing HMAC functions for compatibility
- adds Ed25519 signing and verification using src.security.keys
- provides generic sign_alert and verify_alert that accept either HMAC hex secrets or Ed25519 base64 keys.
"""
import hmac, hashlib, json, base64
from typing import Dict
from src.security import keys

def _normalize_alert(alert: Dict) -> bytes:
    payload = {k: v for k, v in alert.items() if k != "signature"}
    return json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')

# Existing HMAC functions (kept for compatibility)
def sign_alert_hmac(secret_hex: str, alert: Dict) -> str:
    secret_bytes = bytes.fromhex(secret_hex)
    data = _normalize_alert(alert)
    return hmac.new(secret_bytes, data, hashlib.sha256).hexdigest()

def verify_alert_hmac(secret_hex: str, alert: Dict, provided_sig_hex: str) -> bool:
    try:
        expected = sign_alert_hmac(secret_hex, alert)
        return hmac.compare_digest(expected, provided_sig_hex)
    except Exception:
        return False

# Ed25519 functions (use base64-encoded raw keys)
def sign_alert_ed25519(priv_b64: str, alert: Dict) -> str:
    priv = keys.import_key_base64(priv_b64)
    data = _normalize_alert(alert)
    sig = keys.sign_ed25519(priv, data)
    return base64.b64encode(sig).decode('ascii')

def verify_alert_ed25519(pub_b64: str, alert: Dict, sig_b64: str) -> bool:
    try:
        pub = keys.import_key_base64(pub_b64)
        sig = base64.b64decode(sig_b64)
        data = _normalize_alert(alert)
        return keys.verify_ed25519(pub, data, sig)
    except Exception:
        return False

# Generic wrappers
def sign_alert(key_info, alert: Dict) -> str:
    """
    key_info can be:
      - hex string: treated as HMAC secret hex
      - dict {'type':'ed25519','priv_b64':...}
      - base64 private key string (treated as ed25519 priv)
    Returns signature string (hex for HMAC, base64 for Ed25519).
    """
    if isinstance(key_info, str):
        # heuristic: hex string => HMAC, otherwise base64 priv => ed25519
        try:
            int(key_info, 16)
            return sign_alert_hmac(key_info, alert)
        except Exception:
            # try ed25519 base64 key
            return sign_alert_ed25519(key_info, alert)
    if isinstance(key_info, dict):
        t = key_info.get("type")
        if t == "ed25519":
            return sign_alert_ed25519(key_info["priv_b64"], alert)
        elif t == "hmac":
            return sign_alert_hmac(key_info["secret_hex"], alert)
    raise ValueError("Unsupported key_info for signing")

def verify_alert(key_info, alert: Dict, signature: str) -> bool:
    """
    key_info can be:
      - hex string: treated as HMAC secret hex
      - base64 public key string: ed25519 public key
      - dict {'type':'ed25519','pub_b64':...} or {'type':'hmac','secret_hex':...}
    """
    if isinstance(key_info, str):
        # try hex
        try:
            int(key_info, 16)
            return verify_alert_hmac(key_info, alert, signature)
        except Exception:
            # try ed25519 pub b64
            return verify_alert_ed25519(key_info, alert, signature)
    if isinstance(key_info, dict):
        t = key_info.get("type")
        if t == "ed25519":
            return verify_alert_ed25519(key_info["pub_b64"], alert, signature)
        elif t == "hmac":
            return verify_alert_hmac(key_info["secret_hex"], alert, signature)
    return False
