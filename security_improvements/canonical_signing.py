
"""
canonical_signing.py

Provides:
- canonicalize(obj) -> bytes  (JSON canonicalization: sort keys, compact separators)
- ed25519_sign(private_key_bytes, message_obj) -> signature_bytes
- ed25519_verify(public_key_bytes, message_obj, signature_bytes) -> bool
- hmac_sign(key_bytes, message_obj) -> mac_bytes
- hmac_verify(key_bytes, message_obj, mac_bytes) -> bool

Requires: cryptography
"""
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import hashes, hmac

def canonicalize(obj) -> bytes:
    # Use separators without spaces and sort keys for stable representation
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def ed25519_sign(private_key_bytes: bytes, message_obj) -> bytes:
    priv = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    return priv.sign(canonicalize(message_obj))

def ed25519_verify(public_key_bytes: bytes, message_obj, signature: bytes) -> bool:
    pub = Ed25519PublicKey.from_public_bytes(public_key_bytes)
    try:
        pub.verify(signature, canonicalize(message_obj))
        return True
    except Exception:
        return False

def hmac_sign(key_bytes: bytes, message_obj) -> bytes:
    mac = hmac.HMAC(key_bytes, hashes.SHA256())
    mac.update(canonicalize(message_obj))
    return mac.finalize()

def hmac_verify(key_bytes: bytes, message_obj, mac_bytes: bytes) -> bool:
    mac = hmac.HMAC(key_bytes, hashes.SHA256())
    mac.update(canonicalize(message_obj))
    try:
        mac.verify(mac_bytes)
        return True
    except Exception:
        return False
