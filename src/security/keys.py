
"""
keys.py - replaced to use secure_keystore for encrypted key storage and a sign-only interface.

Notes:
- Keys are stored encrypted on disk using secure_keystore.create_keystore(path, passphrase, key_bytes)
- load_private_key() returns private bytes only when explicitly unlocked.
- DeviceIdentity.sign() is the preferred way to sign messages; private bytes should not be persisted in other modules.
"""
from pathlib import Path
from security_improvements.secure_keystore import create_keystore, load_keystore
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
import os

KEYSTORE_DIR = Path.home() / ".hh_keys"
KEYSTORE_DIR.mkdir(parents=True, exist_ok=True)

def store_private_key_hex(name: str, passphrase: str, private_bytes: bytes):
    path = KEYSTORE_DIR / f"{name}.keystore"
    create_keystore(str(path), passphrase, private_bytes)
    return str(path)

def load_private_key_bytes(name: str, passphrase: str) -> bytes:
    path = KEYSTORE_DIR / f"{name}.keystore"
    return load_keystore(str(path), passphrase)

def generate_and_store(name: str, passphrase: str) -> str:
    priv = Ed25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )
    return store_private_key_hex(name, passphrase, priv_bytes)

def get_public_bytes_from_private_bytes(private_bytes: bytes) -> bytes:
    priv = Ed25519PrivateKey.from_private_bytes(private_bytes)
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )


# --- Compatibility helper functions (to preserve older API used by other modules/tests) ---
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def generate_ed25519_keypair():
    """
    Return (priv_bytes, pub_bytes)
    """
    priv = Ed25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    return priv_bytes, pub_bytes

def export_key_base64(b: bytes) -> str:
    return base64.b64encode(b).decode('ascii')

def import_key_base64(s: str) -> bytes:
    return base64.b64decode(s)

def sign_ed25519(priv_bytes: bytes, message: bytes) -> bytes:
    priv = Ed25519PrivateKey.from_private_bytes(priv_bytes)
    return priv.sign(message)

def verify_ed25519(pub_bytes: bytes, message: bytes, signature: bytes) -> bool:
    pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
    try:
        pub.verify(signature, message)
        return True
    except Exception:
        return False
