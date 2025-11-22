
"""
secure_keystore.py

Provides functions to securely store and load private keys on disk.
Uses scrypt to derive a key-encryption-key from a passphrase and Fernet (AES-128 in CBC + HMAC) for symmetric encryption.

API:
- create_keystore(path, passphrase, key_bytes): stores encrypted key with file perms 0o600
- load_keystore(path, passphrase) -> key_bytes
- rewrap_keystore(path, old_passphrase, new_passphrase)
"""
import os
import json
import base64
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import constant_time
import secrets

def _derive_kek(passphrase: bytes, salt: bytes, length: int = 32):
    kdf = Scrypt(salt=salt, length=length, n=2**14, r=8, p=1, backend=default_backend())
    return kdf.derive(passphrase)

def _kek_to_fernet(kek: bytes):
    # Fernet expects 32 urlsafe-base64-encoded bytes
    return base64.urlsafe_b64encode(kek[:32])

def create_keystore(path: str, passphrase: str, key_bytes: bytes):
    passphrase_b = passphrase.encode('utf-8')
    salt = secrets.token_bytes(16)
    kek = _derive_kek(passphrase_b, salt)
    fernet = Fernet(_kek_to_fernet(kek))
    token = fernet.encrypt(key_bytes)
    payload = {
        "version": 1,
        "salt": base64.b64encode(salt).decode('ascii'),
        "token": base64.b64encode(token).decode('ascii')
    }
    # write atomically
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(payload, fh)
    os.replace(tmp, path)
    os.chmod(path, 0o600)

def load_keystore(path: str, passphrase: str) -> bytes:
    with open(path, "r") as fh:
        payload = json.load(fh)
    salt = base64.b64decode(payload["salt"])
    token = base64.b64decode(payload["token"])
    kek = _derive_kek(passphrase.encode('utf-8'), salt)
    fernet = Fernet(_kek_to_fernet(kek))
    return fernet.decrypt(token)

def rewrap_keystore(path: str, old_passphrase: str, new_passphrase: str):
    key = load_keystore(path, old_passphrase)
    create_keystore(path, new_passphrase, key)
