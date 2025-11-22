"""
device_identity.py - Device identity stores public identity and a keystore reference.
Provides DeviceIdentity dataclass and DeviceRegistry compatibility for tests.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional
from pathlib import Path
from security_improvements.canonical_signing import ed25519_sign
from security_improvements.secure_keystore import load_keystore
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
import secrets, base64, os
from src.security import keys as project_keys

KEYSTORE_DIR = Path.home() / ".hh_keys"


@dataclass
class DeviceIdentity:
    name: str
    public_key_hex: str
    keystore_name: str  # name used in keystore for private key storage

    def sign(self, message_obj: Any, passphrase: str) -> bytes:
        key_bytes = load_keystore(str(KEYSTORE_DIR / f"{self.keystore_name}.keystore"), passphrase)
        sig = ed25519_sign(key_bytes, message_obj)
        try:
            del key_bytes
        except Exception:
            pass
        return sig


class DeviceRegistry:
    """
    Simple in-memory device registry for demo and tests.
    """

    def __init__(self):
        self._devices: Dict[str, Dict] = {}

    def onboard_device(self, device_id: str, metadata: dict = None) -> Dict:
        """Onboard a new device with Ed25519 keys and optional metadata."""
        if device_id in self._devices:
            return self._devices[device_id]

        metadata = metadata or {}

        # Generate keypair
        priv_bytes, pub_bytes = project_keys.generate_ed25519_keypair()

        # Per-device passphrase
        passphrase = secrets.token_hex(16)

        # Store in keystore
        project_keys.store_private_key_hex(device_id, passphrase, priv_bytes)

        entry = {
            "device_id": device_id,
            "keystore_name": device_id,
            "secret": passphrase,
            "pub_b64": base64.b64encode(pub_bytes).decode("ascii"),
            "metadata": metadata,
            "onboarded_at": int(os.path.getmtime(Path.home()))
        }

        self._devices[device_id] = entry
        return entry

    def get_device(self, device_id: str) -> Optional[Dict]:
        return self._devices.get(device_id)

    def revoke_device(self, device_id: str) -> bool:
        if device_id not in self._devices:
            return False
        del self._devices[device_id]
        return True
