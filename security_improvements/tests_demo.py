
# tests_demo.py
import utils.session
from security_improvements.secure_keystore import create_keystore, load_keystore
from security_improvements.canonical_signing import canonicalize, ed25519_sign, ed25519_verify, hmac_sign, hmac_verify
from security_improvements.secure_replay import SecureReplayCache
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import os, secrets

def test_keystore_roundtrip(tmp_path):
    priv = Ed25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).serialization.Encoding.Raw,
        format=__import__("cryptography.hazmat.primitives.serialization", fromlist=["PrivateFormat"]).serialization.PrivateFormat.Raw,
        encryption_algorithm=__import__("cryptography.hazmat.primitives.serialization", fromlist=["NoEncryption"]).serialization.NoEncryption()
    )
    path = os.path.join(tmp_path, "keystore.json")
    create_keystore(path, "strongpass", priv_bytes)
    loaded = load_keystore(path, "strongpass")
    assert loaded == priv_bytes
    print("keystore roundtrip OK")

def test_canonical_sign_verify():
    priv = Ed25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).serialization.Encoding.Raw,
        format=__import__("cryptography.hazmat.primitives.serialization", fromlist=["PrivateFormat"]).serialization.PrivateFormat.Raw,
        encryption_algorithm=__import__("cryptography.hazmat.primitives.serialization", fromlist=["NoEncryption"]).serialization.NoEncryption()
    )
    pub = priv.public_key().public_bytes(
        encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).serialization.Encoding.Raw,
        format=__import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).serialization.PublicFormat.Raw
    )
    obj = {"b":2, "a":1}
    sig = ed25519_sign(priv_bytes, obj)
    assert ed25519_verify(pub, obj, sig)
    print("ed25519 sign/verify OK")
    key = secrets.token_bytes(32)
    mac = hmac_sign(key, obj)
    assert hmac_verify(key, obj, mac)
    print("hmac sign/verify OK")

def test_secure_replay(tmp_path):
    path = os.path.join(tmp_path, "replay.dat")
    key = secrets.token_bytes(32)
    cache = SecureReplayCache(path, key)
    cache.add("evt1")
    assert cache.exists("evt1")
    print("secure replay OK")

if __name__ == "__main__":
    import tempfile
    tmpdir = tempfile.mkdtemp()
    test_keystore_roundtrip(tmpdir)
    test_canonical_sign_verify()
    test_secure_replay(tmpdir)
