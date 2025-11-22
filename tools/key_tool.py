
"""
key_tool.py - CLI helpers to generate, store, and inspect keys using the secure keystore.
"""
import argparse
from security_improvements.secure_keystore import create_keystore, load_keystore
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
import os, getpass
from pathlib import Path

KEYSTORE_DIR = Path.home() / ".hh_keys"
KEYSTORE_DIR.mkdir(parents=True, exist_ok=True)

def generate(args):
    priv = Ed25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )
    passphrase = getpass.getpass("Enter passphrase to encrypt key: ")
    path = KEYSTORE_DIR / f"{args.name}.keystore"
    create_keystore(str(path), passphrase, priv_bytes)
    print("Stored keystore at", str(path))

def showpub(args):
    path = KEYSTORE_DIR / f"{args.name}.keystore"
    passphrase = getpass.getpass("Enter passphrase to unlock key: ")
    key = load_keystore(str(path), passphrase)
    priv = Ed25519PrivateKey.from_private_bytes(key)
    pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    print("Public (hex):", pub.hex())

def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd")
    g = sub.add_parser("gen")
    g.add_argument("--name", required=True)
    s = sub.add_parser("pub")
    s.add_argument("--name", required=True)
    args = p.parse_args()
    if args.cmd == "gen":
        generate(args)
    elif args.cmd == "pub":
        showpub(args)
    else:
        p.print_help()

if __name__ == "__main__":
    main()
