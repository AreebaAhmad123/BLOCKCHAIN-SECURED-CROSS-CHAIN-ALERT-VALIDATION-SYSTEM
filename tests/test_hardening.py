
import sys, os, time, json
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
import unittest
from src.security import keys, replay
from src.chains import merkle, block, audit_log
from src.validation import validator_set
from src.core import device_identity, signature

class TestHardening(unittest.TestCase):
    def test_ed25519_sign_verify(self):
        priv, pub = keys.generate_ed25519_keypair()
        msg = b"hello"
        sig = keys.sign_ed25519(priv, msg)
        self.assertTrue(keys.verify_ed25519(pub, msg, sig))
        # bad sig
        self.assertFalse(keys.verify_ed25519(pub, msg, sig[:-1]+b'\x00'))

    def test_replay_cache(self):
        rc = replay.ReplayCache(backend_file="/tmp/test_replay.json", ttl=1)
        k = "abc"
        now = time.time()
        self.assertTrue(rc.check_and_add(k, now))
        self.assertFalse(rc.check_and_add(k, now))
        time.sleep(1.1)
        self.assertTrue(rc.check_and_add(k, time.time()))

    def test_merkle_inclusion(self):
        leaves = [b"a", b"b", b"c"]
        mt = merkle.MerkleTree(leaves)
        root = mt.root()
        proof = mt.get_proof(1)
        self.assertTrue(merkle.verify_proof(b"b", proof, root))
        # wrong leaf
        self.assertFalse(merkle.verify_proof(b"x", proof, root))

    def test_block_tamper_detection(self):
        txs = [{"d":"1"}, {"d":"2"}]
        blk = block.make_block(0, "0"*64, txs)
        # tamper a tx and ensure hash changes
        old_hash = blk.block_hash
        blk.transactions[0]["d"] = "9"
        new_hash = block.compute_block_hash(blk.to_dict())
        self.assertNotEqual(old_hash, new_hash)

    def test_validator_quorum(self):
        # create 3 validators
        vals = {}
        privs = {}
        votes = []
        for i in range(3):
            priv, pub = keys.generate_ed25519_keypair()
            priv_b64 = keys.export_key_base64(priv)
            pub_b64 = keys.export_key_base64(pub)
            vid = f"v{i}"
            vals[vid] = pub_b64
            privs[vid] = priv_b64
        # propose a block hash
        bh = "block123"
        # create votes from first two validators
        for vid in ["v0","v1"]:
            sig = keys.sign_ed25519(keys.import_key_base64(privs[vid]), bh.encode('utf-8'))
            votes.append({"voter_id":vid, "block_hash":bh, "signature_b64":__import__('base64').b64encode(sig).decode('ascii')})
        self.assertTrue(validator_set.quorum(votes, vals, threshold_ratio=0.66))
        # insufficient votes
        self.assertFalse(validator_set.quorum(votes[:1], vals, threshold_ratio=0.66))

if __name__ == "__main__":
    unittest.main()
