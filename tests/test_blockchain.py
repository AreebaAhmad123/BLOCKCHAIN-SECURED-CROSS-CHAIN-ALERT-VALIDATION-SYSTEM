import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
import unittest
from src.core.blockchain import SimpleBlockchain

class TestBlockchain(unittest.TestCase):
    def test_chain_validity(self):
        chain = SimpleBlockchain()
        chain.add_block({"data": "a"})
        chain.add_block({"data": "b"})
        self.assertTrue(chain.is_valid_chain())
        # tamper a block
        chain.chain[1].data = {"data": "tampered"}
        self.assertFalse(chain.is_valid_chain())
    def test_genesis_block(self):
        chain = SimpleBlockchain()
        genesis = chain.chain[0]
        self.assertEqual(genesis.index, 0)
        self.assertEqual(genesis.previous_hash, "0")
        self.assertIn("genesis", genesis.data)

if __name__ == "__main__":
    unittest.main()
