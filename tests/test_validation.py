import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
import unittest
from src.validation.multi_party_validation import validate_alert_by_nodes

class TestValidation(unittest.TestCase):
    def test_majority_accept(self):
        nodes = {"n1":"s1","n2":"s2","n3":"s3"}
        res = validate_alert_by_nodes({"dummy":True}, nodes)
        self.assertIn("accepted", res)
        self.assertTrue(isinstance(res["accepted"], bool))

if __name__ == "__main__":
    unittest.main()
