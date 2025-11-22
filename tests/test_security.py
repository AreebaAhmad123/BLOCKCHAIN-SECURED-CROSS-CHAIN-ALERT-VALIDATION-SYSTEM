import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
import unittest
from src.chains.edge_chain import EdgeChain
from src.chains.audit_chain import AuditChain
from src.chains.archive_chain import ArchiveChain
from src.chains.cross_chain_anchor import CrossChainAnchor
import time

class TestSecurityFlow(unittest.TestCase):
    def test_anchor_flow(self):
        edge = EdgeChain("T1")
        audit = AuditChain()
        archive = ArchiveChain()
        anchorer = CrossChainAnchor(audit, archive)
        alert = {"device_id":"t","timestamp":time.time(),"event_type":"test","nonce":"n"}
        b = edge.append_alert(alert)
        res = anchorer.anchor(edge, b)
        # verify anchor stored edge hash equals the block hash stored
        anchor_block = res["anchor_block"]
        self.assertIn(b.hash, str(anchor_block))  # hash kahin na kahin hona chahiye
if __name__ == "__main__":
    unittest.main()
