"""Cross-chain anchoring helper (ties EdgeChain -> AuditChain -> ArchiveChain)."""
import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
from src.chains.audit_chain import AuditChain
from src.chains.archive_chain import ArchiveChain

class CrossChainAnchor:
    def __init__(self, audit_chain: AuditChain, archive_chain: ArchiveChain):
        self.audit = audit_chain
        self.archive = archive_chain

    def anchor(self, edge_chain, edge_block):
        # Anchor hash to audit chain and store proof in archive chain
        anchor_block = self.audit.anchor_edge_block(edge_chain.chain_name, edge_block.hash, edge_block.index)
        proof_block = self.archive.store_proof(edge_block.data.get("alert"))
        return {"anchor_block": anchor_block.to_dict(), "proof_block": proof_block.to_dict()}
