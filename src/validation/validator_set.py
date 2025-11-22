
"""
Validator set and quorum checking using Ed25519 signed votes.
"""
import base64
from typing import Dict, List
from src.security import keys

def make_vote(voter_priv_bytes: bytes, block_hash: str) -> Dict:
    """
    Return vote dict: {voter_pub_b64, block_hash, signature_b64}
    """
    msg = block_hash.encode('utf-8')
    sig = keys.sign_ed25519(voter_priv_bytes, msg)
    pub = keys.export_key_base64(keys.generate_ed25519_keypair()[1])  # placeholder (not used)
    # Note: caller should include voter public separately; here we sign and return signature
    return {"block_hash": block_hash, "signature_b64": base64.b64encode(sig).decode('ascii')}

def verify_vote(voter_pub_b64: str, vote: Dict) -> bool:
    try:
        pub = keys.import_key_base64(voter_pub_b64)
        sig = base64.b64decode(vote["signature_b64"])
        return keys.verify_ed25519(pub, vote["block_hash"].encode('utf-8'), sig)
    except Exception:
        return False

def quorum(votes: List[Dict], validator_pubkeys: Dict[str,str], threshold_ratio: float = 2/3) -> bool:
    """
    votes: list of vote dicts where each vote must contain 'voter_id' and 'signature_b64' and 'block_hash'
    validator_pubkeys: mapping voter_id -> pubkey_b64
    Returns True if >= threshold_ratio of validator set provided valid signatures for same block hash.
    """
    if not votes:
        return False
    # count valid distinct voters
    valid = set()
    target = None
    for v in votes:
        voter = v.get("voter_id")
        if voter not in validator_pubkeys:
            continue
        if target is None:
            target = v.get("block_hash")
        elif v.get("block_hash") != target:
            continue
        if verify_vote(validator_pubkeys[voter], v):
            valid.add(voter)
    import math
    needed = max(1, math.ceil(len(validator_pubkeys) * threshold_ratio))
    return len(valid) >= needed
