"""Consensus helpers for demo."""
import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)

def simple_majority(votes: dict) -> bool:
    """
    votes: mapping voter_id -> True/False
    returns True if majority True.
    """
    true_count = sum(1 for v in votes.values() if v)
    return true_count >= (len(votes) // 2) + 1
