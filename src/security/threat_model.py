"""High-level threat model notes (machine-readable summary)."""
import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
THREATS = [
    {"id": "T1", "title": "Physical device capture", "impact": "High"},
    {"id": "T2", "title": "Private key theft", "impact": "High"},
    {"id": "T3", "title": "DoS/Spam alerts", "impact": "Medium"},
    {"id": "T4", "title": "Insider tampering", "impact": "High"},
    {"id": "T5", "title": "Privacy leakage", "impact": "Medium"},
]
MITIGATIONS = {
    "T1": "Physical security + secure element for secrets",
    "T2": "Per-device unique secrets + multi-party validation (3 nodes must agree)",
    "T3": "Rate limiting + proof-of-work (future) + validator consensus",
    "T4": "Immutable blockchain + cross-chain anchoring (tamper-evident)",
    "T5": "Only hash + summary in ArchiveChain, full data only in EdgeChain"
}

print("SECURECHAIN THREAT MODEL")
print("="*50)
for t in THREATS:
    print(f"{t['id']}: {t['title']} (Impact: {t['impact']})")
    print(f"   → Mitigation: {MITIGATIONS[t['id']]}")
    print()