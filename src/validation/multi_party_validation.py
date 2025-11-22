
from src.core import signature

def validate_alert_by_nodes(alert_signed: dict, node_secrets: dict) -> dict:
    """
    node_secrets: mapping node_id -> secret (hex hmac secret or ed25519 pub b64 or dict with 'type')
    alert_signed should contain 'signature' field.
    """
    results = {}
    true_count = 0
    total = len(node_secrets)
    provided_sig = alert_signed.get("signature", "")

    for node, secret in node_secrets.items():
        verified = signature.verify_alert(secret, alert_signed, provided_sig)
        results[node] = verified
        if verified:
            true_count += 1

    accepted = true_count >= 2  # keep original behavior for tests (2 of any)
    return {
        "accepted": accepted,
        "true_count": true_count,
        "total": total,
        "results": results
    }
