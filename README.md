# Blockchain-Secured Cross-Chain Alert Validation System
A Multi-Layer Integrity Framework for Verifiable Cybersecurity Alerts

## Overview
This project provides a tamper-proof, blockchain-backed alert validation system featuring digital signing, multi-chain anchoring, real-time dashboard, quorum-based validation, and device registry.

## Key Features
- Cryptographic signing (Ed25519 or HMAC fallback)
- Three-chain blockchain architecture
- Real-time SSE streaming
- Quorum validation across demo validators
- Dynamic device registry

## Architecture
```
Device → Sign Alert → /api/submit_alert → Edge Chain
           ↓               ↓
       Signature      Cross-Chain Anchor
        Verify             ↓
                         Audit Chain → Archive Chain
                               ↓
                          Dashboard SSE
```

## Installation
```
pip install -r requirements.txt
python3 visualizer.py
```

## API Endpoints
- POST /generate-test-alert
- POST /api/submit_alert
- GET /api/get_chain
- GET /stream

## Threat Model
Addresses MITM, fake alerts, log spoofing, replay attacks using immutable chains, signature validation, and quorum consensus.

## Future Enhancements
- AI anomaly detection
- Distributed validator nodes
- Hardware signing
- Multi-region anchoring
