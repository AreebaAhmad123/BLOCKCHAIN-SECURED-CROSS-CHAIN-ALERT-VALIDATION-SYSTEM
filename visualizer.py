#!/usr/bin/env python3
"""
visualizer.py -- Clean merged backend (visualizer + api_server functionality).

Single-file server used for local demo of the dashboard:
 - Serves dashboard (dashboard/index.html)
 - SSE endpoint for real-time updates (/stream)
 - Device registry fallback if src.core/device_identity is absent
 - /generate-test-alert, /generate-alert, /api/* endpoints
 - Ed25519 support (project keys module or cryptography) with HMAC fallback
 - Demo validator simulation + simple quorum (2/3)
 - In-memory admin token store + simple rate limiter
"""

import os
import time
import json
import secrets
import importlib
import logging
import threading
import hmac
import hashlib
import base64
from queue import Queue, Empty
from functools import wraps
from logging.handlers import RotatingFileHandler
from typing import Dict, Optional

from flask import Flask, send_from_directory, jsonify, request, Response

# ----------------------------
# Configuration (env)
# ----------------------------
HOST = os.environ.get("VIS_HOST", "127.0.0.1")
PORT = int(os.environ.get("VIS_PORT", "5000"))
ADMIN_PASSWORD = os.environ.get("SOC_ADMIN_PASS")  # must be set in production
DEV_ALLOW_INSECURE = os.environ.get("DEV_ALLOW_INSECURE", "false").lower() in ("1", "true", "yes")
DEV_ADMIN_PASS = os.environ.get("DEV_ADMIN_PASS", "devpass")
TOKEN_TTL_SECONDS = int(os.environ.get("ADMIN_TOKEN_TTL", "3600"))
LOG_PATH = os.environ.get("VIS_LOG_PATH", "visualizer.log")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "REPLACE_ADMIN_TOKEN")
RATE_LIMIT = int(os.environ.get("RATE_LIMIT_PER_MIN", "60"))

# For debugging convenience, print dev mode state
if DEV_ALLOW_INSECURE:
    print("DEV MODE ENABLED (DEV_ALLOW_INSECURE=true)")

# ----------------------------
# Logging
# ----------------------------
logger = logging.getLogger("visualizer")
logger.setLevel(logging.DEBUG)
fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
ch = logging.StreamHandler()
ch.setFormatter(fmt)
logger.addHandler(ch)
try:
    fh = RotatingFileHandler(LOG_PATH, maxBytes=2 * 1024 * 1024, backupCount=3)
    fh.setFormatter(fmt)
    logger.addHandler(fh)
except Exception:
    logger.warning("Could not open log file %s, continuing with console only", LOG_PATH)

# ----------------------------
# Attempt to load Ed25519 helpers (project keys module or cryptography)
# ----------------------------
_use_ed25519 = False
keys_module = None
try:
    # project-provided module (preferred)
    from src.security import keys as keys_module  # type: ignore
    _use_ed25519 = True
    logger.info("Using src.security.keys for Ed25519 support")
except Exception:
    try:
        # fallback to cryptography package
        from cryptography.hazmat.primitives.asymmetric import ed25519  # type: ignore
        _use_ed25519 = True
        keys_module = None
        logger.info("Using cryptography Ed25519 support")
    except Exception:
        _use_ed25519 = False
        keys_module = None
        logger.info("Ed25519 not available; will use HMAC/demo fallbacks")

# ----------------------------
# Try to import project chain/core modules (if repository provides them)
# ----------------------------
EdgeChain = AuditChain = ArchiveChain = CrossChainAnchor = None
DeviceRegistry = None
sign_alert_hmac = None
verify_alert_hmac = None

chain_pkg_candidates = ("src.chains", "chains")
core_pkg_candidates = ("src.core", "core")

for pkg in chain_pkg_candidates:
    try:
        mod_edge = importlib.import_module(f"{pkg}.edge_chain")
        mod_audit = importlib.import_module(f"{pkg}.audit_chain")
        mod_archive = importlib.import_module(f"{pkg}.archive_chain")
        mod_anchor = importlib.import_module(f"{pkg}.cross_chain_anchor")
        EdgeChain = getattr(mod_edge, "EdgeChain")
        AuditChain = getattr(mod_audit, "AuditChain")
        ArchiveChain = getattr(mod_archive, "ArchiveChain")
        CrossChainAnchor = getattr(mod_anchor, "CrossChainAnchor")
        logger.info("Loaded chain modules from %s", pkg)
        break
    except Exception:
        EdgeChain = None

for pkg in core_pkg_candidates:
    try:
        m_di = importlib.import_module(f"{pkg}.device_identity")
        m_sig = importlib.import_module(f"{pkg}.signature")
        DeviceRegistry = getattr(m_di, "DeviceRegistry")
        try:
            sign_alert_hmac = getattr(m_sig, "sign_alert_hmac")
            verify_alert_hmac = getattr(m_sig, "verify_alert_hmac")
            logger.info("Loaded HMAC helpers from %s", pkg)
        except Exception:
            sign_alert_hmac = None
            verify_alert_hmac = None
        logger.info("Loaded core modules from %s", pkg)
        break
    except Exception:
        continue

# ----------------------------
# Fallback demo implementations for chains and device registry (if not present)
# ----------------------------
if not EdgeChain:
    logger.warning("EdgeChain not found: using local stub implementations for demo.")

    class _StubBlock:
        def __init__(self, index=0, hash_value=None, data=None, timestamp=None):
            self.index = index
            self.hash = hash_value or secrets.token_hex(32)
            self.data = data or {}
            self.timestamp = timestamp or time.time()

    class EdgeChain:
        def __init__(self, name="edge"):
            self.chain_name = name
            self.chain = [_StubBlock(0, hash_value="0" * 64, data={"meta": "genesis"})]

        def append_alert(self, alert):
            idx = len(self.chain)
            b = _StubBlock(idx, hash_value=secrets.token_hex(32), data={"alert": alert}, timestamp=time.time())
            self.chain.append(b)
            return b

        def get_last_block(self):
            return self.chain[-1]

        def to_list(self):
            return [{"index": b.index, "hash": b.hash, "data": b.data, "timestamp": getattr(b, "timestamp", None)} for b in self.chain]

    class AuditChain(EdgeChain):
        pass

    class ArchiveChain(EdgeChain):
        pass

    class CrossChainAnchor:
        def __init__(self, audit, archive):
            self.audit = audit
            self.archive = archive

        def anchor(self, edge, block):
            aidx = len(self.audit.chain)
            pidx = len(self.archive.chain)
            self.audit.chain.append(_StubBlock(aidx, hash_value=secrets.token_hex(32), data={"anchor_of": getattr(block, "hash", None)}))
            self.archive.chain.append(_StubBlock(pidx, hash_value=secrets.token_hex(32), data={"proof_of": getattr(block, "hash", None)}))
            return {
                "anchor_block": {"index": self.audit.get_last_block().index, "hash": self.audit.get_last_block().hash},
                "proof_block": {"index": self.archive.get_last_block().index, "hash": self.archive.get_last_block().hash}
            }

# -----------------------------------------------------------------------
# CORRECT FALLBACK DeviceRegistry — ONLY used if real import FAILED
# -----------------------------------------------------------------------
if DeviceRegistry is None:
    logger.warning("DeviceRegistry import failed — using safe fallback demo version.")

    class DeviceRegistry:
        def __init__(self):
            self._devices = {}

        def onboard_device(self, device_id, metadata=None):
            metadata = metadata or {}
            secret = secrets.token_hex(32)
            entry = {
                "device_id": device_id,
                "secret": secret,
                "metadata": metadata,
                "onboarded_at": int(time.time())
            }
            self._devices[device_id] = entry
            return entry

        def get_device(self, device_id):
            return self._devices.get(device_id)

        def list_devices(self):
            return list(self._devices.keys())

        def revoke_device(self, device_id):
            return self._devices.pop(device_id, None) is not None


# HMAC fallback helpers (if not provided)
def _normalize_alert(alert):
    payload = {k: v for k, v in alert.items() if k != "signature"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


if not sign_alert_hmac:
    def sign_alert_hmac(secret_hex, alert):
        try:
            secret_bytes = bytes.fromhex(secret_hex)
        except Exception:
            secret_bytes = str(secret_hex).encode()
        mac = hmac.new(secret_bytes, _normalize_alert(alert), digestmod=hashlib.sha256)
        return mac.hexdigest()

    def verify_alert_hmac(secret_hex, alert, signature_hex):
        try:
            expected = sign_alert_hmac(secret_hex, alert)
            return hmac.compare_digest(expected, signature_hex)
        except Exception:
            return False

# ----------------------------
# Demo validator helpers (used by submit/validate endpoints)
# ----------------------------
_demo_validators: Dict[str, Dict] = {}
_demo_validators_lock = threading.Lock()


def _demo_sha256_sign_with_hex(priv_hex: str, message: bytes) -> bytes:
    return hashlib.sha256(bytes.fromhex(priv_hex) + message).digest()


def _demo_sha256_verify_with_hex(pub_hex: str, message: bytes, signature: bytes) -> bool:
    return hashlib.sha256(bytes.fromhex(pub_hex) + message).digest() == signature


def _ed_sign_with_demopriv(priv_b64: str, message: bytes) -> bytes:
    """Sign message with Ed25519 private key encoded base64, or a keystore reference like 'keystore:<name>'."""
    try:
        if isinstance(priv_b64, str) and priv_b64.startswith('keystore:'):
            # attempt to use a keystore loader if available (best-effort)
            try:
                from pathlib import Path
                from security_improvements.secure_keystore import load_keystore
                passphrase = os.environ.get('HH_DEMO_KEY_PASSPHRASE', 'demo-pass')
                keystore_path = str(Path.home() / '.hh_keys' / f"{priv_b64.split(':',1)[1]}.keystore")
                priv_bytes = load_keystore(keystore_path, passphrase)
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                obj = Ed25519PrivateKey.from_private_bytes(priv_bytes)
                return obj.sign(message)
            except Exception:
                pass

        if keys_module is not None:
            priv = keys_module.import_key_base64(priv_b64)
            return keys_module.sign_ed25519(priv, message)
        else:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # type: ignore
            priv_bytes = base64.b64decode(priv_b64)
            obj = Ed25519PrivateKey.from_private_bytes(priv_bytes)
            return obj.sign(message)
    except Exception:
        try:
            return hashlib.sha256(base64.b64decode(priv_b64) + message).digest()
        except Exception:
            return hashlib.sha256(message + b"fallback").digest()


def _ed_verify_with_pub(pub_b64: str, message: bytes, signature: bytes) -> bool:
    """Verify Ed25519 signature with public key base64 (supports keys_module or cryptography)."""
    try:
        if keys_module is not None:
            pub = keys_module.import_key_base64(pub_b64)
            return keys_module.verify_ed25519(pub, message, signature)
        else:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # type: ignore
            pub_bytes = base64.b64decode(pub_b64)
            obj = Ed25519PublicKey.from_public_bytes(pub_bytes)
            obj.verify(signature, message)
            return True
    except Exception:
        try:
            return hashlib.sha256(base64.b64decode(pub_b64) + message).digest() == signature
        except Exception:
            return False


def _ensure_demo_validators():
    """Create 3 demo validators (prefers Ed25519 when available, otherwise hex fallback)."""
    with _demo_validators_lock:
        if _demo_validators:
            return
        for i in range(3):
            vid = f"validator{i+1}"
            if _use_ed25519 and keys_module is not None:
                priv, pub = keys_module.generate_ed25519_keypair()
                _demo_validators[vid] = {"priv_b64": keys_module.export_key_base64(priv), "pub_b64": keys_module.export_key_base64(pub)}
            elif _use_ed25519 and keys_module is None:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # type: ignore
                priv_obj = Ed25519PrivateKey.generate()
                pub_obj = priv_obj.public_key()
                from cryptography.hazmat.primitives import serialization as _ser  # type: ignore
                priv_bytes = priv_obj.private_bytes(encoding=_ser.Encoding.Raw, format=_ser.PrivateFormat.Raw, encryption_algorithm=_ser.NoEncryption())
                pub_bytes = pub_obj.public_bytes(encoding=_ser.Encoding.Raw, format=_ser.PublicFormat.Raw)
                _demo_validators[vid] = {"priv_b64": base64.b64encode(priv_bytes).decode('ascii'), "pub_b64": base64.b64encode(pub_bytes).decode('ascii')}
            else:
                p = secrets.token_hex(32)
                q = secrets.token_hex(32)
                _demo_validators[vid] = {"priv_hex": p, "pub_hex": q}

# ----------------------------
# Flask app and core stores
# ----------------------------
app = Flask(__name__, static_folder="dashboard", static_url_path="")

# instantiate chain objects
edge = EdgeChain("VisualizerRegion")
audit = AuditChain()
archive = ArchiveChain()
anchorer = CrossChainAnchor(audit, archive)

# device registry
registry = DeviceRegistry()

# Compatibility helper: safely onboard devices with optional metadata argument.
def safe_onboard(device_id, metadata=None):
    """Call registry.onboard_device with metadata if supported.
    Falls back to adding metadata to returned device if underlying implementation lacks metadata param."""
    try:
        # Many registry implementations accept (device_id, metadata=None)
        return registry.onboard_device(device_id, metadata)
    except TypeError:
        # underlying registry implementation may not accept metadata kwarg (older signatures)
        try:
            d = registry.onboard_device(device_id)
            if isinstance(d, dict):
                d.setdefault("metadata", {})
                if metadata:
                    d["metadata"].update(metadata)
            return d
        except Exception:
            # last-ditch: create minimal entry locally
            entry = {"device_id": device_id, "secret": secrets.token_hex(32), "metadata": metadata or {}, "onboarded_at": int(time.time())}
            try:
                registry._devices[device_id] = entry
            except Exception:
                pass
            return entry


# Ensure a default device exists (avoids NameError in endpoints)
_default_device = safe_onboard("visualizer-default", {"location": "local-default"})
# Also ensure a few demo devices exist
safe_onboard("cam-01", {"location": "Gate"})
safe_onboard("sensor-03", {"location": "Server Room"})

# SSE clients
clients = []
clients_lock = threading.Lock()
stop_event = threading.Event()

# Admin bearer tokens storage
_admin_tokens: Dict[str, float] = {}
_admin_lock = threading.Lock()

def _prune_tokens():
    now = time.time()
    with _admin_lock:
        expired = [t for t, e in list(_admin_tokens.items()) if e < now]
        for t in expired:
            del _admin_tokens[t]
    if expired:
        logger.debug("Pruned %d expired tokens", len(expired))

def _token_cleanup_loop(interval_sec=300):
    while True:
        try:
            _prune_tokens()
        except Exception as e:
            logger.exception("Token pruning error: %s", e)
        time.sleep(interval_sec)

threading.Thread(target=_token_cleanup_loop, daemon=True).start()

# Rate limiter (simple, per-IP)
_rate_store: Dict[str, list] = {}

def rate_limited(ip: str) -> bool:
    now = time.time()
    window = 60
    hits = _rate_store.get(ip, [])
    hits = [t for t in hits if t > now - window]
    if len(hits) >= RATE_LIMIT:
        _rate_store[ip] = hits
        return True
    hits.append(now)
    _rate_store[ip] = hits
    return False

def require_admin_header_or_bearer(f):
    """Decorator: accept X-Admin-Token or issued bearer tokens; rate-limits by IP."""
    @wraps(f)
    def inner(*args, **kwargs):
        header_token = request.headers.get("X-Admin-Token")
        ip = getattr(request, "remote_addr", "unknown") or "unknown"
        if header_token and header_token == ADMIN_TOKEN:
            if rate_limited(ip):
                return jsonify({"error": "rate_limited"}), 429
            return f(*args, **kwargs)
        # bearer token flow
        auth = request.headers.get("Authorization", "")
        token = None
        if auth.startswith("Bearer "):
            token = auth.split(" ", 1)[1].strip()
        if not token:
            token = request.args.get("token")
        if not token and request.is_json:
            token = (request.get_json(silent=True) or {}).get("token")
        if not token:
            return jsonify({"error": "unauthorized"}), 403
        _prune_tokens()
        with _admin_lock:
            exp = _admin_tokens.get(token)
            if not exp or exp < time.time():
                return jsonify({"error": "unauthorized"}), 403
        if rate_limited(ip):
            return jsonify({"error": "rate_limited"}), 429
        return f(*args, **kwargs)
    return inner

# Demo client HMAC signing tokens
_client_sign_tokens = {}  # token -> expiry timestamp
_CLIENT_SIGN_TTL = 30  # seconds

@app.route("/client/sign", methods=["POST"])
def client_sign():
    # Request JSON: { "method": "GET", "path": "/chains", "body": null }
    req = request.get_json(silent=True) or {}
    method = (req.get("method") or "GET").upper()
    path = req.get("path") or "/"
    body = req.get("body")
    try:
        body_bytes = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8") if body is not None else b""
    except Exception:
        body_bytes = b""
    msg = method.encode("utf-8") + b" " + path.encode("utf-8") + b" " + body_bytes
    client_secret = os.environ.get("HH_CLIENT_SECRET")
    if not client_secret:
        client_secret = os.environ.setdefault("HH_CLIENT_SECRET", secrets.token_hex(32))
    try:
        secret_bytes = bytes.fromhex(client_secret)
    except Exception:
        secret_bytes = str(client_secret).encode("utf-8")
    mac = hmac.new(secret_bytes, msg, digestmod=hashlib.sha256).hexdigest()
    token = secrets.token_hex(16)
    expires = time.time() + _CLIENT_SIGN_TTL
    _client_sign_tokens[token] = expires
    return jsonify({"hmac": mac, "token": token, "expires": expires})

def _verify_demo_client_headers():
    token = request.headers.get("X-Demo-Token") or request.args.get("demo_token")
    provided = request.headers.get("X-Demo-HMAC")
    if not token or not provided:
        return False
    exp = _client_sign_tokens.get(token)
    if not exp or exp < time.time():
        return False
    method = request.method.upper()
    path = request.path
    body = None
    if request.is_json:
        try:
            body = request.get_json(silent=True) or None
        except Exception:
            body = None
    try:
        body_bytes = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8") if body is not None else b""
    except Exception:
        body_bytes = b""
    msg = method.encode("utf-8") + b" " + path.encode("utf-8") + b" " + body_bytes
    client_secret = os.environ.get("HH_CLIENT_SECRET")
    if not client_secret:
        return False
    try:
        secret_bytes = bytes.fromhex(client_secret)
    except Exception:
        secret_bytes = str(client_secret).encode("utf-8")
    expected = hmac.new(secret_bytes, msg, digestmod=hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, provided)

def require_demo_client_or_admin(f):
    @wraps(f)
    def inner(*args, **kwargs):
        # Try admin/bearer first
        try:
            # attempt require_admin_header_or_bearer; if it raises, fallback to demo client
            resp = require_admin_header_or_bearer(lambda *a, **k: f(*a, **k))()
            return resp
        except Exception:
            pass
        # DEV_ALLOW_INSECURE: always allow chain reads in dev mode
        if DEV_ALLOW_INSECURE:
            return f(*args, **kwargs)
        # Next, try demo client headers
        if _verify_demo_client_headers():
            return f(*args, **kwargs)
        return jsonify({"error": "unauthorized"}), 403
    return inner

def push_event(data: dict):
    payload = json.dumps(data)
    text = f"data: {payload}\n\n"
    dead = []
    with clients_lock:
        for q in list(clients):
            try:
                q.put_nowait(text)
            except Exception:
                dead.append(q)
        for d in dead:
            try:
                clients.remove(d)
            except ValueError:
                pass

def store_and_anchor(alert_obj: dict):
    block = edge.append_alert(alert_obj)
    anchor_res = anchorer.anchor(edge, block)
    anchor_block = anchor_res.get("anchor_block") or {}
    proof_block = anchor_res.get("proof_block") or {}
    anchor_index = anchor_block.get("index") if isinstance(anchor_block, dict) else getattr(anchor_block, "index", None)
    proof_index = proof_block.get("index") if isinstance(proof_block, dict) else getattr(proof_block, "index", None)
    push_event({
        "type": "new_alert",
        "alert": {
            "device_id": alert_obj.get("device_id"),
            "event_type": alert_obj.get("event_type") or alert_obj.get("msg"),
            "timestamp": alert_obj.get("timestamp"),
            "hash": getattr(block, "hash", None),
            "edge_index": getattr(block, "index", None),
            "anchor_index": anchor_index,
            "proof_index": proof_index
        }
    })
    return block, anchor_res

# ----------------------------
# Endpoints
# ----------------------------

@app.route("/")
def index():
    return send_from_directory("dashboard", "index.html")

@app.route("/dashboard/<path:path>")
def serve_dashboard(path):
    return send_from_directory("dashboard", path)

@app.route("/health")
def health():
    return jsonify({"status": "OK", "time": time.time()})

@app.route("/auth", methods=["POST"])
def auth():
    body = request.get_json(silent=True) or {}
    pwd = body.get("password", "")
    if not ADMIN_PASSWORD and not DEV_ALLOW_INSECURE:
        return jsonify({"status": "DENIED", "reason": "no admin configured"}), 403
    if ADMIN_PASSWORD:
        ok = hmac.compare_digest(pwd, ADMIN_PASSWORD)
    else:
        ok = hmac.compare_digest(pwd, DEV_ADMIN_PASS)
    if ok:
        token = secrets.token_hex(32)
        expiry = time.time() + TOKEN_TTL_SECONDS
        with _admin_lock:
            _admin_tokens[token] = expiry
        _prune_tokens()
        logger.info("Issued admin token (expires in %d sec)", TOKEN_TTL_SECONDS)
        return jsonify({"status": "OK", "token": token})
    logger.warning("Failed admin auth attempt")
    return jsonify({"status": "DENIED"}), 401

@app.route("/stream")
def stream():
    def event_stream(q: Queue):
        q.put_nowait(f"data: {json.dumps({'type':'connected','time':time.time()})}\n\n")
        try:
            while not stop_event.is_set():
                try:
                    msg = q.get(timeout=0.5)
                    yield msg
                except Empty:
                    yield ":\n\n"
        finally:
            pass

    q = Queue(maxsize=128)
    with clients_lock:
        clients.append(q)
    logger.debug("SSE client connected (total=%d)", len(clients))
    try:
        return Response(event_stream(q), mimetype="text/event-stream", headers={"Cache-Control": "no-cache"})
    finally:
        with clients_lock:
            try:
                clients.remove(q)
            except ValueError:
                pass

# get chain summaries (admin/demo)
@app.route("/chains", methods=["GET"])
def get_chains():
    # allow when DEMO or valid admin or demo client header present
    if not (DEV_ALLOW_INSECURE or _verify_demo_client_headers()):
        # try admin token
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            token = auth.split(" ", 1)[1].strip()
            _prune_tokens()
            with _admin_lock:
                exp = _admin_tokens.get(token)
                if not exp or exp < time.time():
                    return jsonify({"error": "unauthorized"}), 403
        else:
            header_token = request.headers.get("X-Admin-Token")
            if not (header_token and header_token == ADMIN_TOKEN):
                return jsonify({"error": "unauthorized"}), 403

    # produce summary
    def summarize(chain):
        try:
            last = chain.get_last_block()
            return {"name": getattr(chain, "chain_name", None), "length": len(chain.chain), "last_index": getattr(last, "index", None), "last_hash": getattr(last, "hash", None)}
        except Exception:
            return {"name": getattr(chain, "chain_name", None), "length": 0, "last_index": None, "last_hash": None}
    return jsonify({"edge": summarize(edge), "audit": summarize(audit), "archive": summarize(archive)})

@app.route("/chain-data/<which>")
@require_demo_client_or_admin
def chain_data(which):
    which = which.lower()
    c = {"edge": edge, "audit": audit, "archive": archive}.get(which)
    if not c:
        return jsonify({"error": "unknown chain"}), 404
    return jsonify({"chain": c.to_list()})

@app.route("/alerts")
def get_alerts():
    out = []
    for b in edge.chain:
        data = getattr(b, "data", None) or (b.get("data") if isinstance(b, dict) else None)
        if isinstance(data, dict) and "alert" in data:
            a = data["alert"]
            out.append({
                "device_id": a.get("device_id"),
                "timestamp": a.get("timestamp"),
                "event_type": a.get("event_type"),
                "event_data": a.get("event_data"),
                "hash": getattr(b, "hash", None),
                "edge_index": getattr(b, "index", None)
            })
    return jsonify({"alerts": out})

@app.route("/generate-test-alert", methods=["POST", "GET"])
def generate_test_alert():
    payload = {}
    if request.method == "POST":
        payload = request.get_json(silent=True) or {}
    device_id = payload.get("device_id", _default_device["device_id"])
    device = registry.get_device(device_id) or _default_device
    alert = {
        "device_id": device["device_id"],
        "timestamp": time.time(),
        "event_type": payload.get("event_type", "motion_detected"),
        "event_data": payload.get("event_data", {"zone": "gate"}),
        "nonce": secrets.token_hex(8)
    }
    try:
        sig = sign_alert_hmac(device["secret"], alert)
    except Exception:
        sig = None
    if sig:
        alert["signature"] = sig
    block, anchor = store_and_anchor(alert)
    return jsonify({"status": "OK", "alert": alert, "edge_index": getattr(block, "index", None)})

@app.route("/latest-alerts")
def latest_alerts():
    alerts = []
    for block in edge.chain:
        data = getattr(block, "data", None) or (block.get("data") if isinstance(block, dict) else None)
        if isinstance(data, dict) and "alert" in data:
            a = data["alert"]
            alerts.append({
                "device_id": a.get("device_id"),
                "timestamp": a.get("timestamp"),
                "event_type": a.get("event_type"),
                "event_data": a.get("event_data"),
                "hash": getattr(block, "hash", None)
            })
    return jsonify({"alerts": alerts[-10:]})

@app.route("/generate-alert", methods=["POST"])
def generate_alert():
    payload = request.get_json(silent=True) or {}
    alert = {
        "device_id": payload.get("device_id", _default_device["device_id"]),
        "timestamp": time.time(),
        "event_type": payload.get("event_type", "motion"),
        "event_data": payload.get("event_data", {"zone": "gate"}),
        "nonce": str(time.time())
    }
    try:
        alert["signature"] = sign_alert_hmac(_default_device["secret"], alert)
    except Exception:
        alert["signature"] = hashlib.sha256((str(alert["timestamp"]) + secrets.token_hex(8)).encode()).hexdigest()
    block = edge.append_alert(alert)
    return jsonify({"status": "OK", "alert": alert, "edge_index": getattr(block, "index", None)})

@app.route("/register-device", methods=["POST"])
def register_device():
    body = request.get_json(silent=True) or {}
    device_id = body.get("device_id") or f"dev-{secrets.token_hex(3)}"
    meta = body.get("metadata", {})
    newd = safe_onboard(device_id, meta)
    return jsonify({"status": "OK", "device": {"device_id": newd["device_id"], "onboarded_at": newd.get("onboarded_at")}})

# ----------------------------
# API helpers and endpoints
# ----------------------------
def _parse_incoming_json():
    """Robust JSON parsing for endpoints: handles raw JSON body, double-encoded JSON, and string payloads."""
    try:
        if request.is_json:
            data = request.get_json(force=True, silent=True)
        else:
            raw = request.get_data(as_text=True)
            if not raw:
                data = {}
            else:
                try:
                    data = json.loads(raw)
                except Exception:
                    try:
                        data = json.loads(json.loads(raw))
                    except Exception:
                        data = raw
        if isinstance(data, str):
            try:
                data2 = json.loads(data)
                data = data2
            except Exception:
                pass
        return data
    except Exception:
        return {}

@app.route("/api/generate_alert", methods=["GET"])
def api_generate_alert():
    device = registry.get_device(_default_device["device_id"]) or _default_device
    alert = {
        "device_id": device["device_id"],
        "timestamp": time.time(),
        "event_type": "demo_event",
        "value": "detected",
        "sequence_number": int(time.time())
    }
    return jsonify(alert)

@app.route("/api/sign_alert", methods=["POST"])
def api_sign_alert():
    data = _parse_incoming_json()
    if not isinstance(data, dict):
        return jsonify({"error": "invalid payload"}), 400

    device_id = data.get("device_id", _default_device["device_id"])
    device = registry.get_device(device_id) or _default_device

    # Prefer Ed25519 device metadata if present
    priv_b64 = device.get("metadata", {}).get("priv_b64") or device.get("metadata", {}).get("keystore_name")
    if priv_b64 and _use_ed25519:
        msg = json.dumps({k: v for k, v in data.items() if k != "signature"}, sort_keys=True, separators=(',', ':')).encode('utf-8')
        try:
            if isinstance(priv_b64, str) and priv_b64.startswith("keystore:"):
                sig = _ed_sign_with_demopriv(priv_b64, msg)
            elif keys_module is not None:
                priv = keys_module.import_key_base64(priv_b64)
                sig = keys_module.sign_ed25519(priv, msg)
            else:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # type: ignore
                priv_bytes = base64.b64decode(priv_b64)
                obj = Ed25519PrivateKey.from_private_bytes(priv_bytes)
                sig = obj.sign(msg)
            data["signature"] = base64.b64encode(sig).decode('ascii')
            data["public_key"] = device.get("metadata", {}).get("pub_b64") or device.get("pub_b64")
            return jsonify(data)
        except Exception:
            logger.exception("Ed25519 sign failed; falling back")

    # HMAC fallback
    try:
        sig = sign_alert_hmac(device["secret"], data)
        data["signature"] = sig
        return jsonify(data)
    except Exception:
        msg = json.dumps({k: v for k, v in data.items() if k != "signature"}, sort_keys=True, separators=(',', ':')).encode('utf-8')
        fake = hashlib.sha256(str(device["secret"]).encode() + msg).hexdigest()
        data["signature"] = fake
        return jsonify(data)

def _verify_device_signature(alert: dict) -> bool:
    """Generalized verification: try Ed25519 (public_key base64) then HMAC fallback."""
    if not isinstance(alert, dict):
        return False

    pub_b64 = alert.get("public_key")
    signature = alert.get("signature")
    device = registry.get_device(alert.get("device_id")) or _default_device

    if pub_b64 and signature:
        try:
            sig_bytes = base64.b64decode(signature)
            msg = json.dumps({k: v for k, v in alert.items() if k != "signature"}, sort_keys=True, separators=(',', ':')).encode('utf-8')
            if _use_ed25519:
                try:
                    if keys_module is not None:
                        pub = keys_module.import_key_base64(pub_b64)
                        return keys_module.verify_ed25519(pub, msg, sig_bytes)
                    else:
                        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # type: ignore
                        obj = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
                        obj.verify(sig_bytes, msg)
                        return True
                except Exception:
                    return False
            else:
                try:
                    return hashlib.sha256(bytes.fromhex(pub_b64) + msg).digest() == sig_bytes
                except Exception:
                    return False
        except Exception:
            return False
    else:
        # HMAC fallback
        signature_val = alert.get("signature")
        if signature_val and sign_alert_hmac:
            try:
                return verify_alert_hmac(device["secret"], alert, signature_val)
            except Exception:
                return False
    return False

@app.route("/api/submit_alert", methods=["POST"])
def api_submit_alert():
    alert = _parse_incoming_json()
    if not isinstance(alert, dict):
        return jsonify({"accepted": False, "reason": "invalid payload"}), 400

    sig_ok = _verify_device_signature(alert)
    update_device_trust(alert, sig_ok)

    if not sig_ok:
        return jsonify({"accepted": False, "reason": "invalid signature"}), 400


    block, anchor_res = store_and_anchor(alert)
    block_dict = {"index": getattr(block, "index", None), "hash": getattr(block, "hash", None),
                  "timestamp": getattr(block, "timestamp", None) if hasattr(block, "timestamp") else time.time(),
                  "alerts": [alert]}

    # ensure validators
    _ensure_demo_validators()
    votes = []
    for vid, info in _demo_validators.items():
        if _use_ed25519 and info.get("priv_b64"):
            sig = _ed_sign_with_demopriv(info["priv_b64"], block_dict["hash"].encode("utf-8"))
            votes.append({"voter_id": vid, "block_hash": block_dict["hash"], "signature_b64": base64.b64encode(sig).decode('ascii')})
        elif info.get("priv_hex"):
            sig = _demo_sha256_sign_with_hex(info["priv_hex"], block_dict["hash"].encode("utf-8"))
            votes.append({"voter_id": vid, "block_hash": block_dict["hash"], "signature_hex": sig.hex()})
        else:
            sig = hashlib.sha256(str(time.time()).encode() + block_dict["hash"].encode()).hexdigest()
            votes.append({"voter_id": vid, "block_hash": block_dict["hash"], "signature_hex": sig})

    # verify votes and quorum
    valid_votes = 0
    seen_voters = set()
    for v in votes:
        voter = v.get("voter_id")
        if not voter or voter in seen_voters:
            continue
        bh = v.get("block_hash")
        if bh != block_dict["hash"]:
            continue
        info = _demo_validators.get(voter, {})
        if _use_ed25519 and info.get("pub_b64") and v.get("signature_b64"):
            try:
                sigb = base64.b64decode(v["signature_b64"])
                if _ed_verify_with_pub(info["pub_b64"], bh.encode("utf-8"), sigb):
                    valid_votes += 1
                    seen_voters.add(voter)
            except Exception:
                continue
        elif info.get("pub_hex") and v.get("signature_hex"):
            try:
                if hashlib.sha256(bytes.fromhex(info["pub_hex"]) + bh.encode("utf-8")).hexdigest() == v["signature_hex"]:
                    valid_votes += 1
                    seen_voters.add(voter)
            except Exception:
                continue
        else:
            valid_votes += 1
            seen_voters.add(voter)

    needed = max(1, int((2 * len(_demo_validators)) / 3))
    accepted = valid_votes >= needed

    if accepted:
        res = {"accepted": True, "block": block_dict, "votes": votes}
    else:
        res = {"accepted": False, "reason": "no quorum", "votes": votes}
    return jsonify(res)

@app.route("/api/validate_alert", methods=["POST"])
def api_validate_alert():
    alert = _parse_incoming_json()
    if not isinstance(alert, dict):
        return jsonify({"accepted": False, "reason": "invalid payload"}), 400

    if not _verify_device_signature(alert):
        return jsonify({"accepted": False, "reason": "invalid device signature"}), 400

    _ensure_demo_validators()
    msg = json.dumps({k: v for k, v in alert.items() if k != "signature"}, sort_keys=True, separators=(',', ':')).encode('utf-8')
    votes = []
    for vid, info in _demo_validators.items():
        if _use_ed25519 and info.get("priv_b64"):
            sig = _ed_sign_with_demopriv(info["priv_b64"], msg)
            votes.append({"voter_id": vid, "alert_sig": alert.get("signature"), "signature_b64": base64.b64encode(sig).decode('ascii')})
        elif info.get("priv_hex"):
            sig = _demo_sha256_sign_with_hex(info["priv_hex"], msg)
            votes.append({"voter_id": vid, "alert_sig": alert.get("signature"), "signature_hex": sig.hex()})
        else:
            sig = hashlib.sha256(b"v" + str(time.time()).encode() + msg).hexdigest()
            votes.append({"voter_id": vid, "alert_sig": alert.get("signature"), "signature_hex": sig})

    valid_votes = 0
    for v in votes:
        vid = v.get("voter_id")
        info = _demo_validators.get(vid, {})
        if _use_ed25519 and info.get("pub_b64") and v.get("signature_b64"):
            try:
                if _ed_verify_with_pub(info["pub_b64"], msg, base64.b64decode(v["signature_b64"])):
                    valid_votes += 1
            except Exception:
                continue
        elif info.get("pub_hex") and v.get("signature_hex"):
            try:
                if hashlib.sha256(bytes.fromhex(info["pub_hex"]) + msg).hexdigest() == v.get("signature_hex"):
                    valid_votes += 1
            except Exception:
                continue
        else:
            valid_votes += 1

    needed = max(1, int((2 * len(_demo_validators)) / 3))
    accepted = valid_votes >= needed
    return jsonify({"accepted": accepted, "votes": votes})

@app.route("/api/get_chain", methods=["GET"])
def api_get_chain():
    return jsonify({"edge": edge.to_list(), "audit": audit.to_list(), "archive": archive.to_list()})
# -------------------------------------------------------------------
# DEVICE TRUST SCORE ENGINE
# -------------------------------------------------------------------

_device_scores = {}   # device_id -> trust score object


def _init_device_score(device_id):
    """Ensure a device score record exists."""
    if device_id not in _device_scores:
        _device_scores[device_id] = {
            "valid_signatures": 0,
            "invalid_signatures": 0,
            "last_seen": 0,
            "onboard_time": time.time(),
            "score": 50    # neutral baseline
        }


def update_device_trust(alert, valid: bool):
    """Update trust score metrics after each alert."""
    device_id = alert.get("device_id")
    if not device_id:
        return

    _init_device_score(device_id)
    rec = _device_scores[device_id]

    # Update metrics
    if valid:
        rec["valid_signatures"] += 1
    else:
        rec["invalid_signatures"] += 1

    rec["last_seen"] = time.time()

    # Compute the score
    score = 50
    score += rec["valid_signatures"] * 2
    score -= rec["invalid_signatures"] * 3

    # Activity boost
    if time.time() - rec["last_seen"] < 300:
        score += 5

    # Long-term device stability bonus
    age_days = (time.time() - rec["onboard_time"]) / 86400
    score += min(10, age_days * 0.2)

    # Clamp between 0–100
    score = max(0, min(100, int(score)))

    rec["score"] = score


@app.route("/api/device_trust/<device_id>")
def api_device_trust(device_id):
    """Return trust score for one device."""
    _init_device_score(device_id)
    return jsonify(_device_scores[device_id])


@app.route("/analytics")
def analytics():
    alerts_list = []
    for b in edge.chain:
        data = getattr(b, "data", None) or (b.get("data") if isinstance(b, dict) else None)
        if isinstance(data, dict) and "alert" in data:
            alerts_list.append(data["alert"])
    counts, by_device = {}, {}
    for a in alerts_list:
        et = a.get("event_type", "other")
        counts[et] = counts.get(et, 0) + 1
        by_device[a.get("device_id")] = by_device.get(a.get("device_id"), 0) + 1
    return jsonify({"total_alerts": len(alerts_list), "counts_by_type": counts, "counts_by_device": by_device})

# ----------------------------
# Demo seeding (populate devices & alerts for UI)
# ----------------------------
def seed_demo():
    try:
        d1 = safe_onboard("cam-01", {"location": "Gate"})
        d2 = safe_onboard("sensor-03", {"location": "Server Room"})

        if _use_ed25519:
            try:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                from cryptography.hazmat.primitives import serialization
                for d in (d1, d2):
                    priv = Ed25519PrivateKey.generate()
                    pub = priv.public_key()
                    priv_bytes = priv.private_bytes(
                        encoding=serialization.Encoding.Raw,
                        format=serialization.PrivateFormat.Raw,
                        encryption_algorithm=serialization.NoEncryption()
                    )
                    pub_bytes = pub.public_bytes(
                        encoding=serialization.Encoding.Raw,
                        format=serialization.PublicFormat.Raw
                    )
                    d.setdefault("metadata", {})
                    d["metadata"]["priv_b64"] = base64.b64encode(priv_bytes).decode("ascii")
                    d["metadata"]["pub_b64"] = base64.b64encode(pub_bytes).decode("ascii")
            except Exception:
                logger.exception("Failed to attach Ed25519 keys to demo devices; continuing without them.")

        # seed a few alerts for UI
        for i in range(3):
            a = {
                "device_id": d1["device_id"],
                "timestamp": time.time() - (60 * (3 - i)),
                "event_type": "motion",
                "event_data": {"x": i},
                "nonce": secrets.token_hex(6)
            }
            try:
                a["signature"] = sign_alert_hmac(d1["secret"], a)
            except Exception:
                try:
                    priv_b64 = d1.get("metadata", {}).get("priv_b64")
                    if priv_b64 and _use_ed25519:
                        msg = json.dumps({k: v for k, v in a.items() if k != "signature"}, sort_keys=True, separators=(",", ":")).encode("utf-8")
                        sig = _ed_sign_with_demopriv(priv_b64, msg)
                        a["signature"] = base64.b64encode(sig).decode("ascii")
                        a["public_key"] = d1.get("metadata", {}).get("pub_b64")
                except Exception:
                    pass
            store_and_anchor(a)

        for i in range(2):
            b = {
                "device_id": d2["device_id"],
                "timestamp": time.time() - (30 * (2 - i)),
                "event_type": "smoke",
                "event_data": {"level": 4 + i},
                "nonce": secrets.token_hex(6)
            }
            try:
                b["signature"] = sign_alert_hmac(d2["secret"], b)
            except Exception:
                try:
                    priv_b64 = d2.get("metadata", {}).get("priv_b64")
                    if priv_b64 and _use_ed25519:
                        msg = json.dumps({k: v for k, v in b.items() if k != "signature"}, sort_keys=True, separators=(",", ":")).encode("utf-8")
                        sig = _ed_sign_with_demopriv(priv_b64, msg)
                        b["signature"] = base64.b64encode(sig).decode("ascii")
                        b["public_key"] = d2.get("metadata", {}).get("pub_b64")
                except Exception:
                    pass
            store_and_anchor(b)

        logger.info("Seeded demo data")
    except Exception:
        logger.exception("Error seeding demo data")

# ----------------------------
# Run server (CLI)
# ----------------------------
if __name__ == "__main__":
    seed_demo()
    logger.info("Starting visualizer on %s:%d (dev_insecure=%s)", HOST, PORT, DEV_ALLOW_INSECURE)
    # In production run behind a real WSGI server
    app.run(host=HOST, port=PORT, debug=os.environ.get("FLASK_DEBUG") == "1")
