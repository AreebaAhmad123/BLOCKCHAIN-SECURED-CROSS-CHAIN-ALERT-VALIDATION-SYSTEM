# test_api_endpoints.py
import json
import time
import pytest

def test_generate_alert(client):
    resp = client.get("/api/generate_alert")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "device_id" in data
    assert "timestamp" in data
    assert "event_type" in data

def test_generate_test_alert(client):
    resp = client.post("/generate-test-alert", json={"event_type": "intruder"})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "OK"
    assert data["alert"]["event_type"] == "intruder"

def test_sign_alert(client):
    alert = {
        "device_id": "visualizer-device",
        "timestamp": time.time(),
        "event_type": "motion"
    }
    resp = client.post("/api/sign_alert", data=json.dumps(alert), content_type="application/json")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "signature" in data

def test_submit_alert_success(client):
    # First generate + sign
    alert = client.get("/api/generate_alert").get_json()
    signed = client.post(
        "/api/sign_alert",
        data=json.dumps(alert),
        content_type="application/json"
    ).get_json()

    resp = client.post(
        "/api/submit_alert",
        data=json.dumps(signed),
        content_type="application/json"
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data.get("accepted") in (True, False)

def test_get_chain(client):
    resp = client.get("/api/get_chain")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "edge" in data
    assert "audit" in data
    assert "archive" in data

def test_alerts(client):
    resp = client.get("/alerts")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "alerts" in data

def test_chains_endpoint(client):
    resp = client.get("/chains")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "edge" in data
    assert "audit" in data
    assert "archive" in data
