# test_sse_stream.py
import time

def test_sse_connect(client):
    resp = client.get("/stream")
    assert resp.status_code == 200
    assert resp.mimetype == "text/event-stream"

def test_sse_receives_heartbeat(client):
    resp = client.get("/stream")
    data = next(resp.response).decode()

    # very first packet should be connection notice OR heartbeat
    assert "data:" in data or ":" in data

def test_sse_new_alert_event(client):
    # Subscribe to SSE
    stream = client.get("/stream")

    # Trigger a new alert
    client.post("/generate-test-alert")

    # Give server time to push SSE
    time.sleep(0.5)

    # Read next SSE messages
    messages = []
    for _ in range(5):
        try:
            messages.append(next(stream.response).decode())
        except StopIteration:
            break

    found = any("new_alert" in m for m in messages)
    assert found, "Expected new_alert event in SSE stream"
