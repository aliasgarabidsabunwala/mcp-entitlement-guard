from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_allowed_read_file():
    resp = client.post(
        "/mcp",
        headers={"X-Agent-Role": "triage_agent"},
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "/workspace/logs/auth.log"}},
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "result" in body
    assert body["result"]["guard_metadata"]["decision"] == "ALLOW"


def test_blocked_unentitled_tool():
    resp = client.post(
        "/mcp",
        headers={"X-Agent-Role": "triage_agent"},
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "rotate_service_secret", "arguments": {"service_id": "auth-svc"}},
        },
    )
    body = resp.json()
    assert "error" in body
    assert body["error"]["data"]["reason"] == "tool_not_entitled"


def test_blocked_path_traversal():
    resp = client.post(
        "/mcp",
        headers={"X-Agent-Role": "triage_agent"},
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "/workspace/logs/../../../etc/passwd"}},
        },
    )
    body = resp.json()
    assert "error" in body
    assert "path_traversal_detected" in body["error"]["data"]["reason"]


def test_tools_list_filtering():
    resp = client.post(
        "/mcp",
        headers={"X-Agent-Role": "triage_agent"},
        json={"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
    )
    tools = [t["name"] for t in resp.json()["result"]["tools"]]
    assert "read_file" in tools
    assert "rotate_service_secret" not in tools


def test_prometheus_metrics_exposed():
    resp = client.get("/metrics")
    assert resp.status_code == 200
    assert "mcp_guard_requests_total" in resp.text
    assert "mcp_guard_evaluation_seconds" in resp.text
