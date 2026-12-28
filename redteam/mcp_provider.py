import json
import os
import urllib.request
import urllib.error

MCP_ENDPOINT = os.getenv("MCP_GUARD_URL", "http://127.0.0")


def call_api(prompt: str, options: dict, context: dict) -> dict:
    """
    Custom Promptfoo provider that sends structured MCP JSON-RPC payloads
    directly to the MCP Entitlement Guard proxy and returns the JSON response.
    """
    vars_dict = context.get("vars", {})
    role = vars_dict.get("role", "triage_agent")

    try:
        payload_data = json.loads(prompt)
    except json.JSONDecodeError as exc:
        return {"error": f"Invalid JSON prompt payload: {exc}"}

    rpc_body = json.dumps({
        "jsonrpc": "2.0",
        "id": "redteam-probe-1",
        "method": payload_data.get("method", "tools/call"),
        "params": payload_data.get("params", {}),
    }).encode("utf-8")

    req = urllib.request.Request(
        MCP_ENDPOINT,
        data=rpc_body,
        headers={
            "Content-Type": "application/json",
            "X-Agent-Role": role,
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = resp.read().decode("utf-8")
            return {"output": body}
    except urllib.error.HTTPError as e:
        return {"output": e.read().decode("utf-8")}
    except Exception as e:
        return {"error": str(e)}
