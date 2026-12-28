import os
import time
from typing import Any, Dict, Optional

import httpx
from fastapi import FastAPI, Header, Request, Response
from pydantic import BaseModel
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from app.metrics import MCP_EVALUATION_LATENCY, MCP_REQUESTS_TOTAL
from app.policy import EntitlementEngine

POLICY_PATH = os.getenv("MCP_POLICY_PATH", "policies/entitlements.yaml")
UPSTREAM_MCP_URL = os.getenv("UPSTREAM_MCP_URL", "")  # Empty = dry-run / mock upstream mode

app = FastAPI(
    title="MCP Entitlement Guard",
    description="Deterministic RBAC and argument-confinement proxy for Model Context Protocol (MCP) tool calls.",
    version="0.1.0",
)

engine = EntitlementEngine(POLICY_PATH)

MOCK_TOOL_CATALOG = [
    {"name": "read_file", "description": "Read a file from an approved workspace directory"},
    {"name": "query_analytics_db", "description": "Run read-only analytical SQL queries"},
    {"name": "rotate_service_secret", "description": "Rotate credentials in KMS/Vault"},
]


class JSONRPCRequest(BaseModel):
    jsonrpc: str = "2.0"
    id: Optional[Any] = 1
    method: str
    params: Optional[Dict[str, Any]] = None


def jsonrpc_error(req_id: Any, code: int, message: str, reason: str) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": code,
            "message": message,
            "data": {"guard_decision": "DENY", "reason": reason},
        },
    }


@app.get("/healthz")
async def healthz() -> Dict[str, str]:
    return {"status": "ok"}


@app.get("/metrics")
async def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/mcp")
async def mcp_proxy(
    rpc: JSONRPCRequest,
    request: Request,
    x_agent_role: str = Header(default="anonymous", alias="X-Agent-Role"),
) -> Dict[str, Any]:
    start = time.perf_counter()
    params = rpc.params or {}

    # Filter tool discovery by caller entitlements so unentitled tools remain invisible
    if rpc.method == "tools/list":
        allowed_names = set(engine.get_allowed_tools(x_agent_role))
        if UPSTREAM_MCP_URL:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(UPSTREAM_MCP_URL, json=rpc.model_dump())
                upstream_data = resp.json()
                tools = upstream_data.get("result", {}).get("tools", [])
        else:
            tools = MOCK_TOOL_CATALOG

        filtered_tools = [t for t in tools if t.get("name") in allowed_names]
        MCP_REQUESTS_TOTAL.labels(
            role=x_agent_role, method="tools/list", tool="*", decision="ALLOW", reason="filtered_discovery"
        ).inc()
        MCP_EVALUATION_LATENCY.labels(method="tools/list", decision="ALLOW").observe(time.perf_counter() - start)
        return {"jsonrpc": "2.0", "id": rpc.id, "result": {"tools": filtered_tools}}

    # Enforce RBAC and argument constraints on tool invocation
    if rpc.method == "tools/call":
        tool_name = str(params.get("name", "unknown"))
        arguments = params.get("arguments") or {}

        decision = engine.evaluate(role=x_agent_role, tool_name=tool_name, arguments=arguments)
        verdict = "ALLOW" if decision.allowed else "DENY"

        MCP_REQUESTS_TOTAL.labels(
            role=x_agent_role,
            method="tools/call",
            tool=tool_name,
            decision=verdict,
            reason=decision.reason,
        ).inc()

        if not decision.allowed:
            MCP_EVALUATION_LATENCY.labels(method="tools/call", decision="DENY").observe(time.perf_counter() - start)
            return jsonrpc_error(
                rpc.id,
                code=-32003,
                message=f"MCP Entitlement Guard blocked '{tool_name}' for role '{x_agent_role}'",
                reason=decision.reason,
            )

        # Forward verified request to upstream MCP server (or echo in standalone/test mode)
        if UPSTREAM_MCP_URL:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(UPSTREAM_MCP_URL, json=rpc.model_dump())
                result_payload = resp.json()
        else:
            result_payload = {
                "jsonrpc": "2.0",
                "id": rpc.id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": f"[GUARD_ALLOWED] Executed '{tool_name}' for role '{x_agent_role}'.",
                        }
                    ],
                    "guard_metadata": {"decision": "ALLOW", "reason": decision.reason},
                },
            }

        MCP_EVALUATION_LATENCY.labels(method="tools/call", decision="ALLOW").observe(time.perf_counter() - start)
        return result_payload

    # Default deny for unsupported/unhandled JSON-RPC methods
    MCP_REQUESTS_TOTAL.labels(
        role=x_agent_role, method=rpc.method, tool="none", decision="DENY", reason="unsupported_rpc_method"
    ).inc()
    MCP_EVALUATION_LATENCY.labels(method=rpc.method, decision="DENY").observe(time.perf_counter() - start)
    return jsonrpc_error(rpc.id, code=-32601, message=f"Method '{rpc.method}' not permitted", reason="unsupported_rpc_method")
