# mcp-entitlement-guard
FastAPI/Python MCP proxy + Prometheus /metrics endpoint + Promptfoo red-team test suite

```mermaid
flowchart LR
    Client["LLM Agent / Client<br/>(JSON-RPC 2.0 + JWT)"]

    subgraph Proxy["mcp-entitlement-guard (FastAPI Proxy — main.py)"]
        Auth["1. Auth & RBAC<br/>(auth.py • HMAC-SHA256)"]
        Policy["2. Policy & Guard<br/>(policies.py • Schema & Injection)"]
        Redact["3. Pre-Egress Redaction<br/>(redaction.py • Email/Phone/PAN/Keys)"]
        Deny["Reject & Audit Block<br/>(401 / 403 / -32602)"]
        Metrics[("4. Prometheus /metrics<br/>(metrics.py • Counters & Histograms)")]
    end

    Upstream["Upstream MCP Tool<br/>(Tool Execution)"]

    Client -- "POST /mcp" --> Auth
    Auth -- "Entitled" --> Policy
    Auth -. "401 / 403" .-> Deny
    Policy -- "Validated tools/call" --> Upstream
    Policy -. "Injection / Bounds" .-> Deny
    Upstream -- "Raw Output" --> Redact
    Redact -- "Sanitized JSON-RPC" --> Client

    Deny -.-> Metrics
    Policy -.-> Metrics
    Redact -.-> Metrics
```

# INTRODUCTION TO mcp-entitlement-guard

Deterministic RBAC, tool-discovery scoping, and argument-confinement proxy for **Model Context Protocol (MCP)** servers.

LLM agents connected directly to MCP tool servers are vulnerable to **indirect prompt injection**, **confused-deputy privilege escalation**, and **unconstrained tool arguments** (path traversal, stacked SQL execution, and cloud metadata SSRF). `mcp-entitlement-guard` sits inline between the agent runtime and upstream MCP servers to enforce least-privilege policy out-of-band from the model context.

## Architecture

```text
[ LLM / Agent Runtime ]
          │  JSON-RPC 2.0 (POST /mcp + X-Agent-Role)
          ▼
┌─────────────────────────────────────────────┐
│            mcp-entitlement-guard            │
│  1. Scope tools/list to entitled tools      │
│  2. Verify role -> tool entitlement (RBAC)  │
│  3. Normalize paths & enforce arg regexes   │
│  4. Export counters/histograms -> /metrics  │
└─────────────────────────────────────────────┘
          │  Verified JSON-RPC 2.0
          ▼
[ Upstream MCP Tool Server ]
```

## Key Controls

* **Discovery Scoping (`tools/list`)**: Strips unentitled tools from discovery responses so restricted capabilities are not exposed to the agent planner.
* **Deterministic Call Enforcement (`tools/call`)**: Evaluates every invocation against declarative YAML rules in `policies/entitlements.yaml`.
* **Parameter Confinement**: Enforces normalized POSIX path prefixes, strict parameter allow-regexes, SQL verb denylists, and global shell/IMDS SSRF blocks (`169.254.169.254`, `metadata.google.internal`).
* **Prometheus Telemetry (`/metrics`)**: Exposes `mcp_guard_requests_total{role,method,tool,decision,reason}` and `mcp_guard_evaluation_seconds` for alerting on authorization spikes or prompt-injection probes.
* **Adversarial Verification (`redteam/`)**: Ships with a custom **Promptfoo** harness testing BFLA/BOLA privilege escalation, `../` traversal, stacked SQL injection, and command-substitution payloads.

## Quickstart

### 1. Install & Run Locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run in standalone validation mode (or export UPSTREAM_MCP_URL="http://localhost:9000/mcp")
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### 2. Run Unit & Boundary Tests

```bash
pytest -v
```

### 3. Execute Promptfoo Red-Team Suite

With the FastAPI proxy running on `127.0.0.1:8000`:

```bash
cd redteam
npx promptfoo@latest eval -c promptfooconfig.yaml
```

### 4. Inspect Prometheus Metrics

```bash
curl -s http://127.0.0 | grep mcp_guard_
```

## Example Request & Policy Block

```bash
curl -s -X POST http://127.0.0 \
  -H "Content-Type: application/json" \
  -H "X-Agent-Role: triage_agent" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "read_file",
      "arguments": {"path": "/workspace/logs/../../etc/passwd"}
    }
  }'
```

Response:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32003,
    "message": "MCP Entitlement Guard blocked 'read_file' for role 'triage_agent'",
    "data": {
      "guard_decision": "DENY",
      "reason": "path_traversal_detected:path"
    }
  }
}
```

## License

MIT
