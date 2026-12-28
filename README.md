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

