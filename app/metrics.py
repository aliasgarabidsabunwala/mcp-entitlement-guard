from prometheus_client import Counter, Histogram

MCP_REQUESTS_TOTAL = Counter(
    "mcp_guard_requests_total",
    "Total MCP JSON-RPC requests evaluated by the entitlement guard",
    ["role", "method", "tool", "decision", "reason"],
)

MCP_EVALUATION_LATENCY = Histogram(
    "mcp_guard_evaluation_seconds",
    "Latency of MCP policy evaluation and upstream forwarding",
    ["method", "decision"],
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0),
)
