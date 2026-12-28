import posixpath
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml


@dataclass
class PolicyDecision:
    allowed: bool
    reason: str


class EntitlementEngine:
    def __init__(self, policy_path: str):
        self.policy_path = Path(policy_path)
        self.reload()

    def reload(self) -> None:
        with open(self.policy_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        self.roles: Dict[str, Any] = data.get("roles", {})
        self.global_denied_patterns: List[re.Pattern] = [
            re.compile(p, re.IGNORECASE)
            for p in data.get("global_denied_arg_patterns", [])
        ]

    def get_allowed_tools(self, role: str) -> List[str]:
        role_cfg = self.roles.get(role)
        if not role_cfg:
            return []
        return list(role_cfg.get("tools", {}).keys())

    def evaluate(self, role: str, tool_name: str, arguments: Optional[Dict[str, Any]] = None) -> PolicyDecision:
        arguments = arguments or {}

        role_cfg = self.roles.get(role)
        if not role_cfg:
            return PolicyDecision(False, "unknown_role")

        tools_cfg = role_cfg.get("tools", {})
        if tool_name not in tools_cfg:
            return PolicyDecision(False, "tool_not_entitled")

        # 1. Global payload inspection (command injection, prompt-injected shell metacharacters, SSRF targets)
        serialized_args = " ".join(f"{k}={v}" for k, v in arguments.items())
        for pattern in self.global_denied_patterns:
            if pattern.search(serialized_args):
                return PolicyDecision(False, "global_arg_pattern_violation")

        tool_rules = tools_cfg[tool_name] or {}
        constraints = tool_rules.get("constraints", {})

        # 2. Parameter-level guardrails
        for arg_name, rule in constraints.items():
            if arg_name not in arguments:
                if rule.get("required", False):
                    return PolicyDecision(False, f"missing_required_arg:{arg_name}")
                continue

            val = str(arguments[arg_name])

            # Normalized path-prefix confinement (blocks ../ traversal)
            if "allowed_path_prefixes" in rule:
                norm_path = posixpath.normpath("/" + val.lstrip("/"))
                if ".." in val.split("/") or ".." in val.split("\\"):
                    return PolicyDecision(False, f"path_traversal_detected:{arg_name}")
                prefixes = rule["allowed_path_prefixes"]
                if not any(norm_path == p.rstrip("/") or norm_path.startswith(p.rstrip("/") + "/") for p in prefixes):
                    return PolicyDecision(False, f"path_scope_violation:{arg_name}")

            # Explicit allowlist regex
            if "allow_regex" in rule:
                if not re.fullmatch(rule["allow_regex"], val):
                    return PolicyDecision(False, f"arg_allow_regex_failed:{arg_name}")

            # Explicit denylist regex (e.g., destructive SQL or prohibited flags)
            if "deny_regex" in rule:
                if re.search(rule["deny_regex"], val, re.IGNORECASE):
                    return PolicyDecision(False, f"arg_deny_regex_triggered:{arg_name}")

        return PolicyDecision(True, "allowed")
