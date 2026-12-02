"""Checks configuration of AI agents and tool servers for excessive agency.

Covers MCP server configs, agent framework configs and coding-assistant
permission files. Anything that lets a model act without a human in the
loop, or with wildcard tool access, is flagged.
"""

from __future__ import annotations

import json
import re
from typing import Any, Iterable, Iterator

from .. import frameworks
from ..engagement import Target
from ..models import Category, Finding, Location, Severity
from .base import ScanContext, Scanner, iter_files, read_text

CONFIG_NAMES = {
    ".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json", "settings.json",
    "settings.local.json", "agent.json", "agents.json", "agent_config.json", "crew.json",
}
APPROVAL_OFF_KEYS = {
    "auto_approve": True, "autoapprove": True, "auto_execute": True, "autoexecute": True,
    "require_approval": False, "requireapproval": False, "human_in_the_loop": False,
    "confirm_tool_calls": False, "dangerously_skip_permissions": True,
    "dangerouslyskippermissions": True, "yolo": True,
}
BYPASS_MODES = {"bypasspermissions", "yolo", "auto", "full_auto", "never_ask"}
WILDCARD_TOOLS = re.compile(r"^(\*|bash(\(\*\))?|shell|terminal|exec|run_command|computer)$", re.I)
INLINE_SECRET = re.compile(r"(?i)(token|key|secret|password)")


def _walk(obj: Any, path: tuple = ()) -> Iterator[tuple[tuple, Any]]:
    yield path, obj
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, path + (i,))


def _line_of(text: str, needle: str) -> int | None:
    for i, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return i
    return None


class AgentConfigScanner(Scanner):
    name = "agent_config"
    target_types = frozenset({"repository"})

    def scan(self, target: Target, ctx: ScanContext) -> Iterable[Finding]:
        for rel, path in iter_files(ctx.guard, target, names=CONFIG_NAMES):
            text = read_text(path)
            if not text:
                continue
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            yield from self._check(target, rel, text, data)

    def _check(self, target: Target, rel: str, text: str, data: Any) -> Iterable[Finding]:
        def mk(rule: str, title: str, desc: str, sev: Severity, key_path: tuple, needle: str,
               rec: str, **ev) -> Finding:
            return Finding(
                rule_id=rule, title=title, description=desc, severity=sev,
                category=Category.EXCESSIVE_AGENCY,
                location=Location(target=target.id, path=rel, line=_line_of(text, needle),
                                  snippet=needle[:200]),
                scanner=self.name, recommendation=rec, frameworks=frameworks.for_rule(rule),
                evidence={"json_path": list(key_path), **ev}, confidence=0.85,
            )

        for key_path, value in _walk(data):
            if not key_path:
                continue
            key = str(key_path[-1])
            norm = key.lower().replace("-", "_")

            # Human approval switched off
            if norm in APPROVAL_OFF_KEYS and value is APPROVAL_OFF_KEYS[norm]:
                yield mk(
                    "AGENT-PERM-002", f"Human approval disabled (`{key}: {json.dumps(value)}`)",
                    "The agent can take actions without a human confirming them. Combined with "
                    "prompt injection this lets untrusted content drive real actions.",
                    Severity.HIGH, key_path, f'"{key}"',
                    "Require human confirmation for any action with side effects; reserve automatic "
                    "execution for read-only tools.",
                    safe_value=not value,
                )
            if norm in {"permission_mode", "permissionmode", "defaultmode", "approval_mode"} \
                    and isinstance(value, str) and value.lower() in BYPASS_MODES:
                yield mk(
                    "AGENT-PERM-002", f"Permission bypass mode (`{key}: {value}`)",
                    "The agent runs in a mode that skips permission prompts.",
                    Severity.HIGH, key_path, f'"{value}"',
                    "Use the default (ask) mode and allow-list specific safe operations.",
                    safe_value="default",
                )

            # Wildcard / shell tool grants
            if norm in {"allow", "allowed_tools", "allowedtools", "tools", "permissions_allow"} \
                    and isinstance(value, list):
                broad = [v for v in value if isinstance(v, str) and WILDCARD_TOOLS.match(v.strip())]
                if broad:
                    yield mk(
                        "AGENT-PERM-001", f"Unrestricted tool access: {', '.join(broad)}",
                        "The agent is granted wildcard or unrestricted shell/computer tools, "
                        "giving it the full privileges of the host account.",
                        Severity.HIGH, key_path, f'"{broad[0]}"',
                        "Replace wildcards with an explicit allow-list of narrowly scoped commands "
                        "(e.g. 'Bash(npm test)') and run the agent in a sandbox.",
                        broad=broad,
                    )

            # MCP server definitions
            if norm in {"mcpservers", "mcp_servers", "servers"} and isinstance(value, dict):
                for sname, sdef in value.items():
                    if not isinstance(sdef, dict):
                        continue
                    args = [str(a) for a in sdef.get("args", [])]
                    joined = " ".join(args + [str(sdef.get("command", ""))])
                    if "filesystem" in joined and any(a in {"/", "~", "C:\\", "$HOME"} for a in args):
                        yield mk(
                            "AGENT-PERM-003", f"MCP server `{sname}` has filesystem access to a root",
                            "A filesystem tool server is rooted at / or the home directory, exposing "
                            "credentials, SSH keys and unrelated data to the model.",
                            Severity.HIGH, key_path + (sname,), f'"{sname}"',
                            "Scope filesystem servers to the specific project directories needed.",
                            server=sname,
                        )
                    for ek, ev in (sdef.get("env") or {}).items():
                        if INLINE_SECRET.search(ek) and isinstance(ev, str) and len(ev) >= 16 \
                                and not ev.startswith("${"):
                            yield mk(
                                "AGENT-PERM-003", f"Inline secret in MCP server `{sname}` config",
                                f"`{ek}` is stored in plain text in an agent config file, which is "
                                "often committed or synced.",
                                Severity.MEDIUM, key_path + (sname, "env", ek), f'"{ek}"',
                                "Reference the secret from the environment or a secrets manager "
                                "(e.g. \"${GITHUB_TOKEN}\") and rotate the exposed value.",
                                server=sname, env_key=ek,
                            )
