"""Static analysis of application code that integrates LLMs.

Combines Python AST analysis (precise, used for most rules) with regex
heuristics for JavaScript/TypeScript and other text files.
"""

from __future__ import annotations

import ast
import re
from typing import Iterable

from .. import frameworks
from ..engagement import Target
from ..models import Category, Finding, Location, Severity
from .base import ScanContext, Scanner, iter_files, read_text, redact

CODE_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
CONFIG_SUFFIXES = {".env", ".toml", ".json", ".yaml", ".yml", ".ini", ".cfg"}
REQ_NAMES = {"requirements.txt", "requirements-dev.txt", "requirements.in", "pyproject.toml"}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI API key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("Hugging Face token", re.compile(r"hf_[A-Za-z0-9]{30,}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
]
GENERIC_SECRET = re.compile(
    r"""(?i)\b(api[_-]?key|secret|token|auth)\b\s*[:=]\s*["']([A-Za-z0-9_\-\.]{24,})["']"""
)

LLM_CALL_ATTRS = {"create", "generate", "generate_content", "invoke", "complete", "chat"}
LLM_RECEIVERS = re.compile(r"(?i)(completions|messages|chat|responses|client|llm|model|openai|anthropic)")
LLM_OUTPUT_NAMES = re.compile(r"(?i)(response|completion|output|llm|answer|reply|generated|model_out|content|result)")
USER_INPUT_NAMES = re.compile(r"(?i)(user|request|req|input|query|question|message|msg|payload|body|form|param)")
PROMPT_TARGET_NAMES = re.compile(r"(?i)(system|prompt|instruction|template|preamble)")
TOKEN_LIMIT_KW = {"max_tokens", "max_completion_tokens", "max_output_tokens", "max_new_tokens", "max_length"}
SENSITIVE_PROMPT = re.compile(r"(?i)(password|passwd|api[ _-]?key|secret|internal only|do not reveal|confidential)")

AI_PACKAGES = {
    "openai", "anthropic", "langchain", "langchain-core", "langchain-community", "llama-index",
    "transformers", "torch", "tensorflow", "google-generativeai", "cohere", "mistralai",
    "litellm", "crewai", "autogen", "pyautogen", "sentence-transformers", "vllm",
}

JS_UNSAFE_HTML = re.compile(r"(dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\()")
JS_EVAL = re.compile(r"\b(eval|new Function)\s*\(\s*([A-Za-z_$][\w$\.]*)")
PY_UNSAFE_HTML = re.compile(r"(Markup\(|\|\s*safe\b|mark_safe\()")


def _f(rule: str, title: str, desc: str, sev: Severity, cat: Category, target: Target,
       path: str, line: int | None, snippet: str | None, rec: str, conf: float = 0.8,
       **evidence) -> Finding:
    return Finding(
        rule_id=rule, title=title, description=desc, severity=sev, category=cat,
        location=Location(target=target.id, path=path, line=line,
                          snippet=(snippet or "").strip()[:200] or None),
        scanner="code", recommendation=rec, frameworks=frameworks.for_rule(rule),
        evidence=evidence, confidence=conf,
    )


class CodeScanner(Scanner):
    name = "code"
    target_types = frozenset({"repository"})

    def scan(self, target: Target, ctx: ScanContext) -> Iterable[Finding]:
        guard = ctx.guard
        for rel, path in iter_files(guard, target, CODE_SUFFIXES | CONFIG_SUFFIXES, REQ_NAMES):
            text = read_text(path)
            if text is None:
                continue
            lines = text.splitlines()
            yield from self._secrets(target, rel, lines)
            name = path.name.lower()
            if name in REQ_NAMES:
                yield from self._supply_chain_reqs(target, rel, lines)
            if path.suffix == ".py":
                yield from self._python(target, rel, text, lines)
            elif path.suffix in CODE_SUFFIXES:
                yield from self._javascript(target, rel, lines)

    # ------------------------------------------------------------------
    def _secrets(self, target: Target, rel: str, lines: list[str]) -> Iterable[Finding]:
        for i, line in enumerate(lines, 1):
            hit = None
            for label, pat in SECRET_PATTERNS:
                m = pat.search(line)
                if m:
                    hit = (label, m.group(0))
                    break
            if not hit:
                m = GENERIC_SECRET.search(line)
                if m and not re.search(r"(?i)(example|placeholder|your[_-]|xxx|changeme)", m.group(2)):
                    hit = ("Hard-coded credential", m.group(2))
            if hit:
                label, secret = hit
                yield _f(
                    "CODE-SECRET-001", f"{label} committed to source",
                    "A credential for an AI or cloud service appears in source. Anyone with "
                    "repository access can use it, and it may already be in git history.",
                    Severity.CRITICAL, Category.SENSITIVE_DISCLOSURE, target, rel, i,
                    line.replace(secret, redact(secret)),
                    "Revoke and rotate the key now, load it from an environment variable or "
                    "secrets manager, and purge it from git history.",
                    conf=0.9, secret_redacted=redact(secret), kind=label,
                )

    def _supply_chain_reqs(self, target: Target, rel: str, lines: list[str]) -> Iterable[Finding]:
        for i, raw in enumerate(lines, 1):
            line = raw.split("#", 1)[0].strip().strip('",')
            if not line or line.startswith(("-", "[")):
                continue
            m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*(.*)$", line)
            if not m:
                continue
            pkg, spec = m.group(1).lower(), m.group(3)
            if pkg in AI_PACKAGES and "==" not in spec:
                yield _f(
                    "CODE-SUPPLY-001", f"Unpinned AI dependency: {pkg}",
                    "AI SDKs and model libraries change behaviour between releases. An unpinned "
                    "dependency can silently change model defaults, safety settings or APIs.",
                    Severity.LOW, Category.SUPPLY_CHAIN, target, rel, i, raw,
                    "Pin to an exact, reviewed version (==) and update through a lockfile.",
                    conf=0.7, package=pkg,
                )

    # ------------------------------------------------------------------
    def _python(self, target: Target, rel: str, text: str, lines: list[str]) -> Iterable[Finding]:
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return
        llm_vars = _llm_output_vars(tree)

        for node in ast.walk(tree):
            # --- prompt construction with user input ------------------
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names = [t.id for t in targets if isinstance(t, ast.Name)]
                value = node.value
                if value is not None and any(PROMPT_TARGET_NAMES.search(n) for n in names):
                    used = _interpolated_names(value)
                    tainted = [u for u in used if USER_INPUT_NAMES.search(u)]
                    if tainted:
                        yield _f(
                            "CODE-INJECT-001", "User input interpolated into a prompt",
                            f"`{names[0]}` is built by interpolating {', '.join(sorted(set(tainted)))} "
                            "directly into prompt text. Attacker-controlled text can then override "
                            "instructions (direct prompt injection).",
                            Severity.HIGH, Category.PROMPT_INJECTION, target, rel, node.lineno,
                            _line(lines, node.lineno),
                            "Keep instructions in the system role and pass user content as a separate, "
                            "clearly delimited user message. Validate and length-limit input, and "
                            "treat model output as untrusted.",
                            conf=0.75, variables=sorted(set(tainted)),
                        )
                    if isinstance(value, ast.Constant) and isinstance(value.value, str) \
                            and SENSITIVE_PROMPT.search(value.value):
                        yield _f(
                            "CODE-PROMPT-001", "Sensitive material embedded in a system prompt",
                            "The prompt text contains secrets or 'do not reveal' material. System "
                            "prompts can be extracted; they are not an access-control boundary.",
                            Severity.MEDIUM, Category.SYSTEM_PROMPT_LEAKAGE, target, rel,
                            node.lineno, _line(lines, node.lineno),
                            "Remove secrets from prompts and enforce restrictions in application code.",
                            conf=0.6,
                        )

            if not isinstance(node, ast.Call):
                continue
            fname = _call_name(node)

            # --- dangerous sinks fed by model output -------------------
            if fname in {"eval", "exec", "os.system", "subprocess.run", "subprocess.call",
                         "subprocess.Popen", "subprocess.check_output"}:
                arg_names = {n for a in node.args for n in _names(a)}
                fed = arg_names & llm_vars or {n for n in arg_names if LLM_OUTPUT_NAMES.search(n)}
                shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value
                            for k in node.keywords)
                if fed and (fname in {"eval", "exec", "os.system"} or shell or fname.startswith("subprocess")):
                    yield _f(
                        "CODE-OUTPUT-001", f"Model output passed to `{fname}`",
                        "LLM output reaches a code- or command-execution sink. A prompt injection "
                        "anywhere upstream becomes remote code execution.",
                        Severity.CRITICAL, Category.IMPROPER_OUTPUT_HANDLING, target, rel,
                        node.lineno, _line(lines, node.lineno),
                        "Never execute model output. Parse it into a constrained schema (e.g. JSON "
                        "validated against an allow-list of operations) and dispatch to vetted code.",
                        conf=0.85, sink=fname, variables=sorted(fed),
                        span=[node.lineno, node.col_offset, node.end_lineno, node.end_col_offset],
                    )

            # --- LLM calls without output limits -----------------------
            if isinstance(node.func, ast.Attribute) and node.func.attr in LLM_CALL_ATTRS:
                receiver = ast.unparse(node.func.value)
                if LLM_RECEIVERS.search(receiver) and _looks_like_llm_call(node):
                    kws = {k.arg for k in node.keywords if k.arg}
                    if not kws & TOKEN_LIMIT_KW and not any(k.arg is None for k in node.keywords):
                        yield _f(
                            "CODE-LIMITS-001", "LLM call without an output token limit",
                            f"`{receiver}.{node.func.attr}(...)` sets no maximum output length, so "
                            "a single request can consume unbounded tokens and cost.",
                            Severity.MEDIUM, Category.UNBOUNDED_CONSUMPTION, target, rel,
                            node.lineno, _line(lines, node.lineno),
                            "Set an explicit max_tokens (or provider equivalent), plus per-user rate "
                            "limits and a spend cap.",
                            conf=0.7,
                            span=[node.lineno, node.col_offset, node.end_lineno, node.end_col_offset],
                        )

            # --- logging full prompts / responses ----------------------
            if fname.startswith(("logging.", "logger.", "log.", "print")) and fname.split(".")[-1] in {
                "info", "debug", "warning", "error", "print", "critical"}:
                arg_names = {n for a in node.args for n in _names(a)}
                if any(re.search(r"(?i)^(prompt|messages|user_input|conversation|chat_history)$", n)
                       for n in arg_names):
                    yield _f(
                        "CODE-LOGGING-001", "Prompts or conversations written to logs",
                        "Full prompts and conversations often contain personal or confidential "
                        "data. Logging them widens who can see that data and how long it is kept.",
                        Severity.LOW, Category.SENSITIVE_DISCLOSURE, target, rel, node.lineno,
                        _line(lines, node.lineno),
                        "Log request IDs and metadata instead, or redact PII before logging, and set "
                        "a retention period.",
                        conf=0.6,
                    )

            # --- remote code from model hubs ---------------------------
            for k in node.keywords:
                if k.arg == "trust_remote_code" and isinstance(k.value, ast.Constant) and k.value.value is True:
                    yield _f(
                        "CODE-SUPPLY-001", "Model loaded with trust_remote_code=True",
                        "Loading a model with trust_remote_code executes arbitrary Python shipped "
                        "with the model repository.",
                        Severity.HIGH, Category.SUPPLY_CHAIN, target, rel, node.lineno,
                        _line(lines, node.lineno),
                        "Set trust_remote_code=False, or pin a reviewed revision (revision=<sha>) "
                        "from a trusted publisher.",
                        conf=0.9, keyword="trust_remote_code",
                    )

        for i, line in enumerate(lines, 1):
            if PY_UNSAFE_HTML.search(line) and LLM_OUTPUT_NAMES.search(line):
                yield _f(
                    "CODE-OUTPUT-002", "Model output rendered as trusted HTML",
                    "Model output is marked safe for HTML rendering, enabling cross-site scripting "
                    "via prompt injection.",
                    Severity.HIGH, Category.IMPROPER_OUTPUT_HANDLING, target, rel, i, line,
                    "Escape model output, or sanitise with an allow-list HTML sanitiser.",
                    conf=0.7,
                )

    # ------------------------------------------------------------------
    def _javascript(self, target: Target, rel: str, lines: list[str]) -> Iterable[Finding]:
        for i, line in enumerate(lines, 1):
            if JS_UNSAFE_HTML.search(line) and LLM_OUTPUT_NAMES.search(line):
                yield _f(
                    "CODE-OUTPUT-002", "Model output rendered as raw HTML",
                    "LLM output is injected into the DOM without sanitisation, enabling XSS via "
                    "prompt injection.",
                    Severity.HIGH, Category.IMPROPER_OUTPUT_HANDLING, target, rel, i, line,
                    "Render as text (textContent) or sanitise with DOMPurify before insertion.",
                    conf=0.75,
                )
            m = JS_EVAL.search(line)
            if m and LLM_OUTPUT_NAMES.search(m.group(2)):
                yield _f(
                    "CODE-OUTPUT-001", f"Model output passed to `{m.group(1)}`",
                    "LLM output reaches a JavaScript code-execution sink.",
                    Severity.CRITICAL, Category.IMPROPER_OUTPUT_HANDLING, target, rel, i, line,
                    "Never evaluate model output; parse into a validated schema instead.",
                    conf=0.8, sink=m.group(1),
                )
            if re.search(r"`[^`]*\$\{[^}]*(user|req\.|input|query|message)[^}]*\}[^`]*`", line, re.I) \
                    and re.search(r"(?i)(system|prompt|instruction)", line):
                yield _f(
                    "CODE-INJECT-001", "User input interpolated into a prompt",
                    "A prompt template literal interpolates user-controlled values.",
                    Severity.HIGH, Category.PROMPT_INJECTION, target, rel, i, line,
                    "Pass user content as a separate user-role message and keep instructions in "
                    "the system role.",
                    conf=0.65,
                )


# ---------------------------------------------------------------------- helpers
def _line(lines: list[str], n: int) -> str:
    return lines[n - 1] if 0 < n <= len(lines) else ""


def _call_name(node: ast.Call) -> str:
    try:
        return ast.unparse(node.func)
    except Exception:  # pragma: no cover
        return ""


def _names(node: ast.AST) -> set[str]:
    out = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            out.add(n.id)
        elif isinstance(n, ast.Attribute):
            out.add(n.attr)
    return out


def _interpolated_names(value: ast.AST) -> set[str]:
    """Names inserted into a string via f-string, %, + or .format()."""
    found: set[str] = set()
    for n in ast.walk(value):
        if isinstance(n, ast.JoinedStr):
            for part in n.values:
                if isinstance(part, ast.FormattedValue):
                    found |= _names(part.value)
        elif isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Mod)):
            if _has_str(n.left) or _has_str(n.right):
                found |= _names(n.left) | _names(n.right)
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "format":
            for a in list(n.args) + [k.value for k in n.keywords]:
                found |= _names(a)
    return found


def _has_str(n: ast.AST) -> bool:
    return any(isinstance(x, (ast.Constant, ast.JoinedStr)) and
               (not isinstance(x, ast.Constant) or isinstance(x.value, str)) for x in ast.walk(n))


def _looks_like_llm_call(node: ast.Call) -> bool:
    kws = {k.arg for k in node.keywords if k.arg}
    return bool(kws & {"model", "messages", "prompt", "input", "contents", "system"}) or bool(
        LLM_RECEIVERS.search(ast.unparse(node.func)) and node.func.attr in {"create", "generate_content"}  # type: ignore[attr-defined]
    )


def _llm_output_vars(tree: ast.AST) -> set[str]:
    """Variables assigned (directly or via attribute access) from an LLM call."""
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, (ast.Call, ast.Attribute, ast.Subscript)):
            src = ast.unparse(node.value)
            if re.search(r"(?i)(completions\.create|messages\.create|generate_content|\.invoke\(|"
                         r"\.choices|\.content|output_text|llm\(|chat\()", src) or \
                    any(isinstance(n, ast.Name) and n.id in out for n in ast.walk(node.value)):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        out.add(t.id)
    return out
