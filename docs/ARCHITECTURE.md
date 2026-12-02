# Architecture

```
                 engagement.toml
                       │
                       ▼
             ┌───────────────────┐
             │ Engagement +      │  every component calls the guard
             │ ScopeGuard        │◄────────────────────────────────┐
             └───────────────────┘                                 │
                       │                                           │
   ┌───────────────────┼─────────────────────────┐                 │
   ▼                   ▼                         ▼                 │
CodeScanner   AgentConfigScanner   GovernanceScanner   ProbeScanner─┤──► ModelClient
   └───────────────────┴──────────┬──────────────┴────────────┘    │   (HTTP / callable)
                                  ▼                                │
                         ScanResult (Findings)                     │
                                  │                                │
                                  ▼                                │
                         Planner ──► RemediationActions            │
                                  │   (diff + full content +       │
                                  │    base hash, merged per file) │
                                  ▼                                │
                   human: approve(action_id, approver)             │
                                  │                                │
                                  ▼                                │
                         Applier ──► write / backup / git branch ──┘
                                  │
                                  ▼
                         rescan ──► VERIFIED / still present
                                  │
                                  ▼
             report.md · findings.json · findings.sarif · plan.json · audit.jsonl
```

## Modules

| Module | Responsibility |
|---|---|
| `engagement.py` | Parses the engagement TOML. `ScopeGuard` is the single choke point for authorisation decisions. |
| `models.py` | `Finding`, `RemediationAction`, `ScanResult`, severity weights and risk score. A finding's fingerprint is a stable hash, so the same issue is matched across rescans. |
| `scanners/` | Pluggable scanners. Per-target scanners implement `scan(target, ctx)`. Organisation-level scanners set `org_level = True` and implement `scan_org(targets, ctx)`. |
| `frameworks.py` | Rule → framework control mappings. |
| `clients.py` | Model clients for probes. Every request is checked against the scope. |
| `remediation/planner.py` | Findings → actions. It builds patches in memory and never writes. |
| `remediation/applier.py` | Approval, hash-checked writes, backups, git-branch commits. |
| `remediation/templates.py` | Governance document templates. |
| `reporting/` | Markdown and SARIF output. |
| `agent.py` | The orchestration loop, persistence and verification. |
| `cli.py` | `scan`, `plan`, `show`, `approve`, `apply`, `audit`. |

## Extending

**New scanner**

```python
from ai_safety_agent.scanners import Scanner

class RagStoreScanner(Scanner):
    name = "rag_store"
    target_types = frozenset({"repository"})

    def scan(self, target, ctx):
        for rel, path in iter_files(ctx.guard, target, {".py"}):
            ...
            yield Finding(...)
```

Pass it with `SafetyAgent(..., scanners=[*defaults, RagStoreScanner()])`. Add its rule IDs to `frameworks.MAPPINGS`.

**LLM-assisted remediation.** `Planner(advisor=fn)` takes `fn(finding, file_text) -> str`. The result is added to the action's notes as a *suggestion*. It never feeds directly into applied content. This keeps model output out of the write path, so the agent's own fixes cannot be hijacked by prompt injection in the code it is scanning.

## Roadmap ideas

- More languages, using tree-sitter for JS/TS, Java and Go
- RAG / vector store checks (OWASP LLM08): tenant isolation and embedding of PII
- Opening tickets directly in Jira, Linear or GitHub Issues
- Opening pull requests through the GitHub API instead of local branches
- Scheduled re-assessment with trend reporting against previous engagements
- Larger probe suites, for example integrating garak or PyRIT under the same scope and budget controls
