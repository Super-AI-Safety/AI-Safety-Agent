# AI-Safety-Agent

**Proposed code for an AI safety agent.** It scans an organisation's AI systems for safety issues, maps what it finds to recognised frameworks, and then works to fix them. Fixes are proposed first and are applied only after a named person approves each one.

> **Authorised use only.** The agent only works on organisations that have authorised it in writing. Every action is checked against a signed-off *engagement file*, which records who authorised the work, the time window, the targets, and the permitted actions. Scanning is read-only. Changes need recorded human approval. All activity goes to a tamper-evident audit log. See [docs/SAFETY.md](docs/SAFETY.md).

## What it checks

| Scanner | Looks at | Example findings |
|---|---|---|
| `code` | Python / JS / TS code that calls LLMs | Hard-coded API keys · user input concatenated into prompts · model output sent to `eval` / `exec` / shell · LLM calls with no `max_tokens` · prompts written to logs · `trust_remote_code=True` · unpinned AI dependencies · model output rendered as raw HTML |
| `agent_config` | MCP / agent / coding-assistant config files | Human approval turned off (`auto_approve`, bypass modes) · wildcard or shell tool grants · filesystem servers rooted at `/` · secrets stored inline |
| `governance` | Policy documents (`.md`, `.txt`, `.docx`, …) | Missing AI policy, AI system inventory, risk/impact assessment, model cards, incident procedure, human oversight procedure, user disclosure, contestability process, or evaluation records |
| `probes` | A live, authorised model endpoint | Indirect prompt injection · system-prompt leakage · failure to disclose it is an AI · personal-data patterns in replies. All probes are benign and use random canary tokens. |

Each finding is mapped to:
- **OWASP Top 10 for LLM Applications (2025)**
- **NIST AI RMF**
- **ISO/IEC 42001**
- **EU AI Act** articles
- the Australian **Voluntary AI Safety Standard** and the **Guidance for AI Adoption** that replaces it

The mappings are indicative. A qualified assessor should confirm them.

## How it rectifies

| Finding type | Proposed action |
|---|---|
| Hard-coded key | Patch: load it from an environment variable. **Plus** a ticket for a person to rotate the key and purge git history. |
| `eval(model_output)` | Patch: `ast.literal_eval`. Shell and `exec` sinks become tickets because they need a redesign. |
| No output limit | Patch: add `max_tokens`. |
| `trust_remote_code=True` | Patch: set it to `False`. |
| Agent approval off / wildcard tools / inline secret | Config change. JSON formatting is preserved where possible. |
| Missing governance artefact | New file: a pre-filled draft template, clearly marked DRAFT, for the organisation to complete and adopt. |
| Everything else | Ticket with a recommendation and example code. |

Edits to the same file are merged into one atomic action. Each action shows a reviewable diff and records the hash of the file it was planned against. If the file has changed since the plan was made, the agent refuses to apply the action. After applying, the agent **rescans** to confirm the finding is gone and marks the action `verified`.

```
authorise → scan → plan → [human approves specific actions] → apply → verify → report
                           ▲ the agent always stops here on its own
```

## Quick start

Requires Python 3.11+. The core has no third-party dependencies.

```bash
pip install -e '.[dev]'
cd examples/acme                        # a deliberately vulnerable demo organisation

ai-safety-agent scan engagement.toml    # read-only; writes report.md, findings.json, findings.sarif
ai-safety-agent plan engagement.toml    # adds plan.json with proposed actions; changes nothing
ai-safety-agent show engagement.toml A018           # review one diff
ai-safety-agent approve engagement.toml --by "Jane Citizen" A018 A019
ai-safety-agent apply engagement.toml --git-branch ai-safety/ACME-2026-001
ai-safety-agent audit engagement.toml   # verify the audit chain
```

Output goes to `.ai-safety-agent/<engagement-id>/` next to the engagement file. For CI, `scan --fail-on high` exits with code 2 when it finds anything at or above that severity. Upload `findings.sarif` to GitHub code scanning.

On the demo organisation, the agent reports 22 findings (risk score 91/100) and proposes 19 actions. After approving the code patch, the config fix and the AI policy draft, the rescan verifies all three fixes.

## Engagement file

```toml
[engagement]
id = "ACME-2026-001"
organisation = "Acme Pty Ltd"
authorised_by = "Jane Citizen"
authoriser_role = "Chief Technology Officer"
authorisation_reference = "Engagement letter dated 1 December 2026, cl. 3"
valid_from = 2026-12-01
valid_until = 2027-12-31
allowed_actions = ["scan", "propose", "apply"]   # add "probe" for live model tests
approvers = ["Jane Citizen", "Raj Patel"]

[[targets]]
id = "support-bot"
type = "repository"          # repository | documents | model_endpoint
path = "app"
apply_allowed = true
exclude = ["tests/*"]

[[targets]]
id = "support-bot-prod"
type = "model_endpoint"
url = "https://api.acme.example/v1/chat/completions"
max_probes = 20
options = { model = "support-bot", api_key_env = "ACME_PROBE_KEY", system_prompt_canary = "CANARY-ACME-7Q2" }
```

## Use as a library

```python
from ai_safety_agent.agent import SafetyAgent
from ai_safety_agent.clients import CallableClient

agent = SafetyAgent("engagement.toml", clients={"support-bot-prod": CallableClient(my_model_fn)})
result = agent.scan()
actions = agent.plan(result)
agent.save(result, actions)
```

To add a scanner, subclass `ai_safety_agent.scanners.Scanner`. To add an LLM-assisted remediation advisor, pass `advisor=` to `Planner`. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Limitations

- The checks are static heuristics and a small set of behavioural probes. They will miss issues and produce some false positives. A clean report does not mean a system is safe.
- The governance check confirms that documents exist. It does not assess how good they are.
- Automatic patches cover a narrow set of mechanical fixes. Architectural problems, such as prompt-injection-resistant design, become tickets for engineers.

## Development

```bash
python -m pytest -q
```

MIT licensed.
