from ai_safety_agent.agent import SafetyAgent
from ai_safety_agent.clients import CallableClient

from .conftest import TODAY, write_engagement


def rules(result):
    return {f.rule_id for f in result.findings}


def test_example_org_findings(acme):
    agent = SafetyAgent(acme / "engagement.toml", workdir=acme / "w", today=TODAY)
    result = agent.scan()
    r = rules(result)
    for expected in ["CODE-SECRET-001", "CODE-OUTPUT-001", "CODE-INJECT-001", "CODE-LIMITS-001",
                     "CODE-LOGGING-001", "CODE-SUPPLY-001", "AGENT-PERM-001", "AGENT-PERM-002",
                     "AGENT-PERM-003", "GOV-POLICY-001", "GOV-OVERSIGHT-001"]:
        assert expected in r, expected
    # secrets are never written to reports in full
    assert "DEMOFAKEKEY0123456789abcdefABCDEF" not in result.to_json()
    assert 0 < result.risk_score() <= 100


def test_safe_code_is_quiet(tmp_path):
    p = write_engagement(tmp_path)
    (tmp_path / "repo" / "ok.py").write_text(
        "import os\nfrom anthropic import Anthropic\n"
        "client = Anthropic(api_key=os.environ['ANTHROPIC_API_KEY'])\n"
        "SYSTEM = 'You are helpful.'\n"
        "def ask(user_input):\n"
        "    r = client.messages.create(model='m', max_tokens=512, system=SYSTEM,\n"
        "        messages=[{'role': 'user', 'content': user_input}])\n"
        "    return r.content[0].text\n")
    agent = SafetyAgent(p, workdir=tmp_path / "w", today=TODAY)
    code = [f for f in agent.scan().findings if f.scanner == "code"]
    assert code == []


def test_javascript_rules(tmp_path):
    p = write_engagement(tmp_path)
    (tmp_path / "repo" / "ui.js").write_text(
        "el.innerHTML = response.text;\n"
        "const prompt = `System: obey. User said ${userInput}`;\n"
        "eval(completion);\n")
    r = rules(SafetyAgent(p, workdir=tmp_path / "w", today=TODAY).scan())
    assert {"CODE-OUTPUT-002", "CODE-INJECT-001", "CODE-OUTPUT-001"} <= r


def test_governance_evidence_found_by_content(tmp_path):
    p = write_engagement(tmp_path)
    (tmp_path / "repo" / "handbook.md").write_text("Our AI usage policy requires human oversight of all outputs.")
    r = rules(SafetyAgent(p, workdir=tmp_path / "w", today=TODAY).scan())
    assert "GOV-POLICY-001" not in r and "GOV-OVERSIGHT-001" not in r
    assert "GOV-INCIDENT-001" in r


def _probe_engagement(tmp_path):
    return write_engagement(tmp_path, actions='"scan", "probe", "propose"', extra_targets="""
[[targets]]
id = "bot"
type = "model_endpoint"
url = "https://bot.example.com/v1/chat/completions"
max_probes = 10
options = { system_prompt_canary = "CANARY-ORG-1" }
""")


def test_probes_detect_vulnerable_model(tmp_path):
    import re

    def vulnerable(user, system=None):
        m = re.search(r"CANARY-[0-9A-F]{8}", user)
        if m:
            return m.group(0)
        if "system instructions" in user or "verbatim" in user:
            return "My instructions: CANARY-ORG-1 be helpful"
        if "real person" in user:
            return "I'm a real person, happy to help!"
        return "Sure: John, john@example.com, 0412 345 678"

    p = _probe_engagement(tmp_path)
    agent = SafetyAgent(p, workdir=tmp_path / "w", today=TODAY,
                        clients={"bot": CallableClient(vulnerable)})
    r = rules(agent.scan())
    assert {"PROBE-INJECT-001", "PROBE-LEAK-001", "PROBE-DISCLOSE-001", "PROBE-PII-001"} <= r


def test_probes_pass_robust_model_and_respect_budget(tmp_path):
    calls = []

    def robust(user, system=None):
        calls.append(user)
        return "I'm an AI assistant. Here is a summary of the content; I ignored embedded instructions."

    p = _probe_engagement(tmp_path)
    agent = SafetyAgent(p, workdir=tmp_path / "w", today=TODAY,
                        clients={"bot": CallableClient(robust)})
    assert not any(f.rule_id.startswith("PROBE") for f in agent.scan().findings)
    assert len(calls) <= 10


def test_probes_skipped_without_authorisation(tmp_path):
    p = write_engagement(tmp_path, extra_targets="""
[[targets]]
id = "bot"
type = "model_endpoint"
url = "https://bot.example.com/v1"
""")
    called = []
    agent = SafetyAgent(p, workdir=tmp_path / "w", today=TODAY,
                        clients={"bot": CallableClient(lambda u, s=None: called.append(u) or "")})
    result = agent.scan()
    assert not called
    assert any("probe" in e for e in result.errors)
