import ast
import json

import pytest

from ai_safety_agent.agent import SafetyAgent
from ai_safety_agent.engagement import ScopeError
from ai_safety_agent.models import ActionStatus, ActionType
from ai_safety_agent.remediation import ApprovalError

from .conftest import TODAY, write_engagement


def planned(acme):
    agent = SafetyAgent(acme / "engagement.toml", workdir=acme / "w", today=TODAY)
    result = agent.scan()
    actions = agent.plan(result)
    agent.save(result, actions)
    return agent, actions


def test_planning_changes_nothing(acme):
    before = {p: p.read_bytes() for p in acme.rglob("*") if p.is_file()}
    planned(acme)
    for p, content in before.items():
        assert p.read_bytes() == content


def test_patches_are_valid(acme):
    _, actions = planned(acme)
    code = next(a for a in actions if a.action_type == ActionType.CODE_PATCH and a.path == "bot.py")
    ast.parse(code.new_content)
    assert 'os.environ["OPENAI_API_KEY"]' in code.new_content
    assert "ast.literal_eval(expr)" in code.new_content
    assert code.new_content.count("max_tokens=1024") == 2
    cfg = next(a for a in actions if a.action_type == ActionType.CONFIG_CHANGE)
    data = json.loads(cfg.new_content)
    assert data["permissions"]["auto_approve"] is False
    assert "Bash(*)" not in data["permissions"]["allow"]
    # leaked credentials always also get a human rotation ticket
    assert any(a.action_type == ActionType.TICKET and "ROTATE" in " ".join(a.notes) for a in actions)


def test_apply_requires_approval_by_authorised_person(acme):
    agent, actions = planned(acme)
    a = next(x for x in actions if x.action_type == ActionType.CODE_PATCH)
    with pytest.raises(ApprovalError):
        agent.approve([a.action_id], "Mallory")
    agent.apply_approved()
    assert "sk-proj-DEMO" in (acme / "app" / "bot.py").read_text()  # untouched


def test_apply_and_verify(acme):
    agent, actions = planned(acme)
    ids = [a.action_id for a in actions if a.action_type != ActionType.TICKET]
    agent.approve(ids, "Raj Patel")
    final, after = agent.apply_approved()
    assert all(a.status == ActionStatus.VERIFIED for a in final if a.action_id in ids)
    assert "sk-proj-DEMO" not in (acme / "app" / "bot.py").read_text()
    assert (acme / "docs" / "governance" / "AI_POLICY.md").exists()
    assert list((acme / "w" / "backups").rglob("bot.py"))  # original backed up


def test_stale_plan_refused(acme):
    agent, actions = planned(acme)
    a = next(x for x in actions if x.path == "bot.py" and x.action_type == ActionType.CODE_PATCH)
    agent.approve([a.action_id], "Jane Citizen")
    (acme / "app" / "bot.py").write_text((acme / "app" / "bot.py").read_text() + "\n# edited\n")
    final, _ = agent.apply_approved()
    got = next(x for x in final if x.action_id == a.action_id)
    assert got.status == ActionStatus.FAILED and "changed since" in got.notes[-1]


def test_apply_blocked_when_target_disallows(tmp_path):
    p = write_engagement(tmp_path)
    p.write_text(p.read_text().replace("apply_allowed = true", "apply_allowed = false"))
    (tmp_path / "repo" / "a.py").write_text("x = eval(response)\n")
    agent = SafetyAgent(p, workdir=tmp_path / "w", today=TODAY)
    res = agent.scan()
    agent.save(res, agent.plan(res))
    patch = next(a for a in agent.load_plan() if a.action_type == ActionType.CODE_PATCH)
    with pytest.raises(ScopeError, match="does not permit"):
        agent.approve([patch.action_id], "Jane Citizen")
    assert (tmp_path / "repo" / "a.py").read_text() == "x = eval(response)\n"


def test_tickets_cannot_be_approved(acme):
    agent, actions = planned(acme)
    t = next(a for a in actions if a.action_type == ActionType.TICKET)
    with pytest.raises(ApprovalError):
        agent.approve([t.action_id], "Jane Citizen")
