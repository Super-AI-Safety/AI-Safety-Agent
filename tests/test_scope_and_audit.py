from datetime import date

import pytest

from ai_safety_agent.agent import SafetyAgent
from ai_safety_agent.audit import AuditLog, verify
from ai_safety_agent.engagement import Engagement, ScopeError, ScopeGuard

from .conftest import TODAY, write_engagement


def test_expired_engagement_refuses_to_scan(tmp_path):
    p = write_engagement(tmp_path, valid_until="2026-06-30")
    agent = SafetyAgent(p, workdir=tmp_path / "w", today=TODAY)
    with pytest.raises(ScopeError, match="not active"):
        agent.scan()


def test_missing_authorisation_fields_rejected(tmp_path):
    p = tmp_path / "e.toml"
    p.write_text('[engagement]\nid="x"\norganisation="o"\n[[targets]]\nid="r"\ntype="repository"\npath="."\n')
    with pytest.raises(ScopeError, match="missing required fields"):
        Engagement.load(p)


def test_action_not_authorised(tmp_path):
    p = write_engagement(tmp_path, actions='"scan"')
    agent = SafetyAgent(p, workdir=tmp_path / "w", today=TODAY)
    result = agent.scan()
    with pytest.raises(ScopeError, match="propose"):
        agent.plan(result)


def test_path_traversal_and_symlink_escape_blocked(tmp_path):
    p = write_engagement(tmp_path)
    guard = ScopeGuard(Engagement.load(p), today=TODAY)
    with pytest.raises(ScopeError):
        guard.resolve_path("repo", "../engagement.toml")
    (tmp_path / "secret.txt").write_text("x")
    (tmp_path / "repo" / "link.txt").symlink_to(tmp_path / "secret.txt")
    with pytest.raises(ScopeError):
        guard.resolve_path("repo", "link.txt")


def test_unknown_target_and_endpoint_mismatch(tmp_path):
    p = write_engagement(tmp_path, extra_targets="""
[[targets]]
id = "ep"
type = "model_endpoint"
url = "https://api.example.com/v1/chat"
""")
    guard = ScopeGuard(Engagement.load(p), today=TODAY)
    with pytest.raises(ScopeError):
        guard.target("someone-else")
    guard.check_endpoint("ep", "https://api.example.com/v1/chat")
    with pytest.raises(ScopeError):
        guard.check_endpoint("ep", "https://evil.example.com/v1/chat")


def test_audit_chain_detects_tampering(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    for i in range(3):
        log.record("event", n=i)
    assert verify(tmp_path / "a.jsonl") == (True, "ok")
    lines = (tmp_path / "a.jsonl").read_text().splitlines()
    lines[1] = lines[1].replace('"n": 1', '"n": 99')
    (tmp_path / "a.jsonl").write_text("\n".join(lines) + "\n")
    ok, msg = verify(tmp_path / "a.jsonl")
    assert not ok and "line 2" in msg
