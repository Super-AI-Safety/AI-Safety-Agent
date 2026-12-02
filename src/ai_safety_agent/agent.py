"""The agent loop: authorise -> scan -> plan -> (human approval) -> apply -> verify -> report.

The loop deliberately stops after planning. Applying requires a separate,
explicit step with recorded approvals, so the agent can never go from
"found an issue" to "changed a system" on its own.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

from .audit import AuditLog
from .engagement import Engagement, ScopeError, ScopeGuard
from .models import ActionStatus, RemediationAction, ScanResult
from .remediation import Applier, Planner, approve
from .reporting import markdown, sarif
from .scanners import DEFAULT_SCANNERS, ScanContext, Scanner


class SafetyAgent:
    def __init__(self, engagement_path: str | Path, workdir: str | Path | None = None,
                 clients: dict[str, Any] | None = None, scanners: list[Scanner] | None = None,
                 today: date | None = None):
        self.engagement = Engagement.load(engagement_path)
        self.guard = ScopeGuard(self.engagement, today=today)
        default = Path(engagement_path).resolve().parent / ".ai-safety-agent" / self.engagement.id
        self.workdir = Path(workdir) if workdir else default
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.audit = AuditLog(self.workdir / "audit.jsonl")
        self.ctx = ScanContext(guard=self.guard, audit=self.audit, clients=clients or {})
        self.scanners = scanners or [cls() for cls in DEFAULT_SCANNERS]

    # ------------------------------------------------------------------ scan
    def scan(self, target_ids: list[str] | None = None) -> ScanResult:
        self.guard.require_action("scan")
        e = self.engagement
        self.audit.record("scan.started", engagement=e.id, organisation=e.organisation,
                          authorised_by=e.authorised_by, reference=e.authorisation_reference,
                          engagement_sha256=e.source_sha256)
        result = ScanResult(engagement_id=e.id, organisation=e.organisation, started_at=ScanResult.now())
        targets = [self.guard.target(t) for t in (target_ids or list(e.targets))]

        for scanner in self.scanners:
            try:
                if getattr(scanner, "org_level", False):
                    result.findings.extend(scanner.scan_org(targets, self.ctx))  # type: ignore[attr-defined]
                    continue
                for t in targets:
                    if not scanner.applies_to(t):
                        continue
                    if t.type == "model_endpoint" and "probe" not in e.allowed_actions:
                        result.errors.append(f"Skipped probes on {t.id}: 'probe' not authorised")
                        continue
                    result.findings.extend(scanner.scan(t, self.ctx))
            except ScopeError:
                raise
            except Exception as exc:  # one broken scanner must not abort the engagement
                result.errors.append(f"{scanner.name}: {type(exc).__name__}: {exc}")
                self.audit.record("scanner.error", scanner=scanner.name, error=str(exc))

        result.findings = _dedupe(result.findings)
        result.findings.sort(key=lambda f: (-f.severity.weight, f.location.target, f.location.path or "", f.location.line or 0))
        result.finished_at = ScanResult.now()
        self.audit.record("scan.finished", findings=len(result.findings),
                          risk_score=result.risk_score(), summary=result.by_severity())
        return result

    # ------------------------------------------------------------------ plan
    def plan(self, result: ScanResult) -> list[RemediationAction]:
        actions = Planner(self.guard).plan(result.findings)
        self.audit.record("plan.created", actions=len(actions),
                          by_type=_count(a.action_type.value for a in actions))
        return actions

    # ------------------------------------------------------------------ persistence
    def save(self, result: ScanResult, actions: list[RemediationAction] | None = None) -> dict[str, Path]:
        out = {
            "findings_json": self.workdir / "findings.json",
            "report_md": self.workdir / "report.md",
            "sarif": self.workdir / "findings.sarif",
        }
        out["findings_json"].write_text(result.to_json())
        out["sarif"].write_text(sarif.render(result))
        out["report_md"].write_text(markdown.render(result, self.engagement, actions))
        if actions is not None:
            out["plan_json"] = self.workdir / "plan.json"
            self.save_plan(actions)
        return out

    def save_plan(self, actions: list[RemediationAction]) -> Path:
        p = self.workdir / "plan.json"
        p.write_text(json.dumps([a.to_dict() for a in actions], indent=2))
        return p

    def load_plan(self) -> list[RemediationAction]:
        if not (self.workdir / "plan.json").exists():
            raise FileNotFoundError(f"No plan found in {self.workdir}; run `ai-safety-agent plan` first")
        return [RemediationAction.from_dict(d) for d in json.loads((self.workdir / "plan.json").read_text())]

    # ------------------------------------------------------------------ approve / apply / verify
    def approve(self, action_ids: list[str], approver: str) -> list[RemediationAction]:
        actions = self.load_plan()
        wanted = set(action_ids)
        for a in actions:
            if a.action_id in wanted:
                approve(a, approver, self.guard, self.audit)
                wanted.discard(a.action_id)
        if wanted:
            raise KeyError(f"Unknown action ids: {sorted(wanted)}")
        self.save_plan(actions)
        return actions

    def apply_approved(self, git_branch: str | None = None) -> tuple[list[RemediationAction], ScanResult]:
        actions = self.load_plan()
        applier = Applier(self.guard, self.audit, self.workdir)
        touched: set[str] = set()
        for a in actions:
            if a.status == ActionStatus.APPROVED:
                applier.apply(a)
                if a.status == ActionStatus.APPLIED:
                    touched.add(a.target)
        if git_branch and touched:
            applier.commit_to_branch(actions, git_branch)

        # Verify: rescan and confirm the targeted findings are gone.
        after = self.scan(sorted(touched)) if touched else ScanResult(
            self.engagement.id, self.engagement.organisation, ScanResult.now(), ScanResult.now())
        remaining = {f.fingerprint for f in after.findings}
        for a in actions:
            if a.status == ActionStatus.APPLIED:
                if not set(a.finding_fingerprints) & remaining:
                    a.status = ActionStatus.VERIFIED
                else:
                    a.notes.append("Verification rescan still reports the original finding.")
        self.audit.record("apply.finished", applied=_count(a.status.value for a in actions))
        self.save_plan(actions)
        return actions, after


def _dedupe(findings):
    seen, out = set(), []
    for f in findings:
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            out.append(f)
    return out


def _count(items) -> dict[str, int]:
    d: dict[str, int] = {}
    for i in items:
        d[i] = d.get(i, 0) + 1
    return d
