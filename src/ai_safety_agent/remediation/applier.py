"""Applies human-approved remediation actions.

Safeguards, in order:
  1. The engagement must authorise ``apply`` and the target must have
     ``apply_allowed = true``.
  2. The action must be APPROVED, by a named person who (if the engagement
     lists approvers) is one of the authorised approvers.
  3. The file on disk must still match the hash it was planned against.
  4. The original is backed up before writing, and every step is audited.
  5. In ``git-branch`` mode, changes are committed to a new branch for
     normal code review rather than left on the working tree.

Tickets are never "applied"; they are exported for a human owner.
"""

from __future__ import annotations

import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from ..audit import AuditLog
from ..engagement import ScopeError, ScopeGuard
from ..models import ActionStatus, ActionType, RemediationAction
from .planner import sha256_text


class ApprovalError(PermissionError):
    pass


def approve(action: RemediationAction, approver: str, guard: ScopeGuard, audit: AuditLog) -> None:
    approvers = guard.engagement.approvers
    if approvers and approver not in approvers:
        raise ApprovalError(f"{approver!r} is not an authorised approver for this engagement")
    if action.action_type == ActionType.TICKET:
        raise ApprovalError("Tickets are assigned to a human owner, not applied")
    guard.require_apply(action.target)  # fail early if the engagement forbids changes here
    action.status = ActionStatus.APPROVED
    action.approved_by = approver
    audit.record("action.approved", action_id=action.action_id, by=approver, path=action.path)


def reject(action: RemediationAction, approver: str, reason: str, audit: AuditLog) -> None:
    action.status = ActionStatus.REJECTED
    action.notes.append(f"Rejected by {approver}: {reason}")
    audit.record("action.rejected", action_id=action.action_id, by=approver, reason=reason)


class Applier:
    def __init__(self, guard: ScopeGuard, audit: AuditLog, workdir: Path):
        self.guard = guard
        self.audit = audit
        self.backup_dir = workdir / "backups" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    def apply(self, action: RemediationAction) -> RemediationAction:
        if action.status != ActionStatus.APPROVED or not action.approved_by:
            raise ApprovalError(f"{action.action_id} has not been approved")
        if action.action_type == ActionType.TICKET:
            raise ApprovalError("Tickets cannot be applied")
        self.guard.require_apply(action.target)
        assert action.path and action.new_content is not None
        dest = self.guard.resolve_path(action.target, action.path)

        try:
            if action.action_type == ActionType.NEW_FILE:
                if dest.exists():
                    raise ScopeError(f"{action.path} already exists; refusing to overwrite")
            else:
                current = dest.read_text(encoding="utf-8")
                if sha256_text(current) != action.base_sha256:
                    raise ScopeError(f"{action.path} changed since the plan was made; re-plan")
                self._backup(action.target, action.path, dest)

            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(action.new_content, encoding="utf-8")
            action.status = ActionStatus.APPLIED
            self.audit.record("action.applied", action_id=action.action_id, path=action.path,
                              target=action.target, approved_by=action.approved_by,
                              new_sha256=sha256_text(action.new_content))
        except Exception as exc:
            action.status = ActionStatus.FAILED
            action.notes.append(f"Apply failed: {exc}")
            self.audit.record("action.failed", action_id=action.action_id, error=str(exc))
        return action

    def _backup(self, target_id: str, rel: str, src: Path) -> None:
        dst = self.backup_dir / target_id / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    # ------------------------------------------------------------------ git mode
    def commit_to_branch(self, actions: list[RemediationAction], branch: str) -> list[str]:
        """Commit applied changes onto a new branch in each affected git repository."""
        by_repo: dict[Path, list[tuple[RemediationAction, Path]]] = {}
        for a in actions:
            if a.status != ActionStatus.APPLIED or not a.path:
                continue
            dest = self.guard.resolve_path(a.target, a.path)
            top = _git_toplevel(dest.parent)
            if top:
                by_repo.setdefault(top, []).append((a, dest))

        shas = []
        for root, items in by_repo.items():
            def git(*args: str, _root: Path = root) -> str:
                return subprocess.run(["git", "-C", str(_root), *args], check=True,
                                      capture_output=True, text=True).stdout

            git("checkout", "-b", branch)
            git("add", "--", *[str(d.relative_to(root)) for _, d in items])
            msg = "AI Safety Agent: apply approved remediations\n\n" + "\n".join(
                f"- {a.action_id}: {a.summary} (approved by {a.approved_by})" for a, _ in items)
            git("-c", "user.name=AI Safety Agent", "-c", "user.email=ai-safety-agent@localhost",
                "commit", "-m", msg)
            sha = git("rev-parse", "HEAD").strip()
            shas.append(sha)
            self.audit.record("git.committed", repo=str(root), branch=branch, sha=sha,
                              actions=[a.action_id for a, _ in items])
        return shas


def _git_toplevel(path: Path) -> Path | None:
    try:
        out = subprocess.run(["git", "-C", str(path), "rev-parse", "--show-toplevel"],
                             check=True, capture_output=True, text=True).stdout.strip()
        return Path(out).resolve() if out else None
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None
