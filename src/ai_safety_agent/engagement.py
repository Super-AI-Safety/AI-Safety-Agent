"""Engagement (authorisation) loading and scope enforcement.

The engagement file is the agent's licence to operate. It records who in the
organisation authorised the work, for how long, against which targets, and
which classes of action are permitted. Every scanner and every remediation
goes through :class:`ScopeGuard` before touching anything.
"""

from __future__ import annotations

import hashlib
import tomllib
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

VALID_ACTIONS = {"scan", "probe", "propose", "apply"}
VALID_TARGET_TYPES = {"repository", "documents", "model_endpoint"}


class ScopeError(PermissionError):
    """Raised when an operation falls outside the authorised engagement."""


@dataclass
class Target:
    id: str
    type: str
    path: Path | None = None
    url: str | None = None
    apply_allowed: bool = False
    exclude: list[str] = field(default_factory=list)
    max_probes: int = 25
    options: dict = field(default_factory=dict)  # scanner-specific settings


@dataclass
class Engagement:
    id: str
    organisation: str
    authorised_by: str
    authoriser_role: str
    authorisation_reference: str
    valid_from: date
    valid_until: date
    allowed_actions: set[str]
    targets: dict[str, Target]
    source_sha256: str
    approvers: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path) -> "Engagement":
        path = Path(path)
        raw_bytes = path.read_bytes()
        data = tomllib.loads(raw_bytes.decode())
        e = data.get("engagement") or {}
        required = [
            "id",
            "organisation",
            "authorised_by",
            "authoriser_role",
            "authorisation_reference",
            "valid_from",
            "valid_until",
        ]
        missing = [k for k in required if not e.get(k)]
        if missing:
            raise ScopeError(f"Engagement file is missing required fields: {missing}")

        actions = set(e.get("allowed_actions", ["scan", "propose"]))
        unknown = actions - VALID_ACTIONS
        if unknown:
            raise ScopeError(f"Unknown allowed_actions: {sorted(unknown)}")

        base = path.parent
        targets: dict[str, Target] = {}
        for t in data.get("targets", []):
            ttype = t.get("type")
            if ttype not in VALID_TARGET_TYPES:
                raise ScopeError(f"Target {t.get('id')!r} has invalid type {ttype!r}")
            tpath = None
            if t.get("path"):
                tpath = (base / t["path"]).resolve()
            target = Target(
                id=t["id"],
                type=ttype,
                path=tpath,
                url=t.get("url"),
                apply_allowed=bool(t.get("apply_allowed", False)),
                exclude=list(t.get("exclude", [])),
                max_probes=int(t.get("max_probes", 25)),
                options=dict(t.get("options", {})),
            )
            if ttype == "model_endpoint" and not target.url:
                raise ScopeError(f"Model endpoint target {target.id!r} needs a url")
            if ttype != "model_endpoint" and not target.path:
                raise ScopeError(f"Target {target.id!r} needs a path")
            targets[target.id] = target

        if not targets:
            raise ScopeError("Engagement defines no targets")

        return cls(
            id=e["id"],
            organisation=e["organisation"],
            authorised_by=e["authorised_by"],
            authoriser_role=e["authoriser_role"],
            authorisation_reference=e["authorisation_reference"],
            valid_from=_as_date(e["valid_from"]),
            valid_until=_as_date(e["valid_until"]),
            allowed_actions=actions,
            targets=targets,
            source_sha256=hashlib.sha256(raw_bytes).hexdigest(),
            approvers=list(e.get("approvers", [])),
        )


def _as_date(v: object) -> date:
    if isinstance(v, date):
        return v
    return date.fromisoformat(str(v))


class ScopeGuard:
    """Single choke point for every authorisation decision."""

    def __init__(self, engagement: Engagement, today: date | None = None):
        self.engagement = engagement
        self.today = today or date.today()

    # -- engagement-level -------------------------------------------------
    def check_active(self) -> None:
        e = self.engagement
        if not (e.valid_from <= self.today <= e.valid_until):
            raise ScopeError(
                f"Engagement {e.id} is not active today ({self.today}); "
                f"valid {e.valid_from} to {e.valid_until}"
            )

    def require_action(self, action: str) -> None:
        self.check_active()
        if action not in self.engagement.allowed_actions:
            raise ScopeError(f"Action {action!r} is not authorised by engagement {self.engagement.id}")

    # -- target-level -----------------------------------------------------
    def target(self, target_id: str) -> Target:
        try:
            return self.engagement.targets[target_id]
        except KeyError:
            raise ScopeError(f"Target {target_id!r} is not in the engagement") from None

    def resolve_path(self, target_id: str, rel: str | Path) -> Path:
        """Resolve a path inside a target, refusing traversal and symlink escapes."""
        t = self.target(target_id)
        if t.path is None:
            raise ScopeError(f"Target {target_id!r} has no filesystem root")
        candidate = (t.path / rel).resolve()
        if candidate != t.path and t.path not in candidate.parents:
            raise ScopeError(f"Path {rel!s} escapes target {target_id!r}")
        return candidate

    def is_excluded(self, target_id: str, rel: str) -> bool:
        from fnmatch import fnmatch

        t = self.target(target_id)
        return any(fnmatch(rel, pat) for pat in t.exclude)

    def check_endpoint(self, target_id: str, url: str) -> None:
        t = self.target(target_id)
        if t.type != "model_endpoint" or not t.url:
            raise ScopeError(f"Target {target_id!r} is not a model endpoint")
        a, b = urlparse(t.url), urlparse(url)
        if (a.scheme, a.netloc) != (b.scheme, b.netloc) or not b.path.startswith(a.path):
            raise ScopeError(f"URL {url} is outside authorised endpoint {t.url}")

    def require_apply(self, target_id: str) -> None:
        self.require_action("apply")
        if not self.target(target_id).apply_allowed:
            raise ScopeError(f"Target {target_id!r} does not permit applying changes")
