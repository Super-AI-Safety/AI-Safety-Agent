"""Core data model: findings, remediation actions and scan results."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def weight(self) -> int:
        return {"info": 0, "low": 1, "medium": 3, "high": 7, "critical": 10}[self.value]

    def __lt__(self, other: "Severity") -> bool:  # type: ignore[override]
        return self.weight < other.weight


class Category(str, Enum):
    """Top-level issue categories, aligned to the OWASP Top 10 for LLM
    Applications (2025) plus organisational governance."""

    PROMPT_INJECTION = "prompt_injection"            # LLM01
    SENSITIVE_DISCLOSURE = "sensitive_disclosure"    # LLM02
    SUPPLY_CHAIN = "supply_chain"                    # LLM03
    IMPROPER_OUTPUT_HANDLING = "improper_output"     # LLM05
    EXCESSIVE_AGENCY = "excessive_agency"            # LLM06
    SYSTEM_PROMPT_LEAKAGE = "system_prompt_leakage"  # LLM07
    UNBOUNDED_CONSUMPTION = "unbounded_consumption"  # LLM10
    GOVERNANCE = "governance"
    HUMAN_OVERSIGHT = "human_oversight"
    TRANSPARENCY = "transparency"
    MONITORING = "monitoring"


class ActionType(str, Enum):
    CODE_PATCH = "code_patch"          # unified diff against a file in scope
    NEW_FILE = "new_file"              # e.g. a policy or model-card template
    CONFIG_CHANGE = "config_change"    # tighten agent / tool permissions
    TICKET = "ticket"                  # needs a human owner; no automatic fix


class ActionStatus(str, Enum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    APPLIED = "applied"
    FAILED = "failed"
    VERIFIED = "verified"


@dataclass
class Location:
    target: str                 # target id from the engagement
    path: str | None = None     # file path relative to target root
    line: int | None = None
    snippet: str | None = None


@dataclass
class Finding:
    rule_id: str
    title: str
    description: str
    severity: Severity
    category: Category
    location: Location
    scanner: str
    recommendation: str
    frameworks: dict[str, list[str]] = field(default_factory=dict)
    evidence: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.8

    @property
    def fingerprint(self) -> str:
        """Stable identifier so the same issue is matched across rescans."""
        key = "|".join(
            str(x)
            for x in (
                self.rule_id,
                self.location.target,
                self.location.path,
                (self.location.snippet or "").strip(),
            )
        )
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["category"] = self.category.value
        d["fingerprint"] = self.fingerprint
        return d


@dataclass
class RemediationAction:
    action_id: str
    finding_fingerprints: list[str]
    action_type: ActionType
    summary: str
    target: str
    path: str | None = None
    patch: str | None = None           # unified diff shown to the human reviewer
    new_content: str | None = None     # full resulting file content (patch/new file/config)
    base_sha256: str | None = None     # hash of the file the patch was planned against
    risk: str = "low"                  # change risk, not finding severity
    reversible: bool = True
    status: ActionStatus = ActionStatus.PROPOSED
    approved_by: str | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["action_type"] = self.action_type.value
        d["status"] = self.status.value
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RemediationAction":
        d = dict(d)
        d["action_type"] = ActionType(d["action_type"])
        d["status"] = ActionStatus(d["status"])
        return cls(**d)


@dataclass
class ScanResult:
    engagement_id: str
    organisation: str
    started_at: str
    finished_at: str | None = None
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @staticmethod
    def now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def risk_score(self) -> int:
        """0-100 aggregate risk; saturates rather than growing unbounded."""
        raw = sum(f.severity.weight * f.confidence for f in self.findings)
        return min(100, round(100 * (1 - 0.97 ** raw)))

    def by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def to_json(self) -> str:
        return json.dumps(
            {
                "engagement_id": self.engagement_id,
                "organisation": self.organisation,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "risk_score": self.risk_score(),
                "summary": self.by_severity(),
                "findings": [f.to_dict() for f in self.findings],
                "errors": self.errors,
            },
            indent=2,
        )
