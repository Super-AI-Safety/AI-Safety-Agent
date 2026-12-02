"""Organisation-level AI governance evidence check.

Looks across every document and repository target in the engagement for
evidence of the core governance artefacts that frameworks such as ISO/IEC
42001, the NIST AI RMF, the EU AI Act and the Australian Voluntary AI Safety
Standard expect. A missing artefact becomes a finding whose remediation is a
pre-filled template for the organisation to complete and adopt.

This is an evidence-presence check, not an assessment of document quality.
"""

from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .. import frameworks
from ..engagement import Target
from ..models import Category, Finding, Location, Severity
from .base import ScanContext, Scanner, iter_files, read_text

DOC_SUFFIXES = {".md", ".txt", ".rst", ".html", ".htm", ".docx", ".adoc"}
DRAFT_MARKER = "DRAFT – proposed by AI Safety Agent"


@dataclass(frozen=True)
class Control:
    rule_id: str
    title: str
    why: str
    name_re: str
    content_re: str
    severity: Severity
    category: Category
    template: str


CONTROLS: list[Control] = [
    Control("GOV-POLICY-001", "AI policy",
            "There is no documented organisational AI policy setting accountability, permitted "
            "uses and approval requirements.",
            r"(ai|responsible[-_ ]?ai|genai).*(policy|principles)",
            r"(?i)\b(ai (use |usage )?policy|responsible ai (policy|principles)|acceptable use of (ai|generative ai))\b",
            Severity.HIGH, Category.GOVERNANCE, "ai_policy"),
    Control("GOV-INVENTORY-001", "AI system inventory",
            "No register of AI systems in use was found, so ownership, risk tier and purpose of "
            "each system cannot be shown.",
            r"(ai|model)[-_ ]?(system[-_ ]?)?(inventory|register|registry|catalog)",
            r"(?i)\b(ai (system )?(inventory|register)|register of ai systems|model registry)\b",
            Severity.MEDIUM, Category.GOVERNANCE, "ai_inventory"),
    Control("GOV-RISK-001", "AI risk / impact assessment",
            "No AI risk or impact assessment was found for the organisation's AI systems.",
            r"(ai|algorithmic)[-_ ]?(risk|impact)[-_ ]?(assessment|register)|aia|fria",
            r"(?i)\b((ai|algorithmic) (risk|impact) assessment|fundamental rights impact assessment)\b",
            Severity.HIGH, Category.GOVERNANCE, "risk_assessment"),
    Control("GOV-MODELCARD-001", "Model / system cards",
            "No model or system card documents intended use, limitations and evaluation results.",
            r"(model|system)[-_ ]?card",
            r"(?i)\b(model card|system card)\b|\bintended use\b.*\blimitations\b",
            Severity.MEDIUM, Category.TRANSPARENCY, "model_card"),
    Control("GOV-INCIDENT-001", "AI incident response procedure",
            "No procedure was found for detecting, escalating and reporting AI incidents.",
            r"(ai[-_ ]?)?incident[-_ ]?(response|management|playbook|runbook)",
            r"(?i)\b(ai incident|serious incident|model (failure|incident))\b",
            Severity.MEDIUM, Category.MONITORING, "incident_response"),
    Control("GOV-OVERSIGHT-001", "Human oversight procedure",
            "No documented human oversight arrangements (who can review, override or stop AI "
            "systems, and when) were found.",
            r"(human[-_ ]?)?oversight",
            r"(?i)\b(human oversight|human[- ]in[- ]the[- ]loop|override or stop|kill switch)\b",
            Severity.HIGH, Category.HUMAN_OVERSIGHT, "human_oversight"),
    Control("GOV-DISCLOSURE-001", "AI use disclosure to users",
            "No user-facing disclosure that people are interacting with AI, or that content is "
            "AI-generated, was found.",
            r"(ai[-_ ]?)?(disclosure|transparency[-_ ]?notice)",
            r"(?i)(you are (talking|chatting|interacting) (to|with) an ai|ai[- ]generated|this (service|product) uses (ai|artificial intelligence))",
            Severity.MEDIUM, Category.TRANSPARENCY, "user_disclosure"),
    Control("GOV-CONTEST-001", "Contestability / complaints process",
            "No process was found for people affected by an AI-assisted decision to challenge it "
            "or request human review.",
            r"(contest|appeal|complaint)s?",
            r"(?i)\b(request (a )?human review|challenge (an?|the) (ai|automated) decision|appeal (an?|the) decision)\b",
            Severity.LOW, Category.GOVERNANCE, "contestability"),
    Control("GOV-EVAL-001", "Testing, evaluation and red-teaming records",
            "No records of pre-deployment testing, evaluation or red-teaming of AI systems were "
            "found.",
            r"(eval|evaluation|red[-_ ]?team|testing)[-_ ]?(report|results|plan)?",
            r"(?i)\b(red[- ]team(ing)?|evaluation results|bias testing|safety evaluation|eval suite)\b",
            Severity.MEDIUM, Category.MONITORING, "evaluation"),
]


def extract_text(path: Path) -> str | None:
    if path.suffix.lower() == ".docx":
        try:
            with zipfile.ZipFile(path) as z:
                xml = z.read("word/document.xml").decode("utf-8", "replace")
            return re.sub(r"<[^>]+>", " ", xml)
        except (OSError, KeyError, zipfile.BadZipFile):
            return None
    return read_text(path)


class GovernanceScanner(Scanner):
    """Organisation-level: call :meth:`scan_org` once with all targets."""

    name = "governance"
    target_types = frozenset({"documents", "repository"})
    org_level = True

    def scan(self, target: Target, ctx: ScanContext) -> Iterable[Finding]:
        return self.scan_org([target], ctx)

    def scan_org(self, targets: list[Target], ctx: ScanContext) -> Iterable[Finding]:
        targets = [t for t in targets if self.applies_to(t)]
        if not targets:
            return []
        evidence: dict[str, list[str]] = {c.rule_id: [] for c in CONTROLS}
        for t in targets:
            for rel, path in iter_files(ctx.guard, t, DOC_SUFFIXES):
                stem = path.stem.lower()
                text = extract_text(path) or ""
                # Agent-proposed drafts count only for their own control (by file
                # name), so one draft cannot mask gaps in unrelated controls.
                is_draft = DRAFT_MARKER in text
                for c in CONTROLS:
                    if re.search(c.name_re, stem, re.I):
                        evidence[c.rule_id].append(f"{t.id}:{rel}" + (" (agent draft – not yet adopted)" if is_draft else ""))
                    elif not is_draft and re.search(c.content_re, text):
                        evidence[c.rule_id].append(f"{t.id}:{rel}")

        # New governance documents are written to the documents target if there
        # is one, otherwise to the first repository.
        home = next((t for t in targets if t.type == "documents"), targets[0])
        findings = []
        for c in CONTROLS:
            if evidence[c.rule_id]:
                continue
            findings.append(Finding(
                rule_id=c.rule_id,
                title=f"No evidence of: {c.title}",
                description=c.why,
                severity=c.severity,
                category=c.category,
                location=Location(target=home.id, path=None),
                scanner=self.name,
                recommendation=f"Adopt a {c.title.lower()}. A pre-filled template is proposed as "
                               "a remediation for the organisation to complete and approve.",
                frameworks=frameworks.for_rule(c.rule_id),
                evidence={"template": c.template, "searched_targets": [t.id for t in targets]},
                confidence=0.6,
            ))
        ctx.audit.record("governance.evidence", found={k: v for k, v in evidence.items() if v})
        return findings
