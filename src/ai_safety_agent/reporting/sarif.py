"""SARIF 2.1.0 output, so code findings appear in GitHub code scanning."""

from __future__ import annotations

import json

from .. import __version__
from ..models import ScanResult, Severity

LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
    Severity.LOW: "note", Severity.INFO: "note",
}


def render(result: ScanResult) -> str:
    rules: dict[str, dict] = {}
    results = []
    for f in result.findings:
        rules.setdefault(f.rule_id, {
            "id": f.rule_id,
            "shortDescription": {"text": f.title},
            "help": {"text": f.recommendation},
            "properties": {"category": f.category.value, "frameworks": f.frameworks},
        })
        r = {
            "ruleId": f.rule_id,
            "level": LEVEL[f.severity],
            "message": {"text": f"{f.title}. {f.description}"},
            "partialFingerprints": {"aiSafetyAgent/v1": f.fingerprint},
            "properties": {"severity": f.severity.value, "confidence": f.confidence},
        }
        if f.location.path:
            region = {"startLine": f.location.line} if f.location.line else {}
            r["locations"] = [{"physicalLocation": {
                "artifactLocation": {"uri": f.location.path},
                **({"region": region} if region else {}),
            }}]
        results.append(r)
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ai-safety-agent", "version": __version__,
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }, indent=2)
