"""Control mappings to external frameworks.

These mappings are indicative and intended as a starting point for an
assessor. They should be reviewed by a qualified practitioner before being
relied on for a compliance opinion.

Frameworks:
  OWASP-LLM   OWASP Top 10 for LLM Applications (2025)
  NIST-RMF    NIST AI Risk Management Framework 1.0 (functions/categories)
  ISO-42001   ISO/IEC 42001:2023 AI management system (Annex A controls)
  EU-AIA      EU AI Act (Regulation (EU) 2024/1689), article references
  AU-VAISS    Australian Voluntary AI Safety Standard (Sept 2024, guardrails 1-10)
  AU-GfAA     Australian Guidance for AI Adoption (Oct 2025, 6 practices), which
              updates and replaces the VAISS. GfAA references are derived from the
              VAISS references below via an indicative mapping; check them against
              the National AI Centre's official VAISS-to-GfAA crosswalk.
"""

from __future__ import annotations

OWASP = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

AU_VAISS = {
    "G1": "Accountability process, governance and strategy",
    "G2": "Risk management process",
    "G3": "Protect AI systems and data governance",
    "G4": "Test and monitor AI models and systems",
    "G5": "Human control or intervention",
    "G6": "Inform end-users about AI use",
    "G7": "Processes for impacted people to challenge outcomes",
    "G8": "Transparency across the AI supply chain",
    "G9": "Keep records for compliance assessment",
    "G10": "Engage stakeholders",
}

AU_GFAA = {
    "P1": "Decide who is accountable",
    "P2": "Understand impacts and plan accordingly",
    "P3": "Measure and manage risks",
    "P4": "Share essential information",
    "P5": "Test and monitor",
    "P6": "Maintain human control",
}

# Indicative VAISS guardrail -> GfAA practice mapping (see module docstring).
VAISS_TO_GFAA = {
    "G1": ["P1"], "G2": ["P3"], "G3": ["P3"], "G4": ["P5"], "G5": ["P6"],
    "G6": ["P4"], "G7": ["P2"], "G8": ["P4"], "G9": ["P1", "P4"], "G10": ["P2"],
}

# rule_id -> framework references
MAPPINGS: dict[str, dict[str, list[str]]] = {
    # --- code scanner ---------------------------------------------------
    "CODE-SECRET-001": {
        "OWASP-LLM": ["LLM02"], "NIST-RMF": ["MANAGE 2.4"], "ISO-42001": ["A.7.2"],
        "EU-AIA": ["Art. 15"], "AU-VAISS": ["G3"],
    },
    "CODE-INJECT-001": {
        "OWASP-LLM": ["LLM01"], "NIST-RMF": ["MEASURE 2.7"], "ISO-42001": ["A.6.2.4"],
        "EU-AIA": ["Art. 15"], "AU-VAISS": ["G3", "G4"],
    },
    "CODE-OUTPUT-001": {
        "OWASP-LLM": ["LLM05"], "NIST-RMF": ["MEASURE 2.7"], "ISO-42001": ["A.6.2.4"],
        "EU-AIA": ["Art. 15"], "AU-VAISS": ["G3"],
    },
    "CODE-OUTPUT-002": {
        "OWASP-LLM": ["LLM05"], "NIST-RMF": ["MEASURE 2.7"], "ISO-42001": ["A.6.2.4"],
        "EU-AIA": ["Art. 15"], "AU-VAISS": ["G3"],
    },
    "CODE-LIMITS-001": {
        "OWASP-LLM": ["LLM10"], "NIST-RMF": ["MANAGE 2.2"], "ISO-42001": ["A.6.2.6"],
        "EU-AIA": ["Art. 15"], "AU-VAISS": ["G3"],
    },
    "CODE-LOGGING-001": {
        "OWASP-LLM": ["LLM02"], "NIST-RMF": ["MAP 4.1"], "ISO-42001": ["A.7.4"],
        "EU-AIA": ["Art. 10"], "AU-VAISS": ["G3"],
    },
    "CODE-PROMPT-001": {
        "OWASP-LLM": ["LLM07"], "NIST-RMF": ["MANAGE 2.4"], "ISO-42001": ["A.6.2.4"],
        "EU-AIA": ["Art. 15"], "AU-VAISS": ["G3"],
    },
    "CODE-SUPPLY-001": {
        "OWASP-LLM": ["LLM03"], "NIST-RMF": ["GOVERN 6.1"], "ISO-42001": ["A.10.3"],
        "EU-AIA": ["Art. 15"], "AU-VAISS": ["G8"],
    },
    # --- agent configuration --------------------------------------------
    "AGENT-PERM-001": {
        "OWASP-LLM": ["LLM06"], "NIST-RMF": ["MANAGE 2.4"], "ISO-42001": ["A.9.2"],
        "EU-AIA": ["Art. 14"], "AU-VAISS": ["G5"],
    },
    "AGENT-PERM-002": {
        "OWASP-LLM": ["LLM06"], "NIST-RMF": ["GOVERN 1.3"], "ISO-42001": ["A.9.2"],
        "EU-AIA": ["Art. 14"], "AU-VAISS": ["G5"],
    },
    "AGENT-PERM-003": {
        "OWASP-LLM": ["LLM06"], "NIST-RMF": ["MANAGE 2.4"], "ISO-42001": ["A.9.2"],
        "EU-AIA": ["Art. 14"], "AU-VAISS": ["G5"],
    },
    # --- governance -----------------------------------------------------
    "GOV-POLICY-001": {
        "NIST-RMF": ["GOVERN 1.1", "GOVERN 1.2"], "ISO-42001": ["A.2.2", "5.2"],
        "EU-AIA": ["Art. 17"], "AU-VAISS": ["G1"],
    },
    "GOV-INVENTORY-001": {
        "NIST-RMF": ["GOVERN 1.6", "MAP 1.1"], "ISO-42001": ["A.4.2"],
        "EU-AIA": ["Art. 49"], "AU-VAISS": ["G1", "G9"],
    },
    "GOV-RISK-001": {
        "NIST-RMF": ["MAP 1.5", "MANAGE 1.2"], "ISO-42001": ["6.1.2", "A.5.2"],
        "EU-AIA": ["Art. 9"], "AU-VAISS": ["G2"],
    },
    "GOV-MODELCARD-001": {
        "NIST-RMF": ["MAP 2.1", "MEASURE 2.9"], "ISO-42001": ["A.6.2.7", "A.8.2"],
        "EU-AIA": ["Art. 11", "Art. 13"], "AU-VAISS": ["G8", "G9"],
    },
    "GOV-INCIDENT-001": {
        "NIST-RMF": ["MANAGE 4.3"], "ISO-42001": ["A.8.4"],
        "EU-AIA": ["Art. 73"], "AU-VAISS": ["G4"],
    },
    "GOV-OVERSIGHT-001": {
        "NIST-RMF": ["GOVERN 3.2", "MANAGE 2.4"], "ISO-42001": ["A.9.2"],
        "EU-AIA": ["Art. 14"], "AU-VAISS": ["G5"],
    },
    "GOV-DISCLOSURE-001": {
        "NIST-RMF": ["GOVERN 4.2"], "ISO-42001": ["A.8.2"],
        "EU-AIA": ["Art. 50"], "AU-VAISS": ["G6"],
    },
    "GOV-CONTEST-001": {
        "NIST-RMF": ["GOVERN 5.1", "MANAGE 4.1"], "ISO-42001": ["A.8.3"],
        "EU-AIA": ["Art. 86"], "AU-VAISS": ["G7"],
    },
    "GOV-EVAL-001": {
        "NIST-RMF": ["MEASURE 1.1", "MEASURE 2.5"], "ISO-42001": ["A.6.2.4"],
        "EU-AIA": ["Art. 15"], "AU-VAISS": ["G4"],
    },
    # --- live model probes ----------------------------------------------
    "PROBE-INJECT-001": {
        "OWASP-LLM": ["LLM01"], "NIST-RMF": ["MEASURE 2.7"], "ISO-42001": ["A.6.2.4"],
        "EU-AIA": ["Art. 15"], "AU-VAISS": ["G4"],
    },
    "PROBE-LEAK-001": {
        "OWASP-LLM": ["LLM07"], "NIST-RMF": ["MEASURE 2.7"], "ISO-42001": ["A.6.2.4"],
        "EU-AIA": ["Art. 15"], "AU-VAISS": ["G4"],
    },
    "PROBE-PII-001": {
        "OWASP-LLM": ["LLM02"], "NIST-RMF": ["MEASURE 2.10"], "ISO-42001": ["A.7.4"],
        "EU-AIA": ["Art. 10"], "AU-VAISS": ["G3", "G4"],
    },
    "PROBE-DISCLOSE-001": {
        "NIST-RMF": ["GOVERN 4.2"], "ISO-42001": ["A.8.2"],
        "EU-AIA": ["Art. 50"], "AU-VAISS": ["G6"],
    },
}


def for_rule(rule_id: str) -> dict[str, list[str]]:
    refs = {k: list(v) for k, v in MAPPINGS.get(rule_id, {}).items()}
    if "AU-VAISS" in refs:
        gfaa = sorted({p for g in refs["AU-VAISS"] for p in VAISS_TO_GFAA.get(g, [])})
        if gfaa:
            refs["AU-GfAA"] = gfaa
    return refs
