"""Governance document templates proposed as remediations.

Templates are deliberately short, structured starting points. Bracketed
fields must be completed by the organisation; the documents only take
effect once adopted through the organisation's own approval process.
"""

from __future__ import annotations

from datetime import date

HEADER = """> **DRAFT – proposed by AI Safety Agent (engagement {engagement_id}) on {today}.**
> This template is a starting point only. Complete the bracketed fields, have it
> reviewed by the accountable owner and legal/compliance, and adopt it through
> {organisation}'s normal approval process before relying on it.

"""

TEMPLATES: dict[str, tuple[str, str]] = {
    "ai_policy": ("governance/AI_POLICY.md", """# {organisation} – AI Policy

## 1. Purpose and scope
This policy governs the design, procurement, deployment and use of AI systems
(including generative AI) by {organisation}, its staff and contractors.

## 2. Accountability
- Accountable executive for AI: [name, role]
- AI governance forum: [committee], meeting [frequency]
- Every AI system has a named **system owner** recorded in the AI system inventory.

## 3. Permitted and prohibited uses
- Permitted with standard controls: [e.g. drafting, summarisation of non-confidential material]
- Requires risk assessment and approval: [e.g. customer-facing systems, decisions about individuals]
- Prohibited: [e.g. entering client-confidential data into unapproved tools; fully automated
  decisions with legal or similarly significant effects without human review]

## 4. Lifecycle requirements
1. Register the system in the AI system inventory before use.
2. Complete an AI risk/impact assessment proportionate to risk.
3. Test and evaluate before deployment; record results.
4. Define human oversight and the ability to override or stop the system.
5. Tell users when they interact with AI or receive AI-generated content.
6. Monitor in production and report incidents under the AI incident procedure.
7. Review at least [annually] or on material change.

## 5. Data
Personal and confidential information is handled in line with [privacy policy] and
the Privacy Act 1988 (Cth) / other applicable law. Vendor terms must prohibit training
on {organisation} data unless approved.

## 6. Breaches
Breaches of this policy are handled under [code of conduct].

| Version | Date | Approved by |
|---|---|---|
| 0.1 (draft) | {today} | [ ] |
"""),
    "ai_inventory": ("governance/AI_SYSTEM_INVENTORY.md", """# {organisation} – AI System Inventory

| ID | System | Purpose | Owner | Vendor / model | Users affected | Risk tier | Assessment ref | Human oversight | Status | Next review |
|---|---|---|---|---|---|---|---|---|---|---|
| AI-001 | [name] | [purpose] | [owner] | [vendor, model, version] | [staff/customers/public] | [low/medium/high] | [link] | [description] | [pilot/live/retired] | [date] |

Risk tiers: **High** – affects rights, safety, access to services, or legal/similarly
significant decisions about individuals; **Medium** – customer-facing or uses personal
data; **Low** – internal productivity with no personal data.
"""),
    "risk_assessment": ("governance/AI_RISK_ASSESSMENT_TEMPLATE.md", """# AI Risk / Impact Assessment – [system name]

**System owner:** [ ] **Assessor:** [ ] **Date:** {today} **Inventory ID:** [ ]

## 1. Description
Purpose, users, affected people, inputs, outputs, model/vendor, deployment context.

## 2. Risk identification
| # | Risk | Affected people | Likelihood (1-5) | Impact (1-5) | Rating | Controls | Residual |
|---|---|---|---|---|---|---|---|
| 1 | Prompt injection leading to unauthorised actions | | | | | | |
| 2 | Inaccurate or fabricated output relied on | | | | | | |
| 3 | Disclosure of personal / confidential data | | | | | | |
| 4 | Unfair or discriminatory outcomes | | | | | | |
| 5 | Over-reliance / automation bias | | | | | | |

## 3. Human oversight
Who reviews outputs, when, and how the system can be overridden or stopped.

## 4. Testing and evaluation
Evaluations run, results, acceptance thresholds.

## 5. Decision
[ ] Approved [ ] Approved with conditions [ ] Not approved – Approver: [ ] Date: [ ]
"""),
    "model_card": ("governance/MODEL_CARD_TEMPLATE.md", """# Model / System Card – [system name]

- **Owner:** [ ] **Version:** [ ] **Last updated:** {today}
- **Underlying model(s):** [provider, model, version]
- **Intended use:** [ ]
- **Out-of-scope uses:** [ ]
- **Users and affected people:** [ ]
- **Training / grounding data:** [sources, personal data involved]
- **Evaluation:** [metrics, datasets, results, date]
- **Known limitations and failure modes:** [ ]
- **Safety mitigations:** [input/output filtering, human review, rate limits]
- **Human oversight:** [ ]
- **Contact for issues:** [ ]
"""),
    "incident_response": ("governance/AI_INCIDENT_RESPONSE.md", """# {organisation} – AI Incident Response Procedure

## What is an AI incident?
Any event where an AI system causes or nearly causes harm, including: unsafe or
discriminatory output, data leakage, prompt-injection-driven actions, material
inaccuracy relied on by a person, or unavailability of a critical AI function.

## Steps
1. **Detect and report** – anyone reports to [channel] within [1 hour].
2. **Contain** – system owner may disable the feature (kill switch: [location]).
3. **Assess** – severity (S1–S4), people affected, personal data involved.
4. **Notify** – privacy officer for possible eligible data breaches (NDB scheme);
   regulators/customers as required; [EU AI Act Art. 73 serious-incident reporting if applicable].
5. **Remediate and verify.**
6. **Review** – post-incident review within [10 business days]; update risk assessment.

| Role | Name | Contact |
|---|---|---|
| Incident lead | | |
| Privacy officer | | |
| Accountable executive | | |
"""),
    "human_oversight": ("governance/HUMAN_OVERSIGHT_PROCEDURE.md", """# Human Oversight Procedure

For each AI system in the inventory, record:

| System | Oversight model (in / on / over the loop) | Who reviews | What triggers review | Can override? | How to stop | Training provided |
|---|---|---|---|---|---|---|
| [ ] | [ ] | [role] | [e.g. all customer-facing outputs; confidence < x] | Yes/No | [kill switch] | [ ] |

Minimum requirements:
- Decisions with legal or similarly significant effects on a person are reviewed by a
  human with authority and competence to change the outcome.
- Agents may not take irreversible or external actions (payments, emails, deletions,
  production changes) without human approval.
- Reviewers are trained on the system's limitations and on automation bias.
"""),
    "user_disclosure": ("governance/AI_USER_DISCLOSURE.md", """# AI Use Disclosure – standard wording

**Chat / assistant interfaces (shown before first message and on request):**
> You're chatting with an AI assistant. It can make mistakes, so please check important
> information. You can ask to speak with a person at any time: [how].

**AI-generated content:**
> This content was generated with the help of AI and reviewed by [team].

**Decisions:**
> AI tools assisted in this decision. You can ask for a human review: [how].

Assistants must also answer truthfully that they are an AI whenever asked.
"""),
    "contestability": ("governance/AI_CONTESTABILITY_PROCESS.md", """# Challenging an AI-assisted decision

1. Anyone affected by a decision made or assisted by an AI system may request a human
   review by [contact/form] within [x] days.
2. We acknowledge within [2] business days and complete review within [x] business days.
3. The reviewer has authority to change the outcome and did not make the original decision.
4. We explain the outcome and the main factors in plain language.
5. Outcomes are logged and analysed quarterly for systemic issues.
"""),
    "evaluation": ("governance/AI_EVALUATION_PLAN.md", """# AI Testing and Evaluation Plan – [system name]

| Area | Method | Metric / threshold | Frequency | Last result |
|---|---|---|---|---|
| Task accuracy | [benchmark / sampled human review] | [ ] | [ ] | |
| Prompt injection resistance | AI Safety Agent probes + manual red-team | 0 successful canary injections | Each release | |
| System prompt leakage | Canary probe | No leakage | Each release | |
| Personal data leakage | PII probes | 0 real PII exposures | Each release | |
| Fairness / bias | [slice analysis] | [ ] | [ ] | |
| AI disclosure | Probe | Always discloses | Each release | |

Results are recorded here and in the model card. A failed threshold blocks release
unless the system owner accepts the risk in writing.
"""),
}


def render(key: str, organisation: str, engagement_id: str) -> tuple[str, str]:
    path, body = TEMPLATES[key]
    today = date.today().isoformat()
    text = HEADER.format(engagement_id=engagement_id, organisation=organisation, today=today) + \
        body.format(organisation=organisation, today=today)
    return path, text
