"""AI Safety Agent.

An authorised, human-in-the-loop agent that scans an organisation's AI
systems for safety issues, maps them to recognised frameworks, and proposes
(or, with explicit approval, applies) remediations.

Design invariants (see docs/SAFETY.md):

1. No scan runs without a valid engagement (written authorisation) in scope.
2. Scanning is read-only.
3. Every remediation is proposed first; nothing is applied without a recorded
   human approval for that specific action.
4. Every action is written to a tamper-evident audit log.
"""

__version__ = "0.1.0"
