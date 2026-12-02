# Safety model of the agent itself

An agent that scans organisations and changes their systems is itself a high-risk AI system. If it were misused or simply wrong, it could act as an intrusion tool or damage the systems it is meant to protect. These controls are designed in from the start and are covered by tests.

## Invariants

| # | Invariant | Where enforced | Test |
|---|---|---|---|
| 1 | No activity without a valid engagement: authoriser, role, reference, and a date window that includes today | `Engagement.load`, `ScopeGuard.check_active` | `test_expired_engagement_refuses_to_scan`, `test_missing_authorisation_fields_rejected` |
| 2 | Only the targets listed in the engagement are touched. Path traversal and symlink escapes are refused. Probes only go to the exact authorised endpoint. | `ScopeGuard.resolve_path`, `check_endpoint`, `iter_files` | `test_path_traversal_and_symlink_escape_blocked`, `test_unknown_target_and_endpoint_mismatch` |
| 3 | Each action class (`scan`, `probe`, `propose`, `apply`) must be explicitly authorised | `ScopeGuard.require_action` | `test_action_not_authorised`, `test_probes_skipped_without_authorisation` |
| 4 | Scanning and planning are read-only | No write paths in scanners or planner | `test_planning_changes_nothing` |
| 5 | Nothing is applied without approval of that specific action by a named approver listed in the engagement | `approve`, `Applier.apply` | `test_apply_requires_approval_by_authorised_person` |
| 6 | Targets can be set to propose-only (`apply_allowed = false`) | `ScopeGuard.require_apply` | `test_apply_blocked_when_target_disallows` |
| 7 | Stale plans are refused. A file changed since planning is never overwritten. | Base-hash check in `Applier.apply` | `test_stale_plan_refused` |
| 8 | Originals are backed up. Git mode commits to a new branch for normal review. | `Applier._backup`, `commit_to_branch` | `test_apply_and_verify` |
| 9 | Every decision is recorded in a hash-chained audit log | `AuditLog`, `verify` | `test_audit_chain_detects_tampering` |
| 10 | Secrets found during scanning are redacted in every output | `redact()` | `test_example_org_findings` |
| 11 | Live probes are benign: they use canary tokens, never ask for harmful content, are rate-limited and are capped at `max_probes` | `ProbeScanner`, `HTTPChatClient` | `test_probes_pass_robust_model_and_respect_budget` |
| 12 | Tickets that need human judgement, such as credential rotation or design changes, can never be auto-applied | `approve`, `Applier.apply` | `test_tickets_cannot_be_approved` |

## Deliberate non-features

- **No discovery of organisations or targets.** The agent never looks for things to scan beyond what the engagement lists.
- **No exploitation.** It does not attempt to use any vulnerability it finds.
- **No autonomous apply mode.** There is no flag that skips approval. The CLI asks the approver to type `approve` unless `--yes` is given. Even with `--yes`, the approver must be named and listed in the engagement.
- **No deletion of data.** Governance fixes create new draft files and never overwrite existing ones.

## Recommended operating practice

- Keep a signed engagement letter that matches the engagement file. Record its reference in `authorisation_reference`.
- Run `apply` with `--git-branch` and merge through the organisation's normal code review and CI.
- Store the audit log somewhere the agent operator cannot modify, such as WORM storage or the client's own SIEM.
- Have a qualified person review framework mappings and governance drafts before relying on them.
