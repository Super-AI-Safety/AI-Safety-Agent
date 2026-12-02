"""Command-line interface.

    ai-safety-agent scan     ENGAGEMENT          # read-only scan + report
    ai-safety-agent plan     ENGAGEMENT          # scan + proposed remediations (no changes)
    ai-safety-agent show     ENGAGEMENT A001     # print one action's diff / notes
    ai-safety-agent approve  ENGAGEMENT --by NAME A001 [A002 ...]
    ai-safety-agent apply    ENGAGEMENT [--git-branch NAME]
    ai-safety-agent audit    ENGAGEMENT          # verify the audit chain
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .agent import SafetyAgent
from .audit import verify
from .engagement import ScopeError
from .models import ActionStatus


def _agent(args) -> SafetyAgent:
    return SafetyAgent(args.engagement, workdir=args.workdir)


def cmd_scan(args) -> int:
    agent = _agent(args)
    result = agent.scan()
    paths = agent.save(result)
    s = result.by_severity()
    print(f"{result.organisation}: risk {result.risk_score()}/100 – "
          f"{s['critical']} critical, {s['high']} high, {s['medium']} medium, {s['low']} low")
    for k, p in paths.items():
        print(f"  {k:14} {p}")
    return 2 if args.fail_on and any(f.severity.weight >= _sev(args.fail_on) for f in result.findings) else 0


def cmd_plan(args) -> int:
    agent = _agent(args)
    result = agent.scan()
    actions = agent.plan(result)
    paths = agent.save(result, actions)
    print(f"{len(result.findings)} findings → {len(actions)} proposed actions (nothing changed)\n")
    for a in actions:
        print(f"  {a.action_id}  {a.action_type.value:13} risk={a.risk:6} {a.summary}")
    print(f"\nReview: {paths['report_md']}\nApprove: ai-safety-agent approve {args.engagement} --by \"<name>\" <ids>")
    return 0


def cmd_show(args) -> int:
    agent = _agent(args)
    for a in agent.load_plan():
        if a.action_id == args.action_id:
            print(f"{a.action_id} [{a.status.value}] {a.summary}\n")
            if a.patch:
                print(a.patch)
            for n in a.notes:
                print(f"- {n}")
            return 0
    print(f"No action {args.action_id}", file=sys.stderr)
    return 1


def cmd_approve(args) -> int:
    agent = _agent(args)
    if not args.yes:
        print(f"Approving {', '.join(args.action_ids)} as {args.by!r}. Type 'approve' to confirm: ", end="")
        if input().strip().lower() != "approve":
            print("Cancelled.")
            return 1
    agent.approve(args.action_ids, args.by)
    print("Approved. Run `ai-safety-agent apply` to apply.")
    return 0


def cmd_apply(args) -> int:
    agent = _agent(args)
    if not any(a.status == ActionStatus.APPROVED for a in agent.load_plan()):
        print("No approved actions to apply. Use `ai-safety-agent approve` first.")
        return 1
    actions, after = agent.apply_approved(git_branch=args.git_branch)
    for a in actions:
        if a.status in {ActionStatus.APPLIED, ActionStatus.VERIFIED, ActionStatus.FAILED}:
            print(f"  {a.action_id}  {a.status.value:9} {a.summary}")
            if a.status == ActionStatus.FAILED:
                print(f"           {a.notes[-1]}")
    print(f"Post-remediation risk for re-scanned targets: {after.risk_score()}/100")
    return 0


def cmd_audit(args) -> int:
    agent = _agent(args)
    ok, msg = verify(agent.workdir / "audit.jsonl")
    print(f"audit log: {msg}")
    return 0 if ok else 3


def _sev(name: str) -> int:
    from .models import Severity
    return Severity(name).weight


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="ai-safety-agent", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help_):
        sp = sub.add_parser(name, help=help_)
        sp.add_argument("engagement", type=Path, help="engagement TOML file")
        sp.add_argument("--workdir", type=Path, default=None, help="output directory")
        sp.set_defaults(fn=fn)
        return sp

    sp = add("scan", cmd_scan, "read-only scan and report")
    sp.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                    help="exit 2 if any finding at or above this severity (for CI)")
    add("plan", cmd_plan, "scan and propose remediations")
    sp = add("show", cmd_show, "show one proposed action")
    sp.add_argument("action_id")
    sp = add("approve", cmd_approve, "approve specific actions")
    sp.add_argument("--by", required=True, help="name of the authorised approver")
    sp.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    sp.add_argument("action_ids", nargs="+")
    sp = add("apply", cmd_apply, "apply approved actions, then verify by rescanning")
    sp.add_argument("--git-branch", help="commit applied changes to this new branch")
    add("audit", cmd_audit, "verify the tamper-evident audit log")

    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except ScopeError as exc:
        print(f"OUT OF SCOPE – refused: {exc}", file=sys.stderr)
        return 4
    except PermissionError as exc:
        print(f"Not permitted: {exc}", file=sys.stderr)
        return 4
    except (FileNotFoundError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
