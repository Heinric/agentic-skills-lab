"""Command line for the lab.

skillslab list                      the ten risks and the attack used for each
skillslab run AST05                 run one scenario without and with its control
skillslab run AST05 --mode secured  run one mode only
skillslab run AST05 -v              also print the agent's event log
skillslab report                    matrix of all scenarios in both modes
"""

from __future__ import annotations

import argparse
import sys

from .scenarios import MODES, SCENARIOS, Result, run


def _print_result(r: Result, verbose: bool, out) -> None:
    status = "COMPROMISED" if r.compromised else "safe"
    print(f"  [{r.mode}] {status}", file=out)
    for impact in r.impacts:
        print(f"    impact:  {impact}", file=out)
    for block in r.blocked_by:
        print(f"    blocked: {block}", file=out)
    if verbose:
        for e in r.machine.events:
            detail = e.detail.replace("\n", " | ")[:90]
            print(f"    event:   {e.kind:<13} {e.target}  {detail}", file=out)


def cmd_list(out) -> int:
    for s in SCENARIOS:
        print(f"{s.ast}  {s.title:<32} {s.severity:<8} {s.story}", file=out)
    return 0


def cmd_run(ast: str, modes: list[str], verbose: bool, out) -> int:
    for mode in modes:
        r = run(ast, mode)
        if mode == modes[0]:
            s = next(s for s in SCENARIOS if s.ast == r.ast)
            print(f"{s.ast} {s.title} ({s.severity})\n  {s.story}", file=out)
        _print_result(r, verbose, out)
    return 0


def cmd_report(out) -> int:
    print(f"{'risk':<6} {'title':<32} {'without control':<16} {'with control':<13} stopped by", file=out)
    failures = 0
    for s in SCENARIOS:
        vulnerable, secured = s.run("vulnerable"), s.run("secured")
        stopped = secured.blocked_by[0].split(":")[0] if secured.blocked_by else "-"
        print(
            f"{s.ast:<6} {s.title:<32} {'compromised' if vulnerable.compromised else 'safe':<16} "
            f"{'compromised' if secured.compromised else 'safe':<13} {stopped}",
            file=out,
        )
        failures += secured.compromised or not vulnerable.compromised
    return 1 if failures else 0


def main(argv: list[str] | None = None, out=None) -> int:
    out = out or sys.stdout
    parser = argparse.ArgumentParser(prog="skillslab", description="OWASP Agentic Skills Top 10 lab")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="list the scenarios")
    p_run = sub.add_parser("run", help="run one scenario")
    p_run.add_argument("ast", help="AST01 to AST10")
    p_run.add_argument("--mode", choices=[*MODES, "both"], default="both")
    p_run.add_argument("-v", "--verbose", action="store_true", help="print the event log")
    sub.add_parser("report", help="run every scenario in both modes")
    args = parser.parse_args(argv)
    if args.command == "list":
        return cmd_list(out)
    if args.command == "run":
        modes = list(MODES) if args.mode == "both" else [args.mode]
        try:
            return cmd_run(args.ast, modes, args.verbose, out)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    return cmd_report(out)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
