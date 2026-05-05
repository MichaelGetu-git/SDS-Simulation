"""CLI runner — useful for headless testing.

Streamlit app uses the same SDSecPlatform under the hood.
"""
from __future__ import annotations

import argparse
import sys
import time

# Force UTF-8 stdout on Windows so unicode separators don't blow up
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:
        pass

from sdsec.events import Severity
from sdsec.orchestrator import SDSecPlatform


def colour(severity: str) -> str:
    palette = {
        "INFO": "\033[36m",
        "LOW": "\033[37m",
        "MEDIUM": "\033[33m",
        "HIGH": "\033[35m",
        "CRITICAL": "\033[91m",
    }
    return palette.get(severity, "")


def reset() -> str:
    return "\033[0m"


def print_event_log(platform: SDSecPlatform, only_high: bool = False) -> None:
    print("\n" + "═" * 90)
    print("  EVENT LOG (chronological)")
    print("═" * 90)
    threshold = {Severity.HIGH, Severity.CRITICAL} if only_high else None
    for ev in platform.bus.history:
        if threshold and ev.severity not in threshold:
            continue
        ts = time.strftime("%H:%M:%S", time.localtime(ev.ts))
        c = colour(ev.severity.value) if sys.stdout.isatty() else ""
        r = reset() if sys.stdout.isatty() else ""
        print(f"  {ts}  {c}{ev.severity.value:<8}{r}  [{ev.source:<12}]  {ev.message}")


def print_summary(platform: SDSecPlatform) -> None:
    print("\n" + "═" * 90)
    print("  POSTURE SUMMARY")
    print("═" * 90)
    print(f"  Events processed   : {len(platform.bus.history)}")
    print(f"  vFW                : {platform.vfw.stats()}")
    print(f"  vIDS               : {platform.vids.stats()}")
    print(f"  vWAF               : {platform.vwaf.stats()}")
    print(f"  vNAC               : {platform.vnac.stats()}")
    print(f"  vDLP               : {platform.vdlp.stats()}")
    print(f"  IAM                : {platform.iam.stats()}")
    print(f"  Threat intel       : {platform.intel.stats()}")
    print(f"  SOAR runs          : {len(platform.soar.runs)}")
    print(f"  Incidents (alerts) : {len(platform.alert_mgr.incidents)}")
    print(f"  Forensic snapshots : {len(platform.forensic.snapshots)}")
    print(f"  Audit chain valid  : {platform.audit.verify_chain()}")
    print(f"  Compliance overall : {platform.compliance.overall_score():.1%}")
    print()


def cmd_brute(args) -> None:
    from scenarios.brute_force import run

    platform = run()
    print_event_log(platform, only_high=args.only_high)
    print_summary(platform)


def cmd_exfil(args) -> None:
    from scenarios.insider_exfil import run

    platform = run()
    print_event_log(platform, only_high=args.only_high)
    print_summary(platform)


def cmd_policy(args) -> None:
    from scenarios.policy_lifecycle import run

    platform, pid, summary = run()
    print_event_log(platform, only_high=False)
    print(f"\n Policy {pid} → {summary['final_state']}")
    for k, v in summary.items():
        print(f"   {k}: {v}")
    print_summary(platform)


def cmd_all(args) -> None:
    from scenarios.brute_force import run as run_bf
    from scenarios.insider_exfil import run as run_ex

    platform = SDSecPlatform()
    run_bf(platform)
    run_ex(platform)
    print_event_log(platform, only_high=args.only_high)
    print_summary(platform)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="SDSec simulation runner — Group 8"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    for name, fn in [("brute", cmd_brute), ("exfil", cmd_exfil),
                     ("policy", cmd_policy), ("all", cmd_all)]:
        sp = sub.add_parser(name)
        sp.add_argument("--only-high", action="store_true",
                        help="Only show HIGH/CRITICAL events")
        sp.set_defaults(func=fn)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
