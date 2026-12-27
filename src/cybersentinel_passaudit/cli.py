"""Command-line interface for CyberSentinel PassAudit."""

import argparse
import json
import sys
from pathlib import Path

from cybersentinel_passaudit import __version__
from cybersentinel_passaudit.auditor import (
    PasswordAuditError,
    audit_passwords,
    get_policy_profile,
)
from cybersentinel_passaudit.input import PasswordInputError, load_passwords


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cs-passaudit",
        description="Offline password policy and reuse auditing.",
        epilog="Only audit password data you are explicitly authorized to handle.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    audit = commands.add_parser("audit", help="Audit a protected one-password-per-line file.")
    audit.add_argument("--input", type=Path, required=True, help="Protected UTF-8 input file.")
    audit.add_argument(
        "--profile",
        choices=("baseline", "strict", "passphrase"),
        default="baseline",
        help="Built-in policy profile (default: baseline).",
    )
    audit.add_argument(
        "--min-length",
        type=int,
        help="Override the profile minimum length (8-128).",
    )
    audit.add_argument(
        "--min-classes", type=int, help="Override required character classes (1-4)."
    )
    audit.add_argument(
        "--blocklist",
        type=Path,
        help="Optional protected local file containing one additional weak password per line.",
    )
    audit.add_argument("--output", type=Path, help="Write JSON report to this path.")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        passwords = load_passwords(args.input)
        profile = get_policy_profile(args.profile)
        blocklist = set(load_passwords(args.blocklist)) if args.blocklist else None
        report = audit_passwords(
            passwords,
            input_file=args.input.name,
            minimum_length=(
                args.min_length if args.min_length is not None
                else profile["minimum_length"]
            ),
            minimum_classes=(
                args.min_classes if args.min_classes is not None
                else profile["minimum_classes"]
            ),
            custom_blocklist=blocklist,
            policy_profile=args.profile,
        )
    except (PasswordInputError, PasswordAuditError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    rendered = json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"
    if args.output:
        try:
            args.output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"Error writing report: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(rendered)
    return 1 if report.summary["weak"] or report.summary["moderate"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
