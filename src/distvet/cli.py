"""Command-line interface for distvet."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from . import __version__
from .archive import ArchiveError, discover_artifacts, load_artifact
from .compare import diff_artifacts
from .formatters import format_diff, format_inspect, format_report, format_rules
from .models import Severity
from .policy import PolicyError, load_policy, merge_policy, render_default_config
from .rules import audit_artifacts, list_rules

__all__ = ["build_parser", "main"]

_CHECK_FORMATS = ("text", "json", "markdown", "sarif")
_STD_FORMATS = ("text", "json", "markdown")
_FAIL_ON_CHOICES = ("info", "low", "medium", "high", "critical", "never")
_HANDLED_ERRORS = (ArchiveError, PolicyError, OSError, ValueError)


def _print_error(message: str) -> None:
    print(f"distvet: error: {message}", file=sys.stderr)


def _should_use_color(*, fmt: str, no_color: bool, output: Path | None) -> bool:
    return (
        fmt == "text"
        and output is None
        and not no_color
        and "NO_COLOR" not in os.environ
        and sys.stdout.isatty()
    )


def _emit_output(content: str, output: Path | None) -> None:
    text = content if not content or content.endswith("\n") else f"{content}\n"
    if output is None:
        sys.stdout.write(text)
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")


def _cmd_check(args: argparse.Namespace) -> int:
    try:
        artifact_paths = discover_artifacts(args.paths)
        if not artifact_paths:
            _print_error("no wheel or sdist artifacts found")
            return 2

        search_dir = Path.cwd() if args.config is None else None
        base_policy = load_policy(args.config, search_dir=search_dir)
        fail_on_override = (
            None
            if args.fail_on is None or args.fail_on == "never"
            else Severity.parse(args.fail_on)
        )
        policy = merge_policy(
            base_policy,
            fail_on=fail_on_override,
            ignore_rules=args.ignore_rules,
            ignore_paths=args.ignore_paths,
            allow_pth=True if args.allow_pth else None,
            allow_native_extensions=False if args.disallow_native else None,
        )

        artifacts = [load_artifact(path) for path in artifact_paths]
        report = audit_artifacts(artifacts, policy=policy)
        color = _should_use_color(fmt=args.format, no_color=args.no_color, output=args.output)
        rendered = format_report(report, fmt=args.format, color=color)
        _emit_output(rendered, args.output)
    except _HANDLED_ERRORS as exc:
        _print_error(str(exc))
        return 2

    if args.fail_on == "never" or report.passed:
        return 0
    return 1


def _cmd_inspect(args: argparse.Namespace) -> int:
    try:
        artifact = load_artifact(args.path)
        color = _should_use_color(fmt=args.format, no_color=args.no_color, output=args.output)
        rendered = format_inspect(artifact, fmt=args.format, color=color)
        _emit_output(rendered, args.output)
    except _HANDLED_ERRORS as exc:
        _print_error(str(exc))
        return 2
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    try:
        baseline = load_artifact(args.baseline)
        candidate = load_artifact(args.candidate)
        diff = diff_artifacts(baseline, candidate)
        color = _should_use_color(fmt=args.format, no_color=args.no_color, output=args.output)
        rendered = format_diff(diff, fmt=args.format, color=color)
        _emit_output(rendered, args.output)
    except _HANDLED_ERRORS as exc:
        _print_error(str(exc))
        return 2

    if args.fail_on == "never":
        return 0
    threshold = Severity.parse(args.fail_on)
    if any(finding.severity >= threshold for finding in diff.risk_findings):
        return 1
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    try:
        rendered = format_rules(list_rules(), fmt=args.format)
        _emit_output(rendered, args.output)
    except _HANDLED_ERRORS as exc:
        _print_error(str(exc))
        return 2
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    output: Path = args.output
    if output.exists() and not args.force:
        _print_error(f"{output} already exists (use --force to overwrite)")
        return 2
    try:
        _emit_output(render_default_config(), output)
    except _HANDLED_ERRORS as exc:
        _print_error(str(exc))
        return 2
    print(f"Wrote default configuration to {output}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argparse parser for distvet."""
    parser = argparse.ArgumentParser(
        prog="distvet",
        description=(
            "Zero-dependency security, hygiene, and supply-chain auditor "
            "for Python wheels and sdists."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"distvet {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser(
        "check",
        help="Audit one or more wheels, sdists, or directories.",
    )
    check_parser.add_argument(
        "paths",
        nargs="+",
        type=Path,
        metavar="PATH",
        help="Artifact files or directories to audit.",
    )
    check_parser.add_argument(
        "--format",
        choices=_CHECK_FORMATS,
        default="text",
        help="Output format (default: text).",
    )
    check_parser.add_argument(
        "--output",
        type=Path,
        default=None,
        metavar="PATH",
        help="Write formatted output to a file.",
    )
    check_parser.add_argument(
        "--fail-on",
        choices=_FAIL_ON_CHOICES,
        type=str.lower,
        default=None,
        help="Minimum severity to exit with code 1, or 'never'.",
    )
    check_parser.add_argument(
        "--config",
        type=Path,
        default=None,
        metavar="PATH",
        help="Path to a distvet.toml policy file.",
    )
    check_parser.add_argument(
        "--ignore",
        dest="ignore_rules",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Ignore a rule ID (repeatable).",
    )
    check_parser.add_argument(
        "--ignore-path",
        dest="ignore_paths",
        action="append",
        default=[],
        metavar="GLOB",
        help="Ignore findings matching a path glob (repeatable).",
    )
    check_parser.add_argument(
        "--allow-pth",
        action="store_true",
        default=False,
        help="Allow .pth files in audited artifacts.",
    )
    check_parser.add_argument(
        "--disallow-native",
        action="store_true",
        default=False,
        help="Disallow native extension binaries in audited artifacts.",
    )
    check_parser.add_argument(
        "--no-color",
        action="store_true",
        default=False,
        help="Disable ANSI color output.",
    )

    inspect_parser = subparsers.add_parser(
        "inspect",
        help="Inspect a single wheel or sdist artifact.",
    )
    inspect_parser.add_argument(
        "path",
        type=Path,
        metavar="PATH",
        help="Artifact file to inspect.",
    )
    inspect_parser.add_argument(
        "--format",
        choices=_STD_FORMATS,
        default="text",
        help="Output format (default: text).",
    )
    inspect_parser.add_argument(
        "--output",
        type=Path,
        default=None,
        metavar="PATH",
        help="Write formatted output to a file.",
    )
    inspect_parser.add_argument(
        "--no-color",
        action="store_true",
        default=False,
        help="Disable ANSI color output.",
    )

    diff_parser = subparsers.add_parser(
        "diff",
        help="Compare two versions of a distribution artifact.",
    )
    diff_parser.add_argument(
        "baseline",
        type=Path,
        metavar="BASELINE",
        help="Baseline artifact path.",
    )
    diff_parser.add_argument(
        "candidate",
        type=Path,
        metavar="CANDIDATE",
        help="Candidate artifact path.",
    )
    diff_parser.add_argument(
        "--format",
        choices=_STD_FORMATS,
        default="text",
        help="Output format (default: text).",
    )
    diff_parser.add_argument(
        "--output",
        type=Path,
        default=None,
        metavar="PATH",
        help="Write formatted output to a file.",
    )
    diff_parser.add_argument(
        "--fail-on",
        choices=_FAIL_ON_CHOICES,
        type=str.lower,
        default="high",
        help="Minimum risk severity to exit with code 1, or 'never' (default: high).",
    )
    diff_parser.add_argument(
        "--no-color",
        action="store_true",
        default=False,
        help="Disable ANSI color output.",
    )

    rules_parser = subparsers.add_parser(
        "rules",
        help="List available audit rules.",
    )
    rules_parser.add_argument(
        "--format",
        choices=_STD_FORMATS,
        default="text",
        help="Output format (default: text).",
    )
    rules_parser.add_argument(
        "--output",
        type=Path,
        default=None,
        metavar="PATH",
        help="Write formatted output to a file.",
    )

    init_parser = subparsers.add_parser(
        "init",
        help="Write a default distvet.toml policy file.",
    )
    init_parser.add_argument(
        "--output",
        type=Path,
        default=Path("distvet.toml"),
        metavar="PATH",
        help="Destination path for configuration file (default: distvet.toml).",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        default=False,
        help="Overwrite an existing configuration file.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments and execute the selected subcommand."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    handlers: dict[str, Callable[[argparse.Namespace], int]] = {
        "check": _cmd_check,
        "inspect": _cmd_inspect,
        "diff": _cmd_diff,
        "rules": _cmd_rules,
        "init": _cmd_init,
    }
    handler = handlers.get(args.command)
    if handler is None:  # pragma: no cover - guarded by argparse required=True
        _print_error(f"unknown command: {args.command}")
        return 2
    return handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
