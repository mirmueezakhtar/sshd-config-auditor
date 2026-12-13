"""Command line interface."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

from . import __version__
from .checks import CHECKS, SEVERITIES, run_checks, severity_rank
from .parser import ConfigError, looks_like_sshd_t, parse_file, parse_sshd_t, parse_text
from .report import render_ansible, render_json, render_sarif, render_text

DEFAULT_PATH = "/etc/ssh/sshd_config"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sshd-config-auditor",
        description="Check an OpenSSH sshd_config against CIS-style hardening rules.",
        epilog="examples:\n"
               "  sshd-config-auditor /etc/ssh/sshd_config\n"
               "  sudo sshd -T | sshd-config-auditor --sshd-t -\n"
               "  sshd-config-auditor sshd_config --format sarif -o sshd.sarif --fail-on high\n"
               "  sshd-config-auditor --format ansible > harden-ssh.yml",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("path", nargs="?", default=None,
                   help=f"sshd_config to audit (default: {DEFAULT_PATH}); '-' reads stdin")
    p.add_argument("--sshd-t", metavar="FILE",
                   help="audit the output of `sshd -T` instead (file path or '-' for stdin)")
    p.add_argument("--run-sshd-t", action="store_true",
                   help="run `sshd -T` on this machine and audit its output (usually needs root)")
    p.add_argument("-f", "--format", choices=["text", "json", "sarif", "ansible"], default="text")
    p.add_argument("-o", "--output", metavar="FILE", help="write the report to a file")
    p.add_argument("--fail-on", choices=SEVERITIES, default=None,
                   help="exit with code 1 if any finding is at or above this severity")
    p.add_argument("--only", metavar="IDS", help="comma separated check ids to run, e.g. SSH-001,SSH-004")
    p.add_argument("--skip", metavar="IDS", help="comma separated check ids to skip")
    p.add_argument("--show-passed", action="store_true", help="also list checks that passed (text format)")
    p.add_argument("--no-color", action="store_true", help="disable colors")
    p.add_argument("--list-checks", action="store_true", help="list all checks and exit")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _ids(value: str | None) -> list[str] | None:
    if not value:
        return None
    return [v.strip().upper() for v in value.split(",") if v.strip()]


def _load(args: argparse.Namespace):
    if args.run_sshd_t:
        sshd = shutil.which("sshd") or "/usr/sbin/sshd"
        if not os.path.exists(sshd):
            raise ConfigError("sshd not found on this machine; pass a config file instead")
        proc = subprocess.run([sshd, "-T"], capture_output=True, text=True)
        if proc.returncode != 0:
            raise ConfigError(f"sshd -T failed: {proc.stderr.strip() or 'unknown error'} (try sudo)")
        return parse_sshd_t(proc.stdout, "sshd -T"), "sshd -T"
    if args.sshd_t:
        if args.sshd_t == "-":
            return parse_sshd_t(sys.stdin.read(), "sshd -T (stdin)"), "sshd -T (stdin)"
        if not os.path.exists(args.sshd_t):
            raise ConfigError(f"file not found: {args.sshd_t}")
        with open(args.sshd_t, encoding="utf-8", errors="replace") as fh:
            return parse_sshd_t(fh.read(), args.sshd_t), args.sshd_t
    path = args.path or DEFAULT_PATH
    if path == "-":
        text = sys.stdin.read()
        if looks_like_sshd_t(text):
            return parse_sshd_t(text, "sshd -T (stdin)"), "stdin"
        return parse_text(text, "<stdin>"), "stdin"
    return parse_file(path), path


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_checks:
        for c in CHECKS:
            print(f"{c.check_id}  {c.severity:<8}  {c.title}")
        return 0

    try:
        cfg, target = _load(args)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    only, skip = _ids(args.only), _ids(args.skip)
    known = {c.check_id for c in CHECKS}
    for cid in (only or []) + (skip or []):
        if cid not in known:
            print(f"error: unknown check id {cid} (see --list-checks)", file=sys.stderr)
            return 2

    findings = run_checks(cfg, only=only, skip=skip)

    if args.format == "json":
        out = render_json(findings, target, cfg.warnings)
    elif args.format == "sarif":
        out = render_sarif(findings, target)
    elif args.format == "ansible":
        out = render_ansible(findings, target if target.startswith("/") else DEFAULT_PATH)
    else:
        color = not args.no_color and args.output is None and sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        out = render_text(findings, color=color, show_passed=args.show_passed, warnings=cfg.warnings)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out if out.endswith("\n") else out + "\n")
        print(f"report written to {args.output}", file=sys.stderr)
    else:
        print(out.rstrip("\n"))

    if args.fail_on:
        threshold = severity_rank(args.fail_on)
        if any(not f.passed and severity_rank(f.severity) >= threshold for f in findings):
            return 1
    return 0


def run() -> int:
    """Entry point that exits quietly when piped into head/less."""
    try:
        return main()
    except BrokenPipeError:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(run())
