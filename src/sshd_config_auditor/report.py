"""Output formats: text, json, sarif, ansible."""

from __future__ import annotations

import json
import os
from collections import Counter

from . import __version__
from .checks import CHECKS_BY_ID, Finding, severity_rank

_COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m",
           "low": "\033[36m", "info": "\033[37m", "ok": "\033[32m"}
_RESET = "\033[0m"


def summary(findings: list[Finding]) -> dict:
    failed = [f for f in findings if not f.passed]
    global_checks = [f for f in findings if f.context == "global"]
    passed = sum(1 for f in global_checks if f.passed)
    total = len(global_checks)
    return {
        "checks_run": total,
        "passed": passed,
        "failed": len(failed),
        "score": round(100 * passed / total) if total else 100,
        "by_severity": dict(Counter(f.severity for f in failed)),
    }


def _loc(f: Finding) -> str:
    if f.file is None:
        return "not set, using default"
    return f"{f.file}:{f.line}"


def render_text(findings: list[Finding], color: bool = False, show_passed: bool = False,
                warnings: list[str] | None = None) -> str:
    def c(name: str, text: str) -> str:
        return f"{_COLORS[name]}{text}{_RESET}" if color else text

    out: list[str] = []
    failed = sorted((f for f in findings if not f.passed),
                    key=lambda f: (-severity_rank(f.severity), f.check_id))
    for f in failed:
        out.append(f"{c(f.severity, f.severity.upper()):<10} {f.check_id}  {f.title}")
        ctx = "" if f.context == "global" else f"  [{f.context}]"
        out.append(f"           where:   {_loc(f)}{ctx}")
        out.append(f"           current: {f.current}")
        out.append(f"           why:     {f.explanation}")
        fix_lines = f.fix.split("\n")
        out.append(f"           fix:     {fix_lines[0]}")
        for extra in fix_lines[1:]:
            out.append(f"                    {extra}")
        out.append("")
    if show_passed:
        for f in findings:
            if f.passed:
                out.append(f"{c('ok', 'PASS'):<10} {f.check_id}  {f.title}")
        out.append("")
    for w in warnings or []:
        out.append(f"warning: {w}")
    s = summary(findings)
    sev = ", ".join(f"{s['by_severity'][k]} {k}" for k in ["critical", "high", "medium", "low", "info"]
                    if k in s["by_severity"])
    out.append(f"{s['passed']}/{s['checks_run']} checks passed (score {s['score']}%)"
               + (f", {s['failed']} finding{'s' if s['failed'] != 1 else ''}: {sev}" if s["failed"] else ", no findings"))
    return "\n".join(out)


def render_json(findings: list[Finding], target: str, warnings: list[str] | None = None) -> str:
    return json.dumps({
        "tool": "sshd-config-auditor",
        "version": __version__,
        "target": target,
        "summary": summary(findings),
        "findings": [f.to_dict() for f in findings],
        "warnings": warnings or [],
    }, indent=2)


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


def render_sarif(findings: list[Finding], target: str) -> str:
    failed = [f for f in findings if not f.passed]
    used = sorted({f.check_id for f in failed})
    rules = []
    for cid in used:
        chk = CHECKS_BY_ID[cid]
        rules.append({
            "id": cid,
            "name": chk.title.replace(" ", ""),
            "shortDescription": {"text": chk.title},
            "fullDescription": {"text": chk.explanation},
            "help": {"text": f"Recommended: {chk.fix}"},
            "defaultConfiguration": {"level": _SARIF_LEVEL[chk.severity]},
            "properties": {"security-severity": _SARIF_SCORE[chk.severity], "tags": ["security", "ssh"]},
        })
    results = []
    for f in failed:
        uri = os.path.relpath(f.file) if f.file and not f.file.startswith("sshd -T") else target
        region = {"startLine": f.line} if f.line else {"startLine": 1}
        ctx = "" if f.context == "global" else f" ({f.context})"
        results.append({
            "ruleId": f.check_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title} failed{ctx}: current value '{f.current}'. Fix: {f.fix}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri.replace(os.sep, "/")},
                                                 "region": region}}],
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "sshd-config-auditor", "version": __version__,
                                "informationUri": "https://github.com/mirmueezakhtar/sshd-config-auditor",
                                "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)


def render_ansible(findings: list[Finding], config_path: str = "/etc/ssh/sshd_config") -> str:
    """Ansible tasks that apply the fix lines for failed global checks."""
    seen: set[str] = set()
    lines = [
        "# Generated by sshd-config-auditor. Review before running.",
        "- name: Harden sshd_config",
        "  hosts: all",
        "  become: true",
        "  tasks:",
    ]
    count = 0
    for f in findings:
        if f.passed or f.context != "global" or f.check_id in seen:
            continue
        seen.add(f.check_id)
        chk = CHECKS_BY_ID[f.check_id]
        for keyword, value in chk.ansible:
            count += 1
            lines += [
                f"    - name: \"{f.check_id} {chk.title}\"",
                "      ansible.builtin.lineinfile:",
                f"        path: {config_path}",
                f"        regexp: '^\\s*#?\\s*{keyword}\\s'",
                f"        line: \"{keyword} {value}\"",
                "        insertbefore: '^\\s*Match\\s'",
                "        firstmatch: true",
                "        validate: /usr/sbin/sshd -t -f %s",
                "      notify: Restart sshd",
            ]
    if count == 0:
        lines.append("    - name: Nothing to change\n      ansible.builtin.debug:\n        msg: all checks passed")
    lines += [
        "  handlers:",
        "    - name: Restart sshd",
        "      ansible.builtin.service:",
        "        name: \"{{ 'ssh' if ansible_os_family == 'Debian' else 'sshd' }}\"",
        "        state: restarted",
    ]
    return "\n".join(lines) + "\n"
