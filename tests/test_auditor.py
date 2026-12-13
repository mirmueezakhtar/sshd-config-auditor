import json
import os
from pathlib import Path

import pytest

from sshd_config_auditor import ConfigError, parse_file, parse_sshd_t, parse_text
from sshd_config_auditor.checks import DEFAULTS, resolve_algorithms, run_checks
from sshd_config_auditor.cli import main
from sshd_config_auditor.parser import looks_like_sshd_t
from sshd_config_auditor.report import render_ansible, render_sarif

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def failed_ids(text_or_cfg):
    cfg = parse_text(text_or_cfg) if isinstance(text_or_cfg, str) else text_or_cfg
    return {f.check_id for f in run_checks(cfg) if not f.passed}


def finding(cfg, check_id, context="global"):
    for f in run_checks(cfg):
        if f.check_id == check_id and f.context == context:
            return f
    raise AssertionError(f"{check_id} not found")


# --- parser -----------------------------------------------------------------

def test_first_value_wins_like_sshd():
    cfg = parse_text("PermitRootLogin no\nPermitRootLogin yes\n")
    assert cfg.value("permitrootlogin") == "no"


def test_keywords_are_case_insensitive_and_equals_syntax():
    cfg = parse_text("pErMiTrOoTlOgIn=no\nMaxAuthTries   3   # comment\n")
    assert cfg.value("PermitRootLogin") == "no"
    assert cfg.value("maxauthtries") == "3"


def test_include_is_followed_with_globs(tmp_path):
    d = tmp_path / "sshd_config.d"
    d.mkdir()
    (d / "50-root.conf").write_text("PermitRootLogin yes\n")
    (d / "notes.txt").write_text("PermitRootLogin no\n")
    main_cfg = tmp_path / "sshd_config"
    main_cfg.write_text("Include sshd_config.d/*.conf\nPermitRootLogin no\n")
    cfg = parse_file(str(main_cfg))
    # the include comes first, so its value wins (this is a real-world gotcha
    # on Ubuntu where cloud-init drops files into sshd_config.d)
    f = finding(cfg, "SSH-001")
    assert not f.passed
    assert f.file.endswith("50-root.conf")


def test_missing_include_is_a_warning_not_a_crash(tmp_path):
    p = tmp_path / "sshd_config"
    p.write_text("Include /nonexistent/*.conf\nPermitRootLogin no\n")
    cfg = parse_file(str(p))
    assert any("matched no files" in w for w in cfg.warnings)


def test_match_all_returns_to_global():
    cfg = parse_text("Match User bob\n  X11Forwarding yes\nMatch all\nPermitRootLogin no\n")
    assert cfg.value("permitrootlogin") == "no"
    assert len(cfg.matches) == 1
    assert cfg.matches[0].get("x11forwarding").value == "yes"


def test_missing_file_raises():
    with pytest.raises(ConfigError):
        parse_file("/definitely/not/here/sshd_config")


def test_sshd_t_alias_without_password():
    cfg = parse_sshd_t((EXAMPLES / "sshd-T.ubuntu24.txt").read_text())
    assert cfg.value("permitrootlogin") == "prohibit-password"
    assert looks_like_sshd_t((EXAMPLES / "sshd-T.ubuntu24.txt").read_text())
    assert not looks_like_sshd_t((EXAMPLES / "sshd_config.weak").read_text())


# --- algorithm lists --------------------------------------------------------

def test_algorithm_plus_minus_caret():
    base = "a,b,c"
    assert resolve_algorithms("+d", base) == ["a", "b", "c", "d"]
    assert resolve_algorithms("-b", base) == ["a", "c"]
    assert resolve_algorithms("^c", base) == ["c", "a", "b"]
    assert resolve_algorithms("x,y", base) == ["x", "y"]
    assert resolve_algorithms("-hmac-sha1*", "hmac-sha1,hmac-sha1-etm@openssh.com,hmac-sha2-256") == ["hmac-sha2-256"]


def test_adding_cbc_to_default_ciphers_is_flagged():
    f = finding(parse_text("Ciphers +aes256-cbc\n"), "SSH-004")
    assert not f.passed and "aes256-cbc" in f.current


def test_default_macs_include_sha1():
    # upstream default MAC list still has hmac-sha1, so an unset MACs fails
    assert "SSH-005" in failed_ids("")
    assert "hmac-sha1" in DEFAULTS["macs"]


# --- checks -----------------------------------------------------------------

def test_weak_example_findings():
    ids = failed_ids(parse_file(str(EXAMPLES / "sshd_config.weak")))
    for expected in ["SSH-001", "SSH-002", "SSH-004", "SSH-005", "SSH-006", "SSH-007", "SSH-008", "SSH-022"]:
        assert expected in ids
    assert "SSH-003" not in ids  # PermitEmptyPasswords no


def test_hardened_example_only_flags_match_override():
    cfg = parse_file(str(EXAMPLES / "sshd_config.hardened"))
    bad = [f for f in run_checks(cfg) if not f.passed]
    assert [(f.check_id, f.context) for f in bad] == [("SSH-002", "Match Address 192.168.10.50")]


def test_match_block_that_is_safer_is_not_reported():
    cfg = parse_text("PasswordAuthentication yes\nMatch User admin\n  PasswordAuthentication no\n")
    contexts = [f.context for f in run_checks(cfg) if f.check_id == "SSH-002" and not f.passed]
    assert contexts == ["global"]


def test_time_values_with_units():
    assert "SSH-015" not in failed_ids("LoginGraceTime 1m\n")
    assert "SSH-015" in failed_ids("LoginGraceTime 1m30s\n")
    assert "SSH-015" in failed_ids("LoginGraceTime 0\n")  # 0 means no limit


def test_client_alive_needs_both_values():
    assert "SSH-016" in failed_ids("ClientAliveInterval 300\nClientAliveCountMax 0\n")
    assert "SSH-016" not in failed_ids("ClientAliveInterval 5m\nClientAliveCountMax 2\n")


def test_maxstartups_forms():
    assert "SSH-017" not in failed_ids("MaxStartups 10:30:60\n")
    assert "SSH-017" not in failed_ids("MaxStartups 5\n")
    assert "SSH-017" in failed_ids("MaxStartups 10:30:100\n")
    assert "SSH-017" in failed_ids("MaxStartups banana\n")


def test_protocol_one_is_critical():
    f = finding(parse_text("Protocol 2,1\n"), "SSH-021")
    assert not f.passed and f.severity == "critical"


def test_allow_users_anywhere_passes_access_check():
    assert "SSH-009" not in failed_ids("DenyUsers guest\n")
    assert "SSH-009" in failed_ids("")


# --- outputs and cli --------------------------------------------------------

def test_sarif_has_rules_and_locations():
    cfg = parse_file(str(EXAMPLES / "sshd_config.weak"))
    doc = json.loads(render_sarif(run_checks(cfg), "sshd_config.weak"))
    run = doc["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in run["results"]} == rule_ids
    root = [r for r in run["results"] if r["ruleId"] == "SSH-001"][0]
    assert root["locations"][0]["physicalLocation"]["region"]["startLine"] == 6


def test_ansible_output_has_validate_and_handler():
    cfg = parse_file(str(EXAMPLES / "sshd_config.weak"))
    yml = render_ansible(run_checks(cfg))
    assert 'line: "PermitRootLogin no"' in yml
    assert "validate: /usr/sbin/sshd -t -f %s" in yml
    assert "Restart sshd" in yml


def test_cli_fail_on_and_json(capsys):
    code = main([str(EXAMPLES / "sshd_config.weak"), "--format", "json", "--fail-on", "high"])
    out = json.loads(capsys.readouterr().out)
    assert code == 1
    assert out["summary"]["by_severity"]["high"] == 3

    code = main([str(EXAMPLES / "sshd_config.hardened"), "--fail-on", "high"])
    assert code == 0


def test_cli_only_skip_and_unknown_id(capsys):
    assert main([str(EXAMPLES / "sshd_config.weak"), "--only", "ssh-001", "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert [f["id"] for f in out["findings"]] == ["SSH-001"]
    assert main([str(EXAMPLES / "sshd_config.weak"), "--skip", "SSH-999"]) == 2


def test_cli_sshd_t_file_and_output(tmp_path, capsys):
    out_file = tmp_path / "r.sarif"
    code = main(["--sshd-t", str(EXAMPLES / "sshd-T.ubuntu24.txt"), "-f", "sarif", "-o", str(out_file)])
    assert code == 0
    assert json.loads(out_file.read_text())["version"] == "2.1.0"


def test_cli_missing_file_exit_code(capsys):
    assert main([os.path.join("nope", "sshd_config")]) == 2
    assert "not found" in capsys.readouterr().err
