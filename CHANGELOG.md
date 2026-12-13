# Changelog

## 1.0.0 (2026-12-13)

First release.

- Parser for sshd_config that follows sshd's rules: case-insensitive keywords, `Keyword=value`, first value wins, list keywords merged, `Include` with globs, `Match` blocks and `Match all`
- Parser for `sshd -T` output (`--sshd-t FILE`, `--sshd-t -`, `--run-sshd-t`, auto-detected on stdin)
- 27 CIS-style checks with severity, explanation and a fix line
- OpenSSH 9.x defaults used for unset keywords, and `+`/`-`/`^` algorithm list modifiers resolved before checking
- Match blocks re-checked on top of the global config, reported only when they weaken it
- Text, JSON, SARIF 2.1.0 and Ansible playbook output
- `--fail-on`, `--only`, `--skip`, `--show-passed`, `--list-checks`
- Example weak and hardened configs and real Ubuntu 24.04 `sshd -T` output
- Tests on Python 3.10, 3.12, 3.13 (Linux) and 3.12 (Windows)
