"""CIS-style checks for sshd.

Each check looks at the effective value of one or more keywords. When a
keyword isn't set we use the upstream OpenSSH 9.x default, because that's
what sshd will actually run with. Distros sometimes ship different
defaults (Debian sets UsePAM yes, for example), so `sshd -T` input is the
most accurate way to run this.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Callable

from .parser import Directive, MatchBlock, SshdConfig

SEVERITIES = ["info", "low", "medium", "high", "critical"]

# Upstream OpenSSH 9.x defaults for the keywords we look at.
DEFAULTS: dict[str, str] = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "permitemptypasswords": "no",
    "pubkeyauthentication": "yes",
    "kbdinteractiveauthentication": "yes",
    "hostbasedauthentication": "no",
    "ignorerhosts": "yes",
    "permituserenvironment": "no",
    "maxauthtries": "6",
    "maxsessions": "10",
    "maxstartups": "10:30:100",
    "logingracetime": "120",
    "clientaliveinterval": "0",
    "clientalivecountmax": "3",
    "x11forwarding": "no",
    "allowtcpforwarding": "yes",
    "allowagentforwarding": "yes",
    "gatewayports": "no",
    "permittunnel": "no",
    "loglevel": "INFO",
    "strictmodes": "yes",
    "usepam": "no",
    "banner": "none",
    "usedns": "no",
    "compression": "yes",
    "ciphers": "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,"
               "aes128-gcm@openssh.com,aes256-gcm@openssh.com",
    "macs": "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,"
            "hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,"
            "umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1",
    "kexalgorithms": "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,"
                     "ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,"
                     "diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,"
                     "diffie-hellman-group18-sha512,diffie-hellman-group14-sha256",
}

WEAK_CIPHERS = ["3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "arcfour", "arcfour128",
                "arcfour256", "blowfish-cbc", "cast128-cbc", "rijndael-cbc@lysator.liu.se"]
WEAK_MACS = ["hmac-md5", "hmac-md5-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com",
             "hmac-ripemd160", "hmac-ripemd160@openssh.com", "hmac-ripemd160-etm@openssh.com",
             "hmac-sha1", "hmac-sha1-96", "hmac-sha1-etm@openssh.com", "hmac-sha1-96-etm@openssh.com",
             "umac-64@openssh.com", "umac-64-etm@openssh.com"]
WEAK_KEX = ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1"]


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    passed: bool
    keyword: str
    current: str
    expected: str
    explanation: str
    fix: str
    file: str | None = None
    line: int | None = None
    context: str = "global"  # "global" or "Match <criteria>"
    is_default: bool = False

    def to_dict(self) -> dict:
        return {
            "id": self.check_id,
            "title": self.title,
            "severity": self.severity,
            "passed": self.passed,
            "keyword": self.keyword,
            "current": self.current,
            "expected": self.expected,
            "explanation": self.explanation,
            "fix": self.fix,
            "file": self.file,
            "line": self.line,
            "context": self.context,
            "default_value": self.is_default,
        }


class View:
    """Effective-value lookup over global config (+ optional Match block)."""

    def __init__(self, cfg: SshdConfig, match: MatchBlock | None = None):
        self.cfg = cfg
        self.match = match

    def directive(self, keyword: str) -> Directive | None:
        if self.match is not None:
            d = self.match.get(keyword)
            if d is not None:
                return d
        return self.cfg.get(keyword)

    def raw(self, keyword: str) -> tuple[str, Directive | None, bool]:
        d = self.directive(keyword)
        if d is not None:
            return d.value, d, False
        if self.cfg.source == "sshd-t":
            # sshd -T prints everything; a missing key means "not supported"
            return "", None, True
        return DEFAULTS.get(keyword, ""), None, True

    def is_set(self, keyword: str) -> bool:
        return self.directive(keyword) is not None

    def all_values(self, keyword: str) -> list[str]:
        vals = [d.value for d in self.cfg.get_all(keyword)]
        if self.match is not None:
            vals += [d.value for d in self.match.directives if d.keyword == keyword]
        return vals


def resolve_algorithms(value: str, default: str) -> list[str]:
    """Apply OpenSSH's +, - and ^ list modifiers against the default list."""
    default_list = [a for a in default.split(",") if a]
    value = value.strip()
    if not value:
        return default_list
    head = value[0]
    items = [a for a in value[1:].split(",") if a] if head in "+-^" else [a for a in value.split(",") if a]
    if head == "+":
        return default_list + [a for a in items if a not in default_list]
    if head == "^":
        return items + [a for a in default_list if a not in items]
    if head == "-":
        return [a for a in default_list if not any(fnmatch.fnmatch(a, p) for p in items)]
    return items


@dataclass
class Check:
    check_id: str
    title: str
    severity: str
    keywords: list[str]
    expected: str
    explanation: str
    fix: str
    evaluate: Callable[[View], tuple[bool, str]]
    ansible: list[tuple[str, str]] = field(default_factory=list)  # (Keyword, value)


def _yes(v: str) -> bool:
    return v.strip().lower() == "yes"


def _int(v: str, fallback: int) -> int:
    try:
        return int(v.strip().split()[0])
    except (ValueError, IndexError):
        return fallback


def _seconds(v: str) -> int | None:
    """sshd time format: 30, 30s, 2m, 1h30m."""
    v = v.strip().lower()
    if not v:
        return None
    total, num = 0, ""
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    for ch in v:
        if ch.isdigit():
            num += ch
        elif ch in units and num:
            total += int(num) * units[ch]
            num = ""
        else:
            return None
    if num:
        total += int(num)
    return total


def _simple(keyword: str, good: Callable[[str], bool]) -> Callable[[View], tuple[bool, str]]:
    def ev(view: View) -> tuple[bool, str]:
        val, _, _ = view.raw(keyword)
        return good(val), val
    return ev


def _algo_check(keyword: str, weak: list[str]) -> Callable[[View], tuple[bool, str]]:
    def ev(view: View) -> tuple[bool, str]:
        val, _, _ = view.raw(keyword)
        algos = resolve_algorithms(val, DEFAULTS[keyword])
        bad = [a for a in algos if a.lower() in weak]
        return (not bad), (", ".join(bad) if bad else ",".join(algos))
    return ev


def _ev_root(view: View) -> tuple[bool, str]:
    val, _, _ = view.raw("permitrootlogin")
    return val.lower() == "no", val


def _ev_access(view: View) -> tuple[bool, str]:
    present = [k for k in ("allowusers", "allowgroups", "denyusers", "denygroups") if view.all_values(k)]
    if present:
        return True, ", ".join(f"{k}={' '.join(view.all_values(k))}" for k in present)
    return False, "not set"


def _ev_banner(view: View) -> tuple[bool, str]:
    val, _, _ = view.raw("banner")
    return val.lower() not in ("", "none"), val or "none"


def _ev_loglevel(view: View) -> tuple[bool, str]:
    val, _, _ = view.raw("loglevel")
    return val.upper() in ("INFO", "VERBOSE"), val


def _ev_grace(view: View) -> tuple[bool, str]:
    val, _, _ = view.raw("logingracetime")
    secs = _seconds(val)
    return secs is not None and 1 <= secs <= 60, val


def _ev_alive(view: View) -> tuple[bool, str]:
    interval, _, _ = view.raw("clientaliveinterval")
    count, _, _ = view.raw("clientalivecountmax")
    secs = _seconds(interval) or 0
    c = _int(count, 3)
    ok = 0 < secs <= 900 and 0 < c <= 3
    return ok, f"ClientAliveInterval {interval}, ClientAliveCountMax {count}"


def _ev_startups(view: View) -> tuple[bool, str]:
    val, _, _ = view.raw("maxstartups")
    parts = val.split(":")
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return False, val
    if len(nums) == 1:
        return nums[0] <= 10, val
    if len(nums) == 3:
        start, rate, full = nums
        return start <= 10 and rate >= 30 and full <= 60, val
    return False, val


def _ev_protocol(view: View) -> tuple[bool, str]:
    val, d, _ = view.raw("protocol")
    if d is None:
        return True, "2 (only option in modern OpenSSH)"
    return "1" not in val.replace(" ", "").split(","), val


def _ev_hostkeys(view: View) -> tuple[bool, str]:
    keys = view.all_values("hostkey")
    bad = [k for k in keys if "dsa" in k.lower() and "ecdsa" not in k.lower()]
    if bad:
        return False, ", ".join(bad)
    return True, ", ".join(keys) if keys else "default host keys"


CHECKS: list[Check] = [
    Check("SSH-001", "Root login over SSH is disabled", "high", ["permitrootlogin"], "no",
          "Logging in as root directly removes the audit trail of who did what and gives attackers a "
          "known username to target. Log in as a normal user and use sudo.",
          "PermitRootLogin no", _ev_root, [("PermitRootLogin", "no")]),
    Check("SSH-002", "Password authentication is disabled", "medium", ["passwordauthentication"], "no",
          "Passwords can be brute-forced and phished. Keys (or keys plus MFA) stop the large "
          "background noise of SSH guessing attacks.",
          "PasswordAuthentication no", _simple("passwordauthentication", lambda v: not _yes(v)),
          [("PasswordAuthentication", "no")]),
    Check("SSH-003", "Empty passwords are not allowed", "critical", ["permitemptypasswords"], "no",
          "With this on, any account that has no password can log in with nothing at all.",
          "PermitEmptyPasswords no", _simple("permitemptypasswords", lambda v: not _yes(v)),
          [("PermitEmptyPasswords", "no")]),
    Check("SSH-004", "No weak ciphers", "high", ["ciphers"], "no CBC, 3DES, arcfour or blowfish ciphers",
          "CBC-mode and RC4 ciphers have known practical attacks (plaintext recovery, Terrapin-style "
          "prefix truncation with CBC-EtM). Use chacha20-poly1305, AES-GCM or AES-CTR.",
          "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr",
          _algo_check("ciphers", WEAK_CIPHERS),
          [("Ciphers", "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr")]),
    Check("SSH-005", "No weak MACs", "medium", ["macs"], "no MD5, SHA-1, RIPEMD or 64-bit MACs",
          "MD5 and SHA-1 based MACs and 64-bit tags are weak by modern standards. The upstream default "
          "list still includes some of them for compatibility, so set the list explicitly.",
          "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-512,hmac-sha2-256",
          _algo_check("macs", WEAK_MACS),
          [("MACs", "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-512,hmac-sha2-256")]),
    Check("SSH-006", "No weak key exchange algorithms", "medium", ["kexalgorithms"], "no SHA-1 based Diffie-Hellman",
          "diffie-hellman-group1-sha1 uses a 1024-bit group (Logjam) and the SHA-1 variants rely on a "
          "broken hash. Modern clients all support curve25519.",
          "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256",
          _algo_check("kexalgorithms", WEAK_KEX),
          [("KexAlgorithms", "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256")]),
    Check("SSH-007", "MaxAuthTries is 4 or less", "medium", ["maxauthtries"], "<= 4",
          "Fewer attempts per connection slows down password guessing and makes failures show up in "
          "logs sooner.",
          "MaxAuthTries 4", _simple("maxauthtries", lambda v: 0 < _int(v, 6) <= 4), [("MaxAuthTries", "4")]),
    Check("SSH-008", "X11 forwarding is disabled", "low", ["x11forwarding"], "no",
          "X11 forwarding lets a compromised server reach back into the client's X display "
          "(keystroke capture, screenshots). Most servers never need it.",
          "X11Forwarding no", _simple("x11forwarding", lambda v: not _yes(v)), [("X11Forwarding", "no")]),
    Check("SSH-009", "Access is limited with AllowUsers/AllowGroups", "medium",
          ["allowusers", "allowgroups", "denyusers", "denygroups"], "at least one of them set",
          "Without an allow list every local account with a shell can log in over SSH, including "
          "service accounts nobody watches.",
          "AllowGroups ssh-users", _ev_access, [("AllowGroups", "ssh-users")]),
    Check("SSH-010", "A login banner is configured", "low", ["banner"], "a banner file",
          "A legal warning banner is required by many policies (CIS, PCI) and helps if you ever need "
          "to act on unauthorized access.",
          "Banner /etc/issue.net", _ev_banner, [("Banner", "/etc/issue.net")]),
    Check("SSH-011", "LogLevel is INFO or VERBOSE", "low", ["loglevel"], "INFO or VERBOSE",
          "QUIET/ERROR hide failed logins, and DEBUG can log sensitive data. VERBOSE also records key "
          "fingerprints, which is useful for incident response.",
          "LogLevel VERBOSE", _ev_loglevel, [("LogLevel", "VERBOSE")]),
    Check("SSH-012", "IgnoreRhosts is enabled", "medium", ["ignorerhosts"], "yes",
          ".rhosts files are a legacy trust mechanism that can be abused to log in without credentials.",
          "IgnoreRhosts yes", _simple("ignorerhosts", _yes), [("IgnoreRhosts", "yes")]),
    Check("SSH-013", "Host-based authentication is disabled", "medium", ["hostbasedauthentication"], "no",
          "Host-based trust means anyone with root on a trusted host can become any user here.",
          "HostbasedAuthentication no", _simple("hostbasedauthentication", lambda v: not _yes(v)),
          [("HostbasedAuthentication", "no")]),
    Check("SSH-014", "Users can't set environment options", "medium", ["permituserenvironment"], "no",
          "~/.ssh/environment can set LD_PRELOAD and similar variables, which can be used to get around "
          "restrictions such as ForceCommand.",
          "PermitUserEnvironment no", _simple("permituserenvironment", lambda v: v.strip().lower() == "no"),
          [("PermitUserEnvironment", "no")]),
    Check("SSH-015", "LoginGraceTime is 60 seconds or less", "low", ["logingracetime"], "1-60 seconds",
          "A long grace time lets unauthenticated connections sit open, which helps resource "
          "exhaustion attacks.",
          "LoginGraceTime 60", _ev_grace, [("LoginGraceTime", "60")]),
    Check("SSH-016", "Idle sessions time out", "low", ["clientaliveinterval", "clientalivecountmax"],
          "ClientAliveInterval 1-900 and ClientAliveCountMax 1-3",
          "Forgotten idle sessions are an easy target on shared or stolen machines.",
          "ClientAliveInterval 300\nClientAliveCountMax 3", _ev_alive,
          [("ClientAliveInterval", "300"), ("ClientAliveCountMax", "3")]),
    Check("SSH-017", "MaxStartups limits unauthenticated connections", "low", ["maxstartups"], "10:30:60 or stricter",
          "Caps how many half-open connections an attacker can hold, reducing pre-auth DoS.",
          "MaxStartups 10:30:60", _ev_startups, [("MaxStartups", "10:30:60")]),
    Check("SSH-018", "MaxSessions is 10 or less", "low", ["maxsessions"], "<= 10",
          "Limits how many shells can be multiplexed over one connection.",
          "MaxSessions 10", _simple("maxsessions", lambda v: 0 < _int(v, 10) <= 10), [("MaxSessions", "10")]),
    Check("SSH-019", "UsePAM is enabled", "low", ["usepam"], "yes",
          "PAM applies account lockout, password expiry and session limits. Note the upstream default is "
          "'no', but most distro packages ship 'yes'.",
          "UsePAM yes", _simple("usepam", _yes), [("UsePAM", "yes")]),
    Check("SSH-020", "TCP forwarding is disabled", "low", ["allowtcpforwarding"], "no",
          "Port forwarding turns an SSH account into a tunnel into your internal network. Turn it off "
          "unless users really need it (CIS level 2).",
          "AllowTcpForwarding no", _simple("allowtcpforwarding", lambda v: v.strip().lower() == "no"),
          [("AllowTcpForwarding", "no")]),
    Check("SSH-021", "SSH protocol 1 is not enabled", "critical", ["protocol"], "2",
          "Protocol 1 is broken. Modern OpenSSH ignores this keyword, but its presence means a very old "
          "config or server.",
          "Protocol 2", _ev_protocol, [("Protocol", "2")]),
    Check("SSH-022", "No DSA host keys", "high", ["hostkey"], "RSA (3072+), ECDSA or Ed25519 keys",
          "DSA keys are limited to 1024 bits and were removed from OpenSSH 9.8+.",
          "HostKey /etc/ssh/ssh_host_ed25519_key", _ev_hostkeys,
          [("HostKey", "/etc/ssh/ssh_host_ed25519_key")]),
    Check("SSH-023", "Public key authentication is enabled", "medium", ["pubkeyauthentication"], "yes",
          "Keys are the main safe way to log in; turning them off usually means passwords are the only option.",
          "PubkeyAuthentication yes", _simple("pubkeyauthentication", _yes), [("PubkeyAuthentication", "yes")]),
    Check("SSH-024", "StrictModes is enabled", "medium", ["strictmodes"], "yes",
          "StrictModes refuses logins when ~/.ssh or authorized_keys are writable by other users, which "
          "would let them plant their own key.",
          "StrictModes yes", _simple("strictmodes", _yes), [("StrictModes", "yes")]),
    Check("SSH-025", "Agent forwarding is disabled", "low", ["allowagentforwarding"], "no",
          "A forwarded agent can be used by root on the server to log in to other hosts as you.",
          "AllowAgentForwarding no", _simple("allowagentforwarding", lambda v: v.strip().lower() == "no"),
          [("AllowAgentForwarding", "no")]),
    Check("SSH-026", "GatewayPorts is disabled", "low", ["gatewayports"], "no",
          "GatewayPorts lets remote forwards bind on all interfaces, exposing internal services to the network.",
          "GatewayPorts no", _simple("gatewayports", lambda v: v.strip().lower() == "no"), [("GatewayPorts", "no")]),
    Check("SSH-027", "Tunnel devices are disabled", "low", ["permittunnel"], "no",
          "tun/tap forwarding creates a full VPN through the server.",
          "PermitTunnel no", _simple("permittunnel", lambda v: v.strip().lower() == "no"), [("PermitTunnel", "no")]),
]

CHECKS_BY_ID = {c.check_id: c for c in CHECKS}


def _location(view: View, keywords: list[str]) -> tuple[str | None, int | None, bool]:
    for k in keywords:
        d = view.directive(k)
        if d is not None:
            return d.file, d.line, False
    return None, None, True


def run_checks(cfg: SshdConfig, only: list[str] | None = None, skip: list[str] | None = None) -> list[Finding]:
    """Run all checks on the global config, then re-check every Match block."""
    selected = [c for c in CHECKS
                if (not only or c.check_id in only) and not (skip and c.check_id in skip)]
    findings: list[Finding] = []
    global_view = View(cfg)
    global_result: dict[str, bool] = {}
    for check in selected:
        ok, current = check.evaluate(global_view)
        global_result[check.check_id] = ok
        file, line, is_default = _location(global_view, check.keywords)
        if is_default and cfg.source == "file" and not ok:
            current = f"{current} (default)"
        findings.append(Finding(check.check_id, check.title, check.severity, ok, check.keywords[0],
                                current, check.expected, check.explanation, check.fix,
                                file, line, "global", is_default))

    # A Match block can quietly undo the global hardening for some users or
    # networks, e.g. "Match Address 10.0.0.0/8 / PasswordAuthentication yes".
    for block in cfg.matches:
        view = View(cfg, block)
        block_keys = {d.keyword for d in block.directives}
        for check in selected:
            if not block_keys.intersection(check.keywords):
                continue
            ok, current = check.evaluate(view)
            # only report when the block makes things worse than global
            if ok or not global_result.get(check.check_id, False):
                continue
            file, line, _ = _location(view, check.keywords)
            findings.append(Finding(check.check_id, check.title, check.severity, False, check.keywords[0],
                                    current, check.expected, check.explanation, check.fix,
                                    file, line, f"Match {block.criteria}", False))
    return findings


def severity_rank(sev: str) -> int:
    return SEVERITIES.index(sev) if sev in SEVERITIES else 0
