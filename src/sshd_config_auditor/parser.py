"""Parse sshd_config files (with Include and Match) or `sshd -T` output.

sshd uses "first value wins" for most keywords, so we keep the first
occurrence in the global section. A few keywords really are lists that
build up over several lines (Port, HostKey, AllowUsers, ...), and those
are merged instead.
"""

from __future__ import annotations

import glob
import os
import shlex
from dataclasses import dataclass, field

# Keywords that can appear many times and add up instead of first-wins.
ACCUMULATING = {
    "port",
    "listenaddress",
    "hostkey",
    "allowusers",
    "denyusers",
    "allowgroups",
    "denygroups",
    "acceptenv",
    "subsystem",
    "hostcertificate",
    "setenv",
    "permitlisten",
    "permitopen",
}

# sshd -T prints some values under their newer names or aliases.
VALUE_ALIASES = {
    ("permitrootlogin", "without-password"): "prohibit-password",
}

KEYWORD_ALIASES = {
    "challengeresponseauthentication": "kbdinteractiveauthentication",
    "dsaauthentication": "pubkeyauthentication",
}


class ConfigError(Exception):
    """Raised when the config can't be read at all."""


@dataclass
class Directive:
    keyword: str  # lowercase
    value: str
    file: str
    line: int
    raw_keyword: str = ""


@dataclass
class MatchBlock:
    criteria: str
    file: str
    line: int
    directives: list[Directive] = field(default_factory=list)

    def get(self, keyword: str) -> Directive | None:
        for d in self.directives:
            if d.keyword == keyword:
                return d
        return None


@dataclass
class SshdConfig:
    """Global directives plus Match blocks, in file order."""

    directives: list[Directive] = field(default_factory=list)
    matches: list[MatchBlock] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    source: str = "file"  # "file" or "sshd-t"

    def get(self, keyword: str) -> Directive | None:
        keyword = keyword.lower()
        for d in self.directives:
            if d.keyword == keyword:
                return d
        return None

    def get_all(self, keyword: str) -> list[Directive]:
        keyword = keyword.lower()
        return [d for d in self.directives if d.keyword == keyword]

    def value(self, keyword: str) -> str | None:
        d = self.get(keyword)
        return d.value if d else None

    def is_set(self, keyword: str) -> bool:
        return self.get(keyword) is not None


def _split_line(line: str) -> tuple[str, str] | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    # "Keyword=value" and "Keyword value" are both legal.
    if "=" in line.split(None, 1)[0]:
        key, _, rest = line.partition("=")
    else:
        parts = line.split(None, 1)
        key, rest = parts[0], (parts[1] if len(parts) > 1 else "")
    rest = rest.strip()
    # strip trailing comments that are separated by whitespace
    if " #" in rest:
        rest = rest.split(" #", 1)[0].rstrip()
    if len(rest) >= 2 and rest[0] == rest[-1] == '"':
        rest = rest[1:-1]
    return key.strip(), rest


def _normalize(keyword: str, value: str) -> tuple[str, str]:
    k = keyword.lower()
    k = KEYWORD_ALIASES.get(k, k)
    v = value.strip()
    v = VALUE_ALIASES.get((k, v.lower()), v)
    return k, v


def _expand_include(pattern: str, base_dir: str) -> list[str]:
    paths: list[str] = []
    try:
        parts = shlex.split(pattern)
    except ValueError:
        parts = pattern.split()
    for part in parts:
        part = os.path.expanduser(part)
        if not os.path.isabs(part):
            # sshd resolves relative includes against /etc/ssh; we use the
            # folder of the main config so audits of copied configs work.
            part = os.path.join(base_dir, part)
        matched = sorted(glob.glob(part))
        paths.extend(matched)
    return paths


def parse_text(text: str, filename: str = "<string>", base_dir: str | None = None) -> SshdConfig:
    cfg = SshdConfig()
    _parse_into(cfg, text, filename, base_dir or os.getcwd(), depth=0, current_match=None)
    return cfg


def parse_file(path: str) -> SshdConfig:
    if not os.path.exists(path):
        raise ConfigError(f"config file not found: {path}")
    if os.path.isdir(path):
        raise ConfigError(f"{path} is a directory, expected an sshd_config file")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except PermissionError as exc:
        raise ConfigError(f"permission denied reading {path} (try sudo)") from exc
    cfg = SshdConfig()
    _parse_into(cfg, text, path, os.path.dirname(os.path.abspath(path)), depth=0, current_match=None)
    return cfg


def _parse_into(cfg: SshdConfig, text: str, filename: str, base_dir: str,
                depth: int, current_match: MatchBlock | None) -> MatchBlock | None:
    if depth > 16:
        cfg.warnings.append(f"{filename}: Include nesting too deep, stopped")
        return current_match
    cfg.files.append(filename)
    for lineno, raw in enumerate(text.splitlines(), start=1):
        parsed = _split_line(raw)
        if parsed is None:
            continue
        key, value = parsed
        lk = key.lower()
        if lk == "include":
            targets = _expand_include(value, base_dir)
            if not targets:
                cfg.warnings.append(f"{filename}:{lineno}: Include '{value}' matched no files")
            for target in targets:
                try:
                    with open(target, encoding="utf-8", errors="replace") as fh:
                        sub = fh.read()
                except OSError as exc:
                    cfg.warnings.append(f"{filename}:{lineno}: cannot read include {target}: {exc}")
                    continue
                current_match = _parse_into(cfg, sub, target, base_dir, depth + 1, current_match)
            continue
        if lk == "match":
            if value.lower() == "all":
                # "Match all" ends a conditional block and goes back to global
                current_match = None
            else:
                current_match = MatchBlock(criteria=value, file=filename, line=lineno)
                cfg.matches.append(current_match)
            continue
        k, v = _normalize(key, value)
        d = Directive(keyword=k, value=v, file=filename, line=lineno, raw_keyword=key)
        if current_match is not None:
            current_match.directives.append(d)
        else:
            cfg.directives.append(d)
    return current_match


def parse_sshd_t(text: str, filename: str = "sshd -T") -> SshdConfig:
    """Parse the effective config printed by `sshd -T`.

    Every keyword is present, so defaults don't matter here. Keys are
    lowercase and list keywords appear once per value.
    """
    cfg = SshdConfig(source="sshd-t")
    cfg.files.append(filename)
    seen_any = False
    for lineno, raw in enumerate(text.splitlines(), start=1):
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        parts = raw.split(None, 1)
        if len(parts) == 1:
            parts.append("")
        k, v = _normalize(parts[0], parts[1])
        seen_any = True
        cfg.directives.append(Directive(keyword=k, value=v, file=filename, line=lineno, raw_keyword=parts[0]))
    if not seen_any:
        raise ConfigError("sshd -T input is empty")
    return cfg


def looks_like_sshd_t(text: str) -> bool:
    """Guess whether text is `sshd -T` output rather than a config file."""
    lines = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    if len(lines) < 40:
        return False
    keys = [l.split(None, 1)[0] for l in lines]
    lower = sum(1 for k in keys if k == k.lower())
    return lower / len(keys) > 0.95 and any(k == "ciphers" for k in keys)
