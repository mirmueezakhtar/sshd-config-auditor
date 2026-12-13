"""Audit OpenSSH server configs against CIS-style hardening checks."""

from .parser import ConfigError, SshdConfig, parse_file, parse_sshd_t, parse_text

__version__ = "1.0.0"

__all__ = [
    "ConfigError",
    "SshdConfig",
    "parse_file",
    "parse_sshd_t",
    "parse_text",
    "__version__",
]
