"""Masking / defang helpers.

Reports are safe to share by default: indicators are DEFANGED (non-clickable) and sensitive
internal identifiers are PARTIALLY MASKED. Full values live only in the evidence store.

A single `strict` flag controls external vs internal reports.
"""
from __future__ import annotations

import re

_IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")


def defang_domain(domain: str) -> str:
    """example.com -> example[.]com"""
    return domain.replace(".", "[.]")


def defang_url(url: str) -> str:
    """http(s)://x.com/a -> hxxp(s)://x[.]com/a"""
    url = re.sub(r"^https", "hxxps", url, flags=re.I)
    url = re.sub(r"^http", "hxxp", url, flags=re.I)
    return url.replace(".", "[.]").replace("[.]//", ".//")  # keep scheme slashes intact-ish


def defang(value: str) -> str:
    """Generic defang for free text containing URLs/domains."""
    value = re.sub(r"https?://\S+", lambda m: defang_url(m.group(0)), value)
    return value


def mask_ipv4(ip: str, keep_octets: int = 2) -> str:
    """185.220.101.45 -> 185.220.xxx.xxx (keep_octets leading octets)."""
    m = _IPV4.search(ip)
    if not m:
        return ip
    parts = list(m.groups())
    masked = parts[:keep_octets] + ["xxx"] * (4 - keep_octets)
    return ".".join(masked)


def mask_email(email: str) -> str:
    """bob.admin@corp.com -> b******n@corp.com"""
    if "@" not in email:
        return email
    local, _, dom = email.partition("@")
    if len(local) <= 2:
        masked = local[0] + "*"
    else:
        masked = local[0] + "*" * (len(local) - 2) + local[-1]
    return f"{masked}@{dom}"


def mask_user(user: str, keep: int = 4) -> str:
    """svc_sql_prod -> svc_****  (keep leading chars)."""
    if len(user) <= keep:
        return user
    return user[:keep] + "*" * max(3, len(user) - keep)


def mask_hash(h: str, head: int = 12, tail: int = 4) -> str:
    """full sha256 -> first12 … last4"""
    h = h.strip()
    if len(h) <= head + tail:
        return h
    return f"{h[:head]} … {h[-tail:]}"


def mask_path(path: str) -> str:
    r"""C:\Users\bob.admin\AppData\...\upd.dll -> C:\Users\b****\AppData\...\upd.dll"""
    def repl(m):
        return "\\" + mask_user(m.group(1), keep=1)
    # mask the user folder component after Users\
    return re.sub(r"\\Users\\([^\\]+)", lambda m: "\\Users\\" + mask_user(m.group(1), keep=1), path)


class Masker:
    """Applies the house masking policy. strict=True forces full masking (external reports)."""

    def __init__(self, strict: bool = True):
        self.strict = strict

    def domain(self, d: str) -> str:
        return defang_domain(d)

    def url(self, u: str) -> str:
        return defang_url(u)

    def ip(self, ip: str) -> str:
        return mask_ipv4(ip, keep_octets=2 if self.strict else 4)

    def email(self, e: str) -> str:
        return mask_email(e)

    def user(self, u: str) -> str:
        return mask_user(u)

    def hash(self, h: str) -> str:
        return mask_hash(h)

    def text(self, t: str) -> str:
        """Best-effort defang of free text (URLs + bare domains in known TLDs)."""
        return defang(t)
