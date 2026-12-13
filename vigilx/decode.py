"""Payload decoding / deobfuscation.

Safely decodes common encodings found in suspicious command lines WITHOUT executing anything.
Supported in this MVP:
  - PowerShell `-enc` / `-EncodedCommand` (Base64 of UTF-16LE)
  - standalone Base64 blobs (UTF-8 or UTF-16LE)

Any URL/host revealed by decoding is defanged before it is returned for display.
"""
from __future__ import annotations

import base64
import binascii
import re
from typing import List, Optional

from .masking import defang
from .models import DecodedPayload

_ENC_FLAG = re.compile(r"-(?:e|enc|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", re.I)
_B64 = re.compile(r"\b([A-Za-z0-9+/]{24,}={0,2})\b")
_URL = re.compile(r"https?://[^\s'\"\)]+", re.I)


def _b64decode(blob: str) -> Optional[bytes]:
    blob = blob.strip()
    pad = (-len(blob)) % 4
    try:
        return base64.b64decode(blob + "=" * pad)
    except (binascii.Error, ValueError):
        return None


def _to_text(raw: bytes) -> str:
    # PowerShell -enc is UTF-16LE; fall back to UTF-8.
    for enc in ("utf-16-le", "utf-8", "latin-1"):
        try:
            txt = raw.decode(enc)
            if txt.isprintable() or "\n" in txt or " " in txt:
                return txt
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", errors="replace")


def decode_command_line(cmdline: str, truncate: int = 160) -> Optional[DecodedPayload]:
    """Return a DecodedPayload if an encoded blob is found, else None."""
    steps: List[str] = []
    m = _ENC_FLAG.search(cmdline)
    blob = None
    if m:
        blob = m.group(1)
        steps.append("strip `-enc` flag -> Base64 blob")
    else:
        m2 = _B64.search(cmdline)
        if m2 and len(m2.group(1)) >= 40:
            blob = m2.group(1)
            steps.append("isolate Base64 blob")
    if not blob:
        return None

    raw = _b64decode(blob)
    if raw is None:
        return None
    steps.append("Base64-decode")

    text = _to_text(raw)
    if "\x00" in text:
        text = text.replace("\x00", "")
    steps.append("interpret as text (UTF-16LE/UTF-8)")

    urls = _URL.findall(text)
    if urls:
        steps.append("extract download cradle / URL")

    decoded_defanged = defang(text).strip()
    encoded_shown = cmdline if len(cmdline) <= truncate else cmdline[:truncate] + "…"

    yields = ""
    if urls:
        yields = "stage-2 URL " + defang(urls[0]) + " ; TTP = fileless download cradle (T1059.001 / T1105)"

    return DecodedPayload(
        encoded=encoded_shown,
        decoded=decoded_defanged,
        steps=steps,
        yields=yields,
    )


def extract_urls(decoded_text: str) -> List[str]:
    return [defang(u) for u in _URL.findall(decoded_text)]
