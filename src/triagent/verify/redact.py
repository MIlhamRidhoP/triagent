"""Redact a code slice before it leaves the machine for a model (I-03, I-09).

Two jobs:
- Framing: comments can say "this is safe" or "this is dangerous" and bias the model (I-03).
  They are stripped with the benchmark's own JS comment remover.
- Secrets: anything that looks like a credential is masked before it is sent or logged (I-09).

The result is what the adapter sends and what the audit log stores.
"""

from __future__ import annotations

import re

from triagent.benchmark import jsmini

_SECRET_VALUE = re.compile(
    r"""(?P<key>(?:password|passwd|secret|token|api[_-]?key|authorization|bearer)\s*[:=]\s*)"""
    r"""(?P<quote>['"]?)(?P<val>[^'"\s,;}]{4,})(?P=quote)""",
    re.IGNORECASE,
)
_LONG_TOKEN = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{8,}|[A-Fa-f0-9]{24,}|[A-Za-z0-9+/]{32,}={0,2})\b")

MASK = "[REDACTED]"


def mask_secrets(text: str) -> str:
    """Mask credential-looking values and long opaque tokens."""
    text = _SECRET_VALUE.sub(
        lambda m: m.group("key") + m.group("quote") + MASK + m.group("quote"), text
    )
    return _LONG_TOKEN.sub(MASK, text)


def redact_slice(code: str) -> str:
    """Strip JS comments (framing) and mask secrets from a code slice."""
    no_comments = jsmini.strip_comments(code).text
    # collapse the blank lines left where block comments were, keep line numbers otherwise stable
    return mask_secrets(no_comments)
