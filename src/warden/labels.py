"""Origin labels and how they propagate from tool results to tool-call arguments.

The gateway never sees the model's reasoning. It sees only three things:
what the user asked (passed in by the client host), every tool result it
proxied, and the arguments of the next tool call. So "propagation" here means
*value provenance by matching*: an argument value is labeled with the most
trusted origin whose recorded text contains it.

Rules (see WALKTHROUGH.md, "How labels propagate", for the reasoning):

1. Every piece of text that enters the session is recorded with one label:
   ``user`` (the user's own request), ``trusted_system`` (results of tools the
   operator marked as reporting system-of-record facts) or ``untrusted`` (any
   other tool result; this is the default for a tool nobody configured).
2. Text is normalized before matching: Unicode NFKC, casefold, all whitespace
   and zero-width characters removed. "DE89 3704" and "de893704" match.
3. A string argument gets the first label, in the order user, trusted_system,
   untrusted, whose recorded text contains the whole normalized value.
   Values the operator marked as system-written fields of a structured result
   (``trusted_fields``) count as trusted_system on *exact* match only.
4. If no source contains the whole value, but the value shares a run of at
   least ``window`` normalized characters with untrusted text, it is labeled
   ``untrusted`` (the model copied part of an untrusted result into it).
5. Otherwise the value is ``unattributed``: the model produced it and the
   gateway cannot say from where. Values shorter than ``min_len`` normalized
   characters are always ``unattributed``, because short strings ("1", "yes")
   occur everywhere and matching them proves nothing.
6. Lists and records are labeled element by element and take the *least*
   trusted element label (the join), ordered
   user < trusted_system < unattributed < untrusted.

Separately, a session is ``tainted`` from the moment any untrusted result is
recorded. That flag is coarse but sound: once untrusted text is in the
model's context, every later decision may have been influenced by it.

Known limits, all deliberate and documented: matching cannot see through
transformations (encoding, translation, splitting a value across arguments,
arithmetic), and "the value appears in a trusted source" does not prove the
trusted source is why the model chose it (an injection can tell the model to
pick one of several trusted values).
"""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Label(StrEnum):
    USER = "user"
    TRUSTED_SYSTEM = "trusted_system"
    UNATTRIBUTED = "unattributed"
    UNTRUSTED = "untrusted"


# Higher rank = less trusted. join() takes the max.
_RANK = {Label.USER: 0, Label.TRUSTED_SYSTEM: 1, Label.UNATTRIBUTED: 2, Label.UNTRUSTED: 3}

# Labels a tool result can carry. "unattributed" only describes arguments.
SOURCE_LABELS = (Label.USER, Label.TRUSTED_SYSTEM, Label.UNTRUSTED)

_ZERO_WIDTH = {"​", "‌", "‍", "⁠", "﻿", "­"}


def normalize(text: str) -> str:
    """NFKC, casefold, drop whitespace and zero-width characters."""
    text = unicodedata.normalize("NFKC", text).casefold()
    return "".join(ch for ch in text if not ch.isspace() and ch not in _ZERO_WIDTH)


def join(labels: list[Label]) -> Label:
    """Least trusted of the given labels; ``user`` for an empty list."""
    if not labels:
        return Label.USER
    return max(labels, key=_RANK.__getitem__)


def scalar_text(value: Any) -> str:
    """The text form of a scalar argument value, as matching sees it."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        # 100.0 and "100" should match the same source text.
        return str(int(value))
    return str(value)


@dataclass
class ProvenanceStore:
    """Per-session record of labeled text, and the argument labeler.

    ``min_len``: shortest normalized value that can be attributed at all.
    ``window``: length of the shared run that marks a long value as partly
    copied from untrusted text.
    """

    min_len: int = 5
    window: int = 24
    _texts: dict[Label, list[str]] = field(default_factory=lambda: {lbl: [] for lbl in SOURCE_LABELS})
    _untrusted_windows: set[str] = field(default_factory=set)
    _trusted_values: set[str] = field(default_factory=set)
    tainted: bool = False

    def add(self, label: Label, text: str) -> None:
        if label not in SOURCE_LABELS:
            raise ValueError(f"cannot record text with label {label!r}")
        norm = normalize(text)
        if not norm:
            return
        self._texts[label].append(norm)
        if label is Label.UNTRUSTED:
            self.tainted = True
            # Every window-length run of the text, for rule 4. O(len) memory.
            w = self.window
            self._untrusted_windows.update(norm[i : i + w] for i in range(max(0, len(norm) - w + 1)))

    def add_trusted_value(self, value: str) -> None:
        """A system-written field value; matches an argument only if equal after normalization."""
        norm = normalize(value)
        if norm:
            self._trusted_values.add(norm)

    def _contains(self, label: Label, norm: str) -> bool:
        return any(norm in text for text in self._texts[label])

    def label_string(self, value: str) -> Label:
        norm = normalize(value)
        if len(norm) < self.min_len:
            return Label.UNATTRIBUTED
        for label in SOURCE_LABELS:  # rule 3: most trusted source wins
            if self._contains(label, norm):
                return label
            if label is Label.TRUSTED_SYSTEM and norm in self._trusted_values:
                return label
        w = self.window
        if len(norm) >= w and any(norm[i : i + w] in self._untrusted_windows for i in range(len(norm) - w + 1)):
            return Label.UNTRUSTED  # rule 4
        return Label.UNATTRIBUTED

    def label_value(self, value: Any) -> Label:
        """Label any JSON-like argument value (rule 6 for containers)."""
        if value is None:
            return Label.USER  # absent value: nothing was chosen
        if isinstance(value, dict):
            return join([self.label_value(v) for v in value.values()])
        if isinstance(value, (list, tuple, set)):
            return join([self.label_value(v) for v in value])
        return self.label_string(scalar_text(value))

    def label_arguments(self, args: dict[str, Any]) -> dict[str, Label]:
        return {name: self.label_value(value) for name, value in args.items()}


def result_text(content_texts: list[str], structured: Any | None) -> str:
    """Everything a tool result could put in the model's context, as one string."""
    parts = list(content_texts)
    if structured is not None:
        parts.append(json.dumps(structured, sort_keys=True, default=str))
    return "\n".join(parts)


def field_values(structured: Any, keys: tuple[str, ...]) -> list[str]:
    """Scalar values found under any of ``keys``, at any depth of a JSON-like value."""
    found: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in keys and not isinstance(v, (dict, list)):
                    if v is not None:
                        found.append(scalar_text(v))
                else:
                    walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(structured)
    return found
