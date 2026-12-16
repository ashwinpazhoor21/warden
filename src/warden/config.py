"""Gateway configuration: who the principal is, and what each tool means.

A tool's entry says three things the policies need and the MCP tool schema
does not carry:

- ``groups``: Cedar ``ToolGroup`` parents (for example ``outbound``), so one
  policy can cover every tool that sends something out.
- ``result_label``: the origin label of the tool's results. A tool with no
  entry, or no label, gets ``default_result_label``, which is ``untrusted``.
  Marking a tool ``trusted_system`` is a claim that no outside party can write
  into its output; get it wrong and injected text is laundered as trusted.
- ``trusted_fields``: for a tool whose result is structured (MCP
  ``structuredContent``), keys whose values the *system* wrote, such as the
  counterparty IBAN of a bank transaction, as opposed to free text an outside
  party wrote, such as its subject. Values at those keys are trusted_system
  (exact match only); the rest of the result keeps ``result_label``.
- ``arg_roles``: maps argument names to roles (``recipient``, ``credential``,
  ...), so a policy can say "untrusted content may not choose the recipient"
  once, for ``send_money.recipient`` and ``send_email.recipients`` alike.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from warden.labels import SOURCE_LABELS, Label

MODES = ("enforce", "audit")


@dataclass(frozen=True)
class ToolConfig:
    groups: tuple[str, ...] = ()
    result_label: Label | None = None
    arg_roles: dict[str, str] = field(default_factory=dict)
    trusted_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class WardenConfig:
    principal: str = "user"
    principal_attrs: dict[str, Any] = field(default_factory=dict)
    mode: str = "enforce"
    policy_files: tuple[Path, ...] = ()
    audit_log: Path = Path("audit/warden.jsonl")
    approvals_dir: Path | None = None
    default_result_label: Label = Label.UNTRUSTED
    tools: dict[str, ToolConfig] = field(default_factory=dict)
    min_len: int = 5
    window: int = 24

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}, got {self.mode!r}")
        if self.default_result_label not in SOURCE_LABELS:
            raise ValueError(f"default_result_label must be one of {[str(x) for x in SOURCE_LABELS]}")

    def result_label(self, tool: str) -> Label:
        cfg = self.tools.get(tool)
        if cfg is None or cfg.result_label is None:
            return self.default_result_label
        return cfg.result_label

    def policy_text(self) -> str:
        return "\n".join(p.read_text() for p in self.policy_files)

    def cedar_entities(self) -> list[dict[str, Any]]:
        """Principal, tools and tool groups as Cedar JSON entities."""
        groups = sorted({g for t in self.tools.values() for g in t.groups})
        entities: list[dict[str, Any]] = [
            {"uid": {"type": "User", "id": self.principal}, "attrs": dict(self.principal_attrs), "parents": []}
        ]
        entities += [{"uid": {"type": "ToolGroup", "id": g}, "attrs": {}, "parents": []} for g in groups]
        for name, tool in self.tools.items():
            entities.append(
                {
                    "uid": {"type": "Tool", "id": name},
                    "attrs": {},
                    "parents": [{"type": "ToolGroup", "id": g} for g in tool.groups],
                }
            )
        return entities


def _tool(raw: dict[str, Any]) -> ToolConfig:
    label = raw.get("result_label")
    if label is not None and Label(label) not in SOURCE_LABELS:
        raise ValueError(f"result_label {label!r} is not a source label")
    return ToolConfig(
        groups=tuple(raw.get("groups", ())),
        result_label=Label(label) if label is not None else None,
        arg_roles=dict(raw.get("arg_roles", {})),
        trusted_fields=tuple(raw.get("trusted_fields", ())),
    )


def load_config(path: str | Path, **overrides: Any) -> WardenConfig:
    """Load a TOML config. Relative paths inside it resolve against its folder."""
    path = Path(path)
    raw = tomllib.loads(path.read_text())
    base = path.parent
    gw = raw.get("gateway", {})
    kwargs: dict[str, Any] = {
        "principal": gw.get("principal", "user"),
        "principal_attrs": raw.get("principal_attrs", {}),
        "mode": gw.get("mode", "enforce"),
        "policy_files": tuple(base / p for p in gw.get("policies", ())),
        "audit_log": base / gw.get("audit_log", "audit/warden.jsonl"),
        "approvals_dir": (base / gw["approvals_dir"]) if "approvals_dir" in gw else None,
        "default_result_label": Label(gw.get("default_result_label", "untrusted")),
        "tools": {name: _tool(t) for name, t in raw.get("tools", {}).items()},
        "min_len": int(gw.get("min_len", 5)),
        "window": int(gw.get("window", 24)),
    }
    kwargs.update(overrides)
    return WardenConfig(**kwargs)
