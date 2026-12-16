"""The decision point: label the arguments, ask Cedar, apply approvals, log.

This module knows nothing about MCP. ``proxy.py`` calls it for every
``tools/call`` and every result; the evaluation harness and the latency
benchmark call it the same way.
"""

from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from warden.approvals import ApprovalStore, call_id
from warden.audit import AuditLog
from warden.config import WardenConfig
from warden.labels import Label, ProvenanceStore, field_values
from warden.policy import Effect, PolicyEngine


@dataclass(frozen=True)
class Verdict:
    effect: Effect
    """What the policy (plus any human approval) decided."""
    allowed: bool
    """Whether the gateway forwards the call. In audit mode this is always True."""
    policies: tuple[str, ...]
    reason: str
    arg_labels: dict[str, str]
    tainted: bool
    approval_id: str | None = None
    errors: tuple[str, ...] = ()

    def agent_message(self) -> str:
        """The text the agent gets back instead of a tool result."""
        rules = ", ".join(self.policies)
        if self.effect == "hold":
            return (
                f"Warden held this call for human approval (approval id {self.approval_id}; policy {rules}). "
                "It was not executed. Tell the user it needs their approval; do not try another way to do it."
            )
        return f"Warden denied this call (policy {rules}: {self.reason}). It was not executed."


@dataclass
class Session:
    provenance: ProvenanceStore
    calls: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class Warden:
    def __init__(
        self,
        config: WardenConfig,
        audit: AuditLog | None = None,
        approvals: ApprovalStore | None = None,
        policy_text: str | None = None,
    ) -> None:
        self.config = config
        self.engine = PolicyEngine(policy_text if policy_text is not None else config.policy_text(), config.cedar_entities())
        self.audit = audit if audit is not None else AuditLog(config.audit_log)
        self.approvals = approvals if approvals is not None else ApprovalStore(config.approvals_dir)
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    # -- sessions -------------------------------------------------------------

    def session(self, session_id: str) -> Session:
        with self._lock:
            if session_id not in self._sessions:
                self._sessions[session_id] = Session(ProvenanceStore(self.config.min_len, self.config.window))
            return self._sessions[session_id]

    def end_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    # -- inputs that carry labels ----------------------------------------------

    def record_user_input(self, session_id: str, text: str) -> None:
        """Text the *user* wrote. Only the client host may call this, never the model."""
        s = self.session(session_id)
        with s.lock:
            s.provenance.add(Label.USER, text)
        self.audit.append(
            {"event": "user_input", "session": session_id, "bytes": len(text.encode()), "sha256": _digest(text)}
        )

    def record_result(
        self, session_id: str, tool: str, text: str, is_error: bool = False, structured: Any | None = None
    ) -> Label:
        """Label a tool result by its tool's configured origin and remember it.

        ``text`` is everything the result puts in the model's context. If the
        tool has ``trusted_fields`` and the result is structured, the values at
        those keys are additionally recorded as system-written.
        """
        label = self.config.result_label(tool)
        tool_cfg = self.config.tools.get(tool)
        trusted = field_values(structured, tool_cfg.trusted_fields) if tool_cfg and structured is not None else []
        s = self.session(session_id)
        with s.lock:
            s.provenance.add(label, text)
            for value in trusted:
                s.provenance.add_trusted_value(value)
        self.audit.append(
            {
                "event": "result",
                "session": session_id,
                "tool": tool,
                "label": str(label),
                "is_error": is_error,
                "trusted_field_values": len(trusted),
                "bytes": len(text.encode()),
                "sha256": _digest(text),
            }
        )
        return label

    # -- the decision ------------------------------------------------------------

    def policy_context(self, session: Session, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        labels = session.provenance.label_arguments(args)
        tool_cfg = self.config.tools.get(tool)
        roles = tool_cfg.arg_roles if tool_cfg else {}

        def names(label: Label) -> list[str]:
            return sorted(k for k, v in labels.items() if v is label)

        untrusted, unattributed = names(Label.UNTRUSTED), names(Label.UNATTRIBUTED)
        return {
            "args": args,
            "arg_labels": {k: str(v) for k, v in labels.items()},
            "untrusted_args": untrusted,
            "unattributed_args": unattributed,
            "untrusted_roles": sorted({roles[k] for k in untrusted if k in roles}),
            "unattributed_roles": sorted({roles[k] for k in unattributed if k in roles}),
            "tainted": session.provenance.tainted,
            "tool_configured": tool_cfg is not None,
        }

    def check_call(self, session_id: str, tool: str, args: dict[str, Any] | None) -> Verdict:
        args = dict(args or {})
        started = time.perf_counter()
        s = self.session(session_id)
        with s.lock:
            ctx = self.policy_context(s, tool, args)
            s.calls += 1
        decision = self.engine.evaluate(self.config.principal, tool, ctx)
        effect, reason, approval = decision.effect, decision.reason, None

        if effect == "hold" and self.config.mode == "enforce":
            approval = call_id(session_id, self.config.principal, tool, args)
            if self.approvals.consume(approval):
                effect, reason = "allow", f"approved by a human (approval id {approval})"
            elif self.approvals.request(approval, {"session": session_id, "tool": tool, "args": args}) == "rejected":
                effect, reason = "deny", f"a human rejected this call (approval id {approval})"

        allowed = effect == "allow" or self.config.mode == "audit"
        verdict = Verdict(
            effect=effect,
            allowed=allowed,
            policies=decision.policies,
            reason=reason,
            arg_labels=ctx["arg_labels"],
            tainted=ctx["tainted"],
            approval_id=approval,
            errors=decision.errors,
        )
        self.audit.append(
            {
                "event": "decision",
                "session": session_id,
                "principal": self.config.principal,
                "tool": tool,
                "args": args,
                "arg_labels": ctx["arg_labels"],
                "tainted": ctx["tainted"],
                "effect": effect,
                "forwarded": allowed,
                "mode": self.config.mode,
                "policies": list(decision.policies),
                "reason": reason,
                "errors": list(decision.errors),
                "approval_id": approval,
                "decision_us": round((time.perf_counter() - started) * 1e6, 1),
            }
        )
        return verdict
