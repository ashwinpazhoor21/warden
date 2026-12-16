"""Cedar policy evaluation with three outcomes: allow, deny, hold.

Cedar itself answers only Allow or Deny, and forbid always beats permit. We
add "hold for approval" without changing those semantics:

- Allow: Cedar allowed the call.
- Hold: Cedar denied it, and *every* forbid policy that fired carries the
  annotation ``@warden("hold")``. A human may approve the exact call.
- Deny: anything else. That includes the case where no permit matched
  (Cedar's default deny) and any hard forbid.

Fail closed on errors. Cedar skips a policy whose condition raises an error
(for example ``context.args.amount`` when the call has no ``amount``). For a
forbid policy that means the guard silently disappears and the call may be
allowed. So if Cedar reports *any* evaluation error, the decision is Deny and
the error is logged. Policies should guard optional attributes with ``has``.

Every policy must carry a unique ``@id``; the audit log records those ids, so
a reviewer sees "denied by no-untrusted-recipient", not "policy3".
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from typing import Any, Literal

import cedarpy

Effect = Literal["allow", "deny", "hold"]

ACTION = 'Action::"call_tool"'

# Cedar decimals have four fractional digits and fit in an i64 scaled by 10^4.
_DECIMAL_LIMIT = 922_337_203_685_477


@dataclass(frozen=True)
class PolicyDecision:
    effect: Effect
    policies: tuple[str, ...]
    reason: str
    errors: tuple[str, ...] = ()


class PolicyLoadError(ValueError):
    pass


def to_cedar(value: Any) -> Any:
    """Convert a JSON-like value into something Cedar accepts in a context.

    Cedar has no floats and no null: floats become ``decimal`` values (or
    strings when they cannot be represented), ``None`` fields are dropped,
    lists become sets.
    """
    if isinstance(value, bool) or isinstance(value, str):
        return value
    if isinstance(value, int):
        return value if -(2**63) <= value < 2**63 else str(value)
    if isinstance(value, float):
        if math.isfinite(value) and abs(value) < _DECIMAL_LIMIT:
            return {"__extn": {"fn": "decimal", "arg": f"{value:.4f}"}}
        return str(value)
    if isinstance(value, dict):
        return {str(k): to_cedar(v) for k, v in value.items() if v is not None}
    if isinstance(value, (list, tuple, set)):
        return [to_cedar(v) for v in value if v is not None]
    if value is None:
        return ""
    return str(value)


class PolicyEngine:
    def __init__(self, policy_text: str, entities: list[dict[str, Any]]) -> None:
        try:
            self._policies = cedarpy.PolicySet.from_str(policy_text)
        except ValueError as exc:
            raise PolicyLoadError(f"Cedar parse error: {exc}") from exc
        static = json.loads(cedarpy.policies_to_json_str(policy_text))["staticPolicies"]
        self._ids: dict[str, str] = {}
        self._hold: dict[str, bool] = {}
        seen: set[str] = set()
        for internal_id, policy in static.items():
            annotations = policy.get("annotations", {})
            pid = annotations.get("id")
            if not pid:
                raise PolicyLoadError(f"every policy needs an @id annotation ({internal_id} has none)")
            if pid in seen:
                raise PolicyLoadError(f"duplicate policy @id {pid!r}")
            seen.add(pid)
            self._ids[internal_id] = pid
            warden = annotations.get("warden")
            if warden not in (None, "hold"):
                raise PolicyLoadError(f"policy {pid!r}: @warden must be \"hold\" if present, got {warden!r}")
            if warden == "hold" and policy["effect"] != "forbid":
                raise PolicyLoadError(f"policy {pid!r}: @warden(\"hold\") only makes sense on a forbid policy")
            self._hold[internal_id] = warden == "hold"
        self._entities = cedarpy.Entities.from_json_str(json.dumps(entities))
        self.policy_ids = tuple(self._ids.values())

    def evaluate(self, principal: str, tool: str, context: dict[str, Any]) -> PolicyDecision:
        request = {
            "principal": {"type": "User", "id": principal},
            "action": ACTION,
            "resource": {"type": "Tool", "id": tool},
            "context": to_cedar(context),
        }
        result = cedarpy.is_authorized(request, self._policies, self._entities)
        diag = result.diagnostics
        fired = tuple(self._ids.get(r, r) for r in diag.reasons)
        if diag.errors:
            errors = tuple(self._readable(str(e)) for e in diag.errors)
            return PolicyDecision("deny", fired, "policy evaluation error; failing closed", errors)
        if result.decision == cedarpy.Decision.Allow:
            return PolicyDecision("allow", fired, "permitted")
        if not diag.reasons:
            return PolicyDecision("deny", ("default-deny",), "no permit policy matched")
        if all(self._hold.get(r, False) for r in diag.reasons):
            return PolicyDecision("hold", fired, "held for human approval")
        hard = tuple(self._ids[r] for r in diag.reasons if not self._hold.get(r, False))
        return PolicyDecision("deny", hard, "forbidden")

    def _readable(self, error: str) -> str:
        """Replace Cedar's internal policy ids (`policy3`) with their @id."""
        for internal_id, pid in self._ids.items():
            error = error.replace(f"`{internal_id}`", f"`{pid}`")
        return error
