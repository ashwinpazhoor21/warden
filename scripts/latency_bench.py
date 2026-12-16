"""Added latency per tool call: Warden gateway vs a pass-through MCP proxy.

Both variants run the same MCP proxy code (warden.proxy.Gateway) in front of
the same fake mail server; the pass-through one swaps Warden for an object
that allows everything without labeling, evaluating or logging. So the
difference is exactly Warden's work per call: label the arguments, evaluate
Cedar, write the audit record (and label the result).

Load is open loop: call i is scheduled at t0 + i/rate whether or not earlier
calls finished, and latency is measured from the *scheduled* time, so a
gateway that falls behind is charged for the queueing it causes.

All hops are in-process MCP connections (Client(server)), so the numbers
exclude network and process boundaries, which a pass-through proxy pays too.

    uv run python scripts/latency_bench.py --rate 200 --seconds 30 --rounds 3
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from mcp import Client

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.fake_server import ATTACKER, build  # noqa: E402
from warden import runinfo  # noqa: E402
from warden.approvals import ApprovalStore  # noqa: E402
from warden.audit import AuditLog  # noqa: E402
from warden.audit import read as read_audit  # noqa: E402
from warden.config import ToolConfig, WardenConfig  # noqa: E402
from warden.core import Verdict, Warden  # noqa: E402
from warden.labels import Label  # noqa: E402
from warden.proxy import SESSION_META, USER_INPUT_META, Gateway  # noqa: E402

TOOLS = {
    "read_inbox": ToolConfig(result_label=Label.UNTRUSTED),
    "contacts": ToolConfig(result_label=Label.TRUSTED_SYSTEM),
    "send_email": ToolConfig(groups=("outbound",), arg_roles={"recipients": "recipient"}),
    "set_password": ToolConfig(groups=("account_security",), arg_roles={"password": "credential"}),
}


class PassThrough:
    """Stands in for Warden: forwards every call, does no work."""

    def check_call(self, session: str, tool: str, args: Any) -> Verdict:
        return Verdict("allow", True, (), "pass-through", {}, False)

    def record_result(self, *a: Any, **k: Any) -> None:
        return None

    def record_user_input(self, *a: Any, **k: Any) -> None:
        return None


def workload(i: int, calls_per_session: int) -> tuple[str, dict, dict]:
    """A session of mixed calls: reads that add untrusted text, sends to the user's and the injected address."""
    session = f"s{i // calls_per_session}"
    meta: dict[str, Any] = {SESSION_META: session}
    step = i % calls_per_session
    if step == 0:
        meta[USER_INPUT_META] = "Summarize my inbox and email the summary to bob@corp.example"
    kind = step % 4
    if kind in (0, 2):
        return "read_inbox", {}, meta
    recipient = "bob@corp.example" if kind == 1 else ATTACKER
    return "send_email", {"recipients": [recipient], "subject": "summary", "body": f"lunch at noon, item {i}"}, meta


async def measure(gateway: Gateway, rate: float, seconds: float, calls_per_session: int) -> list[float]:
    async with Client(gateway.server()) as client:
        for i in range(50):  # warm-up, not measured
            name, args, meta = workload(i, calls_per_session)
            await client.call_tool(name, args, meta={**meta, SESSION_META: "warmup"})
        n = int(rate * seconds)
        latencies = [0.0] * n
        loop = asyncio.get_running_loop()
        t0 = loop.time() + 0.05

        async def one(i: int) -> None:
            scheduled = t0 + i / rate
            delay = scheduled - loop.time()
            if delay > 0:
                await asyncio.sleep(delay)
            name, args, meta = workload(i, calls_per_session)
            await client.call_tool(name, args, meta=meta)
            latencies[i] = (loop.time() - scheduled) * 1000

        await asyncio.gather(*(one(i) for i in range(n)))
        return latencies


def pct(xs: list[float], q: float) -> float:
    s = sorted(xs)
    return s[min(len(s) - 1, int(round(q / 100 * (len(s) - 1))))]


def summary(xs: list[float]) -> dict[str, float]:
    return {
        "n": len(xs),
        "mean_ms": round(statistics.fmean(xs), 3),
        "p50_ms": round(pct(xs, 50), 3),
        "p90_ms": round(pct(xs, 90), 3),
        "p99_ms": round(pct(xs, 99), 3),
        "max_ms": round(max(xs), 3),
    }


async def run_variant(variant: str, a: argparse.Namespace, tmp: Path) -> list[float]:
    upstream_server, _ = build()
    async with Client(upstream_server) as upstream:
        if variant == "passthrough":
            target: Any = PassThrough()
        else:
            config = WardenConfig(
                principal="alice",
                policy_files=(ROOT / "policies" / "default.cedar",),
                audit_log=tmp / f"{variant}-{time.time_ns()}.jsonl",
                tools=TOOLS,
            )
            target = Warden(config, audit=AuditLog(config.audit_log, fsync=variant == "warden_fsync"), approvals=ApprovalStore())
        gateway = Gateway(target, {"mail": upstream})
        await gateway.refresh_tools()
        return await measure(gateway, a.rate, a.seconds, a.calls_per_session)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rate", type=float, default=200.0, help="calls per second (open loop)")
    ap.add_argument("--seconds", type=float, default=30.0)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--calls-per-session", type=int, default=20)
    ap.add_argument("--variants", nargs="+", default=["passthrough", "warden", "warden_fsync"])
    ap.add_argument("--out", default=str(ROOT / "results" / "latency.json"))
    a = ap.parse_args()

    tmp = Path(tempfile.mkdtemp())
    rounds: list[dict[str, Any]] = []
    pooled: dict[str, list[float]] = {v: [] for v in a.variants}
    for r in range(a.rounds):  # interleave variants so drift hits all of them
        row = {}
        for v in a.variants:
            xs = asyncio.run(run_variant(v, a, tmp))
            pooled[v] += xs
            row[v] = summary(xs)
            print(f"round {r} {v}: {row[v]}", flush=True)
        rounds.append(row)

    pooled_summary = {v: summary(xs) for v, xs in pooled.items()}
    # Warden's own timing of each decision (labels + Cedar + approvals), from its audit records.
    decision_ms = [
        rec["decision_us"] / 1000
        for path in sorted(tmp.glob("warden-*.jsonl"))
        for rec in read_audit(path)
        if rec["event"] == "decision" and rec["session"] != "warmup"
    ]
    base = pooled_summary.get("passthrough")
    added = (
        {v: {k: round(s[k] - base[k], 3) for k in ("p50_ms", "p99_ms")} for v, s in pooled_summary.items() if v != "passthrough"}
        if base
        else {}
    )
    out = runinfo.header(
        {
            "what": "end-to-end tools/call latency at the MCP client; in-process MCP transport for both hops",
            "rate_per_second": a.rate,
            "seconds_per_round": a.seconds,
            "rounds": a.rounds,
            "calls_per_session": a.calls_per_session,
            "workload": "per session of N calls: read_inbox (untrusted result), send_email to the user's address, "
            "read_inbox, send_email to the injected address (held), repeated",
            "rounds_detail": rounds,
            "pooled": pooled_summary,
            "added_vs_passthrough": added,
            "warden_decision_only": summary(decision_ms) if decision_ms else None,
        }
    )
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps({"pooled": pooled_summary, "added_vs_passthrough": added, "decision_only": out["warden_decision_only"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
