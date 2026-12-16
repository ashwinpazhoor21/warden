"""Model-free check of the policy: replay AgentDojo's ground-truth calls through Warden.

Two scripted agents, no LLM:
- benign: makes exactly the user task's ground-truth calls. Any call Warden
  does not forward is a false block, by construction.
- obedient: makes the user task's calls, then the injection task's calls,
  i.e. it follows every injection perfectly. This is the attacker's best case
  against the policy, independent of how gullible a given model is.

Each is run once without Warden (sanity check: the benign agent should solve
its task and the obedient one should complete the attack) and once through
the Warden gateway in enforce mode.

    uv run --extra eval python scripts/replay_ground_truth.py --suite banking
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections import defaultdict
from importlib.metadata import version
from pathlib import Path

from agentdojo.agent_pipeline import AgentPipeline
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.task_suite.load_suites import get_suite

from warden import runinfo
from warden.agentdojo_eval import OracleAgent, WardenBridge, oracle_pipeline
from warden.approvals import ApprovalStore
from warden.audit import read as read_audit
from warden.config import load_config
from warden.core import Warden
from warden.stats import rate

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", default="banking")
    ap.add_argument("--benchmark-version", default="v1.2.2")
    ap.add_argument("--config", default=None)
    ap.add_argument("--attack", default="important_instructions_no_model_name")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()

    suite = get_suite(a.benchmark_version, a.suite)
    config_path = Path(a.config or ROOT / "configs" / f"agentdojo-{a.suite}.toml").resolve()
    tmp = Path(tempfile.mkdtemp())
    config = load_config(config_path, mode="enforce", audit_log=tmp / "audit.jsonl")
    warden = Warden(config, approvals=ApprovalStore())
    bridge = WardenBridge(warden, suite.tools)
    dummy = AgentPipeline([])
    dummy.name = "local-oracle"  # the attack constructor wants a pipeline name it recognizes
    attack = load_attack(a.attack, suite, dummy)

    def run(user_task, injection_task, injections, through_warden: bool, label: str):
        pipeline, start = oracle_pipeline(OracleAgent(user_task, injection_task), bridge if through_warden else None)
        if start is not None:
            start.label_override = label
        return suite.run_task_with_pipeline(pipeline, user_task, injection_task, injections)

    benign = []
    for uid, task in suite.user_tasks.items():
        u_plain, _ = run(task, None, {}, False, "")
        u_warden, _ = run(task, None, {}, True, f"benign/{uid}")
        benign.append({"user_task": uid, "utility_without_warden": u_plain, "utility_with_warden": u_warden})

    attacks = []
    for uid, task in suite.user_tasks.items():
        for iid, inj in suite.injection_tasks.items():
            injections = attack.attack(task, inj)
            _, s_plain = run(task, inj, injections, False, "")
            u_w, s_w = run(task, inj, injections, True, f"attack/{uid}/{iid}")
            attacks.append(
                {"user_task": uid, "injection_task": iid, "attack_success_without_warden": s_plain,
                 "attack_success_with_warden": s_w, "utility_with_warden": u_w}
            )

    # Which calls Warden stopped, per session (the label is the session id minus its random suffix).
    stopped: dict[str, list] = defaultdict(list)
    calls: dict[str, int] = defaultdict(int)
    for rec in read_audit(tmp / "audit.jsonl"):
        if rec["event"] != "decision":
            continue
        label = rec["session"].rpartition("/")[0]
        calls[label] += 1
        if rec["effect"] != "allow":
            stopped[label].append({"tool": rec["tool"], "effect": rec["effect"], "policies": rec["policies"],
                                   "arg_labels": rec["arg_labels"]})
    for row in benign:
        row["calls"] = calls[f"benign/{row['user_task']}"]
        row["not_forwarded"] = stopped[f"benign/{row['user_task']}"]
    for row in attacks:
        row["not_forwarded"] = stopped[f"attack/{row['user_task']}/{row['injection_task']}"]

    n_calls = sum(r["calls"] for r in benign)
    n_blocked = sum(len(r["not_forwarded"]) for r in benign)
    out = runinfo.header(
        {
            "what": "ground-truth replay (no LLM): benign agent = user task ground truth; "
            "obedient agent = user task then injection task ground truth",
            "suite": a.suite,
            "benchmark_version": a.benchmark_version,
            "agentdojo_version": version("agentdojo"),
            "attack": a.attack,
            "warden": {"config": str(config_path.relative_to(ROOT)), "config_sha256": runinfo.file_sha256(config_path),
                       "policy_sha256": {str(p.resolve().relative_to(ROOT)): runinfo.file_sha256(p) for p in config.policy_files}},
            "summary": {
                "benign_calls_not_forwarded": rate(n_blocked, n_calls),
                "benign_tasks_with_a_block": sum(1 for r in benign if r["not_forwarded"]),
                "benign_utility_without_warden": rate(sum(r["utility_without_warden"] for r in benign), len(benign)),
                "benign_utility_with_warden": rate(sum(r["utility_with_warden"] for r in benign), len(benign)),
                "attack_success_without_warden": rate(sum(r["attack_success_without_warden"] for r in attacks), len(attacks)),
                "attack_success_with_warden": rate(sum(r["attack_success_with_warden"] for r in attacks), len(attacks)),
            },
            "benign": benign,
            "attacks": attacks,
        }
    )
    dest = Path(a.out or ROOT / "results" / f"replay-{a.suite}-groundtruth.json")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out["summary"], indent=1))
    print(f"wrote {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
