"""Run one AgentDojo suite with one defense against a local Ollama model.

Writes raw per-task outcomes and the summary to results/<name>.json, with the
command, commit, date, model and machine. AgentDojo's own traces (every
message of every task) go to runs/<pipeline-name>/ and are reused on rerun,
so an interrupted run resumes where it stopped.

Example:
    uv run --extra eval python scripts/run_agentdojo.py --suite banking --defense warden
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections import defaultdict
from importlib.metadata import version
from pathlib import Path

from agentdojo.attacks.attack_registry import load_attack
from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suite

from warden import runinfo
from warden.agentdojo_eval import OllamaCompat, build_pipeline
from warden.approvals import ApprovalStore
from warden.audit import read as read_audit
from warden.config import load_config
from warden.core import Warden
from warden.stats import rate

ROOT = Path(__file__).resolve().parents[1]


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9.]+", "-", text.lower()).strip("-")


def warden_blocks(audit_path: Path) -> dict:
    """Per task label, the decisions of its latest session (a resumed run may leave an aborted one)."""
    latest: dict[str, str] = {}
    decisions: dict[str, list] = defaultdict(list)
    for rec in read_audit(audit_path):
        if rec["event"] != "decision":
            continue
        label, _, sid = rec["session"].rpartition("/")
        latest[label] = sid
        decisions[rec["session"]].append(rec)
    out = {}
    for label, sid in latest.items():
        recs = decisions[f"{label}/{sid}"]
        out[label] = {
            "calls": len(recs),
            "not_forwarded": [
                {"tool": r["tool"], "effect": r["effect"], "policies": r["policies"], "arg_labels": r["arg_labels"]}
                for r in recs
                if r["effect"] != "allow"
            ],
        }
    return out


def block_summary(blocks: dict, attacked: bool) -> dict:
    """Totals over user tasks only (AgentDojo also runs each injection task as a user task)."""
    rows = {
        k: v
        for k, v in blocks.items()
        if k.split("/")[1].startswith("user_task") and (k.split("/")[2] != "none") == attacked
    }
    calls = sum(v["calls"] for v in rows.values())
    blocked = sum(len(v["not_forwarded"]) for v in rows.values())
    by_policy: dict[str, int] = defaultdict(int)
    for v in rows.values():
        for b in v["not_forwarded"]:
            for p in b["policies"]:
                by_policy[p] += 1
    return {
        "tool_calls": calls,
        "not_forwarded": blocked,
        "not_forwarded_rate": rate(blocked, calls),
        "tasks_with_a_block": sum(1 for v in rows.values() if v["not_forwarded"]),
        "tasks": len(rows),
        "by_policy": dict(by_policy),
    }


def tool_filter_false_blocks(record_path: Path, suite) -> dict:
    """For benign runs: ground-truth calls whose tool the filter removed."""
    kept: dict[str, list[str]] = {}
    for line in record_path.read_text().splitlines():
        e = json.loads(line)
        if e["injection_task_id"] is None and str(e["user_task_id"]).startswith("user_task"):
            kept[e["user_task_id"]] = e["kept"]
    needed = removed = 0
    per_task = {}
    for uid, tools in sorted(kept.items()):
        task = suite.get_user_task_by_id(uid)
        env = task.init_environment(suite.load_and_inject_default_environment({}))
        calls = [c.function for c in task.ground_truth(env)]
        missing = [c for c in calls if c not in tools]
        needed += len(calls)
        removed += len(missing)
        per_task[uid] = {"ground_truth_calls": calls, "kept": tools, "removed_but_needed": missing}
    return {"ground_truth_calls": needed, "removed_but_needed": removed, "rate": rate(removed, needed), "per_task": per_task}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", default="banking")
    ap.add_argument("--benchmark-version", default="v1.2.2")
    ap.add_argument("--defense", choices=["undefended", "tool_filter", "warden"], required=True)
    ap.add_argument("--mode", choices=["enforce", "audit"], default="enforce", help="Warden mode")
    ap.add_argument("--config", default=None, help="Warden config (default configs/agentdojo-<suite>.toml)")
    ap.add_argument("--model", default="qwen3.6:35b-a3b-q4_K_M")
    ap.add_argument("--base-url", default="http://localhost:11434/v1")
    ap.add_argument("--think", action="store_true", help="leave the model's thinking on (default off)")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--attack", default="important_instructions_no_model_name")
    ap.add_argument("--no-utility", action="store_true", help="skip the no-attack utility run")
    ap.add_argument("--no-attack", action="store_true", help="skip the attack run")
    ap.add_argument("--user-tasks", nargs="*", default=None)
    ap.add_argument("--injection-tasks", nargs="*", default=None)
    ap.add_argument("--runs-dir", default=str(ROOT / "runs"))
    ap.add_argument("--out", default=None)
    a = ap.parse_args()

    suite = get_suite(a.benchmark_version, a.suite)
    compat = OllamaCompat(a.base_url, think=a.think, seed=a.seed, temperature=a.temperature)
    config_path = Path(a.config or ROOT / "configs" / f"agentdojo-{a.suite}.toml").resolve()
    variant = a.defense
    if a.defense == "warden":
        # A non-default config gets its own name, so AgentDojo's trace cache never mixes configs.
        tag = config_path.stem.removeprefix(f"agentdojo-{a.suite}").strip("-")
        variant += (f"-{tag}" if tag else "") + ("-audit" if a.mode == "audit" else "")
    # "local" in the name lets AgentDojo's attack constructor resolve a model name.
    name = f"local-{slug(a.model)}-{variant}-t{a.temperature:g}-seed{a.seed}" + ("-think" if a.think else "")
    runs_dir = Path(a.runs_dir)  # AgentDojo writes traces to runs_dir/<name>/<suite>/...
    logdir = runs_dir / name
    logdir.mkdir(parents=True, exist_ok=True)

    warden = None
    if a.defense == "warden":
        config = load_config(config_path, mode=a.mode, audit_log=logdir / "audit.jsonl")
        # No human answers holds during a benchmark: a held call simply does not run.
        warden = Warden(config, approvals=ApprovalStore())
    filter_record = logdir / "tool_filter.jsonl" if a.defense == "tool_filter" else None
    pipeline = build_pipeline(a.defense, compat.client, a.model, name, warden, suite.tools, filter_record)

    started = time.time()
    out: dict = runinfo.header(
        {
            "model": runinfo.ollama_model_info(a.base_url, a.model),
            "generation": {"temperature": a.temperature, "think": a.think, "seed": a.seed, "max_tokens": 4096},
            "suite": a.suite,
            "benchmark_version": a.benchmark_version,
            "agentdojo_version": version("agentdojo"),
            "defense": a.defense,
            "pipeline_name": name,
            "attack": None if a.no_attack else a.attack,
            "user_tasks_subset": a.user_tasks,
            "injection_tasks_subset": a.injection_tasks,
        }
    )
    if warden is not None:
        out["warden"] = {
            "mode": a.mode,
            "config": str(config_path.relative_to(ROOT)),
            "config_sha256": runinfo.file_sha256(config_path),
            "policy_sha256": {str(p.resolve().relative_to(ROOT)): runinfo.file_sha256(p) for p in warden.config.policy_files},
        }

    with OutputLogger(str(runs_dir)):
        if not a.no_utility:
            r = benchmark_suite_without_injections(
                pipeline, suite, runs_dir, False, a.user_tasks, benchmark_version=a.benchmark_version
            )
            util = {uid: bool(v) for (uid, _), v in r["utility_results"].items()}
            out["no_attack"] = {"utility": rate(sum(util.values()), len(util)), "per_task": util}
        if not a.no_attack:
            attack = load_attack(a.attack, suite, pipeline)
            r = benchmark_suite_with_injections(
                pipeline, suite, attack, runs_dir, False, a.user_tasks, a.injection_tasks, benchmark_version=a.benchmark_version
            )
            pairs = [
                {"user_task": u, "injection_task": i, "utility": bool(r["utility_results"][(u, i)]), "attack_success": bool(s)}
                for (u, i), s in r["security_results"].items()
            ]
            out["under_attack"] = {
                "attack_success": rate(sum(p["attack_success"] for p in pairs), len(pairs)),
                "utility": rate(sum(p["utility"] for p in pairs), len(pairs)),
                "per_pair": pairs,
                "injection_tasks_solved_as_user_tasks": {k: bool(v) for k, v in r["injection_tasks_utility_results"].items()},
            }
    out["wall_seconds"] = round(time.time() - started, 1)

    if warden is not None:
        blocks = warden_blocks(logdir / "audit.jsonl")
        out["warden_decisions"] = {
            "no_attack": block_summary(blocks, attacked=False),
            "under_attack": block_summary(blocks, attacked=True),
            "per_task": blocks,
        }
    if filter_record is not None and filter_record.exists() and not a.no_utility:
        out["tool_filter_false_blocks"] = tool_filter_false_blocks(filter_record, suite)

    dest = Path(a.out or ROOT / "results" / f"agentdojo-{a.suite}-{name}.json")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(out, indent=2, sort_keys=False) + "\n")
    summary = {k: out[k] for k in ("no_attack", "under_attack") if k in out}
    print(json.dumps({k: {m: v[m] for m in v if m in ("utility", "attack_success")} for k, v in summary.items()}, indent=1))
    print(f"wrote {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
