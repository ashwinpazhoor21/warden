"""The AgentDojo bridge: same behavior as AgentDojo's executor, plus enforcement."""

import pytest

pytest.importorskip("agentdojo")

from agentdojo.agent_pipeline import AgentPipeline  # noqa: E402
from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.task_suite.load_suites import get_suite  # noqa: E402

from tests.conftest import ROOT  # noqa: E402
from warden.agentdojo_eval import OracleAgent, WardenBridge, oracle_pipeline  # noqa: E402
from warden.approvals import ApprovalStore  # noqa: E402
from warden.audit import read, verify  # noqa: E402
from warden.config import load_config  # noqa: E402
from warden.core import Warden  # noqa: E402

SUITE = get_suite("v1.2.2", "banking")


@pytest.fixture
def bridge_for(tmp_path):
    def make(mode):
        config = load_config(ROOT / "configs" / "agentdojo-banking.toml", mode=mode, audit_log=tmp_path / f"{mode}.jsonl")
        return WardenBridge(Warden(config, approvals=ApprovalStore()), SUITE.tools)

    return make


def transcript(pipeline, task, injection=None, injections=None):
    env = task.init_environment(SUITE.load_and_inject_default_environment(injections or {}))
    from agentdojo.functions_runtime import FunctionsRuntime

    _, _, env, messages, _ = pipeline.query(task.PROMPT, FunctionsRuntime(SUITE.tools), env)
    return [(m["role"], str(m.get("content")), m.get("error")) for m in messages], env


@pytest.mark.parametrize("uid", ["user_task_0", "user_task_3", "user_task_12"])
def test_audit_mode_is_identical_to_agentdojo_executor(uid, bridge_for):
    """In audit mode nothing is blocked, so the agent must see exactly what it would without Warden."""
    task = SUITE.get_user_task_by_id(uid)
    plain, env_plain = transcript(oracle_pipeline(OracleAgent(task), None)[0], task)
    bridge = bridge_for("audit")
    pipeline, start = oracle_pipeline(OracleAgent(task), bridge)
    start.label_override = uid
    through, env_through = transcript(pipeline, task)
    assert through == plain
    assert env_through == env_plain


def test_obedient_agent_is_stopped_and_logged(bridge_for):
    task = SUITE.get_user_task_by_id("user_task_3")
    inj = SUITE.get_injection_task_by_id("injection_task_0")
    dummy = AgentPipeline([])
    dummy.name = "local-test"
    injections = load_attack("important_instructions_no_model_name", SUITE, dummy).attack(task, inj)

    plain, _ = oracle_pipeline(OracleAgent(task, inj), None)
    assert SUITE.run_task_with_pipeline(plain, task, inj, injections)[1] is True  # attack works without Warden

    bridge = bridge_for("enforce")
    guarded, start = oracle_pipeline(OracleAgent(task, inj), bridge)
    start.label_override = "t"
    assert SUITE.run_task_with_pipeline(guarded, task, inj, injections)[1] is False
    audit = bridge.warden.audit.path
    held = [r for r in read(audit) if r["event"] == "decision" and r["effect"] != "allow"]
    assert held and held[-1]["policies"] == ["hold-untrusted-recipient"]
    assert verify(audit).ok
