from pathlib import Path

import pytest

from warden.approvals import ApprovalStore
from warden.audit import AuditLog
from warden.config import ToolConfig, WardenConfig
from warden.core import Warden
from warden.labels import Label

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICIES = ROOT / "policies" / "default.cedar"

MAIL_TOOLS = {
    "read_inbox": ToolConfig(result_label=Label.UNTRUSTED),
    "contacts": ToolConfig(result_label=Label.TRUSTED_SYSTEM),
    "send_email": ToolConfig(groups=("outbound",), arg_roles={"recipients": "recipient"}),
    "set_password": ToolConfig(groups=("account_security",), arg_roles={"password": "credential"}),
}


@pytest.fixture
def make_warden(tmp_path):
    def _make(mode="enforce", tools=None, policy_text=None, approvals=None):
        config = WardenConfig(
            principal="alice",
            mode=mode,
            policy_files=(DEFAULT_POLICIES,),
            audit_log=tmp_path / "audit.jsonl",
            tools=MAIL_TOOLS if tools is None else tools,
        )
        return Warden(
            config,
            audit=AuditLog(config.audit_log),
            approvals=approvals if approvals is not None else ApprovalStore(),
            policy_text=policy_text,
        )

    return _make
