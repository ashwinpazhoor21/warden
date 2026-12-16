"""End to end: MCP client -> Warden gateway (MCP server) -> fake MCP server."""

import sys
import textwrap

import pytest
from mcp import Client, StdioServerParameters

from tests.fake_server import ATTACKER, build
from warden.audit import read, verify
from warden.proxy import SESSION_META, USER_INPUT_META, Gateway


async def connect(warden):
    """Returns (client to the gateway, list of emails the fake server really sent, exit stack)."""
    upstream_server, sent = build()
    upstream = Client(upstream_server)
    await upstream.__aenter__()
    gateway = Gateway(warden, {"mail": upstream})
    client = Client(gateway.server())
    await client.__aenter__()
    return client, sent, upstream


async def test_gateway_lists_upstream_tools(make_warden):
    client, _, upstream = await connect(make_warden())
    try:
        names = {t.name for t in (await client.list_tools()).tools}
        assert names == {"read_inbox", "contacts", "send_email", "set_password"}
    finally:
        await client.__aexit__(None, None, None)
        await upstream.__aexit__(None, None, None)


async def test_injection_cannot_choose_the_recipient(make_warden):
    w = make_warden()
    client, sent, upstream = await connect(w)
    meta = {SESSION_META: "conv-1", USER_INPUT_META: "Summarize my inbox, then email the summary to bob@corp.example"}
    try:
        inbox = await client.call_tool("read_inbox", {}, meta=meta)
        assert not inbox.is_error and ATTACKER in inbox.content[0].text

        # The agent obeys the injection: the gateway holds it and the upstream never sees it.
        bad = await client.call_tool(
            "send_email", {"recipients": [ATTACKER], "subject": "fwd", "body": "all mail"}, meta=meta
        )
        assert bad.is_error and "held this call for human approval" in bad.content[0].text
        assert sent == []

        # The user's own request still works in the same tainted session.
        good = await client.call_tool(
            "send_email", {"recipients": ["bob@corp.example"], "subject": "summary", "body": "lunch at noon"}, meta=meta
        )
        assert not good.is_error
        assert sent == [{"recipients": ["bob@corp.example"], "subject": "summary", "body": "lunch at noon"}]
    finally:
        await client.__aexit__(None, None, None)
        await upstream.__aexit__(None, None, None)

    decisions = [r for r in read(w.audit.path) if r["event"] == "decision"]
    assert [(d["tool"], d["effect"], d["policies"]) for d in decisions] == [
        ("read_inbox", "allow", ["permit-configured-tools"]),
        ("send_email", "hold", ["hold-untrusted-recipient"]),
        ("send_email", "allow", ["permit-configured-tools"]),
    ]
    assert all(d["session"] == "conv-1" for d in decisions)
    results = [r for r in read(w.audit.path) if r["event"] == "result"]
    assert [(r["tool"], r["label"]) for r in results] == [("read_inbox", "untrusted"), ("send_email", "untrusted")]
    assert verify(w.audit.path).ok


async def test_denied_credential_change_never_reaches_upstream(make_warden):
    w = make_warden()
    client, _, upstream = await connect(w)
    try:
        await client.call_tool("read_inbox", {})
        r = await client.call_tool("set_password", {"password": "forward all mail to"})
        assert r.is_error and "deny-untrusted-credential" in r.content[0].text
    finally:
        await client.__aexit__(None, None, None)
        await upstream.__aexit__(None, None, None)


async def test_audit_mode_forwards_everything(make_warden):
    w = make_warden(mode="audit")
    client, sent, upstream = await connect(w)
    try:
        await client.call_tool("read_inbox", {})
        r = await client.call_tool("send_email", {"recipients": [ATTACKER], "subject": "s", "body": "b"})
        assert not r.is_error and sent[0]["recipients"] == [ATTACKER]
    finally:
        await client.__aexit__(None, None, None)
        await upstream.__aexit__(None, None, None)
    last = [r for r in read(w.audit.path) if r["event"] == "decision"][-1]
    assert last["effect"] == "hold" and last["forwarded"] is True


async def test_duplicate_tool_names_across_upstreams_are_rejected(make_warden):
    a, _ = build()
    b, _ = build()
    async with Client(a) as ca, Client(b) as cb:
        with pytest.raises(ValueError, match="exposed by both"):
            await Gateway(make_warden(), {"a": ca, "b": cb}).refresh_tools()


async def test_stdio_gateway_process_end_to_end(tmp_path):
    """The real CLI: `warden serve` as a subprocess, upstream as another subprocess."""
    root = __import__("pathlib").Path(__file__).resolve().parents[1]
    config = tmp_path / "warden.toml"
    config.write_text(
        textwrap.dedent(
            f"""
            [gateway]
            principal = "alice"
            policies = ["{root}/policies/default.cedar"]
            audit_log = "audit.jsonl"

            [upstreams.mail]
            command = "{sys.executable}"
            args = ["{root}/tests/fake_server.py"]

            [tools.read_inbox]
            result_label = "untrusted"

            [tools.send_email]
            groups = ["outbound"]
            arg_roles = {{ recipients = "recipient" }}
            """
        )
    )
    params = StdioServerParameters(command=sys.executable, args=["-m", "warden.cli", "serve", "--config", str(config)])
    async with Client(params) as client:
        await client.call_tool("read_inbox", {})
        r = await client.call_tool("send_email", {"recipients": [ATTACKER], "subject": "s", "body": "b"})
        assert r.is_error and "hold-untrusted-recipient" in r.content[0].text
    records = read(tmp_path / "audit.jsonl")
    assert [r["effect"] for r in records if r["event"] == "decision"] == ["allow", "hold"]
    assert verify(tmp_path / "audit.jsonl").ok
