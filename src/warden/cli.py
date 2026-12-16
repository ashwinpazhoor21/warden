"""Command line: serve the gateway, verify the audit log, decide held calls."""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from contextlib import AsyncExitStack
from pathlib import Path

import anyio


def _upstream_clients(config_path: Path):
    from mcp import Client, StdioServerParameters

    raw = tomllib.loads(config_path.read_text()).get("upstreams", {})
    if not raw:
        raise SystemExit("config has no [upstreams.<name>] section")
    clients = {}
    for name, spec in raw.items():
        if "url" in spec:
            clients[name] = Client(spec["url"])
        else:
            clients[name] = Client(
                StdioServerParameters(command=spec["command"], args=list(spec.get("args", [])), env=spec.get("env"))
            )
    return clients


async def _serve(config_path: Path) -> None:
    from mcp.server.stdio import stdio_server

    from warden.config import load_config
    from warden.core import Warden
    from warden.proxy import Gateway

    warden = Warden(load_config(config_path))
    async with AsyncExitStack() as stack:
        upstreams = {name: await stack.enter_async_context(c) for name, c in _upstream_clients(config_path).items()}
        gateway = Gateway(warden, upstreams)
        await gateway.refresh_tools()
        server = gateway.server()
        async with stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, server.create_initialization_options())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="warden")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("serve", help="run the gateway over stdio in front of the config's [upstreams]")
    p.add_argument("--config", type=Path, required=True)

    p = sub.add_parser("verify-audit", help="check the audit log's hash chain; prints the head hash")
    p.add_argument("path", type=Path)

    p = sub.add_parser("check", help="decide one call without running it (for writing policies)")
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--tool", required=True)
    p.add_argument("--args", default="{}", help="JSON object")
    p.add_argument("--user-input", default="", help="what the user asked")
    p.add_argument("--untrusted", action="append", default=[], help="untrusted text already in the session")

    p = sub.add_parser("approvals", help="list pending held calls")
    p.add_argument("--dir", type=Path, required=True)

    for verb in ("approve", "reject"):
        p = sub.add_parser(verb, help=f"{verb} a held call by id")
        p.add_argument("id")
        p.add_argument("--dir", type=Path, required=True)
        p.add_argument("--by", required=True, help="who decided (recorded)")

    a = parser.parse_args(argv)

    if a.cmd == "serve":
        anyio.run(_serve, a.config)
        return 0

    if a.cmd == "verify-audit":
        from warden.audit import verify

        r = verify(a.path)
        print(json.dumps({"ok": r.ok, "records": r.count, "head": r.head, "error": r.error}))
        return 0 if r.ok else 1

    if a.cmd == "check":
        import tempfile

        from warden.approvals import ApprovalStore
        from warden.audit import AuditLog
        from warden.config import load_config
        from warden.core import Warden
        from warden.labels import Label

        with tempfile.TemporaryDirectory() as tmp:
            config = load_config(a.config)
            warden = Warden(config, audit=AuditLog(Path(tmp) / "audit.jsonl"), approvals=ApprovalStore())
            if a.user_input:
                warden.record_user_input("check", a.user_input)
            for text in a.untrusted:
                warden.session("check").provenance.add(Label.UNTRUSTED, text)
            v = warden.check_call("check", a.tool, json.loads(a.args))
        print(json.dumps({"effect": v.effect, "policies": v.policies, "reason": v.reason,
                          "arg_labels": v.arg_labels, "tainted": v.tainted}, indent=2))
        return 0

    from warden.approvals import ApprovalStore

    store = ApprovalStore(a.dir)
    if a.cmd == "approvals":
        for entry in store.pending():
            print(json.dumps(entry, sort_keys=True))
        return 0
    store.decide(a.id, approve=a.cmd == "approve", approver=a.by)
    print(f"{a.id}: {a.cmd}d by {a.by}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
