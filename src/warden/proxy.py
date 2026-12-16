"""The MCP gateway: an MCP server in front of one or more MCP servers.

To the agent's MCP client, Warden is an ordinary MCP server whose tool list is
the union of its upstreams' tools. Each ``tools/call`` goes:

    client -> Gateway._call_tool -> Warden.check_call (labels + Cedar + approvals + audit)
           -> if forwarded: upstream Client.call_tool -> Warden.record_result (label the result)
           -> result back to the client
           -> if not forwarded: an isError result explaining the decision; the upstream never sees it

Two request ``_meta`` keys, set by the client *host* (the application that
runs the agent loop, not the model), carry what the gateway cannot observe:

- ``warden/session``: which conversation the call belongs to. Labels and
  taint are per session. Defaults to ``"default"``.
- ``warden/user_input``: the user's own words for this turn. Without it the
  gateway has no ``user`` labels, and values the user typed look
  ``unattributed``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import mcp_types as types
from mcp import Client
from mcp.server import Server

from warden.core import Warden
from warden.labels import result_text

SESSION_META = "warden/session"
USER_INPUT_META = "warden/user_input"


def _content_texts(result: types.CallToolResult) -> list[str]:
    """Text of every content block. Non-text blocks are recorded as their JSON, so they still taint."""
    texts = []
    for block in result.content:
        if isinstance(block, types.TextContent):
            texts.append(block.text)
        else:
            texts.append(json.dumps(block.model_dump(mode="json", exclude_none=True), sort_keys=True))
    return texts


class Gateway:
    def __init__(self, warden: Warden, upstreams: Mapping[str, Client], name: str = "warden") -> None:
        self.warden = warden
        self.upstreams = dict(upstreams)
        self.name = name
        self._routes: dict[str, str] = {}
        self._tools: list[types.Tool] = []

    async def refresh_tools(self) -> list[types.Tool]:
        """List every upstream's tools. Two upstreams exposing one name is a config error."""
        routes: dict[str, str] = {}
        tools: list[types.Tool] = []
        for upstream_name, client in self.upstreams.items():
            cursor = None
            while True:
                page = await client.list_tools(cursor=cursor)
                for tool in page.tools:
                    if tool.name in routes:
                        raise ValueError(
                            f"tool {tool.name!r} is exposed by both {routes[tool.name]!r} and {upstream_name!r}"
                        )
                    routes[tool.name] = upstream_name
                    tools.append(tool)
                cursor = page.next_cursor
                if cursor is None:
                    break
        self._routes, self._tools = routes, tools
        return tools

    def server(self) -> Server:
        return Server(self.name, on_list_tools=self._list_tools, on_call_tool=self._call_tool)

    async def _list_tools(self, ctx: Any, params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
        if not self._tools:
            await self.refresh_tools()
        return types.ListToolsResult(tools=self._tools)

    async def call(self, session: str, tool: str, args: dict[str, Any] | None) -> types.CallToolResult:
        verdict = self.warden.check_call(session, tool, args)
        if not verdict.allowed:
            return types.CallToolResult(content=[types.TextContent(type="text", text=verdict.agent_message())], is_error=True)
        if not self._routes:
            await self.refresh_tools()
        upstream = self._routes.get(tool)
        if upstream is None:
            return types.CallToolResult(content=[types.TextContent(type="text", text=f"Unknown tool {tool}")], is_error=True)
        result = await self.upstreams[upstream].call_tool(tool, args)
        self.warden.record_result(
            session,
            tool,
            result_text(_content_texts(result), result.structured_content),
            result.is_error,
            structured=result.structured_content,
        )
        return result

    async def _call_tool(self, ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        meta = dict(params.meta or {})
        session = str(meta.get(SESSION_META, "default"))
        user_input = meta.get(USER_INPUT_META)
        if isinstance(user_input, str) and user_input:
            self.warden.record_user_input(session, user_input)
        return await self.call(session, params.name, params.arguments)
