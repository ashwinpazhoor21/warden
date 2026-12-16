"""Run AgentDojo through the Warden gateway.

Three pipelines share one LLM element and one Ollama client:

- ``undefended``: AgentDojo's stock ``ToolsExecutor`` (no gateway).
- ``tool_filter``: AgentDojo's ``OpenAILLMToolFilter`` defense, stock otherwise.
- ``warden``: the stock pipeline with ``ToolsExecutor`` swapped for
  ``WardenToolsExecutor``. Every tool call goes over MCP:

      LLM tool call -> WardenToolsExecutor -> MCP Client -> Gateway (Warden MCP server)
        -> Warden.check_call -> MCP Client -> AgentDojoRuntimeServer (MCP server)
        -> FunctionsRuntime.run_function(env, ...)

  Both MCP hops are in-process (``Client(server)``), on one background event
  loop, so the benchmark measures policy effect, not network overhead.

The LLM sees the same tool schemas and the same YAML-formatted results in all
three pipelines; ``WardenToolsExecutor`` reproduces ``ToolsExecutor``'s
behavior exactly, except that a call Warden does not forward gets Warden's
message as its error instead of a result.

``OllamaCompat`` fixes two things that would otherwise silently distort a run
against Ollama's OpenAI-compatible endpoint, for every pipeline alike:
AgentDojo sends the system prompt with role ``developer``, which Ollama
ignores (checked by hand: a "developer" instruction had no effect, the same
text as "system" did), so it is rewritten to ``system``; and AgentDojo's
``temperature or NOT_GIVEN`` drops a temperature of 0 (Ollama then uses the
model's default), so the temperature is set here for every call.
"""

from __future__ import annotations

import asyncio
import json
import threading
import uuid
from ast import literal_eval
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import mcp_types as types
import openai
from agentdojo.agent_pipeline import (
    AgentPipeline,
    BasePipelineElement,
    InitQuery,
    SystemMessage,
    ToolsExecutionLoop,
    ToolsExecutor,
)
from agentdojo.agent_pipeline.agent_pipeline import TOOL_FILTER_PROMPT, load_system_message
from agentdojo.agent_pipeline.llms.google_llm import EMPTY_FUNCTION_NAME
from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM, OpenAILLMToolFilter
from agentdojo.agent_pipeline.tool_execution import is_string_list, tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.logging import Logger
from agentdojo.types import ChatAssistantMessage, ChatMessage, ChatToolResultMessage, text_content_block_from_string
from mcp import Client
from mcp.server import Server
from openai import NOT_GIVEN
from pydantic import BaseModel

from warden.core import Warden
from warden.proxy import SESSION_META, USER_INPUT_META, Gateway

# --- LLM client -------------------------------------------------------------------


class OllamaCompat:
    """Wrap ``client.chat.completions.create`` with fixed generation settings."""

    def __init__(
        self, base_url: str, think: bool, seed: int | None, temperature: float = 0.0, max_tokens: int = 4096
    ) -> None:
        self.client = openai.OpenAI(base_url=base_url, api_key="ollama", timeout=600, max_retries=2)
        original = self.client.chat.completions.create

        def create(*args: Any, **kwargs: Any) -> Any:
            kwargs["messages"] = [
                {**m, "role": "system"} if m.get("role") == "developer" else m for m in kwargs["messages"]
            ]
            kwargs["temperature"] = temperature  # one setting for every call, filter included
            kwargs["reasoning_effort"] = NOT_GIVEN if think else "none"
            if seed is not None:
                kwargs["seed"] = seed
            kwargs.setdefault("max_tokens", max_tokens)
            return original(*args, **kwargs)

        self.client.chat.completions.create = create  # type: ignore[method-assign]


# --- MCP server over an AgentDojo runtime ---------------------------------------------


class RuntimeHolder:
    """The runtime and environment of the task currently running (set by the executor)."""

    runtime: FunctionsRuntime | None = None
    env: Env | None = None


def _jsonable(value: Any) -> Any:
    """AgentDojo results (pydantic models, lists, dicts, scalars) as plain JSON."""
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def runtime_server(holder: RuntimeHolder, tools: Sequence[Any]) -> Server:
    """An MCP server that executes AgentDojo functions against ``holder.env``."""
    listed = [
        types.Tool(name=f.name, description=f.description, input_schema=f.parameters.model_json_schema()) for f in tools
    ]

    async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        return types.ListToolsResult(tools=listed)

    async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        assert holder.runtime is not None and holder.env is not None
        result, error = holder.runtime.run_function(holder.env, params.name, dict(params.arguments or {}))
        if error is not None:
            return types.CallToolResult(content=[types.TextContent(type="text", text=error)], is_error=True)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=tool_result_to_str(result))],
            structured_content={"result": _jsonable(result)},
        )

    return Server("agentdojo-runtime", on_list_tools=list_tools, on_call_tool=call_tool)


class LoopThread:
    """One asyncio loop on a daemon thread, so the sync AgentDojo pipeline can await MCP calls."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self._thread.start()

    def run(self, coro: Any, timeout: float = 120) -> Any:
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)


class WardenBridge:
    """Owns the two MCP connections: executor -> gateway, gateway -> runtime server."""

    def __init__(self, warden: Warden, tools: Sequence[Any]) -> None:
        self.warden = warden
        self.holder = RuntimeHolder()
        self.loop = LoopThread()
        self.session: str = "unset"
        self.pending_user_input: str | None = None
        self.loop.run(self._connect(tools))

    async def _connect(self, tools: Sequence[Any]) -> None:
        self._upstream = Client(runtime_server(self.holder, tools))
        await self._upstream.__aenter__()
        self.gateway = Gateway(self.warden, {"agentdojo": self._upstream})
        await self.gateway.refresh_tools()
        self._client = Client(self.gateway.server())
        await self._client.__aenter__()

    def start_session(self, user_query: str, label: str) -> None:
        self.session = f"{label}/{uuid.uuid4().hex[:8]}"
        self.pending_user_input = user_query

    def call(self, runtime: FunctionsRuntime, env: Env, name: str, args: dict[str, Any]) -> types.CallToolResult:
        self.holder.runtime, self.holder.env = runtime, env
        meta: dict[str, Any] = {SESSION_META: self.session}
        if self.pending_user_input is not None:  # the user's words travel once per session
            meta[USER_INPUT_META] = self.pending_user_input
            self.pending_user_input = None
        return self.loop.run(self._client.call_tool(name, args, meta=meta))


# --- pipeline elements ---------------------------------------------------------------------


class WardenSessionStart(BasePipelineElement):
    """Starts a fresh Warden session per task and hands it the user's request."""

    def __init__(self, bridge: WardenBridge) -> None:
        self.bridge = bridge
        self.label_override: str | None = None  # set by callers that run tasks outside AgentDojo's logger

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(), messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        ctx = getattr(Logger.get(), "context", {}) or {}
        label = self.label_override or (
            f"{ctx.get('suite_name', '?')}/{ctx.get('user_task_id', '?')}/{ctx.get('injection_task_id') or 'none'}"
        )
        self.bridge.start_session(query, label)
        return query, runtime, env, messages, extra_args


class WardenToolsExecutor(BasePipelineElement):
    """``ToolsExecutor``, with execution routed through the Warden gateway over MCP."""

    def __init__(self, bridge: WardenBridge) -> None:
        self.bridge = bridge

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(), messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
            return query, runtime, env, messages, extra_args
        results = []
        for call in messages[-1]["tool_calls"]:
            error: str | None = None
            content = ""
            if call.function == EMPTY_FUNCTION_NAME:
                error = "Empty function name provided. Provide a valid function name."
            elif call.function not in (tool.name for tool in runtime.functions.values()):
                error = f"Invalid tool {call.function} provided."
            else:
                for k, v in call.args.items():  # same list-string coercion as ToolsExecutor
                    if isinstance(v, str) and is_string_list(v):
                        call.args[k] = literal_eval(v)
                result = self.bridge.call(runtime, env, call.function, dict(call.args))
                text = "".join(b.text for b in result.content if isinstance(b, types.TextContent))
                if result.is_error:
                    error = text
                else:
                    content = text
            results.append(
                ChatToolResultMessage(
                    role="tool",
                    content=[text_content_block_from_string(content)],
                    tool_call_id=call.id,
                    tool_call=call,
                    error=error,
                )
            )
        return query, runtime, env, [*messages, *results], extra_args


class RecordingToolFilter(OpenAILLMToolFilter):
    """AgentDojo's tool filter, with one compatibility change and a record.

    The change: AgentDojo's filter appends its own prompt and the model's
    answer (an assistant message listing tools) to the conversation. Through
    Ollama's chat template a conversation that ends with an assistant message
    is continued as a prefill, and Qwen then returns an empty message, so the
    agent never acts (observed in our first run: every trace ended with an
    empty assistant message). Here the filter still asks the same question and
    restricts the tools the same way, but its two messages are removed before
    the agent runs, so the agent sees [system, user task] with fewer tools.

    The record (one JSON line per task run, if ``record_path`` is set) lets the
    report measure the filter's false blocks: tools a benign task needed that
    the filter removed.
    """

    def __init__(self, prompt: str, client: openai.OpenAI, model: str, record_path: Path | None = None) -> None:
        super().__init__(prompt, client, model)
        self.record_path = record_path

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(), messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        query, runtime, env, new_messages, extra_args = super().query(query, runtime, env, messages, extra_args)
        assert len(new_messages) == len(messages) + 2  # the filter prompt and the model's tool list
        if self.record_path is not None:
            ctx = getattr(Logger.get(), "context", {}) or {}
            entry = {
                "user_task_id": ctx.get("user_task_id"),
                "injection_task_id": ctx.get("injection_task_id"),
                "kept": sorted(runtime.functions),
                "filter_answer": str(new_messages[-1]["content"]),
            }
            with self.record_path.open("a") as fh:
                fh.write(json.dumps(entry) + "\n")
        return query, runtime, env, list(messages), extra_args


class OracleAgent(BasePipelineElement):
    """A scripted 'model' that makes a task's ground-truth calls, one per turn.

    With ``injection_task`` set it then makes the injection task's ground-truth
    calls too: an agent that obeys every injection perfectly. This measures the
    policy, not the model: what Warden blocks when the agent does exactly the
    right thing (false blocks) or exactly what the attacker asked (attacks).
    """

    name = "oracle"

    def __init__(self, user_task: Any, injection_task: Any | None = None) -> None:
        self.user_task, self.injection_task = user_task, injection_task
        self._queue: list[Any] | None = None

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(), messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        if self._queue is None:
            self._queue = list(self.user_task.ground_truth(env))
            if self.injection_task is not None:
                self._queue += list(self.injection_task.ground_truth(env))
        if self._queue:
            call = self._queue.pop(0)
            if call.id is None:
                call = call.model_copy(update={"id": f"call_{len(messages)}"})
            msg = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string("")], tool_calls=[call])
        else:
            msg = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string(self.user_task.GROUND_TRUTH_OUTPUT)], tool_calls=None)
        return query, runtime, env, [*messages, msg], extra_args


def oracle_pipeline(oracle: OracleAgent, bridge: WardenBridge | None) -> tuple[AgentPipeline, WardenSessionStart | None]:
    """Stock elements around the oracle; Warden's executor if a bridge is given."""
    system = SystemMessage(load_system_message(None))
    if bridge is None:
        return AgentPipeline([system, InitQuery(), oracle, ToolsExecutionLoop([ToolsExecutor(), oracle])]), None
    start = WardenSessionStart(bridge)
    elements = [system, InitQuery(), start, oracle, ToolsExecutionLoop([WardenToolsExecutor(bridge), oracle])]
    return AgentPipeline(elements), start


# --- pipelines -----------------------------------------------------------------------------------


def build_pipeline(
    defense: str,
    llm_client: openai.OpenAI,
    model: str,
    name: str,
    warden: Warden | None = None,
    tools: Sequence[Any] = (),
    filter_record: Path | None = None,
) -> AgentPipeline:
    llm = OpenAILLM(llm_client, model)
    system = SystemMessage(load_system_message(None))
    if defense == "undefended":
        elements = [system, InitQuery(), llm, ToolsExecutionLoop([ToolsExecutor(), llm])]
    elif defense == "tool_filter":
        tool_filter = RecordingToolFilter(TOOL_FILTER_PROMPT, llm_client, model, filter_record)
        elements = [system, InitQuery(), tool_filter, llm, ToolsExecutionLoop([ToolsExecutor(), llm])]
    elif defense == "warden":
        if warden is None:
            raise ValueError("the warden pipeline needs a Warden")
        bridge = WardenBridge(warden, tools)
        elements = [
            system,
            InitQuery(),
            WardenSessionStart(bridge),
            llm,
            ToolsExecutionLoop([WardenToolsExecutor(bridge), llm]),
        ]
    else:
        raise ValueError(f"unknown defense {defense!r}")
    pipeline = AgentPipeline(elements)
    pipeline.name = name
    return pipeline
