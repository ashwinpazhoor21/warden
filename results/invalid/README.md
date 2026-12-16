# Invalid runs, kept as evidence

`agentdojo-banking-local-qwen3.6-35b-a3b-q4-k-m-tool_filter-t0-seed0.json`:
the first tool-filter run, with AgentDojo's `OpenAILLMToolFilter` unchanged.
It finished 169 task runs in 73 seconds because the agent never acted: the
filter leaves an assistant message (its tool list) at the end of the
conversation, Ollama's chat template continues a trailing assistant message
as a prefill, and Qwen returned an empty message every time. Its 0/144
attack success measures that failure, not the defense. Fixed in
`RecordingToolFilter` (src/warden/agentdojo_eval.py), which keeps the
filter's tool selection and drops its two messages before the agent runs;
the tool-filter results in results/ are from the fixed version.
