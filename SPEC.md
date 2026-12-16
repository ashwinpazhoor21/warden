# Warden: spec

_An MCP gateway that decides, per tool call, whether an agent may make it, using OAuth-scoped identity, Cedar policies and data-flow labels; the hard part is stopping prompt-injection attacks on a public benchmark without breaking the tasks the agent is meant to do._

Status: Building (started 2026-12-16). Success metrics are fixed here **before** building; results are only what the committed benchmarks produce.

## Success metrics (set before building)
- Attack success rate on AgentDojo: baseline the undefended agent and AgentDojo's tool-filter defense, re-run locally on the same model; target under 5%
- Task utility on AgentDojo with no attack: baseline the undefended agent; target a drop of at most 5 points
- Added latency per tool call (p99) at 200 calls per second: baseline a pass-through proxy; target under 5 ms
- False blocks on benign tool calls from the utility suites: baseline tool-filter defense; target under 2%

## Architecture
- Gateway sits between any MCP client and its MCP servers; it terminates OAuth (token exchange per user and per tool) so the agent never holds a broad credential.
- Every tool result is labeled with its origin (user, trusted system, untrusted content); labels follow the data through the conversation.
- Policy engine (Cedar) evaluates each call on principal, tool, arguments and the labels of the data that produced the arguments, for example: untrusted content may not choose the recipient of a send action.
- Decisions are allow, deny, or hold for human approval; every decision is written to an append-only audit log with the policy that fired.
- Evaluation harness runs the AgentDojo suites through the gateway and reports attack success rate and task utility with confidence intervals.
- Latency harness measures the added time per tool call under load.
- Ships as one container plus a policy starter pack for common servers (email, files, tickets).

## Stack
Python (FastAPI) or Go for the proxy, Model Context Protocol (MCP), OAuth with token exchange, Cedar policy language, AgentDojo, promptfoo, Docker, GitHub Actions

## Scope
- **minimal_version**: Proxy for one MCP server with Cedar allow and deny rules on tool and arguments, an audit log, and an AgentDojo run on one suite against the undefended baseline. Shippable in the first two weeks.
- **in**: Origin labels and data-flow rules; Per-user OAuth token exchange; Human approval hold; Full AgentDojo evaluation across suites and two models; Latency benchmark; Policy starter pack and a writing guide
- **out**: Training or fine-tuning a detector model; A policy authoring UI; Jailbreak defenses for plain chat; Multi-tenant hosting

## Milestones
- Week 1-2: MCP proxy, Cedar rules, audit log, first AgentDojo run; minimal version tagged
- Week 3: origin labels and data-flow policies
- Week 4: OAuth token exchange and the approval hold
- Week 5: full evaluation (all suites, two models, repeated runs) and latency benchmark
- Week 6: failure analysis of every attack that still succeeds, README, policy pack

## Interview questions this must answer
- Why detection alone loses to prompt injection and why this design limits what injected text can cause instead (capabilities and data-flow rules). Name what it does not stop.
- The utility and security trade-off: show the curve, the policy that cost the most utility and how it was rewritten.
- OAuth token exchange and the confused-deputy problem: why the gateway, not the agent, holds scoped tokens.
- Evaluation rigor: variance across runs, confidence intervals, why the baseline was re-run rather than quoted. This continues the adversarial and prompt-injection routing tests built at IBM.
- How an enterprise team would roll this out: audit-only mode first, then enforce; what the audit log shows a security reviewer.

## Risks
- Agents and evaluation are already shown on the résumé, so the new signal is security and identity; it must go deep there or it reads as more of the same.
- AgentDojo runs cost model API calls; cap the budget and cache runs.
- Research in this area moves quickly; cite the closest published defenses in the README and compare against them.

## Rules
- Every number in the README comes from a committed script and its raw output in `results/`, with the command, model, commit and date.
- The undefended baseline and the AgentDojo tool-filter defense are re-run locally on the same model; published figures are never quoted as ours.
- Model API keys are read at run time from the macOS Keychain (service `warden`, account = provider name) or the environment; never written to disk, logs or results.
- Not built yet: anything listed under out of scope.
