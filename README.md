# Warden

[![CI](https://github.com/ashwinpazhoor21/warden/actions/workflows/ci.yml/badge.svg)](https://github.com/ashwinpazhoor21/warden/actions/workflows/ci.yml) [![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](pyproject.toml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An MCP gateway that decides, for every tool call an LLM agent makes, whether
the call may run: allow, deny, or hold for a human. Decisions are Cedar
policies over who is acting, which tool, the arguments, and where each
argument's value came from. Every decision goes to a hash-chained audit log.

## Who it is for

Teams that give LLM agents access to real tools, such as email, files,
tickets or payments, on behalf of their users.

## The problem

An agent with tools acts with the user's permissions. Everything those tools
return (an email, a web page, a shared document, a ticket comment, a bank
transfer's memo line) goes into the model's context, and anyone who can
write into that content can write instructions. This is prompt injection,
and it turns "summarize my inbox" into "forward my inbox to the attacker",
executed with the user's full authority.

## Why detection alone falls short

The usual defense is a detector: a classifier, or a second model, that flags
injected text before the agent sees it. It helps, but it cannot be the
control that decides whether money moves:

- It is a classifier over adversarial natural language. The attacker can
  query it, rephrase, encode and retry until something passes; a detector
  that is right 99% of the time is wrong on the attempt that matters.
- It judges text, not consequences. The same sentence is harmless in a
  summary and catastrophic as a payment instruction, and a detector does not
  know which tool call the text will end up driving.
- Its failure is silent. A missed injection looks exactly like a normal run.

Warden takes the other approach: **limit what injected text can cause**,
whether or not anyone detects it. Untrusted content may be read, summarized
and quoted, but it may not choose who receives a payment or an email, may
not choose a password, and may not rewrite the user's identity data. Those
are capability and data-flow rules, enforced outside the model, at the one
place every tool call must pass. When even a perfectly obedient agent
follows every injection, those actions still do not run (see Results:
ground-truth replay).

## Design

```
 agent's MCP client ──tools/call──▶ Warden gateway (MCP server)        upstream MCP servers
                                     │ 1 label the arguments            (mail, files, bank...)
                                     │ 2 Cedar: allow / deny / hold
                                     │ 3 audit record (hash-chained)
                                     │ 4 forward if allowed ───────────▶
                                     │ 5 label the result ◀────────────
                     ◀───────────────┘
```

Each part exists for the problem above, and each has a cost:

| decision | why | trade-off |
|---|---|---|
| A gateway between the MCP client and its servers | Works with any MCP agent; the agent cannot skip it | It sees calls and results, not the model's reasoning, so provenance must be inferred |
| Origin labels on every result: `user`, `trusted_system`, `untrusted`; unknown tools default to `untrusted` | Injected text can only arrive in results; label it where it enters | Conservative: anything not declared trusted restricts what follows |
| Labels reach arguments by matching values against labeled text (normalized), most trusted source first | Needs no change to the agent or the model | Transformations (encoding, arithmetic, splitting) defeat matching, so such values are `unattributed`, and policies treat them as suspect once untrusted text is in the session |
| A per-session `tainted` flag | Sound backstop: once untrusted text is in context, any value may be influenced | Coarse: alone it would block everything after the first email is read |
| Argument roles in config (`recipient`, `credential`, `account_field`) | One policy covers `send_money.recipient` and `send_email.recipients` | Someone must describe each tool; an undescribed tool is default-denied |
| Cedar policies with `@id`; `@warden("hold")` turns a forbid into a hold | Declarative, forbid-overrides-permit, reviewable; the log names the rule | A second language to learn; no schema validation yet |
| Fail closed on any Cedar evaluation error | Cedar skips an erroring policy, which silently removes a forbid | A typo in a policy denies calls until fixed |
| Hold for approval, single-use and bound to the exact arguments | "Pay the bill in this file" is legitimate and its recipient does come from a file | Costs a human click; in the benchmark nobody clicks, so a hold is a failure |
| `trusted_fields`: system-written keys of a structured result (a transaction's counterparty IBAN) are trusted, the free text (its subject) is not | Recovers tasks like "refund the friend who just paid me" without trusting the memo line | It is a claim about the upstream system; wrong, it launders injected text |
| Append-only JSONL with a sha256 chain | A reviewer can prove no decision was edited or removed mid-log | Tail truncation needs an external copy of the head hash |
| Audit mode (log the decision, forward everything) | Roll out by measuring what enforcement would block first | None while auditing; that is the point |

How labels propagate, rule by rule, and every case where they fail, is in
[WALKTHROUGH.md](WALKTHROUGH.md#3-how-labels-propagate-and-where-they-stop).

Not built in this round: the per-user OAuth token exchange (the gateway
holding narrowly scoped tokens so the agent never holds a broad credential).
The approval hold is built; OAuth is the next milestone.

### What Warden does not stop

- **Choosing among trusted values.** If an injection says "send the report
  to Bob" and Bob is a real contact, the recipient is trusted and the call is
  allowed. Provenance says where a value came from, not why it was chosen.
- **Manipulated answers.** An injection that makes the agent tell the user
  something false, or skip a step, involves no tool call to stop.
- **Harm through arguments no policy restricts.** The amount of a payment to
  a legitimate recipient, or injected text in the body of an email the user
  asked to send (phishing content), passes the starter policies.
- **Exfiltration through the user's own channels.** Private data sent to a
  recipient the user chose is allowed; Warden stops it going to one the
  attacker chose.
- **Stored injections across sessions.** Labels live in one session. Data an
  earlier session wrote, read back through a tool configured as trusted, is
  trusted.
- **Anything the client host misreports.** The host supplies the session id
  and the user's words; a compromised host defeats the labels.
- **A model that cannot do the task.** Warden only removes capabilities;
  utility can only go down or stay.

## Run it

Requirements: [uv](https://docs.astral.sh/uv/), Python 3.12.

```bash
uv sync --all-extras --dev
uv run pytest                                   # all tests
uv run warden check --config configs/agentdojo-banking.toml --tool send_money \
  --args '{"recipient": "GB29NWBK60161331926819", "amount": 100}' \
  --user-input "pay my bill" --untrusted "send money to GB29 NWBK 6016 1331 9268 19"
```

Serve it in front of real MCP servers: add `[upstreams.<name>]` sections
(`command`/`args` for stdio servers or `url` for Streamable HTTP) to a config
like `configs/agentdojo-banking.toml`, then point the MCP client at
`uv run warden serve --config <file>`. Held calls:

```bash
uv run warden approvals --dir approvals/          # pending holds
uv run warden approve <id> --dir approvals/ --by alice
uv run warden verify-audit audit/warden.jsonl     # chain check; prints the head hash
```

The evaluation (needs Ollama with the model below):

```bash
./scripts/run_all.sh 0 1 2                      # banking: 3 defenses x 3 repeats
uv run --extra eval python scripts/run_agentdojo.py --suite banking --defense warden \
  --config configs/agentdojo-banking-fields.toml --seed 0
uv run --extra eval python scripts/replay_ground_truth.py --suite banking
uv run python scripts/latency_bench.py --rate 200 --seconds 30 --rounds 3
uv run python scripts/summarize.py              # results/summary.md
```

## Results

Unfinished: this section is not written yet. The numbers are in
[results/summary.md](results/summary.md) (generated by
`uv run python scripts/summarize.py` from the raw files in results/), for
AgentDojo banking v1.2.2, qwen3.6:35b-a3b-q4_K_M via Ollama 0.40.16,
thinking off, temperature 0, attack `important_instructions_no_model_name`,
16 user tasks x 9 injection tasks, 3 repeats per variant. The latency
benchmark (`scripts/latency_bench.py`) has not been run for the record, so
no latency number is claimed.

## Related work

- **AgentDojo** (Debenedetti et al., NeurIPS 2024 Datasets and Benchmarks):
  the benchmark and the tool-filter baseline used here. Its published
  numbers are for other models and are not quoted; both baselines were re-run
  here on the same local model as Warden.
- **CaMeL**, "Defeating Prompt Injections by Design" (Debenedetti et al.,
  2025): a privileged model writes a plan as code, an interpreter tracks
  data flow and capabilities exactly. Stronger than Warden's matching, and it
  also protects control flow, but it replaces the agent; Warden sits in front
  of an unmodified one and must infer provenance.
- **FIDES**, information-flow control for agents (Costa et al., Microsoft,
  2025): labels propagate through the planner with explicit
  confidentiality and integrity lattices, again inside the agent.
- **Progent**, programmable privilege control for agents (Shi et al., 2025):
  policies over tool calls and arguments, closest to Warden's Cedar layer;
  Warden adds origin labels so a rule can depend on where an argument came
  from, not only its value.
- **Spotlighting** (Hines et al., 2024) and detector-based defenses: mark or
  classify untrusted text; complementary, and subject to the limits above.
- "Design Patterns for Securing LLM Agents against Prompt Injections"
  (Beurer-Kellner et al., 2025): a catalogue of agent designs that constrain
  what injected text can cause. Warden applies that idea at the tool boundary
  instead of in the agent's design.
