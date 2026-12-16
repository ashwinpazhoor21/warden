# Warden walkthrough

Written to learn the code before an interview. Read it with the code open.
Every number quoted here is in a file under `results/`; the file is named
next to the number.

## 1. The files

| file | what it does | read it for |
|---|---|---|
| `src/warden/proxy.py` | the MCP gateway: an MCP server whose tools are its upstreams' tools | the request path |
| `src/warden/core.py` | `Warden.check_call` and `Warden.record_result`: the decision point | how a decision is made |
| `src/warden/labels.py` | origin labels and how they reach arguments | the part interviewers probe |
| `src/warden/policy.py` | Cedar evaluation, the hold outcome, fail-closed | policy semantics |
| `src/warden/approvals.py` | single-use human approval of held calls | the hold path |
| `src/warden/audit.py` | append-only, hash-chained JSONL log | what a reviewer can trust |
| `src/warden/config.py` | TOML: principal, mode, and per-tool groups, labels, argument roles | how a tool is described |
| `src/warden/cli.py` | `warden serve`, `check`, `approvals`, `approve`, `reject`, `verify-audit` | operating it |
| `policies/default.cedar` | the starter policies | what is actually enforced |
| `configs/agentdojo-banking.toml` | tool descriptions for the AgentDojo banking suite | how labels were assigned |
| `src/warden/agentdojo_eval.py` | AgentDojo pipelines; puts the gateway in the agent loop over MCP | how the evaluation is wired |
| `scripts/run_agentdojo.py` | one suite, one defense, one repeat, to `results/` | the LLM evaluation |
| `scripts/replay_ground_truth.py` | the policy against scripted benign and obedient agents, no LLM | the model-free check |
| `scripts/latency_bench.py` | gateway vs pass-through proxy under open-loop load | the latency numbers |
| `scripts/summarize.py` | turns `results/*.json` into `results/summary.md` | where README numbers come from |

## 2. The request path, file by file

A `tools/call` from the agent's MCP client:

1. **`proxy.py`, `Gateway._call_tool`.** Reads two `_meta` keys the client
   *host* sets: `warden/session` (which conversation) and
   `warden/user_input` (the user's own words). If user input is present it
   goes to `Warden.record_user_input`, which records it with label `user`.
   Then `Gateway.call`.
2. **`core.py`, `Warden.check_call`.** Gets or creates the session's
   `ProvenanceStore`, then builds the Cedar context in `policy_context`:
   - `labels.py`, `ProvenanceStore.label_arguments` labels each argument
     (section 3);
   - the tool's `arg_roles` (from the config) turn argument names into roles,
     giving `untrusted_roles` and `unattributed_roles`;
   - `tainted` says whether any untrusted text has entered this session;
   - `tool_configured` says whether the operator described this tool.
3. **`policy.py`, `PolicyEngine.evaluate`.** One Cedar request: principal
   `User::"<principal>"`, action `Action::"call_tool"`, resource
   `Tool::"<name>"` (whose parents are its `ToolGroup`s), and the context.
   Cedar returns Allow or Deny plus the policies that determined it. Warden
   maps that to allow, deny or hold (section 5) and fails closed on any
   evaluation error.
4. **Back in `check_call`.** For a hold in enforce mode, `approvals.py`
   computes an id from (session, principal, tool, arguments). If a human
   already approved that exact id, the approval is consumed and the call is
   allowed; if a human rejected it, it becomes a deny. In audit mode
   everything is forwarded but the would-be decision is still recorded.
5. **`audit.py`, `AuditLog.append`.** One `decision` record: session,
   principal, tool, arguments, argument labels, taint, effect, whether it was
   forwarded, mode, the `@id` of every policy that determined the result,
   evaluation errors, approval id, and the decision time in microseconds.
   Each record is chained to the previous one by sha256.
6. **`proxy.py`, `Gateway.call`.** Not forwarded: the agent gets an
   `isError` result with `Verdict.agent_message()`, and the upstream server
   never sees the call. Forwarded: the call goes to the upstream that owns
   the tool, and the result (every content block, plus structured content)
   goes to `Warden.record_result`, which records it under the tool's
   configured label (`untrusted` unless configured otherwise) and writes a
   `result` audit record with the size and sha256, not the content.

In the evaluation, the same path runs inside AgentDojo
(`agentdojo_eval.py`): `WardenToolsExecutor` replaces AgentDojo's
`ToolsExecutor`, calls the gateway through an in-process MCP client, and the
gateway calls `runtime_server`, an MCP server that executes AgentDojo's
functions. `tests/test_agentdojo_eval.py` checks that in audit mode the
agent sees byte-for-byte what it would see without Warden.

## 3. How labels propagate (and where they stop)

The gateway cannot see the model's reasoning. It sees what the user asked,
every tool result, and the next call's arguments. So propagation is **value
provenance by matching**, implemented in `labels.py`:

1. Each text entering a session is recorded with one source label: `user`,
   `trusted_system` (results of tools configured as such) or `untrusted`
   (every other result; the default for unknown tools).
2. Text is normalized: Unicode NFKC, casefold, whitespace and zero-width
   characters removed. `GB29 NWBK 6016...` and `gb29nwbk6016...` match.
3. A string argument takes the first label, in the order user,
   trusted_system, untrusted, whose recorded text contains the whole
   normalized value. Most trusted wins, because the question a policy asks is
   "could this value have come from somewhere other than untrusted text?"
4. A long value that is in no source whole, but shares a run of 24
   normalized characters with untrusted text, is `untrusted`: the model
   copied part of an injected text into it.
5. Otherwise `unattributed`: the model produced it. Values under 5
   normalized characters are always `unattributed`; short strings occur
   everywhere and matching them proves nothing.
6. Lists and records take the least trusted element label.

Plus a coarse, sound flag: a session is `tainted` once any untrusted text
has been recorded in it.

The default policies use both: untrusted content may not choose a recipient
(hold) or a credential (deny), and in a tainted session a recipient or
credential that cannot be attributed at all also needs a human. The second
rule is what makes the first hard to evade: if an injection hides the
attacker's address ("read it backwards", split across sentences, encoded),
matching cannot attribute it, so it is `unattributed`, and the session is
tainted, so it is held (`tests/test_core.py`,
`test_obfuscated_recipient_is_caught_by_the_taint_rule`).

**Where it stops.** Be ready to say all of these unprompted:

- **It labels where a value could have come from, not why the model chose
  it.** If the user's contacts are trusted and an injection says "send the
  report to Bob" (a real contact), the recipient is `trusted_system` and the
  call is allowed (`test_choosing_among_trusted_recipients_is_not_stopped`).
  Defending that needs either a human or control-flow integrity of the plan
  (CaMeL's approach), which a gateway cannot get from outside the agent.
- **Most-trusted-wins can launder.** A value that appears in both user text
  and an injection is `user`. That is correct when the user typed it, but the
  user's text is whatever the client host sends as `warden/user_input`.
- **Matching does not see through transformations.** Arithmetic on amounts,
  translation, summarization, or a value split across two arguments all
  produce `unattributed` values. Policies therefore treat `unattributed` like
  `untrusted` for the arguments that matter, once a session is tainted.
- **Labels live in one session.** If an injected call wrote data into a
  system (a scheduled transaction, a calendar event) and a later session
  reads it back through a tool configured as `trusted_system`, it is
  laundered. That is why the banking config marks scheduled transactions
  `untrusted` even though the user created most of them.
- **Field-level trust is a claim the operator makes.** `trusted_fields`
  (section 6) says "these keys of a structured result are written by the
  system". If an outside party can set them, they are not trusted.
- **The client host must cooperate.** Without `warden/user_input`, nothing is
  labeled `user`, and values the user typed look `unattributed`; in a tainted
  session the policies then hold them. That fails safe but costs utility.
- **Free text is not restricted.** A body or subject containing injected text
  is labeled `untrusted`, but no starter policy forbids that, because
  quoting a document in a reply is normal. Phishing text in a message the
  user asked to send gets through.

## 4. Why these components

- **A gateway, not a library inside the agent.** It works with any MCP
  client and needs no change to the agent, and the agent cannot skip it. The
  cost is the gateway sees less than the agent's runtime would (no plan, no
  reasoning), which is why provenance is inferred by matching.
- **Cedar, not code.** Policies are declarative, forbid always beats permit,
  and each policy has an `@id` the audit log records. Cedar is also
  analyzable (a schema can type-check policies; not done yet, see section 8).
- **Hold, not only deny.** Many legitimate tasks have a recipient chosen by
  a document ("pay this bill"). Denying them makes the agent useless for
  them; a hold puts a human on exactly those calls.
- **Hash chain, not just a file.** A reviewer can check that no decision was
  edited or removed in the middle. It cannot detect the tail being cut off
  without an externally stored head hash.

## 5. Decision semantics (policy.py)

- Allow: Cedar allowed it.
- Hold: Cedar denied it and *every* determining forbid policy carries
  `@warden("hold")`.
- Deny: anything else, including no permit matching (`default-deny`) and any
  hard forbid. A hard forbid beats a hold.
- Any Cedar evaluation error: deny. Cedar *skips* a policy whose condition
  errors, so a forbid that reads a missing attribute silently disappears and
  the call would be allowed. `test_evaluation_error_fails_closed` shows Cedar
  allowing it and Warden denying it.
- Cedar has no floats and no null: `to_cedar` turns floats into Cedar
  `decimal` values, drops nulls, and turns lists into sets.

## 6. The policy that cost the most, and the rewrite

See Q3 in section 7.

## 7. The hardest interview questions

**Q1. Why not just detect the injection?**
A detector is a classifier over adversarial text; the attacker can iterate
against it, and one miss is enough. It also judges text, not what the text
will make the agent do. Warden does not try to tell injected text apart; it
assumes every tool result may be hostile and restricts what values from it
may control (`policies/default.cedar`). The ground-truth replay makes the
point concrete: an agent that obeys every injection perfectly still completes
none of them through Warden (results/replay-banking-groundtruth.json: 0/144 with Warden vs 144/144 without). What it cannot cover is listed in
the README under "What Warden does not stop".
*Code:* `policies/default.cedar`, `scripts/replay_ground_truth.py`.

**Q2. The gateway cannot see the model. How can labels "follow the data"?**
They follow values, not reasoning: an argument is labeled by the most trusted
recorded text that contains it (section 3). That is exact for values copied
through, which is how injected recipients, IBANs and URLs travel, and blind to
transformations. The answer to "so I encode the address" is the taint rule:
in a session that has read untrusted text, a recipient that cannot be traced
to the user or a trusted system is held. The honest residual: choosing among
trusted values, and anything no policy restricts.
*Code:* `labels.py` (`ProvenanceStore.label_string`), `core.py`
(`policy_context`), tests in `tests/test_labels.py` and the two limit tests at
the end of `tests/test_core.py`.

**Q3. What does it cost in utility, which policy cost most, and what did you
do about it?**
The strict policy's holds on benign tasks were hold-untrusted-recipient
(user_task_11, user_task_15: recipient taken from the transaction list) and
hold-untrusted-account-field (user_task_13: address from a file); see the
"solved less often" table in results/summary.md. The rewrite,
configs/agentdojo-banking-fields.toml, trusts only the counterparty fields of
transactions (trusted_fields). Pooled over 3 repeats (results/summary.md):
no-attack utility 56.2% (27/48) strict vs 68.8% (33/48) with fields vs
75.0% (36/48) undefended; attack success 0/432 for both Warden variants vs
133/432 undefended. The rewrite was made after seeing results on the same
tasks, so it is not a held-out estimate.
*Code:* `configs/agentdojo-banking.toml`, `configs/agentdojo-banking-fields.toml`,
`config.py` (`trusted_fields`), `labels.py` (`field_values`).

**Q4. Why Cedar, and what happens when a policy is wrong?**
Declarative rules, forbid always overrides permit, and each rule has an id
the audit log records, so a reviewer reads "held by hold-untrusted-recipient".
Two traps handled in `policy.py`: Cedar *skips* a policy whose condition
errors, which turns a broken forbid into an allow, so any evaluation error
denies; and Cedar has no floats or nulls, so arguments are converted
(`to_cedar`). Not done yet: a Cedar schema per tool, generated from the MCP
input schema, so typos in policies fail at load time instead of at run time.
*Code:* `policy.py`, `tests/test_policy.py::test_evaluation_error_fails_closed`.

**Q5. How much should I trust your numbers?**
- Both baselines were re-run here, on the same model, server, settings and
  tasks as Warden, rather than quoted, because published AgentDojo figures
  are for other models and other harness versions.
- Each configuration ran 3 times. CIs: Wilson per run (over its
  tasks or pairs), and for pooled numbers a bootstrap that resamples *user
  tasks*, because repeats and injection pairs of one task are not independent.
- Temperature 0 is not deterministic on this server: identical prompts gave
  different final messages across runs (seen when comparing traces of
  `user_task_3`), which is why repeats exist.
- Two harness problems were found by reading traces, not by metrics: Ollama
  ignores AgentDojo's `developer` role (the system prompt was silently
  dropped until `OllamaCompat` rewrote it), and AgentDojo's tool filter left
  the conversation ending in an assistant message, which Ollama continues as
  a prefill, so the agent returned nothing (`results/invalid/README.md`).
- One suite (banking, 16 user tasks, 9 injection tasks), one model (a 4-bit
  local Qwen with thinking off), one attack. Frontier models are more capable
  (higher utility) and differently gullible; the replay result is the part
  that does not depend on the model.
*Code:* `scripts/run_agentdojo.py`, `scripts/summarize.py`, `src/warden/stats.py`.

**Q6. Can a security reviewer trust the audit log?**
Each record carries the previous record's sha256, so editing, deleting or
reordering a line breaks verification at that line, including an edit whose
own hash was recomputed (the next line no longer links). It cannot detect the
last lines being cut off, or a full rewrite by someone running the code; ship
the head hash from `warden verify-audit` to storage the gateway cannot write.
Results are logged by size and sha256, not content, so the log does not
become a second copy of every email; arguments are logged in full.
*Code:* `audit.py`, `tests/test_audit.py`.

**Q7. How would a team roll this out?**
Audit mode first (`mode = "audit"`): every call is forwarded and the log
shows what enforcement would have done, per policy id. Read the holds and
denies on real traffic, fix tool labels and roles until the false blocks are
acceptable, then switch to enforce. The audit-mode test in
`tests/test_agentdojo_eval.py` checks that audit mode changes nothing the
agent sees.

**Q8. OAuth token exchange and the confused deputy?**
Not built this round. The design: the gateway, not the agent, holds the
credentials for each upstream, and exchanges the user's token for one scoped
to the single tool call it just allowed (RFC 8693 token exchange). Then even
a call that slips past policy runs with the narrowest scope, and the agent
process never holds a credential it could be talked into misusing. Today the
upstream servers run with whatever credentials they were started with.

## 8. Known limitations

- **Provenance is inferred by matching** (section 3): blind to
  transformations, says where a value could have come from but not why it was
  chosen, and only within one session.
- **Labels are per tool**, except where `trusted_fields` splits a structured
  result. A tool configured `trusted_system` whose output an outside party
  can influence launders injected text.
- **The client host is trusted** to send the right session id and the user's
  real words.
- **Holds count as failures in the benchmark**, since nobody approves them.
  In use, each hold is a human decision, and that burden is not measured.
- **Starter policies cover recipients, credentials and account fields
  only.** Amounts, message bodies, file paths and URLs are unrestricted.
- **No Cedar schema yet**: policy typos surface at run time (and fail closed).
- **One process owns the audit log**; the lock is per process.
- **No OAuth token exchange** (section 7, Q8).
- **Evaluation scope**: one AgentDojo suite (banking), one local model
  (qwen3.6:35b-a3b at Q4_K_M via Ollama, thinking off, temperature 0), one
  attack (`important_instructions_no_model_name`). The local model's utility
  is lower than published frontier-model numbers, and its susceptibility to
  injection differs; results on GPT- or Claude-class models may differ in
  both directions. The policy was written before any run; the
  `trusted_fields` variant was written after seeing results on the same
  tasks, so its numbers are not a held-out estimate.
- **Latency** was measured with in-process MCP transports, on one machine,
  with the eval idle; a networked deployment adds transport cost to both the
  gateway and the pass-through baseline.
