---
name: security-review-essentials
description: Use when about to merge or push a PR with changes touching authentication, authorization, cryptography, user input handling, secrets management, database queries, shell-outs, file uploads, redirects or response rendering, or when a human reviewer asks for a security check. Surfaces /security-review and the security-reviewer agent.
skills_version: 1.0
---

# security-review-essentials

This skill documents how to invoke the AI-powered security review delivered by the `security-review` plugin. It tells you *when* to invoke and *what the output means*. The analysis methodology itself lives in the `security-reviewer` agent prompt — do not duplicate it here.

## When to invoke

The plugin supports two scan modes — pick the one that matches the question you are asking.

**Diff mode (default)** answers *"is this change safe to merge?"* Invoke it before any of the following:

- Pushing a PR that touches authentication, authorization, session handling, or password/token handling.
- Pushing a PR that touches cryptography (hashing, signing, encryption, random number generation for security purposes).
- Pushing a PR that touches user input handling, query building, shell-outs, file uploads, redirects, or response rendering.
- Merging code into `main` or any deployment branch when the diff is large enough that a manual security read is impractical.
- A human reviewer asks "did you run a security check on this?"

**Full mode (`--full`)** answers *"what latent issues are in this codebase right now?"* Invoke it for:

- Onboarding the plugin onto an existing repo for the first time — establish a baseline before you start gating PRs.
- Periodic posture checks (quarterly, or on a cron) so latent issues outside the recent diff surface get a regular look.
- Vendoring-in / forking an upstream codebase — review the imported code end-to-end before integrating it.
- Investigating a class-wide concern ("audit our use of cryptography across the repo") where the changed code is not the unit of interest.

### Diff vs. full scan

| Aspect | Diff mode (default) | Full mode (`--full`) |
|---|---|---|
| Question answered | Is this change safe to merge? | What latent issues are in this codebase right now? |
| Input | Working-tree diff against `HEAD` | Tracked files via `git ls-files`, filtered by binary heuristic and a 256 KiB size cap |
| Cost | One agent dispatch | One dispatch per batch of ~10 files (batches may run in parallel) |
| Typical cadence | Per PR | Onboarding, quarterly, or on demand |
| Output schema | Identical — same JSON document | Identical — same JSON document |

### Invocations

> **Use the namespaced form.** Claude Code has a built-in `/security-review` command that does NOT support this plugin's flags. Invoke this plugin as `/stride-security-review:security-review`. (The plugin was renamed from `security-review` to `stride-security-review` in v2.0.0; the rename eliminates the namespace overlap with the built-in.)

```text
# Diff mode (default)
/stride-security-review:security-review                 # all working-tree changes (staged + unstaged) vs HEAD
/stride-security-review:security-review path/to/file    # scope to specific paths
/stride-security-review:security-review --json          # raw JSON output (for piping into tools)

# Full mode
/stride-security-review:security-review --full          # every tracked file in the repo
/stride-security-review:security-review --full lib/     # full scan scoped to a path
/stride-security-review:security-review --full --json   # full scan, raw JSON output
```

`--full` and `--json` compose freely with each other, with path arguments, and with the other flags — the full flag inventory is summarized under Customization below, with `commands/security-review.md` owning the semantics.

## When NOT to invoke

- On a clean working tree in diff mode (no changes against HEAD). The command short-circuits with a single line.
- On an empty enumeration in full mode (e.g., a repo whose tracked files are entirely binaries or oversized). Same short-circuit behavior.
- On docs-only or test-only changes that touch no production paths. The agent will return an empty findings list, but the dispatch cost is not zero.
- As a substitute for routine secure-coding hygiene. The agent is a backstop, not the front line.

## What the agent does

The `security-reviewer` agent (`agents/security-reviewer.md` in this plugin — a ~15 KB core that reads its framework, supply-chain, CI/CD and agentic rule packs from `packs/`, and its considerations, result-file and reproduction rules from `modes/`, only when the input needs them) receives the diff and returns a JSON document with one finding per vulnerability. Vulnerability classes covered: injection, authentication, authorization, data exposure, cryptography, input validation, race conditions, XSS/code execution, insecure configuration, supply chain. For codebases that wire LLMs / AI agents / Model Context Protocol clients into the request flow, five additional MAESTRO-derived classes activate: prompt injection, tool abuse, agent trust boundary, model output execution, vector store poisoning. The agentic classes activate only when the file imports an LLM/agent/MCP SDK — see `packs/agentic.md` (the agentic rule pack) for the per-language detection signals.

The agent operates on **semantic analysis, not pattern matching**. A `grep` hit on `eval(` is not a finding; `eval(user_input)` at a trust boundary is. This is the agent's distinguishing property versus a static analyzer.

The agent is **read-only on the working tree**: it never edits the repository it reviews, not even to restore a file. When reading cannot settle a question it may run one test or snippet inside a temporary copy of the repository (`stride-security-probe.XXXXXX` under the temp directory), in a sandbox that denies network access, writes outside the copy, reads under your home directory and local IPC to outside services (on Linux it hides the Unix sockets under `/run`, `/tmp`, `/var` and your home directory, and runs nothing when a search finds a socket, a named pipe or a second path to your home directory anywhere else, or cannot finish; it shows nothing of the host's filesystem but the system directories, read-only, so a tool installed elsewhere does not start and the agent grades by reading; a bind mount under a system directory of a directory inside your home directory stays readable, and the search runs only once, before the box starts). When that command exits it ends the snippet and removes the copy, before returning: on macOS a process that leaves the snippet's process group, such as one that calls `setsid()` or `setpgid()`, can outlive the command, still inside the sandbox, and on either system a command killed with `SIGKILL` runs no cleanup, so the snippet can keep running and the copy stays behind. The command drops every empty or relative `PATH` entry before it looks up a tool, so no such entry can run a file in the repository or the copy outside the sandbox in a tool's place, and its exit trap looks tools up only in the system directories; an absolute entry inside the repository is still searched, so with one on `PATH` the agent grades by reading, and the command refuses a relative `TMPDIR`. It never runs a command written in the code under review. See the README's *Tools and the working tree*.

## Output shape

Each finding has:

| Field | Meaning |
|---|---|
| `severity` | `critical`, `high`, `medium`, `low`, or `info` — see the agent prompt for assignment rubric |
| `file` / `line` | Source location of the issue |
| `vulnerability_class` | One of the classes listed above, as a snake_case wire value (e.g. `supply_chain`, `prompt_injection`) — the canonical enum value list is owned by the agent prompt (`agents/security-reviewer.md`) |
| `cwe` | Array of CWE-IDs (e.g. `["CWE-89"]`) — stable identifier for triage and dashboards |
| `owasp` | Array of OWASP Top 10 2021 category strings (e.g. `["A03:2021"]`) |
| `description` | What the vulnerability is, what trust boundary is crossed, what the worst realistic outcome is |
| `remediation` | The specific change that fixes it |
| `confidence` | `high`, `medium`, or `low` — how certain the agent is given only the diff context |

A `summary` object reports `files_reviewed` and a per-severity finding count.

## False-positive filter

The agent intentionally suppresses findings whose only impact is generic denial-of-service, generic rate-limiting absence, or generic memory exhaustion — unless those intersect another class (e.g., rate-limiting absence on an authentication endpoint stays in scope under Authentication flaws). This filter exists because experience showed those classes generate noise that drowns out the actionable findings. The one exception is considerations mode: a consideration the task itself lists that names one of these risks ("uploads are size-bounded") is assessed, and its `partial` or `unmitigated` verdict is backed by a finding. Diff and full modes keep the filter unchanged.

If your organization has a stricter policy that wants those classes flagged, extend the agent prompt — do not work around it by ignoring the filter list, because that loses the auditability trail.

## Customization

The command's current flag surface, one line per flag — parsing and full semantics are owned by `commands/security-review.md`, not restated here:

- `--full` — review every tracked file in the repo instead of the diff against HEAD.
- `--json` — raw JSON output for piping into tools.
- `--sarif` — SARIF v2.1.0 output for code-scanning integrations (mutually exclusive with `--json`).
- `--maestro` — classify each finding by MAESTRO agentic-AI threat layer.
- `--rci [N]` — run N additional critique-and-refine passes over the findings; each pass re-sends the considerations, MAESTRO and patches directives, so their output fields survive it.
- `--baseline [path]` — suppress already-acknowledged findings recorded in a baseline file; a finding that backs a partial or unmitigated consideration verdict is never suppressed.
- `--update-baseline` — rewrite the baseline file from the current findings (a distinct flag from `--baseline`).
- `--patches` — emit a surgical-fix diff alongside each finding.
- `--base <ref>` — diff against `<ref>...HEAD` instead of HEAD (PR workflows pass the target branch).
- `--fail-on <severity>` — exit non-zero when findings reach the threshold, or with `--considerations` on any unmitigated verdict (and on a partial verdict no finding backs — such as one the agent's tool budget left unverified — or missing verdicts); this is the CI security gate that blocks merges.
- `--considerations <source>` — verify that a task's security considerations (a file with one per non-empty line, or a single inline string) are mitigated by the diff, adding one mitigated/partial/unmitigated verdict per consideration; diff mode only, ignored under `--full`.

Two further customization knobs:

1. **Scope by path.** Pass paths as arguments to scope the review to a subset of changed files. Useful for monorepos where one team's diff doesn't need review by another team's security baseline.
2. **Extend the agent prompt.** Fork or patch `agents/security-reviewer.md` to add organization-specific vulnerability classes or to tighten/loosen the false-positive filter, or add a rule pack under `packs/`. The output schema is the contract — keep that stable so downstream tooling continues to parse correctly.

## Composing with other workflows

The `--json` flag makes the command pipeable. Other plugins (e.g., a Stride completion hook that wants to gate task completion on a clean review) can dispatch `/stride-security-review:security-review --json`, parse the result, and decide whether to block. The agent does not call out to any external service, so this composition is safe for sensitive repos. A workflow that dispatches the agent directly, as Stride's deep security review does, opens its prompt with the agent's one mode tag, `/security-review invocation, mode: <mode>`, and reads the result from the agent's final message or the `SECURITY_RESULT_PATH` it supplied, never from any other file.

## What this skill does NOT cover

- The actual analysis methodology (in `agents/security-reviewer.md`, with its rule packs in `packs/` and mode rules in `modes/`).
- The command pipeline (in `commands/security-review.md`).
- Output rendering details (in the same command file).

This skill is the *surface* description. Implementation lives in the files referenced above.
