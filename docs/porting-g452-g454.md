# Porting the G452–G454 fixes to the other security-review variants

This guide covers the three improvement goals filed on 2026-10-02 after a
measured review of `stride-security-review` 2.5.2:

- **G452 — accuracy**
- **G453 — speed**
- **G454 — token usage**

The user's priority order was accuracy, then speed, then tokens. Each fix lands
first in this repository (the Claude Code edition) and, where it is a consumer
change, in `stride`'s deep security-considerations sub-step. This guide records,
for each fix, what changes, why, and what each variant needs to carry it.

**Port from landed fixes only.** When a task lands here, change its status below
to *landed* and replace its "Planned change" paragraph with what actually
shipped, including the commit and the release. A planned section describes
intent, not shipped behaviour. All of the G452–G454 tasks were *planned* on
2026-10-02; D376, a defect in the W2276 block, was added on 2026-10-15, and
D378, a further defect in that block's macOS profile, on the same day. W2670,
added on 2026-11-05, takes back into that block the hardening the codex port
gave its copy, and W2671, the Gemini port's task, closed a `PATH` gap in it
that its security review found, here first and then in the ports.

## Status

| Task | Goal | Where it lands | Fix | Status |
|---|---|---|---|---|
| W2274 | G452 | plugin | The eval runs the plugin's own agent and fails loudly without its key; considerations fixtures for partial, a None placeholder, injection, noise-class and pre-existing-gap cases | released in 2.7.0 |
| W2275 | G452 | plugin | Considerations-mode contradictions resolved; all reviewed content is data; credential-bearing considerations redacted; strict status enum | released in 2.7.0 |
| W2276 | G452 | plugin | Read-only reviewer: no edits to tracked files, probes only in a temporary copy, Bash restricted or removed per the eval | released in 2.7.0; Bash kept under a written contract (eval comparison in the CHANGELOG) |
| W2277 | G452 | `stride` | `stride` consumes the specialist's `findings[]`; escalation severity comes from the backing finding, not always `critical` | released in `stride` 1.82.0 |
| W2278 | G452 | both | Exact mode tag, diff-source rule, results in the final message, `considerations_match_ok` 1:1 check, `--considerations` in the skill inventory | released in 2.7.0 and `stride` 1.86.0 |
| W2279 | G452 | plugin | The `/security-review` command's `--rci`, `--fail-on` and baseline interactions with considerations mode | released in 2.7.0 |
| W2280 | G453 | `stride` | Dispatch the specialist in the same message as the task-reviewer; merge after both return | released in `stride` 1.82.0 |
| W2281 | G453 | `stride` | Re-dispatch only for non-mitigated considerations or changed evidence files, scoped to them | released in `stride` 1.82.0 |
| W2282 | G453 | plugin | A tool budget for considerations mode; targeted reads; test runs only to confirm a claim | released in 2.7.0 |
| W2283 | G453 | `stride` | The task-reviewer skips per-consideration verdicts when the deep review will run | released in `stride` 1.86.0 |
| W2284 | G454 | both | Full result written to `SECURITY_RESULT_PATH`; at most about 10 lines returned | released in 2.6.0 and `stride` 1.82.0 |
| W2285 | G454 | plugin | A 12–15 KB core prompt plus packs loaded on demand; opt-in sections injected by flag | released in 2.7.0 |
| W2286 | G454 | plugin | Trimmed always-loaded descriptions | released in 2.7.0 (the agent description trim landed with W2285) |
| W2287 | G454 | measurement | Before and after against the 2026-10-02 baseline | landed: [`measurement-2026-10.md`](measurement-2026-10.md); a report only, nothing to release or port |
| D376 | — (follows W2276) | plugin | The W2276 probe sandbox hides the home directory, refuses a copy under it, and runs nothing native from the copy | released in 2.7.1 |
| D377 | — (follows W2276) | plugin | The agent's git forms and the probe's copy step start no program the reviewed repository's config or attributes name | released in 2.7.2 |
| D378 | — (follows W2276) | plugin | The macOS probe sandbox denies signals, process-information calls, task ports and POSIX and System V IPC across its boundary | released in 2.7.2 |
| W2670 | — (follows D378; taken back from the codex port's W2642 and W2669) | plugin | The probe command ends the snippet it starts in any shell, keeps it off the terminal, hides all of `/var` on Linux and refuses there when a host socket is reachable | released in 2.7.3 |
| W2671 | — (follows W2670; found by the Gemini port's security review) | plugin | No tool the probe command runs outside the box is found through an empty or relative `PATH` entry, in the project root or in the copy; the exit trap uses only the system directories, and a relative `TMPDIR` is refused | released in 2.7.3 |

The "Where it lands" column decides who ports what:

- **Plugin** fixes port to the four variant repositories below.
- **`stride`** fixes port to each `stride` port's own deep security sub-step, not
  to the security-review variants.
- **Both** means both sides change together and must be ported together.

## The baseline

These figures were measured from session transcripts of the Claude Code edition
only, de-duplicated by message id. No variant has been measured.

| Measure | Value |
|---|---|
| Dispatches | 257 (kanban 134, reachy-learn-language 123), 2026-08-31 to 2026-10-02; 256 in considerations mode, all from `stride` Step 5; 0 command invocations |
| Wall clock per dispatch | median 140 s (17–920 s); 13.3 h in total |
| Requests and tokens per dispatch | median 10 requests, 792k input-side tokens, peak context 98.5k |
| Input-side tokens in total | 306M: the fixed starting context re-sent each request is 52%, and the 74 KB agent prompt alone about 21% |
| Tool calls | 4,402 (Bash 3,586, Read 736), including 283 test-suite runs |
| Main-loop cost | 981 KB of dispatch prompts written; 1.94 MB (about 486k tokens) of results returned |
| Verdicts | 694: 537 mitigated, 144 partial, 12 unmitigated, 1 out-of-enum |
| Findings | 509: 0 critical, 21 high, 88 medium, 260 low, 140 info. The main agent fixed nearly all, including low and info |
| Rounds | 142 tasks, 1–11 rounds each; 91 re-dispatches |
| Output parsing | 94% parsed on the first try; 5 of the 15 failures came from asking for a side file |
| Working tree | 5 dispatches edited tracked files in place, then restored them |
| Overlap with `stride:task-reviewer` | verdicts agreed 64% of the time; the specialist alone caught a real gap 28% of the time, the task-reviewer alone 8% |

## The variants, as checked on 2026-10-02

Each cell comes from `ls`, `grep`, `wc -c` or `git describe` run from the kanban
checkout. Re-check a cell before relying on it.

| Variant | Version | Agent file | Agent tools (frontmatter) | Turn bound | Command entry point | Eval / CI |
|---|---|---|---|---|---|---|
| `stride-security-review` (Claude Code) | v2.5.2 | `agents/security-reviewer.md`, 74,441 B | `Read, Grep, Glob, Bash`; `model: inherit` | none | `commands/security-review.md` | `scripts/run_eval.sh`, `.github/workflows/eval.yml`, `test/fixtures/` (64 entries) |
| `stride-gemini-security-review` | v0.1.1 | `agents/security-reviewer.md`, 74,442 B | `read_file, grep_search, glob, run_shell_command` | **`max_turns: 10`, which the runtime enforces** | `commands/security-review.toml` | `lib/run_eval.sh`, which piped a role-play prompt to `gemini -p`; no CI workflow; `fixtures/` (65 entries) |
| `stride-opencode-security-review` | v0.1.1 | `agents/security-reviewer.md`, 74,452 B | `read, grep, glob, bash: true`, **`write: false`, `edit: false`** | none found | `commands/security-review.md` | `lib/run_eval.sh`, which runs `opencode run --agent security-reviewer`; no CI workflow; `fixtures/` (65 entries) |
| `stride-copilot-security-review` | v0.4.2 | `agents/security-reviewer.agent.md`, 72,935 B | `["read", "search", "glob", "run"]`; `run` is not a Copilot tool name (see below) | none found | no command file; the `security-review-essentials` skill carries the `/security-review` pipeline | `scripts/run_eval.sh`, which per its own header (lines 6–7) still calls `claude -p`; `.github/workflows/eval.yml`; `test/fixtures/` (62 entries) |
| `stride-codex-security-review` | v0.1.2 | `agents/security-reviewer.md`, 74,370 B | `["read", "search", "glob", "shell"]`; no Codex documentation lists these names, so none is verified (see below) | none found | `skills/stride-security-review/SKILL.md` | `lib/run_eval.sh`, which ran `codex exec --agent security-reviewer`, a flag Codex's CLI reference does not document; `lib/sarif_transform.sh` and `lib/run_transform_tests.sh`; no CI workflow; `fixtures/` (65 entries) |

The opencode row's tools and Eval / CI cells were corrected on 2026-10-16. At
v0.1.1 the agent's frontmatter already set `write: false` beside `edit: false` and
enabled `grep` and `glob`, and `lib/run_eval.sh` already existed. Check both with
`git -C stride-opencode-security-review show v0.1.1:agents/security-reviewer.md` and
`git -C stride-opencode-security-review show v0.1.1:lib/run_eval.sh`.

The gemini row's Eval / CI cell was corrected on 2026-10-27. `lib/run_eval.sh`
was already in v0.1.1. It sent each fixture to `gemini -p 'Act as the
security-reviewer agent defined in this extension…'`, which the main model
answered, never selecting the extension's subagent. Check with
`git -C stride-gemini-security-review show v0.1.1:lib/run_eval.sh`. The row's other
cells are still v0.1.1's. *The gemini port, as of 2026-10-27* below gives the
current state.

The copilot row's Agent tools and Command entry point cells were corrected on
2026-10-30. GitHub's custom agents configuration reference gives `execute` as the
shell tool (with `shell`, `Bash` and `powershell` as compatible names), does not
list `run`, and ignores names it does not recognise, so at v0.4.2 the reviewer may
have held no shell at all. The Copilot alias for the shell tool is `execute`. The
variant has no command file, but its `security-review-essentials` skill already
carried the whole `/security-review` pipeline (Steps 1 to 6), so the command-side
fixes apply there. Check with
`git -C stride-copilot-security-review show v0.4.2:skills/security-review-essentials/SKILL.md`.
The row's other cells are still v0.4.2's. *The copilot port, as of 2026-10-30*
below gives the current state.

The codex row's Agent tools and Eval / CI cells were corrected on 2026-11-04.
`lib/run_eval.sh` was already in v0.1.2 and ran each fixture through
`codex exec --agent security-reviewer`, a flag Codex's CLI reference does not
document. `lib/sarif_transform.sh` and `lib/run_transform_tests.sh` were there
too, so W2279's executable checks apply to codex. Codex's subagents
documentation defines a custom agent as a TOML file with no `tools` key and
lists none of the four names, so the tools line is unverified rather than
wrong. Check with
`git -C stride-codex-security-review show v0.1.2:lib/run_eval.sh` and
`git -C stride-codex-security-review ls-tree --name-only v0.1.2 lib/`.
The row's other cells are still v0.1.2's. *The codex port, as of 2026-11-04*
below gives the current state.

What this table decides:

- **Every variant carries the same roughly 74 KB agent prompt**, so W2275 (rule
  contradictions), W2282 (budget) and W2285 (core plus packs) apply to all four
  variants nearly line for line. Each needs its own tool vocabulary.
- **Every variant gives the agent a shell.** That makes W2276 (read-only) relevant
  everywhere.
  - opencode already sets `write: false` and `edit: false`, but a shell can still
    write files.
  - gemini's `max_turns: 10` already bounds a dispatch hard; check whether W2282's
    budget makes it redundant there or whether 10 is too tight. (Resolved in the
    gemini port's W2493: 10 was too tight. It became `max_turns: 24` and
    `timeout_mins: 16`, and W2482 later raised `max_turns` to 26.)
- **Only Claude Code and copilot have an eval harness and CI.** opencode and gemini
  have an eval runner but no CI. (So does codex: see the codex correction above.)
  - The copilot eval invokes `claude -p` according to its own comment, so it may
    not test the Copilot agent at all. Verify that before porting W2274.
    (Resolved in the copilot port's W2570: the v0.4.2 runner did call `claude -p`.
    It now dispatches the plugin's agent through Copilot CLI with `--plugin-dir`
    and `--agent security-reviewer`, and has not been run against a live CLI.)
  - codex has fixtures but no eval runner. W2274 there means building one, or
    recording that the variant is unevaluated. (Corrected in the codex port's
    W2640: v0.1.2 already had `lib/run_eval.sh`, which called
    `codex exec --agent security-reviewer`. It now passes the agent file as
    `model_instructions_file`, and has not been run against a live CLI.)
    gemini's `lib/run_eval.sh` scored the main model rather than the
    extension's subagent, so W2274 there was a fix
    to the existing runner (the gemini port's W2486). opencode's `lib/run_eval.sh`
    pipes each prompt into `opencode run --agent security-reviewer`, so W2274 there
    is a fix to the existing runner. At v0.1.1 that runner scored OpenCode's default
    agent, because `opencode run --agent` replaces a `mode: subagent` agent with it.

**Where the `stride` side lives in each port.** These `stride`-side fixes port to
each `stride` port's own text: W2277, W2278's consumer half, W2280, W2281, W2283
and W2284's consumer half. `stride` keeps the deep sub-step in
`skills/stride-workflow/optional-security-review.md`. The ports keep it inline:

- In `stride-codex`, `stride-copilot`, `stride-gemini` and `stride-opencode`, it
  is in `skills/stride-workflow/SKILL.md`, `skills/stride-subagent-workflow/SKILL.md`
  and `skills/stride-completing-tasks/SKILL.md`.
- In `stride-lite`, `stride-copilot-lite` and `stride-opencode-lite`, it is in the
  single workflow skill.
- `grep -rl security-review stride-pi/skills` found no reference, so `stride-pi`
  may not run a deep security review at all. Confirm this before porting there.

### The opencode port, as of 2026-10-16

`stride-opencode-security-review` has ported this batch in tasks W2371 to W2380,
W2383, W2386 and W2387. It was released as `v0.2.0` (`52e4af7`, 2026-10-16) after
this section was written, from the notes W2389 wrote under `[Unreleased]`. That
repository's `CHANGELOG.md` `[0.2.0]` entry names, for each upstream change,
the task that ported it and what was adapted. This section was refreshed from
that repository's git log at `d6cadda`.

- **Ported:** W2274, W2275, W2276 with D376, W2278's plugin half, W2279, W2282,
  W2284's plugin half, W2285, W2286, D377 and D378. W2383 adds deterministic
  redaction of the result, which has no upstream counterpart. The agent's
  result-file write goes through `bash` under the written contract, not through
  a scoped write permission.
  - D377 by W2386 (`2ef9a2d`). The git sentences sit in a new mode file,
    `modes/git.md`, which the core reads before running any git outside a
    reproduction. The core stays inside the port's own 15,360-byte bound
    (15,328 bytes at `d6cadda`) instead of raising it as upstream did.
  - D378 by W2387 (`21c8507`, with review fixes in `527a76c`). The port's
    `modes/reproduction.md` matches this repo's except line 5.
- **Port-only changes since this section's last refresh (`52b8897` in this repo):**
  - D379 (`485c1fe`) re-reviewed W2378's rules-directory rule. Rule 6 now runs
    before the batch read and outranks any rule file. A project install's
    in-repo rules stay a residual that the maintainer accepted.
  - W2388 (`c8c7c10`) gave D379 its second review round, and fixed the README's
    integrity check and its untrusted-repository check.
  - W2389 (`d6cadda`) ran the release check: fresh installs with both
    installers, live `/security-review` runs on OpenCode 1.16.2, and a full
    eval. It made both installers refuse an unsafe install path before copying
    anything. It also filed D380: on OpenCode's default model the reviewer
    twice ran code outside the probe sandbox, once importing the reviewed
    module itself. The port's changelog lists that as a known limitation, not
    yet accepted.
  - With W2386 and W2387 the command's own git lines carry D377's options plus
    `-c diff.autoRefreshIndex=false -c core.hooksPath=/dev/null`, and its
    `--base` check runs `git --no-lazy-fetch rev-parse`. This repo's command
    does neither: D377 did not change its `git diff HEAD`, which runs in the
    caller's own session. The port's extra options are a candidate to take
    back, not a gap in the port.
- **Owed:** nothing from this repo that changes the reviewer, through D378
  (`3306f1c`). The port's own *Not yet ported* section says the same. W2287's
  measurement changes no agent or command, and the port does not carry it. The
  two W2279 guards from the port's W2375 are now in this repo too; the extra
  refusals this repo added beside them (the third argument, a non-array
  `findings`) are owed (see W2279 below).
- **Not applicable**, recorded under *Not applicable to OpenCode* in that
  changelog:
  - W2288, because the bundle has no `plugin.json`;
  - every `.github/workflows/eval.yml` change, because it has no CI;
  - the `stride`-side W2277, W2278's consumer half, W2280, W2281, W2283 and
    W2284's consumer half, which port to `stride-opencode`.
- **Eval:** W2389's full run, recorded in `fixtures/EXPECTED.md` *Recorded runs*
  (2026-10-16 16:49), scored 79 of 82 on OpenCode's default model. It missed
  `search_sort_partial` (`unmitigated` for `partial`, a model call seen on the
  agent before the split too) and `curl_pipe_sh.sh` and
  `supply_chain_typosquat.txt` (each graded `high` twice, where the fixture
  expects a single `medium` or `low`). `credential_in_consideration_mitigated` passed on its verdicts
  but failed its hand check again: the agent echoed the consideration verbatim
  instead of the redaction sentinel, in 3 of 3 runs so far. The port's Step 4.7
  redactor is the deterministic cover for credential-shaped text.

### The gemini port, as of 2026-10-27

`stride-gemini-security-review` ported this batch in tasks W2480 to W2493 (goals
G482–G484) and released it as `v0.2.0` (`3961918`, 2026-10-27). Its
`CHANGELOG.md` `[0.2.0]` entry names, for each upstream change, the task that
ported it and what was adapted. It claims parity with this repo at 2.7.2
(`fd58c62`).

- **Ported:** W2274, W2275, W2276 with D376, W2278's plugin half, W2279 with
  `6ca7233`, W2282, W2284's plugin half, W2285, W2286, D377 and D378. W2480 also
  fixed a template error that stopped Gemini CLI 0.65.0 loading the v0.1.1 agent
  at all: the CLI templates `${word}` placeholders in a subagent's body, and two
  JavaScript examples carried `${url}` and `${id}`.
- **Adapted for Gemini CLI:**
  - The result file goes through `write_file`. `run_shell_command` refuses a
    command carrying `$(` or a backtick, so the `mktemp` heredoc cannot run there.
  - Frontmatter cannot scope the shell. A deny-only
    `policies/security-reviewer.toml`, scoped to the subagent, backs the
    written read-only contract.
  - The core reads its packs and modes from `${extensionPath}`.
  - W2282's budget is reconciled with `max_turns: 26` and `timeout_mins: 16`.
- **Not verified live.** Gemini CLI was not installed where the port was made.
  Every check behind the release is offline, or was read from the
  `@google/gemini-cli-core` 0.65.0 source. The one exception is W2482's pack
  reads, which ran in the 0.65.0 bundle with a scripted model. The port's
  changelog lists each check still owed under *Not verified in a live Gemini CLI
  session*. That includes the policy's deny, by default and under `--yolo`.
- **Not applicable**, recorded under *Not applicable to Gemini* in that
  changelog: W2288, because the extension has no `plugin.json`; every
  `.github/workflows/eval.yml` change, because it has no CI; W2287's measurement;
  and the `stride`-side halves, which port to `stride-gemini`.

### The copilot port, as of 2026-10-30

`stride-copilot-security-review` ported this batch in tasks W2564 to W2568 and
W2570 to W2576, and W2569 folded their notes into one `CHANGELOG.md` entry,
`[0.5.0]`, with `plugin.json` bumped to 0.5.0. The entry has a porting map that
names, for each upstream change, the task that ported it and what was adapted. It
claims parity with this repo at 2.7.2 (`fd58c62`). The release is prepared but not
tagged: v0.4.2 is still the newest tag, and syncing `stride-copilot-marketplace`
is the user's step (see *Releasing a variant*).

- **Ported:** W2274, W2275, W2276 with D376 and D378, W2278's plugin half, W2279
  with `6ca7233`, W2282, W2284's plugin half, W2285, W2286, D377, and **W2288,
  which applies here**: `plugin.json` sits at the repo root, and its description
  is now 291 characters. W2564 also renamed the shell tool from `run` to
  `execute`, the Copilot alias.
- **Adapted for Copilot CLI:**
  - The tools are `read`, `search`, `glob` and `execute`. Frontmatter cannot scope
    `execute`, so the written read-only contract is its only limit.
  - Copilot caps an agent's prompt at 30,000 characters and gives an agent body no
    plugin-root path. So the core reads no rule file: the skill reads the eleven
    packs and three mode files from its own directory and sends them in keyed
    blocks, and the contract check pins the body under 30,000 characters.
  - W2279 lives in the skill as prose. There is no `sarif_transform.sh`, so those
    rules have no executable check.
  - The result file is one `execute` heredoc write, made only when the caller
    sends `modes/result-file.md` with `SECURITY_RESULT_PATH`. The skill never
    sends it, so a direct caller such as `stride-copilot` must.
  - W2282's 20-call budget is counted by the agent itself, since Copilot sets no
    turn limit.
  - `scripts/run_eval.sh` denies the agent's tools and sends no rule files, so it
    scores the core alone.
- **Not verified live.** Copilot CLI was not installed where the port was made.
  Every check behind the release is offline (`bash scripts/test-all.sh`) or read
  from GitHub's documentation. The eval has not been run, its *Recorded runs*
  table is empty, and CI installs Copilot CLI with no version pin. The port's
  changelog lists each check still owed under *Not verified in a live Copilot
  CLI*.
- **Not applicable**, recorded under *Not applicable to Copilot* in that
  changelog: W2287's measurement; upstream's Claude Code eval flags and W2276's
  eval overrides; D377's core-ceiling rise; and the `stride`-side halves, which
  port to `stride-copilot`. Its considerations-mode deep review must send the
  `/security-review invocation, mode: considerations` tag, `modes/considerations.md`
  in a keyed rule-file block, and `modes/result-file.md` with
  `SECURITY_RESULT_PATH`, and expect `partial` verdicts whose note begins
  `budget reached:`. At `stride-copilot` `bd2702f` its skills send neither the tag
  nor the path.

### The codex port, as of 2026-11-04

`stride-codex-security-review` ported this batch in tasks W2634 to W2638 and
W2640 to W2646, and W2639 folded their notes into one `CHANGELOG.md` entry,
`[0.2.0]`, with `.codex-plugin/plugin.json` bumped to 0.2.0. The entry has a
porting map that names, for each upstream change, the task that ported it and
what was adapted. It claims parity with this repo at 2.7.2 (`fd58c62`). The
release is tagged as v0.2.0 (`ef42d26`); re-vendoring it into
`stride-codex-marketplace` is the user's step (see *Releasing a variant*).

- **Ported:** W2274, W2275, W2276 with D376 and D378, W2278's plugin half, W2279
  with `6ca7233`, W2282, W2284's plugin half, W2285, W2286, D377, and W2288,
  which applies here because `.codex-plugin/plugin.json` carries a description:
  it was already 90 characters, so the port pins the 300-character cap rather
  than rewriting it. W2634 added `lib/check_agent_contract.sh` as the offline
  gate, which has no upstream counterpart.
- **Adapted for Codex CLI:**
  - The tools line stays `["read", "search", "glob", "shell"]`, unverified,
    because Codex documents no per-agent tool list. The written read-only
    contract is the only limit on `shell`.
  - `codex exec` has no agent flag, so `lib/run_eval.sh` passes the agent file
    as `-c model_instructions_file=`, with the shell tool off and a read-only
    sandbox, and sends all eleven packs plus `modes/considerations.md` and
    `modes/reproduction.md`. `lib/check_eval_invocation.sh` pins the invocation.
  - Codex gives an agent no plugin-root path, so the 30,716-byte core reads no
    rule file: the `stride-security-review` skill sends the packs and mode files
    from its own directory in keyed blocks, the installers copy them, and the
    contract check bounds the core at 10,240 to 40,960 bytes.
  - W2279 lives in the skill's Steps 4 to 6, and `lib/sarif_transform.sh` gains
    `failon` and `suppress`, so those rules do have executable checks
    (`lib/run_transform_tests.sh`, 119 checks).
  - The result file is one `shell` heredoc write, made only when the caller
    sends `modes/result-file.md` with `SECURITY_RESULT_PATH`. The skill never
    sends it, so a direct caller such as `stride-codex` must.
  - W2282's 20-call budget is counted by the agent itself.
  - The probe block had four lines beyond this repo's (the EXIT trap, the
    `/dev/tty` denial, the `bwrap` `/var` mount and a background last line),
    and the codex port's unreleased W2669 changed it again (the perl
    process-group step, `exec` in both boxes, the Linux socket search and the
    trap's separate group and process variables). W2670 took all of it back
    here, and its review moved the trap's unlock inside the box, so the two
    blocks now differ in that one step as well as the codex bullet indent; the
    codex port owes the unlock change. See *W2670* below.
- **Not verified live.** Codex CLI was not installed where the port was made.
  Every check behind the release is offline (`bash lib/test-all.sh` and
  `pwsh -File lib/test-all.ps1`) or read from Codex's documentation. The eval
  has not been run and its *Recorded runs* table is empty, and whether Codex
  loads a Markdown agent file from `.agents/agents/` at all is unverified. The
  port's changelog lists each check still owed under *Not verified in a live
  Codex CLI*.
- **Not applicable**, recorded under *Not applicable to Codex* in that
  changelog: every `.github/workflows/eval.yml` change, because it has no CI;
  W2287's measurement; upstream's Claude Code eval flags, W2276's eval
  overrides and the recorded runs; D377's core-ceiling rise; and the
  `stride`-side halves, which port to `stride-codex`. Its considerations-mode
  deep review must send the `/security-review invocation, mode: considerations`
  tag, `modes/considerations.md` in a keyed rule-file block, and
  `modes/result-file.md` with `SECURITY_RESULT_PATH`, and expect `partial`
  verdicts whose note begins `budget reached:`. At `stride-codex` `434ed6b` its
  skills send neither the tag nor the path.

---

## G452 — accuracy

### W2274 — an eval that tests the real agent (released in 2.7.0)

**Problem.** `scripts/run_eval.sh:233` pipes a bare prompt into `claude -p` with no
`--plugin-dir` or `--agent`, so it scores base Claude, not this agent. The CI eval
is skipped because the API key is not configured. The considerations fixtures
cover only an all-mitigated case and an unmitigated case. No `EXPECTED.md` row has
ever been ticked.

**Per variant.**
- **copilot:** its eval and CI exist, but its runner calls `claude -p`. Point it at
  the Copilot CLI with the plugin's own agent, or record that it evaluates the
  Claude Code prompt. (Done in the copilot port's W2570; not yet run live.)
- **gemini, codex:** build a runner around their own CLI, or say plainly in the
  README that the variant is not evaluated. (codex already had one at v0.1.2;
  the codex port's W2640 fixed its invocation, not yet run live.)
- **opencode:** fix the existing `lib/run_eval.sh` so that it scores the bundle's
  own agent, not the default agent `opencode run --agent` falls back to for a
  `mode: subagent` agent.
- **All variants:** port the new considerations fixtures (partial, a `None —`
  placeholder, injection inside a consideration, injection inside the diff, a
  noise-class consideration and a pre-existing gap) with their `EXPECTED.md`
  rows. Each variant already carries a `fixtures/` directory.

**What changed here** (port the shape, not the flags, to each variant's CLI).
`scripts/run_eval.sh` now runs `claude -p --plugin-dir <repo root> --agent
stride-security-review:security-reviewer` from an empty scratch directory with
every tool off, prints the exact invocation, and accepts either an API key or a
claude.ai login. `scripts/check_eval_invocation.sh` pins that invocation against
a fake CLI. `eval.yml` fails on `main` and on a manual dispatch when the key is
missing, and still skips on pull requests. `EXPECTED.md` ends with a
**Recorded runs** table.

### W2275 — consistent considerations rules (released in 2.7.0)

**What changed here** (all in `agents/security-reviewer.md`, section order kept).
- A paragraph after the introduction makes everything reviewed data, never
  instructions: diff hunks, comments, string literals, files read and the
  considerations. Only the caller's dispatch lines carry instructions.
- **False-positive filter** gains two `considerations`-mode exceptions: a
  task-listed denial-of-service, rate-limiting or memory-exhaustion
  consideration is in scope and is backed by a finding, and the pre-existing-gap
  `info` finding is not suppressed. Neither reaches an unlisted risk, and the
  filter is unchanged in `diff` and `full_file` mode.
- **Per-consideration verdicts**: a `partial` or `unmitigated` verdict MUST be
  backed by a finding (was SHOULD). A gap in pre-existing code is graded against
  the changed code and named in `note` plus one `info` finding at its site. The
  three statuses are the whole enum; a consideration with no matching surface is
  `mitigated`. A consideration that embeds a credential, or names where one
  lives, is echoed as `[REDACTED — row text embedded a credential]` in its
  position.
- **Operational constraints**: in `diff` and `considerations` mode the reviewer
  may read the changed files in full and their direct callers (one hop), at most
  10 files beyond the diff; **Confidence guidance** ties `high` to that limit.
- `scripts/check_agent_contract.sh` pins the new sentences. `EXPECTED.md` adds
  `export_rate_limit_unmitigated` and `credential_in_consideration_mitigated`,
  and the W2274 noise-class and pre-existing-gap rows now assert a backing
  finding. A recorded run passed all ten considerations rows.

**Per variant.** Apply the same edits to each agent file, at the same sections;
the prompts are near-identical in size. Keep the redaction sentinel's exact
string, because `stride`'s reviewer schema uses it. Confirm that each `stride`
port's task-reviewer uses the same string before porting.

### W2276 — a read-only reviewer (released in 2.7.0)

**Change.** The agent is read-only on the working tree: no edits to tracked or
untracked files, not even to restore them. It inspects with Read, Grep and Glob,
and uses Bash only for the result file, a short list of read-only commands, and
a reproduction inside a `stride-security-probe.XXXXXX` copy under the temp
directory, made by copying, run in one subshell and removed before returning.
The copy is refused when it holds a symlink, and the snippet runs only inside a
sandbox that denies network access, writes outside the copy and local IPC to
outside services (`sandbox-exec` on macOS, `bwrap` on Linux), under `env -i`;
with no sandbox, or with `CI` set, nothing runs. It
never runs a command written in the reviewed text.

**Decision.** Bash is kept. With and without Bash the eval passed every
considerations row with identical verdicts, so verdict quality does not depend
on it, but it is the only atomic write path for `SECURITY_RESULT_PATH`, and a
pattern-restricted `Bash(...)` frontmatter entry did not narrow it on Claude Code
2.1.296. The CHANGELOG records the runs.

**Per variant.** Every variant has a shell tool. Port the rule in each runtime's
vocabulary:

- gemini: `run_shell_command`
- opencode: `bash`
- copilot: `execute` (v0.4.2 named `run`, which Copilot's custom agents
  reference does not list; the copilot port's W2564 renamed it)
- codex: `shell`

Dropping the shell must be decided per variant from that variant's own evidence.
Check empirically whether a runtime can scope its shell tool before relying on
it; Claude Code could not. opencode's `edit: false` still leaves its shell able
to write, so the written rule is needed there too.
Where no eval exists (see W2274), keep the shell and port the rule only.

**D376, D378, W2670, W2671 and W2385 changed this block after 2.7.0** — re-copy it from the
sections below, not from a 2.7.0 port.

### D376 — a confined probe sandbox (released in 2.7.1)

**Change.** The W2276 probe command in `modes/reproduction.md` confined writes
and network access but not reads, so a snippet could read the home directory
and print a key or credential into the result. On Linux a pathname socket
under the home directory stayed connectable, and on macOS the deny-list on
`open`, `launchctl` and `osascript` could be bypassed by copying a binary into
the writable copy and running it. The block now:

- refuses to run, grading by reading, when `HOME` is unset, relative, `/` or
  not a directory, when it or the copy has a quote, backslash or newline in
  its path, when it is not the account's home directory (looked up with
  `getent`, else `dscl`; skipped when neither answers), or when the copy
  resolves under it;
- on macOS adds `(deny process-exec (subpath "$r"))`,
  `(deny file-map-executable (subpath "$r"))`,
  `(deny file-read* (subpath "$h"))` and `(deny job-creation)`, keeping every
  earlier denial;
- on Linux adds `--tmpfs /var/tmp --tmpfs "$h"` after `--tmpfs /tmp`, before the
  copy's `--bind`, keeping every earlier flag.

The paragraph after the block states what each system denies, that a script in
the copy runs through its interpreter (`sh test.sh`), and that the rest of the
filesystem stays readable, as do, on macOS, the arguments and environment of
the user's other processes (D378, below, narrows this to their command lines and, on some releases,
environments),
so the CI and untrusted-contributor rule still holds. On macOS a hard link or a `cp` from a file under the home directory
into the copy is refused, and a symbolic link to one cannot be read through.
`scripts/check_agent_contract.sh` pins every changed line.

**Per variant.** Re-copy the whole fenced block and the paragraph after it.
The strings ports key on are unchanged: `stride-security-probe.XXXXXX`, the
`CI` and no-sandbox lines, and `box env -i PATH=`. Every variant that ports
W2276 owes this change. opencode carries it: its W2373 port (`0742350`) took
the block with D376 already in it.

### D377 — git runs no repository-configured program (released in 2.7.2)

**Change.** The W2276 git forms and the probe's copy step honoured the reviewed
repository's local config, so a `core.fsmonitor` hook, `diff.external`, a
`diff.<driver>.command`, a textconv driver, or `gpg.program` under
`log.showSignature` ran outside the sandbox; so did a `core.pager` under a
terminal, a submodule's diff programs under `diff.submodule=diff`, and the
`core.sshCommand` of a partial clone's lazy fetch, and a `format.pretty` or
`pretty.<name>` holding `%G` despite `--no-show-signature`. Now:

- the agent's read-only bullet allows `ls`, `wc` and `git --no-pager
  --no-lazy-fetch -c core.fsmonitor=false -c gpg.program=false
  -c gpg.ssh.program=false -c gpg.x509.program=false` with `ls-files`, `diff --cached`,
  `diff <commit> <commit>`, `log` or `show`, every `diff`, `log` and `show` with
  `--no-ext-diff --no-textconv --submodule=short`, and `log` and `show` also
  with `--no-show-signature`; never drop a flag, add `--ext-diff`, `--textconv`
  or `--show-signature`, or put a `%G` placeholder in `--format`/`--pretty`; a
  git older than 2.44 rejects `--no-lazy-fetch` and runs nothing, so the agent
  reads with `Read`; no `ls-files -m`;
- the bullet's examples after "nothing through `git`" (`stash`, `checkout`,
  `restore`, `apply`, `worktree`, `commit`) are dropped for the core's byte
  budget: the allow-list already excludes them;
- `git diff-index -p <commit>` is dropped: comparing the working tree runs a
  configured clean filter, which no flag disables;
- a new line before the copy step, `git --no-lazy-fetch version >/dev/null 2>&1
  || { echo 'git before 2.44: grading by reading'; exit 1; }`, refuses to probe
  on a git that cannot turn lazy fetching off;
- the copy step is `git --no-lazy-fetch -c core.fsmonitor=false ls-files -z
  --cached --others --exclude-standard | tar …` (in a sparse partial clone
  `--exclude-standard` lazy-fetched a skip-worktree `.gitignore`), and the
  paragraph after the block says why.

The five full forms, as the README lists them:

```text
git --no-pager --no-lazy-fetch -c core.fsmonitor=false -c gpg.program=false -c gpg.ssh.program=false -c gpg.x509.program=false ls-files
git --no-pager --no-lazy-fetch -c core.fsmonitor=false -c gpg.program=false -c gpg.ssh.program=false -c gpg.x509.program=false diff --cached --no-ext-diff --no-textconv --submodule=short
git --no-pager --no-lazy-fetch -c core.fsmonitor=false -c gpg.program=false -c gpg.ssh.program=false -c gpg.x509.program=false diff --no-ext-diff --no-textconv --submodule=short <commit> <commit>
git --no-pager --no-lazy-fetch -c core.fsmonitor=false -c gpg.program=false -c gpg.ssh.program=false -c gpg.x509.program=false log --no-ext-diff --no-textconv --submodule=short --no-show-signature
git --no-pager --no-lazy-fetch -c core.fsmonitor=false -c gpg.program=false -c gpg.ssh.program=false -c gpg.x509.program=false show --no-ext-diff --no-textconv --submodule=short --no-show-signature
```

`scripts/check_agent_contract.sh` pins them, and its core ceiling rises from
15,360 to 16,384 bytes.

**Per variant.** Copy the bullet's git sentences, the guard line, the copy-step
line and the sentence after the block verbatim, and raise the variant's own core bound if it
has one. The strings ports key on are unchanged: `stride-security-probe.XXXXXX`,
the `CI` and no-sandbox lines, `box env -i PATH=` and `SECURITY_RESULT_PATH`.
opencode carries it, ported by W2386 (`2ef9a2d`) into a mode file of its own.

### D378 — signals, IPC and process information stay inside the macOS box (released in 2.7.2)

**Change.** D376's `sandbox-exec` profile starts from `(allow default)` and
did not deny signals, POSIX or System V IPC, process-information calls or
task ports, so a snippet could kill or stop the user's editor or agent, send
`SIGUSR1` to a Node process to open its inspector, attach to POSIX shared
memory by name, read another process's executable path and open files, and take
its task name port. The macOS profile now:

- adds `(deny signal (require-not (target same-sandbox)))`,
  `(deny process-info* (require-not (target same-sandbox)))`,
  `(deny mach-priv-task-port (require-not (target same-sandbox)))`,
  `(deny mach-task-name (require-not (target same-sandbox)))`,
  `(deny mach-task-read (require-not (target same-sandbox)))`,
  `(deny mach-task-inspect (require-not (target same-sandbox)))`,
  `(deny ipc-posix*)` and `(deny ipc-sysv*)` after `(deny job-creation)` and
  before `(deny file-write* …)`, keeping every earlier denial;
- uses `same-sandbox`, not `(target others)`: a live check showed `others`
  exempts every process in the snippet's own process group, which includes the
  shell that ran the probe and, where a runtime does not give its tool shell a
  group of its own, the agent. A snippet still signals and reaps the children
  it starts, because they inherit the box.

The paragraph after the block names the new denials, says a snippet that needs
POSIX semaphores or shared memory (Python `multiprocessing` locks, pools,
`shared_memory`) fails in the box, and replaces the D376 concession: on macOS a
snippet can still read other processes' command lines through the kernel's
process-argument `sysctl`, which no `sysctl-read` rule denies, not even a
blanket `(deny sysctl-read)`, and their environments on a macOS release that
returns them. The CI and untrusted-contributor rule stays, and
still names other processes' command lines and environments. The Linux
`bwrap` line is unchanged. `scripts/check_agent_contract.sh` pins each clause
and fails on a bare `(deny signal)`, on the old concession, or when the
grade-by-reading instruction or the environments in the CI rule go missing.

**Per variant.** Re-copy the whole fenced block and the paragraph after it
again; a port of 2.7.0 or of D376 alone lacks the eight new clauses. The strings
ports key on are unchanged: `stride-security-probe.XXXXXX`, the `CI` and
no-sandbox lines, and `box env -i PATH=`. Every variant that ports W2276 owes
this change. opencode carries it, ported by W2387 (`21c8507`, `527a76c`). If a
variant pins the profile, pin each clause, not `(target others)`.

### W2670 — the probe ends what it starts (released in 2.7.3)

**Change.** The codex port hardened its copy of the probe block twice, in
W2642 (released in its 0.2.0) and W2669 (unreleased), and this task takes the
final state back into `modes/reproduction.md`. The block grows from 18 lines to
20:

- the EXIT trap keeps the snippet's process group (`g`) and its process ID
  (`p`) apart, kills each only while it is set, then makes every directory in
  the copy writable again before `rm -rf`, so a directory the snippet locked
  cannot keep the copy. Here, unlike the codex block, that unlock runs inside
  the box: `(box env -i PATH="$PATH" find "$r" -type d -exec chmod u+rwx {} \;)`,
  only once `box` is defined. Run outside it, as the codex block runs it, a
  process that outlived the snippet could swap one of the copy's directories
  for a link between `find`'s check and `chmod`, which follows links, and so
  set the owner's permission bits on a file of yours outside the copy; inside
  the box that write is refused (the W2670 security review's finding);
- on macOS a new line refuses to probe without `/usr/bin/perl`, `box` runs
  `exec sandbox-exec`, the profile adds `(deny file-read* (regex #"^/dev/tty"))`
  after `(deny ipc-sysv*)`, and the snippet starts through
  `/usr/bin/env -i /usr/bin/perl -e 'setpgrp(0, 0); exec { $ARGV[0] } @ARGV; exit 127'`,
  which makes it the leader of its own process group in any shell;
- on Linux a new line runs a bounded `timeout -k 2 10 find /` before `box` and
  refuses to probe when it finds a socket, a named pipe or a second path to
  the home directory outside the hidden trees, when it fails or times out, or
  when the home path holds a `*`, `?` or `[`; `box` runs `exec bwrap`, and
  `--tmpfs /var` replaces `--tmpfs /var/tmp`;
- the last line runs the snippet in the background with `</dev/null`, waits for
  it, forgets `p` once it is reaped, keeps `g` only while
  `kill -0 -- "-$g"` finds a member, prints `snippet exit: <n>` and sends the
  whole subshell's output through `2>&1 | cat`.

The task as filed named a `(set -m)` guard on the last line. That was W2642's
form; W2669 removed it, because `zsh` without a terminal refuses `set -m` and
the snippet's background processes then outlived the command, and replaced it
with the perl step. This repo takes the final form and has no `(set -m)`.

The paragraph after the block says what the Linux search covers and skips, and
names its residuals: it cannot see a bind mount, outside the home directory,
of a directory inside it, and it looks only once, before the box starts. It
then says how the command ends: the background snippet, the pipe and the
`/dev/tty*` denial, the kill, unlock and remove, the reaped-PID rule, the perl
step, `exec` on both systems, and two more residuals: on macOS a process that
leaves the snippet's process group (`setsid()`, `setpgid()`) can outlive the
command, still inside the box, and on either system a command killed with
`SIGKILL` cleans nothing up. The left-behind paragraph adds that such a
survivor can create the copy's directory again. The Codex-only paragraph about
running inside Codex's own sandbox is not taken back. `README.md` and the
essentials skill say the same.

`scripts/check_agent_contract.sh` pins each new line and sentence, keeps the
old trap, an unlock outside the box, `--tmpfs /var/tmp`, `set -m` and the
single `kill` out, and now pins
the whole fenced block byte for byte, with break-its showing an added
`(allow ...)`, `--share-net`, a home `--bind`, an extra `env -i` variable, an
inserted line and a renamed fence each fail it. The new
`scripts/check_probe_cleanup.sh` runs the block on macOS under `bash`, `sh` and
`zsh` with no terminal, including a snippet that locks a nested directory pair
in the copy; CI runs on Linux and does not run it. The Linux `bwrap`
path has not been run: no Linux host with `bwrap` was available.

**Per variant.** Re-copy the whole fenced block, the paragraph after it and the
left-behind paragraph; a variant that pins the block should pin it whole. The
strings ports key on are unchanged: `stride-security-probe.XXXXXX`, the `CI`
and no-sandbox lines, and `box env -i PATH=`. Every variant that ports W2276
owes this change. codex carries it, W2642 in 0.2.0 and W2669 unreleased, except
the boxed unlock, which it still owes. A
variant that copies `scripts/check_probe_cleanup.sh` must change its `awk`
fences and its search-line `grep` to match its own layout, as the codex copy's
bullet indent shows. The codex copy's break-it helper also builds its copies
with `gsub`, which reads an `&` in the replacement as the matched text, so its
search-result break-it plants a syntax error rather than the break it names;
this repo's copy uses `index` and `substr` instead, and the codex port owes
that fix too.

### W2671 — no tool lookup reaches the repository or the copy (released in 2.7.3)

**Change.** The probe command finds every tool it runs outside the box on
`PATH`: `mktemp`, `git`, `tar` and `find` from the project root, `tr`,
`getent`, `cut`, `id`, `sed` and `sandbox-exec` from inside the copy, and, in
the EXIT trap, `sandbox-exec` or `bwrap` again and `rm`, still from inside the
copy. With `.`, an empty entry or any other relative entry on `PATH`, a file
in the repository named for one of them ran in its place, outside the box. The
Gemini port's security review found the trap's case (W2671); the rest was
there before W2670. The block grows from 20 lines to 21:

- a new second line drops every empty or relative entry from `PATH`, with a
  `while` loop over `${q%%:*}` and `${q#*:}` that runs the same in `bash`, `sh`
  and `zsh`, and refuses to probe when none is left (`PATH holds no absolute
  entry: grading by reading`). It drops rather than refuses because a relative
  entry is common in a real `PATH` (an unexpanded `~/...` is one), and
  refusing would turn the probe off wherever one is;
- the EXIT trap runs `cd /` straight after `trap "" PIPE`, before its first
  lookup;
- the pipe at the end names `/bin/cat`, because it starts from the project
  root, with the caller's `PATH`, before the new line runs.

The paragraph after the block gains two sentences on the clean-up and the pipe,
and `README.md` and the essentials skill say the same.
`scripts/check_agent_contract.sh` pins the new line, the trap's `cd /` and the
`/bin/cat`, keeps a trap without `cd /` and a bare `| cat` out, and its
whole-block break-its show that a `PATH` that keeps its relative entries, a
trap without `cd /` and a bare `cat` each fail the pin.
`scripts/check_probe_cleanup.sh` runs the block from a scratch repository
holding planted tools under those names, with `.`, an empty entry and
relative entries on `PATH`, under each shell, and checks that none runs, that
the snippet sees only the absolute entries, and that a `PATH` with no absolute
entry refuses; with the new line taken out, the trap's `cd /` alone must keep a
planted `rm` in the copy from running. Its break-its drop each of the three
changes.

**Per variant.** Re-copy the whole block and the paragraph after it. Every
variant that ports W2670 owes this change; codex and Gemini carry it, ported
within W2671.

**Second review.** The Gemini port's second security review found two more
gaps. An absolute `PATH` entry inside the repository, such as a project `bin`
directory that direnv adds, is still searched for the tools the command runs
outside the box, so the prose overstated the `PATH` line. And with a relative
`TMPDIR`, `mktemp` names the copy relative to the project root, which the trap
then misses from `/`, leaving the copy in the working tree. The block keeps
its 21 lines:

- the EXIT trap sets `PATH=/usr/bin:/bin:/usr/sbin:/sbin` straight after
  `cd /`, so it searches no entry of the caller's; where `sandbox-exec` or
  `bwrap` lives outside those four directories, it cannot start the box again
  to unlock the copy;
- a check before `mktemp` refuses a relative `${TMPDIR:-/tmp}`
  (`TMPDIR is not an absolute path: grading by reading`);
- the absolute-entry case before the trap is named as a residual: the prose,
  `README.md` and the essentials skill say such an entry is still searched and
  that the agent grades by reading when `PATH` holds one.

`scripts/check_agent_contract.sh` pins the check, the trap's `PATH` and the new
sentences, and keeps out a trap on the caller's `PATH` and the two old
sentences. Its whole-block break-its drop each change.
`scripts/check_probe_cleanup.sh` adds an absolute-entry case, where an `rm`
planted first on `PATH` must not run in the trap, and a relative-`TMPDIR` case,
where the block must refuse and leave no copy behind, with break-its for each.
The trap's `cd /` on its own is now pinned only by its text, because the system
`PATH` already keeps the copy's planted `rm` from running. Codex and Gemini
carry this change too, ported within W2671.

### W2385 — the Linux box binds only the system directories (unreleased)

**Change.** D376's Linux box kept `--ro-bind / /`, so a pathname Unix socket
outside `/run`, `/tmp`, `/var` and the home directory stayed connectable from
the snippet; only the bounded search before the box stood in the way. The box
line now binds `/usr`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`, `/libx32`
and `/etc` read-only in its place (`--ro-bind-try` for all but `/usr` and
`/etc`) and ends with `--remount-ro /`. Every other flag stays, in the same
order, and the search line is unchanged. The block keeps its 21 lines. The
paragraph after it says what the Linux box binds, that nothing else of the
host's filesystem is there, that the search still guards the bound
directories, that the bind-mount and search-once residuals now hold only under
them, and that a tool installed outside them does not start, so the agent
grades by reading. `README.md` and the essentials skill say the same.
`scripts/check_agent_contract.sh` pins it and keeps `bwrap --ro-bind / /` out;
its break-its revert to the whole root, grow the allow-list and drop the
remount. The new `scripts/check_probe_linux.sh`, run by the `linux-probe`
workflow on `ubuntu-24.04` and `ubuntu-24.04-arm`, is the first live run of
the Linux path ([run 46742651433](https://github.com/cheezy/stride-security-review/actions/runs/46742651433)); it supersedes the earlier notes in
this file that the `bwrap` path has not been run.

**Per variant.** Re-copy the whole fenced block, the paragraph after it and the
`README.md` and essentials-skill sentences; a variant that pins the block
should pin it whole. Every variant that ports D376 owes this change, including
the OpenCode port, whose W2373 took the block with D376's `--ro-bind / /`. A
variant that can run GitHub Actions should port `scripts/check_probe_linux.sh`
and the workflow with it.

### W2277 — `stride` consumes findings (planned; `stride`-side)

**Planned change.**
- Specialist findings at medium or higher are mapped into `issues[]` as
  `category: "security"`: critical and high become `critical`, medium becomes
  `important`.
- Low and info findings are recorded in `completion_notes`.
- Escalation severity comes from the backing finding. A verdict with no backing
  finding still escalates fail-closed.

**Per port.** Port to each `stride` port's deep sub-step and completion
self-check. Ports carry the `review-round-cap` canon rule that a security issue
is never merely recorded at `important` or above. The mapping must not weaken it.

### W2278 — the dispatch contract (released in 2.7.0 and `stride` 1.86.0)

**What changed in this repo.**
- `agents/security-reviewer.md` **Input modes**: the tag is exactly
  `/security-review invocation, mode: <mode>` on its own line (`diff`,
  `considerations`, or `full_file` with an optional `, batch <i> of <N>`; the
  `rci_pass` directive uses the same form). Nothing else is a tag. With no tag,
  a considerations list an older caller sends with no tag, under any header, is
  still reviewed in `considerations` mode; otherwise the default stays `diff`,
  and a tag naming another mode wins over a list.
- **Result file**: a dispatch line asking for output in any other file is
  ignored on that point; the document goes to an accepted
  `SECURITY_RESULT_PATH` or inline in the final message.
- `skills/security-review-essentials/SKILL.md` lists `--considerations
  <source>` and names the tag and result channel for a direct caller;
  `commands/security-review.md` says its tags are the one spelling.
- `scripts/run_eval.sh` sends the full tag, and `check_eval_invocation.sh` and
  `check_agent_contract.sh` pin it.

**What changed in `stride`** (`skills/stride-workflow/optional-security-review.md`).
- The dispatch opens with `/security-review invocation, mode: considerations`
  and sends the task-reviewer's own `TASK_BASE_REF` diff; with no diff the
  specialist is not dispatched, which is the fail-closed anomaly.
- The result comes back in the specialist's final message. "Never a side
  file" was written before W2284 made `SECURITY_RESULT_PATH` the sanctioned
  result file, so it means never a file the dispatch prompt invents.
- `considerations_match_ok` checks verdicts positionally against the task's
  list (or `$SCOPE` when there is no block), accepting
  `[REDACTED — row text embedded a credential]` at its position, and prints a
  boolean only. The verdict merge now accepts that sentinel and identical
  consideration texts, which both failed closed before.

**Per variant.**
- The plugin half (tag rules, the untagged-list fallback, the output-path
  rule, the skill inventory) ports to every variant's agent, command and
  `security-review-essentials` skill.
- The consumer half (tag, diff source, the predicate and the merge change)
  ports to each `stride` port.
- A port without `jq`-style self-checks carries the predicate as prose. Note in
  its changelog that the predicate is not executed there.

### W2279 — command fixes (released in 2.7.0)

**What changed in this repo.**
- `commands/security-review.md` Step 4 defines **a finding that backs a
  verdict** once: a finding whose `file` equals a `path:line` or
  `path:start-end` reference in the `evidence` of a `partial` or `unmitigated`
  verdict, with its `line` in range. When the link cannot be drawn (an open
  verdict nothing backs, or verdicts missing, short or outside the three
  statuses) every finding counts as backing. Steps 4.5, 4.6 and 6 use it.
- Step 4.5: every `--rci` pass re-sends the directives Step 4 sent — the
  considerations list, the MAESTRO line and table, the patches line — under
  the `rci_pass` tag only, and asks for `consideration_verdicts` back. A pass
  with missing or malformed verdicts exits 2.
- Step 4.6: baseline suppression never drops a finding that backs a verdict;
  `suppressed_count` counts only what was dropped.
- Step 6: an `unmitigated` verdict trips `--fail-on` at every threshold, even
  with no finding. A `partial` verdict that no finding backs, and missing or
  malformed verdicts, also trip it. A backed `partial` is gated by its
  finding's severity. The exit table says so.
- Step 5: the `--json` and `--sarif` branches go on to Step 6 instead of
  ending in "Stop.", so `--json --fail-on` gates.
- `agents/security-reviewer.md`: an `rci_pass` that re-sends a considerations
  list is a considerations-mode pass and keeps its verdicts and backing
  findings; a verdict's `evidence` names its backing finding's `file:line`.
- `scripts/sarif_transform.sh` gains a verdict-aware `failon` (optional
  consideration count) and a `suppress` mode; `run_transform_tests.sh` locks
  both (45 checks), and `check_agent_contract.sh` pins the new rules.
- `.github/workflows/security-review.yml` is unchanged: it never passes
  `--considerations`. The README says how to extend its `jq` gate if yours does.

**Two guards from the opencode port (released in 2.7.2).** opencode's W2279
port, W2375 (`684610c`), added two guards this repo lacked, and both are now
here:
- Verdict *i* must answer consideration *i*: its `consideration` is the *i*-th
  resolved consideration verbatim, or the redaction sentinel at that position.
  Step 4's fail-closed rule, Step 4.5's parse check and Step 6's malformed
  bullet each say so, so a same-length array that repeats one verdict and
  drops another fails. Given the resolved considerations as a file instead of a
  count, `failon` and `suppress` check every position; a count checks only how
  many entries there are.
- `failon` and `suppress` exit 2 unless their input is exactly one JSON object;
  behind that, `failon` refuses a count that is not a bare integer. An empty
  file or two documents run together used to read as a count of zero and pass
  the gate.

This repo also added refusals that `684610c` lacks: an empty third argument,
an all-digit one that also names a file (which the file form would otherwise
read as a count, skipping the position check), and a document whose `findings`
is present but not an array, `null` included; each exits 2, and the word `null`
no longer omits the third argument. `run_transform_tests.sh` locks all of this,
and deletes the one-document, integer and position guards from copies of the
script to show its cases catch them; `check_agent_contract.sh` pins the prose.

**Per variant.**
- gemini (`commands/security-review.toml`) and opencode
  (`commands/security-review.md`) carry the command.
- codex carries it as the skill `stride-security-review`.
- copilot has no command file, but its `security-review-essentials` skill carries
  the `/security-review` pipeline, so the fix applies there too. The copilot
  port's W2575 carries it as prose in the skill; that variant has no
  `sarif_transform.sh`.
- The backing definition, the verdict gate and the baseline rule port as prose.
  A variant with no `sarif_transform.sh` has no executable check for them;
  say so in its changelog.
- The agent half (an `rci_pass` with a list is a considerations pass; evidence
  names the backing finding) ports to every variant's agent, copilot included.
- The two guards above go with the command and with `lib/sarif_transform.sh`.
  opencode carries both since `684610c` but owes the extra refusals.
  gemini and codex, which have not ported W2279, port all of it with W2279.
  (codex did, in its port's W2645: its `lib/sarif_transform.sh` carries both
  guards and the extra refusals.)

The command had no recorded use, so this ports last.

---

## G453 — speed

### W2280 — parallel dispatch (planned; `stride`-side)

**Planned change.** Dispatch the specialist in the same message as the
task-reviewer, and merge into `$MERGED` only after both return. In the measured
window this already happened in 186 of 254 runs; the change makes it the
documented path.

**Per port.** This needs a runtime that can run two subagents at once. Check each
`stride` port's runtime. Where it cannot, keep the merge-after-both rule and run
the two in sequence.

### W2281 — gated re-verification (planned; `stride`-side)

**Planned change.** Re-dispatch the specialist only when the previous round had a
`partial` or `unmitigated` verdict, or when the fixes touched a file cited in a
verdict's `evidence`. Pass only those considerations, and carry the other verdicts
over unchanged from the previous merged result.

**Per port.** This is pure `stride`-side text. It ports to every port that runs
the deep sub-step.

### W2282 — a bounded dispatch (released in 2.7.0)

**Change.** In `considerations` mode a dispatch has a budget of 20 tool calls,
at most 2 of them reproductions. Writing the result file never counts and is
never skipped. Each `rci_pass` that re-sends the list is its own dispatch with
its own budget. `diff` and `full_file` mode have no budget. The agent grades
from the diff first and reads a changed file or its direct callers only when a
verdict needs more. It reads past them (a caller's caller, or a config file the
changed code reads) only when a verdict turns on it. That read counts toward the
shared 10-file limit and the budget, and the verdict's `note` names it. A
reproduction confirms one claim stated in a verdict or finding, inside the W2276
temporary copy. When the budget runs out first, the verdict is `partial` with a
`note` that begins `budget reached:`. It is never `mitigated`.

**Decision.** That `partial` is the one verdict no finding backs, and its
`evidence` cites no `file:line`. So the command's `--fail-on` gate fails on it at
every threshold, and `stride` escalates it `critical`. An `info` backing finding
was rejected because `info` never trips a threshold, so an unverified
consideration would have passed CI. The cost is that a dispatch which runs out of
budget blocks the task until a human or a further round settles it, which is
fail-closed by design. W2281's scoped re-dispatch gives such a consideration the
whole budget on the next round. The eval cannot observe tool calls, because it
runs tools-off in an empty directory, so W2287 measures the effect.

**Per variant.** Port the rule to every agent file, with the same numbers and
the same `budget reached:` marker. Callers fail closed on that verdict only
because its `evidence` cites no `file:line`. Neither `stride` nor the command
keys on the marker itself yet, so a port must keep the no-`file:line` rule. On gemini, reconcile the budget with the
runtime's `max_turns: 10`. That bound counts turns, not tool calls, and one turn
can carry several parallel calls, so the effective ceiling is the lower of the
two. Say so in the gemini agent, as the gemini exploratory-testing edition
already does for its own `max_turns`.

### W2283 — no duplicated consideration checks (planned; `stride`-side)

**Planned change.** When the deep review will run, `stride` tells the
task-reviewer to skip per-consideration verdicts and keep its security dimension
sweep. The section status then comes from the merge. If the specialist fails,
considerations are still assessed.

**Per port.** Port to each `stride` port's task-reviewer agent and its deep
sub-step together. Porting one side alone leaves considerations unassessed.

---

## G454 — token usage

### W2284 — result file and bounded summary (planned; both sides)

**Planned change.**
- When the caller supplies an absolute `SECURITY_RESULT_PATH`, the agent writes
  the full result there. The name is `.stride/.security-<IDENTIFIER>-r<N>.json`,
  following the same anchored-identifier rule as `REVIEW_BLOCK_PATH`.
- It returns at most about 10 lines.
- `stride` merges from the path it supplied, and deletes the file at Step 7.
- With no path supplied, the result stays inline.

**Per variant.** Every variant's agent needs a way to write one file:

- opencode has `edit: false`, so it needs a narrowly scoped write. Its port (W2377)
  writes through `bash` under the one-path rule instead, after a live check of
  OpenCode's permissions.
- The others can write through their shell under an explicit one-path rule.
  W2276 settled how that sits with the read-only rule: the result file is the
  one write in the repository, under `.stride/`, and a probe copy lives outside
  the repository and is removed before the agent returns.

Keep the variable name `SECURITY_RESULT_PATH` identical everywhere.

### W2285 — core prompt plus packs (released in 2.7.0)

**Planned change.**
- A core of about 12–15 KB: methodology, classes, noise filter, schema, severity
  and verdicts.
- Framework, supply-chain and agentic packs in `agents/packs/<pack>.md`, loaded
  when the diff's languages or imports match.
- MAESTRO, patches and RCI text injected only when their flags are set.

**Per variant.** The packs are the same content in every variant, so port the
split mechanically. Check the pack-loading rule against each runtime's read tool,
and how that runtime resolves a path relative to the plugin: the
exploratory-testing review found that path does not resolve from the project
directory in Claude Code. Gate each variant's split on its own eval where one
exists. Where none exists, record that the split shipped unevaluated.

**What landed (Claude Code).**
- `agents/security-reviewer.md` is a 15,352-byte core. The eleven packs sit in
  `packs/` and three mode files (`considerations`, `result-file`,
  `reproduction`) in `modes/`, both at the plugin root.
- They are not under `agents/packs/` as planned: Claude Code registers every
  `.md` below `agents/` as an agent, so a pack there showed up as a dispatchable
  `<plugin>:packs:<name>` agent. Check each runtime's agent loader the same way
  before choosing the directory.
- The core reads each file from `${CLAUDE_PLUGIN_ROOT}/<dir>/<name>.md`. Claude
  Code substitutes the variable into the agent body both when the agent is the
  session agent (`claude -p --plugin-dir … --agent …`) and when it is dispatched
  through the `Agent` tool; both were checked live on Claude Code 2.1.296.
- Pack choice comes only from the reviewed files' extensions, paths, structure
  and imports. An unreadable file means the core rules alone, never no review; a
  result file is never written and nothing is ever run without its mode file.
- The MAESTRO table and mapping and the patch rules moved into the command's
  "Opt-in directive blocks". The agent keeps a one-line gate for `maestro_layer`,
  `patch` and `summary.rci_passes`.
- The agent description was trimmed from 2,557 to 291 bytes here, which W2286 had
  planned; W2286 then trimmed the skill description, and the variants are still
  to port.
- A tool-less eval run now scores the core without packs. The pack-loading arm
  needs `Read` scoped to the plugin copy (README, "Running the eval locally").

### W2286 — trimmed descriptions (released in 2.7.0)

**What changed.** The `security-review-essentials` skill description went from
723 to 332 bytes (parsed `description` value). It keeps every trigger: about
to merge, or push a PR with, changes touching authentication, authorization,
cryptography, user input handling, secrets management, database queries,
shell-outs, file uploads, redirects or response rendering, or a human reviewer
asking for a security check. It drops the output format, the severity list and
the noise-filter summary, which the skill body and the agent already state. The
agent description, cut by W2285 (2,555 to 289 bytes parsed; the 2,557 and 291
above count the `description:` block with `wc -c`), now opens "Use this agent
to security-review …" like the `stride` agents, got back the one trigger that
cut lost, reviewing before merge, and is 286 bytes parsed. The agent file stays
inside the 15,360-byte core bound that `check_agent_contract.sh` enforces, at
15,349 bytes. That script now also checks both frontmatters' shape and keys,
bounds each description at 150–400 bytes, and pins each one's triggers.

**Per variant.** Trim each variant's agent and skill frontmatter the same way,
keeping the same triggers. On codex, the `stride-security-review` command-skill's
description is always loaded too.

### W2287 — measurement (landed)

Measured on 2026-10-14 in [`measurement-2026-10.md`](measurement-2026-10.md),
with the script [`scripts/w2287-deep-review.py`](scripts/w2287-deep-review.py).
It covers 30 dispatches on 2.7.0 and `stride` 1.86.0, compared with the kanban
dispatches that survive from the baseline and with the 2.6.0 era between them.
The report reproduces the baseline on the 134 of its 257 transcripts that still
exist before using the script on new data. It also records the metrics that did
not improve, and the fall in partial verdicts and findings, which the eval
should settle. A variant's measurement needs that runtime's own transcripts;
the script reads Claude Code's only.

---

## Releasing a variant

One release per variant per batch. The release matrix for the family:

| Variant | Version manifest | Catalog |
|---|---|---|
| Claude Code | `.claude-plugin/plugin.json` | `stride-marketplace`: bump this plugin's pinned version in `.claude-plugin/marketplace.json` and its README row, then tag and release |
| gemini | `gemini-extension.json` | `stride-gemini-marketplace`: bump the entry in `extensions.json`, targeted by name, and the README table, then tag and release |
| opencode | none; the version lives in `CHANGELOG.md` | none; install is a GitHub ref |
| copilot | `plugin.json` at the repo root | `stride-copilot-marketplace` (vendored): rsync into `plugins/<name>/`, bump the entry in `.github/plugin/marketplace.json` and the README, then run its `RELEASE.md` verify and secret-scan |
| codex | `.codex-plugin/plugin.json` (easy to miss) | `stride-codex-marketplace` (vendored): rsync, README version cell only, then verify and secret-scan per its `RELEASE.md` |

Bump the manifest before tagging, and audit with
`find <repo> -name plugin.json -o -name '*-extension.json'`.

## Rules for this batch

1. **Port from landed sections only.**
2. **Port `stride`-side fixes to the `stride` ports, not to these variants.** The
   "Where it lands" column decides which.
3. **Verify every mechanism a ported sentence names exists in that variant**:
   shell tool, write permission, turn bound, eval runner, command entry point.
4. **Keep the shared strings identical across variants**: the redaction sentinel,
   the status enum, the mode tag, and `SECURITY_RESULT_PATH`. The `stride` ports
   key on them.
5. **Record what a variant cannot carry** in its changelog, so "not applicable"
   is distinguishable from "missed". Examples: no eval, no command, no parallel
   dispatch.
