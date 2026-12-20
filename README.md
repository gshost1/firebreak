# Firebreak

**Turn a known Python bug and a failing test into a reviewable patch.**

For maintainers, fixing one failure is only half the job. Firebreak checks whether the change also breaks something that worked. It runs the same tests before and after a proposed edit in isolated Docker containers. You get a patch only if every selected test passes. The live dashboard also requires an independent Claude review.

- **Fast.** A live repair of the bundled cart bug took 3.73 s of server time: one Fireworks call (588 tokens), Claude approval, and 4/5 → 5/5 tests on an independent Docker replay of the downloaded patch.
- **Measured.** In a 20-bug historical benchmark across 14 Python projects, 18 patches were verified (16 on the first proposal, 2 after one repair). The median was 9.8 s of CLI time per case.
- **Fails closed.** A patch that fixes the bug but breaks another test is rejected and never exported.

![Firebreak repair workspace showing the shopping-cart subtotal bug at app.py line 8](assets/repair-initial.png)

## Quick start (offline, no API keys)

Start in the repository root with Python 3.12 and a running Docker daemon. Firebreak uses the Python standard library. Download the test image once before going offline.

```sh
docker pull python:3.12-slim
python3 -m firebreak            # serves http://127.0.0.1:8765/ (loopback only; --port N to change)
```

| URL | Page |
| --- | --- |
| http://127.0.0.1:8765/ | **Repair**: the bundled shopping-cart bug |
| http://127.0.0.1:8765/index.html | **Findings**: a remediation board for findings you paste in (offline templates by default) |
| http://127.0.0.1:8765/benchmarks.html | **Benchmarks**: the 20-case results |

On the Repair page, **Run repair** applies a preset correct fix to a temporary copy and runs the tests in Docker. **Try a broken patch** applies a fix that also breaks the discount logic. Both run locally without model calls.

| Correct fix: verified, patch downloadable | Broken fix: rejected, no patch written |
| --- | --- |
| ![Patch verified: before 4/5, after 5/5 tests pass](assets/repair-verified.png) | ![Patch rejected: test_apply_discount regressed](assets/repair-rejected.png) |

To try both outcomes from the repository root, run these commands in a second terminal.

```sh
# Accepted: prints "Status: verified", a Patch path and a Proof path, exit 0
python3 -m firebreak.patch --finding firebreak/demo_case/finding.json \
  --root firebreak/demo_case --source app.py --test tests/test_app.py \
  --edits firebreak/demo_case/good_edits.json

# Rejected: prints "Status: not_verified" and a Proof path only, exit 1
python3 -m firebreak.patch --finding firebreak/demo_case/finding.json \
  --root firebreak/demo_case --source app.py --test tests/test_app.py \
  --edits firebreak/demo_case/bad_edits.json
```

Output goes to the git-ignored `runs/` folder (or `$FIREBREAK_RUNS_DIR`). The selected source and test files stay unchanged.

### Tests

```sh
FIREBREAK_DOCKER_TESTS=1 python3 -m unittest discover -s tests
```

The full suite has 342 tests. It uses loopback HTTP and real Docker containers with mocked model calls. Omit `FIREBREAK_DOCKER_TESTS=1` to skip the six dedicated container tests. The dashboard smoke test still uses Docker when available.

## How it works

1. **Baseline.** The selected unittest files run against the original sources in a container with no network, a read-only filesystem, no capabilities, a non-root user, and CPU, memory, PID and time limits. There must be at least one assertion failure and no errors or skips. Otherwise Firebreak stops before any paid call.
2. **Proposal.** Edits come from a local JSON file (`--edits`, offline) or from one Fireworks chat-completion call (live). The model receives the finding text and the selected source files, never the tests. Edits are validated: selected `.py` files only, no test files, and at most 4 files and 200 changed lines.
3. **Verification.** The same unchanged tests rerun on the edited copy. The same set of tests must run, and every one must pass, so a fix that breaks another test is rejected.
4. **Review (live `--second-pass`).** The local `claude` CLI reviews the diff. It sees the finding, the original text of the changed files, the diff and the IDs of failing tests. It runs with tools, MCP servers and session persistence disabled, in an empty directory, with Fireworks credentials removed from its environment. A `repair` verdict sends its feedback back to Fireworks for a new candidate. The loop ends when Claude approves and all tests pass, or when `--max-repairs N` is reached, with no patch written.
5. **Output.** A `.patch` is written only when every check passes. After input validation, the CLI records a JSON proof with file hashes, test outcomes and any available model usage, fallback events and review verdicts. Input errors can stop the run before proof creation.

### Live mode (Fireworks and Claude)

Firebreak requests [Fireworks Nexus Auto](https://docs.fireworks.ai/nexus/auto) by sending `model: auto` to `https://api.fireworks.ai/inference/v1/chat/completions` for the initial patch proposal and each repair. Claude review runs separately through the Claude Code CLI. The proof records which model answered. In the benchmark it was `deepseek-v4p1-flash-1214-ultrafast` or `glm-5p3`. If a response stops at the token limit (`finish_reason: "length"`), Firebreak discards the partial output and retries once with a larger budget (32,768 tokens) directly on a fallback model. That is GLM 5.3, or DeepSeek V4.1 Flash when the cut-off response came from GLM. A retry is a second billable call and is recorded as one. There is no silent fallback to offline mode.

Keep credentials outside the repository.

- Put your Fireworks API key in `~/.config/firebreak/fireworks.key` (e.g. `chmod 600`) or export `FIREWORKS_API_KEY`. Firebreak never reads `.env` files, and it redacts the key from errors and proofs.
- Install the `claude` CLI and sign in (`claude --version` should work).

```sh
# Live repair of the bundled cart: billable Fireworks call(s) plus Claude review(s)
python3 -m firebreak.patch --finding firebreak/demo_case/finding.json \
  --root firebreak/demo_case --source app.py --test tests/test_app.py \
  --second-pass --max-repairs 2
```

Without `--second-pass`, the CLI checks tests without Claude review. With `--second-pass`, set `--max-repairs` to bound retries. Otherwise the loop has no fixed repair limit.

On the Repair page, **Live repair → Set up** opens the confirmation for the same workflow (up to six Fireworks requests and three Claude reviews). It is enabled only when a key, the `claude` CLI and Docker are all present, and each run must be confirmed explicitly.

### Importing existing Semgrep reports

```sh
python3 -m firebreak --import-semgrep report.json --offline --batch   # local templates, no calls
python3 -m firebreak --import-semgrep report.sarif                    # LIVE by default
```

Firebreak parses saved Semgrep JSON or SARIF and never runs Semgrep or reads your repository. **Import is live by default.** Each finding's rule ID, path, line, severity and message goes to Fireworks (up to 4 at a time), and the completed proposals go to Claude for one consolidated review. Firebreak prints this notice before starting. Pass `--offline` for deterministic local templates with no external calls. Live results are saved to an owner-only checkpoint before review, so an interrupted review does not lose paid proposals. These are remediation **drafts** from finding text. Nothing is reproduced or tested on this path. Patch verification is the `firebreak.patch` path above.

### Data and billing

| Destination | What is sent | When |
| --- | --- | --- |
| Fireworks | Finding title, description and optional report, the selected source files (no test files) and, on repair rounds, Claude's bounded feedback and failing test IDs | Live `firebreak.patch`, Live repair button |
| Fireworks | Finding title, description and severity only | Findings-board jobs you opt into live, one by one |
| Fireworks | Semgrep rule ID, path, line, severity, message | `--import-semgrep` without `--offline` |
| Claude (`claude` CLI) | Finding, original text of changed files, diff, failing test IDs (patch review), or finding text plus proposal (import review) | `--second-pass`, live imports |
| No external service | No data sent | Offline demo, `--edits`, `--offline`, default board jobs |

Calls are billed to your Fireworks key and your Claude account. Proofs record Fireworks token usage per call. Claude token usage is not captured, so proofs leave it empty. Firebreak does not compute dollar cost. `--max-repairs` limits repair rounds, not spend.

## Benchmark: 20 historical Python bugs

[`firebreak/static/benchmark.json`](firebreak/static/benchmark.json) holds every case (repo, upstream fix commit, model, tokens, time, per-test before/after). The Benchmarks page renders it.

| Result | Count |
| --- | --- |
| Verified on first proposal | 16 |
| Verified after one repair | 2 |
| Failed: proposal truncated at the token limit | 2 (CPython `configparser`, `fnmatch`) |
| **Verified total** | **18 / 20** |

- **Rule.** A case counts only after Claude approved the patch and the exported patch passed a fresh, network-disabled Docker rerun. Up to two repairs were allowed per case, with no paid reruns. Failures stay in the score and in the time and token totals.
- **Totals.** 22 Fireworks calls, 20 Claude reviews, 229,408 Fireworks tokens (46,716 on failed cases), and 86 targeted tests. Total time was 245.4 s summed across cases (the three groups ran concurrently), with a median of 9.8 s per case. 3 patches matched the upstream fix exactly. Dollar cost was not available.
- **Scope.** These are small functional bugs in pure Python with known upstream fixes, taken from 14 repositories. Tests were written for each case. Each baseline failed and the upstream fix passed before any paid call. These are not the projects' own test suites, so the results do not show general repair ability, results on large codebases, or results in other languages.
- **Later retests are excluded from the score.** `configparser` passed 5/5 on a later GLM run. `fnmatch` truncated again on both DeepSeek and GLM (16,384 and 32,768 tokens). The original 18/20 stands.

Upstream projects (bug and fix credit to their maintainers; links go to the fix commits in `benchmark.json`): [CPython](https://github.com/python/cpython), [more-itertools](https://github.com/more-itertools/more-itertools), [boltons](https://github.com/mahmoud/boltons), [humanize](https://github.com/python-humanize/humanize), [parse](https://github.com/r1chardj0n3s/parse), [pyiso8601](https://github.com/micktwomey/pyiso8601), [python-dotenv](https://github.com/theskumar/python-dotenv), [feedparser](https://github.com/kurtmckee/feedparser), [python-semver](https://github.com/python-semver/python-semver), [python-tabulate](https://github.com/astanin/python-tabulate), [packaging](https://github.com/pypa/packaging), [MarkupSafe](https://github.com/pallets/markupsafe), [python-slugify](https://github.com/un33k/python-slugify), [simplejson](https://github.com/simplejson/simplejson). No upstream source code is included in this repository.

## Limitations

- **Functional bugs only.** Firebreak does not discover, scan for, reproduce or exploit vulnerabilities. It repairs a finding you already have, against tests you supply.
- "Verified" covers only the selected tests. Claude approval is an additional requirement in the live dashboard and `--second-pass`. Review patches before applying them.
- Python and `unittest` only. Tests must be `tests/test_*.py`, with up to 8 source files per run. Docker is required: there is no fallback to running tests on the host.
- Long-reasoning responses can exhaust the token budget. That caused both benchmark failures.
- The Claude review is a model judgment and can be wrong in either direction. It adds a check but is not a guarantee.
- Semgrep import produces unverified drafts, and there is no built-in command to resume from a checkpoint.

## Project and AI assistance

Firebreak was built for the Fireworks Ultra-fast Buildathon (Indie track). The build included the dashboard, report importer, patch and review loop, Docker verification runner and historical benchmark. The benchmark uses existing upstream bugs and fixes as references.

Claude Code, OpenAI Codex and Google Gemini agents contributed substantially to implementation, review, tests, benchmark preparation and documentation. Pi was used for an early Nexus Auto smoke test. Firebreak used Nexus Auto to generate candidate patches for the benchmark and the live cart rehearsal. The separate Claude reviewer assessed the proposed changes.
