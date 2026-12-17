# Modern Denticare · Autonomous PR Review & Security Audit Agent

An automated pull-request reviewer built for the operations software of **Modern Denticare**, a working
dental clinic: appointment scheduling, patient administrative records, inventory and stock, equipment
maintenance, and billing. It reviews only the lines a PR changes, posts precise inline comments on GitHub,
and stays quiet on clean PRs. It never touches clinical or diagnostic logic.

## What it catches

| Risk | Clinic example | How |
|---|---|---|
| SQL injection & missing input validation | Patient search built with an f-string; date filters never parsed | AST checks + parameter-flow heuristic |
| Unauthorized record changes | Deleting a maintenance log or voiding an invoice with no `require_role`; a role check that runs *after* the write or only on one branch | Function-level semantic audit |
| Silent exception swallowing | `except Exception: pass` around stock decrements or invoice totals | AST check, enriched with which protected tables are left half-written |
| Unsafe command / file operations | `subprocess(..., shell=True)` in backups, upload paths built from user filenames, `eval`, `pickle` | AST checks |
| Hardcoded credentials | S3/SMS/payment keys committed in source | AST + key-format patterns |
| Off-by-one & `None` bugs | `range(len(items) + 1)`, `fetchone()[0]` without a check | Semantic audit |

Style and formatting nitpicks are suppressed by the review profile. They're a linter's job.

## Benchmark (offline mode, no LLM)

From [`eval_report.md`](eval_report.md): 8 fixture PRs, 18 labelled bugs, 3 clean PRs.

| Metric | Overall | Dev fixtures | **Holdout fixtures** |
|---|---|---|---|
| Bug detection recall | 88.9% (16/18) | 100% (10/10) | **75.0% (6/8)** |
| Precision (posted comments that are real bugs) | 84.2% (16/19) | 100% (10/10) | **66.7% (6/9)** |
| Clean-PR false-positive rate | 0% (0/3) | 0% (0/1) | 0% (0/2) |
| Line-mapping validity | 100% (19/19) | 100% | 100% |
| Decision accuracy | 100% (8/8) | 100% | 100% |

*Dev* fixtures were used while building the offline heuristics. *Holdout* fixtures were written and labelled
before the reviewer ever ran on them and were never tuned against, so the holdout column is the honest
estimate. Both holdout misses (a `while i <= len(x)` loop, and `.email` on an `Optional` return) are the
kind of logic bug the optional LLM stage is there to catch.

## How it works

```
 PR diff ──► diff_parser ──► context ──► static_checks ──► auditor ──► verifier ──► github_client
             (hunks, exact   (enclosing   (stage 1: AST     (stage 2:     (line check,   (PR review
              line numbers)   function /   rules on added    function-     grounding,     payload,
                              class)       lines only)       level logic   dedup,         dry-run by
                                                             + optional    decision)      default)
                                                             LLM)
 webhook_app: HMAC-verified GitHub webhook → SQLite idempotency → background review job
 eval:        runs the whole pipeline on every fixture and scores it against tests/eval_labels.json
```

| Module | Role |
|---|---|
| `profiles.py` + `config/profiles/*.json` | Review policy: risk areas, severities, protected tables, noise rules, thresholds |
| `diff_parser.py` | Unified diff → `FileDiff`/`DiffHunk`/`ChangedLine`, `is_valid_inline_target()` |
| `context.py` | Surrounding lines and enclosing class/function source for each hunk |
| `static_checks.py` | Deterministic AST checks, reporting only on added lines |
| `auditor.py` | `audit_pr()`: offline semantic heuristics + optional Anthropic/OpenAI review; never crashes without keys |
| `verifier.py` | Drops comments on non-diff lines or with ungrounded evidence, merges static+LLM duplicates into `hybrid`, applies confidence/noise filters, decides `REQUEST_CHANGES` / `COMMENT` / `APPROVE` |
| `github_client.py` | Builds and (optionally) posts the PR review; turns `APPROVE` into `COMMENT` on self-authored PRs; falls back to body-only on 422 |
| `webhook_app.py` | FastAPI: `/health`, `/webhook/github`, `/reviews/...`, `/review/fixture` |
| `eval.py` | Benchmark: recall, precision, clean-PR FP rate, line validity, decision accuracy |
| `cli.py` | `review`, `eval`, `serve` |

## Quick start

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync                                   # install
uv run pytest                             # run the test suite
cp .env.example .env                      # optional: configure tokens / secrets
```

### Review a PR from the terminal

```bash
# a bundled fixture (path or just its name)
uv run python -m pr_reviewer.cli review --fixture fixtures/sample_prs/pr_01_clinic_sqli --offline

# your own change: a diff plus a checkout of the PR head (for function context)
git diff origin/main...HEAD > change.diff
uv run python -m pr_reviewer.cli review --diff change.diff --repo . --offline

# JSON output (VerifiedReview + GitHub payload), or fail CI on blocking findings
uv run python -m pr_reviewer.cli review --fixture pr_03_clinic_logic_silent_fail --json
uv run python -m pr_reviewer.cli review --diff change.diff --repo . --fail-on-blocking
```

The output shows the decision, each verified inline comment (severity, location, explanation, fix, evidence),
and the findings the verifier dropped, with reasons.

### Run the benchmark

```bash
uv run python -m pr_reviewer.cli eval --offline            # writes eval_report.md
uv run python -m pr_reviewer.cli eval --split holdout
uv run python -m pr_reviewer.cli eval --use-llm             # needs an LLM key, else falls back offline
```

### Start the webhook & review server

```bash
uv run python -m pr_reviewer.cli serve --port 8010          # dry-run: builds reviews, never posts
uv run python -m pr_reviewer.cli serve --port 8010 --live   # posts to GitHub (needs GITHUB_TOKEN)

curl -s localhost:8010/health
curl -s localhost:8010/review/fixture -H 'content-type: application/json' \
     -d '{"fixture": "pr_02_clinic_missing_auth"}'
```

Point a GitHub webhook (content type `application/json`, event **Pull requests**) at `https://<host>/webhook/github`
with the same secret as `GITHUB_WEBHOOK_SECRET`. Each `(repo, PR number, head SHA)` is reviewed exactly once.
Redeliveries are acknowledged as `duplicate`, and failed jobs are retried on the next delivery.

## Review profiles

| Profile | For | Focus |
|---|---|---|
| `modern_denticare` (default) | Clinic operations code | SQL/input validation on patient & appointment lookups, role checks on protected tables (appointments, inventory, maintenance, invoices…), silent failures in stock/billing writes, unsafe backups/exports, secrets, off-by-one/`None` |
| `personal_projects` | General AI/Python repos | Hardcoded API keys, unsafe `subprocess`/`eval`/`pickle`, HTTP calls without timeouts and LLM calls without error handling, broken auth on mutating handlers, silent `except` blocks |

```bash
uv run python -m pr_reviewer.cli review --diff change.diff --repo . --profile personal_projects
```

Profiles are JSON in `config/profiles/`, validated by `ReviewProfile`. Add your own by copying one.

## GitHub Actions

`.github/workflows/pr_review.yml` runs on every pull request (`opened`, `synchronize`, `reopened`):

1. **Tests**: `uv sync --locked` + `uv run pytest`.
2. **Review**: computes `git diff origin/<base>...HEAD`, runs `pr_reviewer.cli review` (skipping
   `fixtures/**` and `tests/**`, which contain deliberately planted bugs), writes the result to the job summary,
   and uploads `review.md`, `review.json`, `review.txt` and `pr.diff` as an artifact.
3. **Post review** runs **only** when the repository variable `DENTICARE_DRY_RUN` is set to `0`. It uses the
   `DENTICARE_GITHUB_TOKEN` secret if present, else the workflow's `GITHUB_TOKEN`.

| Repository setting | Type | Effect |
|---|---|---|
| `DENTICARE_DRY_RUN` | variable | `0` = post inline comments; anything else / unset = summary + artifact only |
| `DENTICARE_PROFILE` | variable | `modern_denticare` (default) or `personal_projects` |
| `DENTICARE_FAIL_ON_BLOCKING` | variable | `1` = fail the check on `REQUEST_CHANGES` |
| `DENTICARE_USE_LLM` | variable | `1` = enable the LLM stage (needs `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` secret) |
| `DENTICARE_GITHUB_TOKEN` | secret | Optional PAT / App token for posting (the workflow token cannot approve PRs) |

PRs from forks get a read-only workflow token, so live posting fails there and is reported in the log.
The dry-run summary still works.

## Configuration (`.env`)

| Variable | Default | Purpose |
|---|---|---|
| `DENTICARE_DRY_RUN` | `1` | `1` builds the review payload only; `0` posts it to GitHub |
| `GITHUB_TOKEN` | – | Read PR diffs/files; post reviews when dry-run is off |
| `GITHUB_WEBHOOK_SECRET` | – | HMAC secret; webhook requests with a bad or missing signature get `401` |
| `GITHUB_TOKEN_LOGIN` / `DENTICARE_SAME_AUTHOR_TOKEN` | – / `0` | Send `COMMENT` instead of `APPROVE` when the token authored the PR |
| `DENTICARE_PROFILE` | `modern_denticare` | Review profile in `config/profiles/` |
| `DENTICARE_BACKGROUND` | `1` | Ack webhooks with `202` and review in a background task |
| `DENTICARE_DB_PATH` | `.denticare/reviews.sqlite3` | Idempotency ledger |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | – | Optional LLM stage (`uv sync --extra llm`, `DENTICARE_USE_LLM=1`); default model `claude-opus-5-5` |

Secrets live only in `.env`, which is git-ignored. See [`.env.example`](.env.example).

## Repository layout

```
config/profiles/          review profiles (JSON, validated by Pydantic)
fixtures/sample_prs/      8 realistic clinic PRs: pr.diff + repo/ snapshot + metadata.json
pr_reviewer/              the package (see table above)
tests/                    unit + end-to-end tests, eval_labels.json ground truth
eval_report.md            latest benchmark report
```

## Scope and limits

- Reviews Python with full AST analysis. Other languages fall back to pattern checks on added lines.
- Offline heuristics recognise common shapes of each bug class. Unusual logic bugs need the LLM stage,
  which has only been exercised with a stubbed client in tests, not benchmarked live.
- GitHub does not let an account approve its own PR. Use a separate bot or GitHub App token to get real approvals.
