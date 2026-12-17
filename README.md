# Modern Denticare PR Review & Security Audit Agent

Domain-specific PR reviewer for Modern Denticare clinic-operations software
(scheduling, patient admin records, inventory, equipment maintenance, billing).
No medical diagnosis logic is in scope.

## Layout

- `config/profiles/modern_denticare.json`: review policy (risk areas, noise suppression, thresholds)
- `pr_reviewer/profiles.py`: Pydantic `ReviewProfile` schema + `load_profile()`
- `pr_reviewer/diff_parser.py`: unified diff -> `FileDiff` / `DiffHunk` / `ChangedLine`, `is_valid_inline_target()`
- `pr_reviewer/context.py`: surrounding lines + enclosing class/function per hunk
- `pr_reviewer/models.py`: shared `Finding` schema
- `pr_reviewer/static_checks.py`: stage 1, deterministic AST/pattern checks on added lines
- `pr_reviewer/auditor.py`: stage 2, `audit_pr()` semantic audit (offline heuristics + optional Anthropic/OpenAI)
- `pr_reviewer/verifier.py`: line verification, evidence grounding, dedup, decision -> `VerifiedReview`
- `pr_reviewer/github_client.py`: GitHub PR Review payload + sender (dry-run by default)
- `pr_reviewer/pipeline.py`: end-to-end `run_review` / `run_fixture`
- `pr_reviewer/webhook_app.py`: FastAPI app (`/health`, `/webhook/github`, `/review/fixture`)
- `fixtures/sample_prs/pr_0*/`: `pr.diff`, `repo/` (post-change source), `metadata.json` (planted bugs with exact lines)
- `tests/test_step1_denticare.py`

## Run

    uv sync
    uv run pytest

## LLM providers (optional)

    uv sync --extra llm
    export ANTHROPIC_API_KEY=...   # or OPENAI_API_KEY=...

Optional overrides: `DENTICARE_LLM_PROVIDER` (anthropic|openai), `DENTICARE_ANTHROPIC_MODEL`
(default `claude-opus-5-5`), `DENTICARE_OPENAI_MODEL`. With no key, no SDK, `offline=True`, or any
provider error, `audit_pr` uses the deterministic offline heuristics.

## Webhook service

    export GITHUB_WEBHOOK_SECRET=...     # required in production; requests without a valid signature get 401
    export GITHUB_TOKEN=...              # read PR diff/files; also needed to post when DENTICARE_DRY_RUN=0
    uv run uvicorn pr_reviewer.webhook_app:app --port 8000

Defaults: `DENTICARE_DRY_RUN=1` (payload built, never posted), `DENTICARE_DB_PATH=.denticare/reviews.sqlite3`,
`DENTICARE_OUTPUT_DIR` (optional, saves dry-run payloads as JSON).

Local review without GitHub:

    curl -s localhost:8000/review/fixture -H 'content-type: application/json' -d '{"fixture":"pr_02_clinic_missing_auth"}'
