# Modern Denticare PR Review & Security Audit Agent

Domain-specific PR reviewer for Modern Denticare clinic-operations software
(scheduling, patient admin records, inventory, equipment maintenance, billing).
No medical diagnosis logic is in scope.

## Layout

- `config/profiles/modern_denticare.json`: review policy (risk areas, noise suppression, thresholds)
- `pr_reviewer/profiles.py`: Pydantic `ReviewProfile` schema + `load_profile()`
- `pr_reviewer/diff_parser.py`: unified diff -> `FileDiff` / `DiffHunk` / `ChangedLine`, `is_valid_inline_target()`
- `pr_reviewer/context.py`: surrounding lines + enclosing class/function per hunk
- `fixtures/sample_prs/pr_0*/`: `pr.diff`, `repo/` (post-change source), `metadata.json` (planted bugs with exact lines)
- `tests/test_step1_denticare.py`

## Run

    uv sync
    uv run pytest
