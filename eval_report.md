# Modern Denticare PR Reviewer: Benchmark Report

- Generated: 2026-12-17 09:31 UTC
- Mode: `offline`: Offline deterministic heuristics only (no LLM calls).
- Profile: `modern_denticare` · verifier min_confidence 0.70
- Fixtures: 8 PRs (3 clean), 18 labelled bugs
- Pipeline: diff_parser → context → static_checks → auditor → verifier → github_client (dry-run)

## Summary

| Metric | Overall | Dev | Holdout |
|---|---|---|---|
| Bug detection recall | 88.9% (16/18) | 100.0% (10/10) | 75.0% (6/8) |
| Precision | 84.2% (16/19) | 100.0% (10/10) | 66.7% (6/9) |
| Clean-PR false-positive rate | 0.0% (0/3) | 0.0% (0/1) | 0.0% (0/2) |
| Line-mapping validity | 100.0% (19/19) | 100.0% (10/10) | 100.0% (9/9) |
| Decision accuracy | 100.0% (8/8) | 100.0% (4/4) | 100.0% (4/4) |

_dev_ fixtures were used while building the offline heuristics; _holdout_ fixtures were written and labelled before the reviewer was ever run on them and were not tuned against. Treat holdout numbers as the honest estimate.

## Recall by risk area

| Risk area | Matched | Recall |
|---|---|---|
| `hardcoded_secrets` | 1/1 | 100.0% |
| `off_by_one_none_bugs` | 3/5 | 60.0% |
| `silent_exception_swallowing` | 2/2 | 100.0% |
| `sql_injection_input_validation` | 5/5 | 100.0% |
| `unauthorized_record_mutation` | 3/3 | 100.0% |
| `unsafe_file_command_execution` | 2/2 | 100.0% |

## Per-PR results

| Fixture | Split | Expected | Decision | ✓ | Bugs found | Comments | False positives |
|---|---|---|---|---|---|---|---|
| `pr_01_clinic_sqli` | dev | REQUEST_CHANGES | REQUEST_CHANGES | ✅ | 4/4 | 4 | 0 |
| `pr_02_clinic_missing_auth` | dev | REQUEST_CHANGES | REQUEST_CHANGES | ✅ | 2/2 | 2 | 0 |
| `pr_03_clinic_logic_silent_fail` | dev | REQUEST_CHANGES | REQUEST_CHANGES | ✅ | 4/4 | 4 | 0 |
| `pr_04_clinic_clean_feature` | dev | APPROVE | APPROVE | ✅ | n/a | 0 | 0 |
| `pr_05_clinic_unsafe_export` | holdout | REQUEST_CHANGES | REQUEST_CHANGES | ✅ | 3/3 | 3 | 0 |
| `pr_06_clinic_clean_refactor` | holdout | APPROVE | APPROVE | ✅ | n/a | 0 | 0 |
| `pr_07_clinic_billing_mixed` | holdout | REQUEST_CHANGES | REQUEST_CHANGES | ✅ | 3/5 | 6 | 3 |
| `pr_08_clinic_clean_reminders` | holdout | APPROVE | APPROVE | ✅ | n/a | 0 | 0 |

## Missed bugs

| Fixture | Bug | Location | Risk area | Description |
|---|---|---|---|---|
| `pr_07_clinic_billing_mixed` | PR07-B3 | `denticare_ops/billing.py:65` | `off_by_one_none_bugs` | `while i <= len(lines)` reads lines[len(lines)] and raises IndexError (off-by-one). |
| `pr_07_clinic_billing_mixed` | PR07-B4 | `denticare_ops/billing.py:72` | `off_by_one_none_bugs` | find_patient() returns None for unknown ids and Patient.email is Optional; `.email.lower()` raises AttributeError. |

## Unmatched comments (false positives)

| Fixture | Location | Severity | Source | Title | Confidence |
|---|---|---|---|---|---|
| `pr_07_clinic_billing_mixed` | `denticare_ops/billing.py:55` | high | hybrid | Request parameters reach SQL without validation | 0.70 |
| `pr_07_clinic_billing_mixed` | `denticare_ops/billing.py:60` | high | hybrid | Indexing fetchone() result directly | 0.80 |
| `pr_07_clinic_billing_mixed` | `denticare_ops/billing.py:79` | high | hybrid | Possible None dereference of `row` | 0.80 |

## Posted comments

| Fixture | Location | Severity | Source | Matches | Valid target |
|---|---|---|---|---|---|
| `pr_01_clinic_sqli` | `denticare_ops/appointments.py:52` | critical | static | PR01-B1 | yes |
| `pr_01_clinic_sqli` | `denticare_ops/appointments.py:61` | critical | static | PR01-B2 | yes |
| `pr_01_clinic_sqli` | `denticare_ops/appointments.py:48` | high | hybrid | PR01-B3 | yes |
| `pr_01_clinic_sqli` | `denticare_ops/appointments.py:58` | high | hybrid | PR01-B4 | yes |
| `pr_02_clinic_missing_auth` | `denticare_ops/equipment.py:42` | critical | hybrid | PR02-B1 | yes |
| `pr_02_clinic_missing_auth` | `denticare_ops/equipment.py:62` | critical | hybrid | PR02-B2 | yes |
| `pr_03_clinic_logic_silent_fail` | `denticare_ops/stock.py:36` | high | hybrid | PR03-B1 | yes |
| `pr_03_clinic_logic_silent_fail` | `denticare_ops/stock.py:41` | high | hybrid | PR03-B2 | yes |
| `pr_03_clinic_logic_silent_fail` | `denticare_ops/stock.py:78` | high | hybrid | PR03-B3 | yes |
| `pr_03_clinic_logic_silent_fail` | `denticare_ops/stock.py:85` | high | hybrid | PR03-B4 | yes |
| `pr_05_clinic_unsafe_export` | `denticare_ops/exports.py:18` | critical | static | PR05-B1 | yes |
| `pr_05_clinic_unsafe_export` | `denticare_ops/exports.py:48` | critical | static | PR05-B3 | yes |
| `pr_05_clinic_unsafe_export` | `denticare_ops/exports.py:38` | high | static | PR05-B2 | yes |
| `pr_07_clinic_billing_mixed` | `denticare_ops/billing.py:49` | critical | hybrid | PR07-B1 | yes |
| `pr_07_clinic_billing_mixed` | `denticare_ops/billing.py:57` | critical | static | PR07-B2 | yes |
| `pr_07_clinic_billing_mixed` | `denticare_ops/billing.py:55` | high | hybrid | - | yes |
| `pr_07_clinic_billing_mixed` | `denticare_ops/billing.py:60` | high | hybrid | - | yes |
| `pr_07_clinic_billing_mixed` | `denticare_ops/billing.py:79` | high | hybrid | - | yes |
| `pr_07_clinic_billing_mixed` | `denticare_ops/billing.py:80` | high | static | PR07-B5 | yes |

## Verifier drops

None.

## Method

- A posted comment matches a labelled bug when the path is equal, the line is within the label's tolerance (default ±2), the risk area or category matches, and its severity is at least the label's `min_severity`. Matching is one-to-one, nearest line first.
- Clean-PR false-positive rate counts a clean PR as a false positive if it receives any inline comment. A decision is correct if the payload's `event` is in the label's acceptable decisions (clean PRs accept APPROVE or COMMENT).
- Line-mapping validity re-checks every comment in the GitHub payload against a fresh parse of the fixture diff, independently of the verifier.
