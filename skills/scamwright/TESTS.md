# Tests: scamwright

Runs of the unit tests and of the cases in `evals/evals.json`, newest first. Changes are in [CHANGELOG.md](CHANGELOG.md), lessons in [LEARNINGS.md](LEARNINGS.md), findings in [RESEARCH.md](RESEARCH.md), the skill in [SKILL.md](SKILL.md). Unit tests: `python -m unittest discover -s tests` in the repository root.

## T-20261222-1
- harness: unittest, Windows 11, Python 3.14. 42 of 42 pass (13 in `tests/test_sw.py`, 29 in `tests/test_known_answers.py`).
- proof that the new tests test something: against the 0.3.0 checker 29 of the 42 fail.
- robustness: 50,000 damaged messages and addresses, no crash (0.3.0 crashed on 812 of 6,000).
- measured on labelled data that is not shipped: see R-20261222-1.
- `trigger-lint`: weakest trigger 0.54, strongest decoy 0.20 (before: not read, no list under `evals`).
- no model run: the eval cases are owed, since the description, SKILL.md and the checker changed.
- led to: C-20261222-1, L-001, L-002

## T-20261220-1
- harness: unittest. 13 of 13 pass (0.3.0, influence levers).

## T-20261118-1
- harness: unittest. 8 of 8 pass (first version). Eval cases written, not run.
