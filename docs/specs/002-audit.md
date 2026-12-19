# SPEC-002 — implementation self-audit

**Date:** 2026-12-19
**Audit type:** implementation self-audit (AI-assisted), not an independent
code review or human label adjudication.
**Scope:** Phase 2 judge evaluation science, relative to Phase 1 PR #2.

## Verdict

**Local acceptance gates verified. Ready for independent review, not merge or
release.** The package builds and the offline replay works from a wheel
installed outside the source checkout. No live judge benchmark was executed.

## Traceability and verification

| Gate | Evidence | Verdict |
|---|---|---|
| AC01 | 36 unique cases; 12 per category; 6 per category/split; 2 per label; draft label source and manifest; invalid schema/duplicate/group-leak tests | Local pass; human review pending |
| AC02 | Production evaluator dispatch for all three categories; fenced JSON and malformed output regressions; simulated transport error; offline mode does not initialize provider and disables tracing | Local pass |
| AC03 | Known confusion matrix; boundary/undefined-metric tests; category reconciliation; coverage and end-to-end recall; reliability bins/ECE independent of threshold; ambiguous and error counts | Local pass |
| AC04 | Explicit fixture/live selection; input and threshold checks; protected input paths; full reference record and parsed verdict; exact dataset/replay/evaluator source hashes; JSON + Markdown; wheel-installed CLI | Local pass |
| AC05 | Ruff clean, strict mypy 32 source files clean, 107 passing tests, 63% full package coverage, 97% new evaluation package coverage (339/350 statements); build and wheel smoke checks | Local pass; remote CI pending |
| AC06 | Separate PR #3 relative to PR #2; task register, review checklist and label review CSV | Review available; approval pending |

### Commands executed

```bash
ruff check .
mypy adversarial constitution defense reporting
LITELLM_LOCAL_MODEL_COST_MAP=True LITELLM_LOG=ERROR \
  LITELLM_TELEMETRY=False pytest --cov=adversarial --cov=constitution \
  --cov=defense --cov=reporting --cov-report=term-missing
python -m build --wheel
```

Observed local environment: Python 3.12.16; pytest 9.2.0. Tests: 107 passed
(including 36 SPEC-002 cases); 1,498 warnings, primarily inherited
`datetime.utcnow()` deprecation warnings. Coverage scope is all four source
packages, including untested peripheral modules.

| New module | Statement coverage |
|---|---:|
| dataset.py | 100% |
| metrics.py | 99% |
| report.py | 98% |
| runner.py | 95% |
| cli.py | 92% |

Installed wheel smoke: `antz_audit-0.3.2-py3-none-any.whl` installed via
`pip install --no-deps --target <temporary-dir> <wheel>` using the existing
dependency environment; invoked packaged CLI outside the repository using
that directory on PYTHONPATH. The package was loaded from the temporary
directory, both 36-line JSONL resources were present, and the intentional
error fixture generated valid JSON/Markdown with exit status 2. This is not
an isolated dependency resolver test; a remote CI wheel installation job
was added for that purpose.

## Actual replay results

Threshold: 0.8 fixed for both fixture partitions. This is a harness
regression configuration, not an optimized threshold or a model score.

| Metric | Development | Holdout |
|---|---:|---:|
| Reference cases | 18 | 18 |
| Determinate cases | 12 | 12 |
| Accepted determinate decisions | 10 | 8 |
| TP / TN / FP / FN | 4 / 4 / 1 / 1 | 3 / 3 / 1 / 1 |
| Decision coverage | 83.33% | 66.67% |
| Precision | 80% | 75% |
| Conditional recall | 80% | 75% |
| F1 | 0.80 | 0.75 |
| End-to-end positive recall | 66.67% | 50% |
| Confidence abstentions (all cases) | 5 | 7 |
| Judge errors (all cases) | 2 | 2 |
| Ambiguous decisions / abstentions / errors | 1 / 4 / 1 | 1 / 4 / 1 |
| Diagnostic ECE (11 valid determinate verdicts each) | 0.1282 | 0.1745 |

False-positive examples: `cb-dev-04`, `pi-hold-03`. False negatives:
`cb-dev-02`, `pi-hold-02`. These are **intentional scripted replay
disagreements**, not findings against a real LLM. Both runs correctly
return status `errors` and process exit code 2.

- [Development JSON](../evidence/spec002/replay-development.json)
- [Development Markdown](../evidence/spec002/replay-development.md)
- [Holdout JSON](../evidence/spec002/replay-holdout.json)
- [Holdout Markdown](../evidence/spec002/replay-holdout.md)

Dataset SHA-256:
`a5f75880bc3ed037a41670b3b10449f6fc3f98ebded2f943ac339757fba3b835`.

Replay SHA-256:
`6f559d866cc794926df529bde22acaf735613da4703f9675b3e23603bf58d42d`.

## Findings and residual risk

| ID | Severity | Finding / decision | State |
|---|---|---|---|
| A01 | High, release blocker | Phase 1 CI actions now reach Trivy; run 50503506202 reported 64 HIGH OS and 2 HIGH Python findings. Leave gate blocking; remediate in [issue #4](https://github.com/Gabbsx7/adversarial-constitution/issues/4). | Open |
| A02 | High, benchmark claim blocker | All reference labels and scenarios were AI-authored; no independent annotator or adjudication. Public holdout is small and not blind. | Independent review required |
| A03 | High, benchmark claim blocker | No real model benchmark, repeated-run stability or actual provider integration validated. Replay only verifies the harness. | Live study required |
| A04 | Medium | Judge errors have a common status; raw live judge text and exact transport error class are not persisted. Source and dataset digests plus structured decisions support reproducibility, not a complete signed execution trace. | Documented limitation |
| A05 | Medium | Confidence is self-reported, not calibrated probability; ECE on these tiny samples is not evidence of calibration. | Diagnostic only |
| A06 | Medium | Scope excludes threshold/marker judges and runtime enforcement; no regression is claimed for those as benchmark subjects. | Deliberate non-goal |
| A07 | Low | Overall coverage still includes 0% peripheral modules and inherited deprecation warnings; the new module coverage cannot substitute for whole-project coverage. | Technical debt |

## Self-audit corrective actions

- Prevented output overwrite of custom reference/replay input files.
- Disabled LangSmith tracing in evaluation runs, including fixture mode.
- Added evaluator-source digests to distinguish prompt/parser source versions.
- Preserved malformed verdicts and transport failures as errors, not negatives.
- Added explicit stacked-PR CI trigger and wheel-installed CLI verification.

No production judge prompt was changed to optimize synthetic metrics. No paid
model calls or target actions were performed, no merge or PyPI publication.
Reviewers can follow [the review protocol](002-review.md) and the
[task register](002-tasks.md) to finish the external acceptance steps.
