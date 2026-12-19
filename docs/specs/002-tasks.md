# SPEC-002 delivery tasks

Acceptance definitions: [SPEC-002](002-evaluation-science.md#6-tasks-and-acceptance-criteria).

| Task | Scope | Status | Evidence |
|---|---|---|---|
| T01 | Versioned corpus, loader, annotation and review protocol | Local gate verified | 36 balanced draft cases, JSONL, review manifest, validation tests |
| T02 | Production evaluator routing and offline fixture replay | Local gate verified | All three production judges exercised; error, fence and tracing tests |
| T03 | Metrics, confidence bins, category slices, ambiguity and error accounting | Local gate verified | Known-matrix, denominator, ECE, threshold and reconciliation tests |
| T04 | CLI, traceable JSON/Markdown reports, packaging | Local gate verified | Replay evidence; installed wheel smoke test and CLI exit-code tests |
| T05 | Regression suite, local verification, audit record | Local gate verified; CI pending | 107 pytest tests, strict mypy, lint, installed wheel; [audit](002-audit.md) |
| T06 | Separate PR and review checklist | Ready for reviewer; pending approval | PR #3 stacked on PR #2; [review protocol](002-review.md) |

## External/release follow-up

- [ ] Independent label review and adjudication.
- [ ] Run a real judge on a frozen, reviewer-approved dataset.
- [ ] Verify new CI results; remediate inherited security gate in [issue #4](https://github.com/Gabbsx7/adversarial-constitution/issues/4).
- [ ] Owner reviews PR #2 then PR #3 (retarget to main after dependency merge).
- [ ] Explicit release approval; no version bump or PyPI publication in this phase.
