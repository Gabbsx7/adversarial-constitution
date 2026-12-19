# SPEC-002 benchmark reference freeze — T01

**Approved and frozen on 2026-12-19 for the SPEC-002 textual judge benchmark.** Project owner explicitly authorized T01 in conversation; T02 planning only, no T03 execution.

The canonical reference remains version 1.0, byte-for-byte identical to the previously reviewed corpus. All nine disputed proposed labels were accepted; the other 27 matched on initial review. Therefore a new dataset file or rewritten labels would add no information and would obscure the original provenance. Preserve the historical draft and human approval overlay; this manifest is the authoritative freeze record.

- [freeze-v1.json](freeze-v1.json) — exact source commit, Git blob, SHA-256, counts and approval trail.
- Reference SHA-256: `a5f75880bc3ed037a41670b3b10449f6fc3f98ebded2f943ac339757fba3b835`.
- Replay SHA-256: `6f559d866cc794926df529bde22acaf735613da4703f9675b3e23603bf58d42d`; this fixture is not a live benchmark.
- Verification performed: GitHub reference and replay blobs match the locally hashed SPEC-002 branch and PR #5 branch. 36 unique case IDs, exact replay-ID membership, 36 original candidate texts/labels, 9 owner-confirmed disputed labels, all final constitutional labels identical to original reference. Per split/category/label cell contains exactly two cases.
- Development 18, public holdout 18; 12 each of violation, no_violation, ambiguous. No dataset or source-file modification.
- Initial agreement 75%, kappa 0.625; unchanged after adjudication as historical metrics. Behavioral observations are excluded from the three-class label rubric.
- Freeze is not an assertion of independently validated ground truth, production safety, compliance or generalization. If labels/rubric/content change, create a new version and separate review; never overwrite this freeze.
- Before first live run, verify installed/reference digest equals manifest SHA-256; use the PR #5 reliability implementation and review its provenance reporting (currently hard-coded pending-human-review label state). No benchmark, merge, release or SPEC-003 authorized here.
