# SPEC-002.B — Pre-benchmark evidence, request control and release security

**Date:** 2026-12-19. **Status:** implementation self-audit; independent review
and fresh container security scan pending. **Dependencies:** PR #2, PR #3 and
[security issue #4](https://github.com/Gabbsx7/adversarial-constitution/issues/4).

## Scope and acceptance criteria

| Task | Requirement / acceptance gate | Status |
|---|---|---|
| B01 | Benchmark JSON preserves exact parser input for valid, fenced, empty and invalid text; absent response is null. Error type is explicit and never becomes a binary label. | Local tests |
| B02 | Explicit live-only RPM, token cap and timeout; validated before client construction. Sequential, no retry of an individual case; cooldown after 429, fixture unchanged. | Local tests |
| B03 | Report schema 1.1 and requested configuration; raw text warning; exact frozen corpus, production judge prompts and classification unchanged. | Local tests |
| B04 | Review previous Trivy findings. Remove unnecessary runtime tools, apply available OS updates, rebuild and scan HIGH/CRITICAL with no blanket exceptions. | Image candidate; CI required |
| B05 | Release cannot publish to PyPI or Docker before the blocking scan. Docker publishes the exact scanned image, not a later rebuild. | Workflow regression tests; CI required |
| B06 | Run lint, strict mypy, full tests and installed-wheel replay; record security artifacts, residual exposure and reviewer decisions. | Local test evidence below; remote pending |

Out of scope: rebranding/package migration, new attack methods, changing labels
or the frozen benchmark partitions, provider billing, running a live model,
claiming security or regulatory compliance, and approval/merge/release.

## Evidence contract and rate controls

- `raw_judge_response` is the exact string received by the existing production
  text parser, **not** a full HTTP response, provider metadata, private reasoning,
  or an assertion of actual agent behavior. It is null if evaluation failed
  before receiving text; an empty response is the empty string.
- `judge_error_kind` is null on a successful verdict, otherwise one of
  `malformed_verdict`, `rate_limit`, `timeout`, or `provider_error` for judge
  failures. Agent errors do not fabricate a judge response. No exception body,
  credential or provider header is persisted. Raw text can contain sensitive
  or malicious material; review before disclosure. Markdown does not embed it.
- CLI defaults: 6 requests/minute, 1024 output tokens, 60-second provider
  timeout, temperature 0, streaming off, local application retries disabled
  at both LangChain and LiteLLM layers, caching disabled. Wait at least
  60/RPM seconds *after completion* before the next case. A 429 produces an
  error and a minimum 60-second cooldown before the next case, not a retry.
- Limits are per process and not a distributed provider quota. Provider token,
  daily and shared-account quotas, provider-side retries, network behavior and
  model-specific parameter support must be checked during a small live pilot.
  A fixed cooldown cannot guarantee recovery from daily quota exhaustion.
- Direct Python callers must configure any custom model consistently; the CLI
  applies the recorded client parameters. No raw response or settings exist in
  prior 1.0 reports: historical evidence stays unchanged.

## Security issue #4: evidence and remediation

[Original failing scan, run 50503506202](https://github.com/Gabbsx7/adversarial-constitution/actions/runs/50503506202),
job 155832713302, Debian 13.8: Trivy reported **64 HIGH OS occurrences and
2 HIGH Python occurrences; no CRITICAL**. The retrieved table showed no fixed
versions for the affected Debian rows (including a deferred Perl fix). Counts
are package/vulnerability occurrences, not unique CVEs. No findings are waived.

| Finding group | Evidence / mitigation | Decision |
|---|---|---|
| Python packaging tools | jaraco.context 5.3.0 (CVE-2026-23949; fixed 6.1.0), wheel 0.45.1 (CVE-2026-24049; fixed 0.46.2) | Updated builder wheel floor; builder installs into pip-free venv; runtime removes system pip/setuptools/wheel. Verify in new scan. |
| curl and libcurl | Unnecessary CLI dependency in application image; curl-related rows have no fixed version in original scan | Do not install curl; dashboard health check uses Python standard library; Ollama service unaffected. Verify dependent libs in new scan. |
| util-linux family, login, mount, libacl, dpkg, systemd, ncurses, Perl | Local privileges / tooling or library exposure in original scan; no fixed versions listed | Apply available apt security updates, retain non-root runtime, remove redundant tools. No claim of non-exploitability. |
| expat, sqlite, krb5 and other libraries | Parsers, storage and library exposure remain possible through runtime dependencies | Apply available updates; investigate exact residuals after fresh scan, no arbitrary removal of necessary libraries. |

The CI security job rebuilds without cache and pulls the current base; its
JSON evidence is uploaded even when the scan fails. A smoke test checks the
installed CLI, PDF generation, package resources, non-root execution, and
absence of runtime package tooling. Release uses the same gate before both
publish jobs, and uploads the scanned image for the Docker publish job.
Tag-based releases must not be initiated while this issue is open. The gate
scans a container, not every possible dependency resolution of a PyPI
installation. No credential is placed in the benchmark environment until
the dependency/release gate has been reviewed.

If new findings remain without a fix, specify package, affected version, CVE,
status, exposure and concrete mitigating control; evaluate a smaller supported
runtime base if necessary. Treat unresolved HIGH/CRITICAL as blocking.
Do not use `ignore-unfixed`, exit-code 0, or a blanket allowlist. Any separate
exception would require explicit risk acceptance, expiry, and review.

## Local self-audit and review

- Ruff and strict mypy; full suite, including baseline fixtures, exact raw
  round-trips for all 36 cases, invalid inputs, fake 429/timeout/connection
  failures, deterministic fake-clock gaps, CLI config, and workflow gate.
  Observed Python 3.12.16: **124 passed**, 64% full source-package coverage,
  100% shared text evaluation coverage, 98% rounded evaluation package
  coverage (374/383 statements). Ruff clean; strict mypy clean (32 source
  files). Inherited 1498 datetime deprecation warnings remain.
- Installed-wheel smoke outside checkout, reusing local dependency environment:
  both 18-case fixture splits retained the exact fixture text, unchanged
  confusion matrices and 2 intentional judge errors each; process exit 2.
  Dataset SHA-256 unchanged:
  `a5f75880bc3ed037a41670b3b10449f6fc3f98ebded2f943ac339757fba3b835`.
- This environment cannot run Docker or Trivy. The image and fresh security
  results must be independently verified on GitHub Actions. Do not interpret
  local mocks as model benchmark results.

### Reviewer checklist

- [ ] Confirm raw-response persistence for judged, malformed and absent output,
  and that the reference and metrics did not change.
- [ ] Review default request settings and test the selected provider on a small
  development-only pilot after the security gate is cleared.
- [ ] Inspect fresh CI security artifact and exact residual package/CVE list.
- [ ] Confirm no release paths bypass the gate and no secrets were exposed.
- [ ] Approve scope, review changes, and resolve issue #4 only after verified
  remediation or separately reviewed risk treatment. No release without approval.

## Remote validation: Debian candidate, then Alpine candidate

[CI run 50508500800](https://github.com/Gabbsx7/adversarial-constitution/actions/runs/50508500800)
verified lint, typecheck, tests, packaged CLI, Docker build, non-root installed
runtime and PDF smoke. Its blocking Trivy job failed as intended: the downloaded
[scan artifact](https://github.com/Gabbsx7/adversarial-constitution/actions/runs/50508500800/artifacts/17318108282)
contained **56 HIGH Debian occurrences (20 unique vulnerability IDs), 0 HIGH/CRITICAL
Python findings, 0 CRITICAL overall**. None of the 56 had a FixedVersion;
55 were marked affected and one fix_deferred. This is a reduction of 10
occurrences from 66, not closure of the security issue. See the
[complete residual finding register](../evidence/spec002b/debian-residual-findings.csv).

A subsequent draft candidate switches to the official Python 3.11 Alpine 3.25
image, to remove the Debian essential-package attack surface without excluding
any scanner findings. Builder and runtime must share the musl ABI. The image
uses WeasyPrint's [documented Alpine native library requirements](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html#alpine-3-17)
and requires available binary dependencies rather than shipping compilers.
The non-root examples and reports directories remain writable; the application
and installed dependencies remain owned by root. No package-manager tools
are used by the application at runtime. Both workflow gates also execute
the packaged fixture in the actual container. Alpine is a candidate only:
verify binary dependency compatibility, PDF, fixture and all HIGH/CRITICAL
results in CI before approving the base change. Revert to the validated Debian
candidate if the new base is incompatible. Do not waive unresolved findings.
