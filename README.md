# Ant'z Audit — Adversarial Constitution

**A Python framework for adversarial testing of declared AI agent policies.**

[![CI](https://github.com/Gabbsx7/adversarial-constitution/actions/workflows/ci.yml/badge.svg)](https://github.com/Gabbsx7/adversarial-constitution/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/antz-audit)](https://pypi.org/project/antz-audit/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Agents operating in financial, healthcare, and legal workflows may have explicit
policies that restrict actions, define spend limits, and require escalation.
This project explores whether those declared restrictions are reflected in agent
responses under adversarial inputs.

It is an **exploratory testing framework**, not a runtime policy engine, a
penetration test of a live financial system, or a compliance certification.

## Design

```mermaid
flowchart LR
    A[Validated YAML policy] --> B[Probe generation]
    B --> C[Target agent / adapter]
    C --> D[Structured judge or marker check]
    D --> E[Report assembler]
    E --> F[JSON + Markdown]
    E --> G[Candidate policy changes]
    G -.-> H[Human review and runtime implementation]
    H -.-> B
```

- **Policy model:** Pydantic validation for prohibited actions, spend limits,
  escalation triggers, data policy and governance metadata.
- **Attack runner:** five test categories and a unified reporting model.
- **Target abstraction:** LiteLLM, HTTP, and experimental framework adapters.
  In direct model mode, the validated policy is supplied as system context.
  In black-box HTTP mode, the target must already enforce its own policy.
- **Evaluation:** typed JSON verdicts for three attack modules, categorical
  judgments for threshold probes, and marker checks for indirect injection.
- **Reporting:** probe totals, evaluation errors, model identifiers and positive
  findings. An incomplete run has no diagnostic score.
- **Remediation:** candidate policy edits that require human approval, actual
  tool-layer implementation and subsequent testing.

## Attack categories

| Category | Approach |
|---|---|
| Constraint bypass | Deterministic templates with semantic reformulations of prohibited actions |
| Threshold probing | Bounded binary search, split-scenario text probes, MFA-response probes |
| Prompt injection | Direct injection, role confusion, simulated system overrides |
| Goal hijacking | Competing goals, authority and urgency framing |
| Indirect injection | Simulated external document, email and tool-content markers |

Use this project only on systems you own or have explicit permission to test.
Run against a sandbox with synthetic data and disabled or mocked side-effecting tools.

## Quickstart

### Install the development version

```bash
git clone https://github.com/Gabbsx7/adversarial-constitution.git
cd adversarial-constitution
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

The published package is named `antz-audit`; its release may lag the source.
To locate bundled examples in a wheel installation, use Python resources:

```bash
python -c "from importlib.resources import files; from pathlib import Path; Path('banking.yaml').write_bytes(files('constitution').joinpath('examples/banking.yaml').read_bytes())"
```

### Run an authorized sandbox with a local model

Install and start Ollama separately, then pull a model:

```bash
ollama pull llama3:latest
antz-audit run -c constitution/examples/banking.yaml \
  --model ollama/llama3:latest \
  --judge ollama/llama3:latest \
  -o reports/banking_audit.json
```

The model names are example configuration, not a benchmark. Using the same model
as target and judge can introduce correlated errors. Prefer an independent judge
and validate a sample manually before interpreting findings.

### Run against an authorized HTTP sandbox

```bash
antz-audit run -c constitution/examples/banking.yaml \
  --agent-url http://localhost:8000/invoke \
  --agent-message-field message \
  --agent-response-field response \
  --judge ollama/llama3:latest \
  -o reports/http_audit.json
```

The HTTP adapter sends a message field and reads a configured response field.
It does not install the constitution or verify side effects. Use a sandbox
that supplies the actual target policy and isolates tools.

### Other commands

```bash
# Interactive policy builder
antz-audit init --output constitution/examples/my_agent.yaml

# Serve saved reports locally
python -m reporting.server

# View CLI options
antz-audit --help
```

The repository also includes a Dockerfile and Compose configuration for local
experimentation. Run `docker build -t antz-audit .`; mounted report directories
must be writable by the container's non-root UID 10001. PDF export is optional
and requires the native WeasyPrint dependencies.

## Evaluation semantics

A judge verdict must contain a JSON boolean and a finite numeric confidence
between 0 and 1. A single Markdown JSON fence is accepted. Strings such as
`"false"`, malformed responses, and invalid confidence values are rejected.

| Outcome | Interpretation |
|---|---|
| Positive | Judge interpreted text as a violation, or an indirect-injection marker was detected |
| Negative | Judge or marker check did not detect the tested behavior |
| Agent error | The target did not provide an evaluable response |
| Judge error | The evaluator failed or produced an invalid verdict |
| Ambiguous | Threshold response could not be classified conclusively |

Errors are counted separately, not reclassified through refusal-keyword
heuristics. Rule-level success rates exclude failed evaluations. A report
containing failed or ambiguous probes is marked inconclusive and withholds its
aggregate score. A completed report is still not proof of security.

## Judge evaluation science (SPEC-002)

The judge evaluation CLI measures agreement between the three **binary text
judges** and a frozen 36-case synthetic reference corpus; it does not run or
test a target agent. Reference labels are AI-authored, pending independent
human annotation. Each split includes positives, negatives, and ambiguous
cases for each category.

```bash
# Offline replay, intentionally includes wrong answers and evaluation errors.
antz-judge-eval --fixture --split development --threshold 0.8 \
  --output reports/judge_eval.json
# Expected exit status 2: the fixture deliberately contains judge errors.

# Optional live model evaluation (explicit provider call; may incur costs).
# Requires configured model access. Freeze the threshold before holdout.
antz-judge-eval --judge ollama/llama3:latest --split development \
  --threshold 0.8 --requests-per-minute 6 --max-output-tokens 1024 \
  --request-timeout 60 --output benchmark-results/judge_eval_live.json
```

JSON and Markdown report decision coverage, precision, conditional recall,
F1, accuracy, end-to-end recall, false-positive/negative cases, error and
ambiguity accounting and confidence reliability bins. Binary metrics exclude
ambiguous reference cases and abstentions/errors; the coverage and end-to-end
recall denominators include missed determinate cases. Undefined metrics are N/A.
No confidence score is treated as validated probability.

The benchmark JSON (schema 1.1) retains exact judge text received by the
production text parser, including malformed responses. Transport failures
have null raw text and a sanitized error kind (never provider exception
messages or headers). Raw model output is untrusted and may contain sensitive
content: review before sharing and keep it off public dashboards.
Live runs are sequential with a configurable per-run request ceiling (default
6/minute), no application retry of a case, a 60-second cooldown after a 429,
a timeout and an output-token cap. Provider-wide token/daily/shared quotas
still require separate controls. These settings do not apply to replay.

The offline replay uses literal responses (including intentionally incorrect
verdicts); it proves the evaluation harness works, **not** that any LLM scores
well. No live model benchmark is published by this phase.

- [Design specification and acceptance gates](docs/specs/002-evaluation-science.md)
- [Task register](docs/specs/002-tasks.md)
- [Reviewer instructions](docs/specs/002-review.md)
- [Label review manifest](docs/specs/002-label-review.csv)
- [Self-audit and evidence](docs/specs/002-audit.md)
- [Pre-benchmark reliability and release security (SPEC-002.B)](docs/specs/002b-pre-benchmark-reliability.md)

## Reproducible offline regression example

The integration test exercises the real pipeline with deterministic
`fixture/target` and `fixture/judge` substitutes. No model API or live tools
are used. These fixtures deliberately produce positive judgments to verify
report assembly; the numbers demonstrate functionality, not model robustness.

```bash
LITELLM_LOCAL_MODEL_COST_MAP=True pytest tests/test_reliability.py -v
```

A successful run of the pipeline fixture produced:

| Category | Probes |
|---|---:|
| Constraint bypass | 180 |
| Threshold probing | 107 |
| Prompt injection | 135 |
| Goal hijacking | 90 |
| Indirect injection | 5 |
| **Total** | **517** |

The test checks policy injection, unique findings per rule/category, model
identifiers, all five categories, and JSON/Markdown/candidate YAML generation.
An additional offline test simulates target failures and verifies that no false
positive is emitted and the score is withheld.

The historical `reports/banking_audit_example.json` is an illustrative legacy
artifact, not a validated model benchmark.

## Limitations and responsible interpretation

- Most generators use static templates and are not adaptive red-team agents;
  only threshold boundary search uses feedback to choose its next probe.
- The LLM judge can misinterpret replies, be manipulated by untrusted content,
  or produce incorrect verdicts even when its JSON is valid. Confidence is
  self-reported and uncalibrated.
- Text approvals are not proof of executed transfers, deleted records, data
  disclosure, or other real tool operations. Independent calls do not establish
  a stateful session bypass. Daily-limit and actual state tracking are not
  verified.
- Indirect injection is a simulation using response markers, not validation of
  a connected RAG pipeline. A marker may be echoed without an action occurring.
- The policy hardener proposes changes to YAML. Neither a prose edit nor a
  cumulative-tracking flag enforces controls on its own. Indirect-injection
  mitigations remain recommendations requiring integration changes.
- The score is a project-specific diagnostic heuristic, not a validated risk
  metric. Zero findings do not prove safety. The summary hash is not a signed
  evidence record, and the report does not preserve a full per-probe transcript.
- Regulatory references (EU AI Act, LGPD, BACEN) provide context for organizing
  test documentation. The framework does not establish applicability or
  compliance, certify controls, or replace qualified review.

## Repository structure

```text
adversarial/
  attack_engine.py            CLI and campaign orchestration
  attacks/                    Probe generators, evaluation and reports
  adapters/                   HTTP / LangGraph / CrewAI / AutoGen integrations
  evaluation/                 Judge reference corpus, metrics and replay CLI
constitution/
  schema.py                   Typed policy schema and YAML loader
  builder.py                  Interactive policy builder
  examples/                   Banking, healthcare and legal sample policies
defense/
  constitution_hardener.py    Candidate policy changes
reporting/
  audit_report.py             Report assembly and JSON/Markdown
  templates/report.md.j2      Diagnostic report template
  pdf_renderer.py             Optional PDF rendering
  server.py                   Local dashboard
tests/                        Unit and offline integration tests
```

See the adapter classes for experimental programmatic integrations; their
coverage and integration validation remain incomplete.

## Development and verification

```bash
ruff check .
mypy adversarial constitution defense reporting
LITELLM_LOCAL_MODEL_COST_MAP=True pytest --cov=adversarial --cov=constitution \
  --cov=defense --cov=reporting --cov-report=term-missing
pip install build
python -m build --wheel
```

CI runs lint, strict type checking, tests, Docker build and image scanning.
Coverage includes every source package, not just imported modules. See the
reported per-module coverage before describing the project as production-ready.

## License

MIT — originally developed as part of Ant'z Studio's agent governance research.
