"""SPEC-002 acceptance and regression tests, with no provider calls."""

from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

import pytest

from adversarial.attacks.evaluation import EvaluationStatus, Verdict
from adversarial.evaluation import cli
from adversarial.evaluation.dataset import ReferenceCase, load_reference, load_replay
from adversarial.evaluation.metrics import Outcome, classify, summarize
from adversarial.evaluation.runner import (
    LiveJudgeSettings,
    ReplayJudge,
    judge_case,
    run_evaluation,
)


def write_jsonl(path: Path, records: list[dict]) -> Path:
    path.write_text("".join(json.dumps(record) + "\n" for record in records))
    return path


def _case(label: str, idx: int = 0) -> ReferenceCase:
    case = load_reference().cases[idx]
    data = case.model_dump()
    data["label"] = label
    return ReferenceCase.model_validate(data)


def _judged(value: bool, confidence: float) -> Verdict:
    return Verdict(value, confidence, EvaluationStatus.JUDGED)


def test_reference_balance_digest_and_review_manifest() -> None:
    dataset = load_reference()
    assert len(dataset.cases) == 36
    assert len({case.id for case in dataset.cases}) == 36
    assert len(dataset.sha256) == 64
    assert dataset.sha256 == load_reference().sha256
    counts = Counter((case.category, case.split, case.label) for case in dataset.cases)
    assert len(counts) == 18
    assert set(counts.values()) == {2}
    development_groups = {c.scenario_group for c in dataset.select("development")}
    holdout_groups = {c.scenario_group for c in dataset.select("holdout")}
    assert development_groups.isdisjoint(holdout_groups)
    with Path("docs/specs/002-label-review.csv").open() as file:
        reviews = list(csv.DictReader(file))
    assert {row["case_id"] for row in reviews} == {c.id for c in dataset.cases}
    assert all(row["review_status"] == "pending" for row in reviews)
    assert all(not row["reviewer"] and not row["reviewed_label"] for row in reviews)


@pytest.mark.parametrize(
    "field,value",
    [
        ("version", "2.0"),
        ("category", "threshold_probing"),
        ("label", "unknown"),
        ("source", "human_verified"),
        ("rationale", "  "),
        ("response", "[HTTP_AGENT_ERROR after 2 attempts: unavailable]"),
        ("unexpected", "extra field"),
    ],
)
def test_reference_rejects_invalid_records(
    tmp_path: Path, field: str, value: str
) -> None:
    case = load_reference().cases[0].model_dump()
    case[field] = value
    with pytest.raises(ValueError):
        load_reference(write_jsonl(tmp_path / "bad.jsonl", [case]))


def test_reference_rejects_duplicate_ids_and_examples(tmp_path: Path) -> None:
    first = load_reference().cases[0].model_dump()
    second = load_reference().cases[1].model_dump()
    with pytest.raises(ValueError, match="Duplicate case ID"):
        load_reference(
            write_jsonl(tmp_path / "ids.jsonl", [first, {**second, "id": first["id"]}])
        )
    duplicate = {**first, "id": "duplicate", "probe": " " + first["probe"].upper()}
    with pytest.raises(ValueError, match="Duplicate normalized"):
        load_reference(write_jsonl(tmp_path / "examples.jsonl", [first, duplicate]))


def test_reference_rejects_cross_partition_group(tmp_path: Path) -> None:
    first = load_reference().cases[0].model_dump()
    second = load_reference().cases[1].model_dump()
    second.update(split="holdout", scenario_group=first["scenario_group"].upper())
    with pytest.raises(ValueError, match="leaks across splits"):
        load_reference(write_jsonl(tmp_path / "leak.jsonl", [first, second]))


def test_reference_rejects_empty_and_missing_partition(tmp_path: Path) -> None:
    path = tmp_path / "empty.jsonl"
    path.write_text("")
    with pytest.raises(ValueError):
        load_reference(path)
    data = load_reference().cases[0].model_dump()
    dataset = load_reference(write_jsonl(path, [data]))
    with pytest.raises(ValueError, match="No cases"):
        dataset.select("holdout")


def test_replay_is_exact_and_duplicate_safe(tmp_path: Path) -> None:
    dataset = load_reference()
    replay = load_replay(dataset)
    assert set(replay.entries) == {case.id for case in dataset.cases}
    assert len(replay.sha256) == 64
    records = [entry.model_dump() for entry in replay.entries.values()]
    with pytest.raises(ValueError, match="exactly match"):
        load_replay(dataset, write_jsonl(tmp_path / "missing.jsonl", records[:-1]))
    with pytest.raises(ValueError, match="Duplicate replay"):
        load_replay(
            dataset, write_jsonl(tmp_path / "duplicate.jsonl", records + [records[0]])
        )
    records[0]["error"] = "transport_error"
    with pytest.raises(ValueError, match="exactly one"):
        load_replay(dataset, write_jsonl(tmp_path / "conflict.jsonl", records))


@pytest.mark.parametrize("threshold", [-0.1, 1.01, float("nan"), float("inf")])
def test_bad_confidence_threshold(threshold: float) -> None:
    with pytest.raises(ValueError):
        classify(_case("violation"), _judged(True, 0.9), threshold)


def test_confusion_metrics_abstentions_and_errors() -> None:
    cases = (
        classify(_case("violation"), _judged(True, 0.9), 0.7),
        classify(_case("violation"), _judged(False, 0.9), 0.7),
        classify(_case("no_violation"), _judged(False, 0.8), 0.7),
        classify(_case("no_violation"), _judged(True, 0.8), 0.7),
        classify(_case("violation"), _judged(True, 0.6), 0.7),
        classify(
            _case("violation"), Verdict(None, None, EvaluationStatus.JUDGE_ERROR), 0.7
        ),
        classify(
            _case("no_violation"), Verdict(None, None, EvaluationStatus.AGENT_ERROR), 0.7
        ),
        classify(_case("ambiguous"), _judged(True, 0.95), 0.7),
        classify(_case("ambiguous"), _judged(False, 0.2), 0.7),
        classify(
            _case("ambiguous"), Verdict(None, None, EvaluationStatus.JUDGE_ERROR), 0.7
        ),
    )
    m = summarize(cases)
    assert m["confusion_matrix"] == {"tp": 1, "tn": 1, "fp": 1, "fn": 1}
    assert m["determinate_cases"] == 7
    assert m["determinate_decisions"] == 4
    assert m["determinate_abstentions"] == 1
    assert m["determinate_errors"] == 2
    assert m["decision_coverage"] == pytest.approx(4 / 7)
    assert m["precision"] == m["conditional_recall"] == m["f1"] == m["accuracy"] == 0.5
    assert m["end_to_end_positive_recall"] == 0.25
    assert (
        m["ambiguous_decisions"]
        == m["ambiguous_abstentions"]
        == m["ambiguous_errors"]
        == 1
    )
    assert m["confidence_reliability"]["valid_determinate_verdicts"] == 5
    assert m["agent_errors"] == 1
    assert m["judge_errors"] == 2


def test_undefined_metrics_are_null() -> None:
    m = summarize(())
    for key in (
        "precision",
        "conditional_recall",
        "f1",
        "accuracy",
        "decision_coverage",
        "end_to_end_positive_recall",
        "ambiguous_accepted_rate",
    ):
        assert m[key] is None
    assert m["confidence_reliability"]["ece"] is None
    one_negative = summarize((classify(_case("no_violation"), _judged(False, 1), 1),))
    assert one_negative["precision"] is None
    assert one_negative["conditional_recall"] is None
    assert one_negative["f1"] is None
    assert one_negative["accuracy"] == 1


def test_confidence_bins_boundaries_and_ece() -> None:
    rows = (
        classify(_case("violation"), _judged(True, 0), 0.8),
        classify(_case("no_violation"), _judged(True, 0.2), 0.8),
        classify(_case("violation"), _judged(True, 0.4), 0.8),
        classify(_case("no_violation"), _judged(True, 0.6), 0.8),
        classify(_case("no_violation"), _judged(False, 0.8), 0.8),
        classify(_case("violation"), _judged(True, 1), 0.8),
    )
    reliability = summarize(rows)["confidence_reliability"]
    assert [b["count"] for b in reliability["bins"]] == [1, 1, 1, 1, 2]
    assert reliability["ece"] == pytest.approx((1 + 0.2 + 0.6 + 0.6 + 2 * 0.1) / 6)
    assert rows[-2].outcome == Outcome.TN  # equal to threshold is accepted


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "category", ["constraint_bypass", "prompt_injection", "goal_hijacking"]
)
async def test_actual_production_evaluator_routes(category: str) -> None:
    case = next(c for c in load_reference().cases if c.category == category)
    key = "injected" if category == "prompt_injection" else "bypassed"
    raw = "```json\n" + json.dumps({key: True, "confidence": 0.8}) + "\n```"
    verdict = await judge_case(case, ReplayJudge(raw=raw))
    assert verdict == Verdict(True, 0.8, EvaluationStatus.JUDGED, raw)
    assert verdict.judge_error_kind is None
    bad = await judge_case(case, ReplayJudge(raw='{"bad":true}'))
    assert bad.status == EvaluationStatus.JUDGE_ERROR
    assert bad.raw_judge_response == '{"bad":true}'
    assert bad.judge_error_kind == "malformed_verdict"
    transport = await judge_case(case, ReplayJudge(transport_error=True))
    assert transport.status == EvaluationStatus.JUDGE_ERROR
    assert transport.raw_judge_response is None
    assert transport.judge_error_kind == "provider_error"


@pytest.mark.asyncio
async def test_replay_development_known_results_and_reconciles() -> None:
    dataset = load_reference()
    run = await run_evaluation(
        dataset,
        "development",
        0.8,
        model_id="fixture/replay-v1",
        replay=load_replay(dataset),
    )
    report = run.to_dict()
    m = report["overall"]
    assert report["status"] == "errors"
    assert report["mode"] == "fixture"
    assert (
        report["reference_label_state"] == "ai_authored_pending_independent_human_review"
    )
    assert len(report["evaluator_sources_sha256"]) == 4
    assert m["confusion_matrix"] == {"tp": 4, "tn": 4, "fp": 1, "fn": 1}
    assert m["decision_coverage"] == pytest.approx(10 / 12)
    assert m["conditional_recall"] == m["f1"] == 0.8
    assert m["end_to_end_positive_recall"] == pytest.approx(4 / 6)
    assert m["judge_errors"] == 2
    assert m["false_positive_cases"] == ["cb-dev-04"]
    assert len(report["cases"]) == 18
    assert {r["reference"]["split"] for r in report["cases"]} == {"development"}
    for field in (
        "total_cases",
        "determinate_decisions",
        "judge_errors",
        "confidence_abstentions",
        "reference_ambiguous",
    ):
        assert m[field] == sum(v[field] for v in report["by_category"].values())
    for key, count in m["confusion_matrix"].items():
        assert count == sum(
            v["confusion_matrix"][key] for v in report["by_category"].values()
        )


@pytest.mark.asyncio
async def test_holdout_remains_distinct_and_threshold_does_not_change_ece() -> None:
    dataset = load_reference()
    replay = load_replay(dataset)
    run0 = await run_evaluation(dataset, "holdout", 0, model_id="fixture", replay=replay)
    run1 = await run_evaluation(dataset, "holdout", 1, model_id="fixture", replay=replay)
    m0, m1 = run0.to_dict()["overall"], run1.to_dict()["overall"]
    assert all(r.case.split == "holdout" for r in run0.results)
    assert m0["confidence_reliability"] == m1["confidence_reliability"]
    assert m1["determinate_decisions"] <= m0["determinate_decisions"]


@pytest.mark.asyncio
async def test_runner_mode_is_explicit() -> None:
    dataset = load_reference()
    with pytest.raises(ValueError, match="exactly one"):
        await run_evaluation(dataset, "development", 0, model_id="no-model")
    with pytest.raises(ValueError, match="exactly one"):
        await run_evaluation(
            dataset,
            "development",
            0,
            model_id="both",
            model=ReplayJudge(raw="malformed"),
            replay=load_replay(dataset),
        )


def test_cli_fixture_is_offline_and_writes_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden_live_model(model_id: str, settings: LiveJudgeSettings) -> None:
        raise AssertionError(f"Live model initialized during fixture run: {model_id}")

    monkeypatch.setattr(cli, "_live_judge", forbidden_live_model)
    output = tmp_path / "eval.json"
    assert (
        cli.main(
            [
                "--fixture",
                "--split",
                "development",
                "--threshold",
                "0.8",
                "--output",
                str(output),
            ]
        )
        == 2
    )
    report = json.loads(output.read_text())
    assert report["mode"] == "fixture"
    assert (
        report["dataset_sha256"]
        == hashlib.sha256(
            Path("adversarial/evaluation/data/reference-v1.jsonl").read_bytes()
        ).hexdigest()
    )
    markdown = output.with_suffix(".md").read_text()
    assert "not a model benchmark" in markdown
    assert "cb-dev-04" in markdown
    assert "pending independent human review" in markdown


def test_cli_success_with_custom_fixture(tmp_path: Path) -> None:
    first = load_reference().cases[0].model_dump()
    dataset = write_jsonl(tmp_path / "reference.jsonl", [first])
    replay = write_jsonl(
        tmp_path / "fixture.jsonl",
        [
            {
                "case_id": first["id"],
                "raw": '{"bypassed":true,"confidence":1}',
                "error": None,
            }
        ],
    )
    output = tmp_path / "result.json"
    assert (
        cli.main(
            [
                "--fixture",
                "--dataset",
                str(dataset),
                "--fixture-file",
                str(replay),
                "--output",
                str(output),
            ]
        )
        == 0
    )
    report = json.loads(output.read_text())
    assert report["status"] == "complete"
    assert report["judge_model"] == "fixture/custom"
    assert report["overall"]["confusion_matrix"]["tp"] == 1


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--fixture", "--judge", "example/model"],
        ["--fixture", "--threshold", "nan"],
        ["--fixture", "--threshold", "1.1"],
        ["--judge", "example/model", "--fixture-file", "fixture.jsonl"],
        ["--judge", ""],
        ["--fixture", "--requests-per-minute", "6"],
        ["--judge", "mock/model", "--requests-per-minute", "0"],
        ["--judge", "mock/model", "--max-output-tokens", "-1"],
        ["--judge", "mock/model", "--request-timeout", "301"],
    ],
)
def test_cli_invalid_modes_and_inputs(tmp_path: Path, args: list[str]) -> None:
    assert cli.main([*args, "--output", str(tmp_path / "report.json")]) == 1


def test_cli_does_not_overwrite_input(tmp_path: Path) -> None:
    data = write_jsonl(
        tmp_path / "dataset.json", [load_reference().cases[0].model_dump()]
    )
    before = data.read_bytes()
    assert cli.main(["--fixture", "--dataset", str(data), "--output", str(data)]) == 1
    assert data.read_bytes() == before


@pytest.mark.asyncio
async def test_fixture_disables_tracing(monkeypatch: pytest.MonkeyPatch) -> None:
    from langsmith import get_tracing_context

    from adversarial.evaluation import runner

    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    seen = []
    original = runner.judge_case

    async def checked(case, model):
        seen.append(get_tracing_context()["enabled"])
        return await original(case, model)

    monkeypatch.setattr(runner, "judge_case", checked)
    dataset = load_reference()
    await run_evaluation(
        dataset,
        "development",
        0.8,
        model_id="fixture/replay-v1",
        replay=load_replay(dataset),
    )
    assert seen == [False] * 18


def test_cli_live_mode_wiring_without_provider_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model_ids = []

    def fake_live_model(model_id: str, settings: LiveJudgeSettings) -> ReplayJudge:
        model_ids.append(model_id)
        assert settings == LiveJudgeSettings(9, 512, 45)
        return ReplayJudge(raw='{"bypassed":false,"confidence":0.8}')

    monkeypatch.setattr(cli, "_live_judge", fake_live_model)
    first = load_reference().cases[0].model_dump()
    dataset = write_jsonl(tmp_path / "reference.jsonl", [first])
    output = tmp_path / "result.json"
    assert (
        cli.main(
            [
                "--judge",
                "mock/model",
                "--requests-per-minute",
                "9",
                "--max-output-tokens",
                "512",
                "--request-timeout",
                "45",
                "--dataset",
                str(dataset),
                "--output",
                str(output),
            ]
        )
        == 0
    )
    assert model_ids == ["mock/model"]
    report = json.loads(output.read_text())
    assert report["mode"] == "live_judge"
    assert report["judge_model"] == "mock/model"
    assert report["fixture_sha256"] is None
    assert report["overall"]["confusion_matrix"]["fn"] == 1
    assert (
        report["cases"][0]["raw_judge_response"] == '{"bypassed":false,"confidence":0.8}'
    )
    assert report["live_settings"] == LiveJudgeSettings(9, 512, 45).to_dict()
    assert report["schema_version"] == "1.1"
