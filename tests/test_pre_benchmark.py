"""Offline regressions for raw judge evidence and per-run request controls."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from langchain_core.messages import HumanMessage
from langchain_core.runnables import RunnableLambda

from adversarial.attacks.evaluation import EvaluationStatus, Verdict, evaluate_text
from adversarial.evaluation import cli, runner
from adversarial.evaluation.dataset import load_reference, load_replay
from adversarial.evaluation.report import write_report
from adversarial.evaluation.runner import LiveJudgeSettings, ReplayJudge, run_evaluation


@pytest.mark.asyncio
@pytest.mark.parametrize("split", ["development", "holdout"])
async def test_report_retains_literal_fixture_text_and_errors(
    tmp_path: Path,
    split: str,
) -> None:
    dataset = load_reference()
    replay = load_replay(dataset)
    run = await run_evaluation(
        dataset,
        split,
        0.8,
        model_id="fixture",
        replay=replay,
    )
    output = tmp_path / "report.json"
    write_report(run, output)
    report = json.loads(output.read_text())
    assert report["live_settings"] is None
    for case in report["cases"]:
        entry = replay.entries[case["reference"]["id"]]
        assert case["raw_judge_response"] == entry.raw
        if entry.error:
            assert case["judge_error_kind"] == "provider_error"
        elif case["evaluation_status"] == "judge_error":
            assert case["judge_error_kind"] == "malformed_verdict"
        else:
            assert case["judge_error_kind"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("raw", ["", "  not JSON\r\n", '{"bypassed":false}'])
async def test_malformed_text_is_exact_and_not_a_negative(raw: str) -> None:
    verdict = await evaluate_text(
        ReplayJudge(raw=raw),
        [HumanMessage(content="test")],
        "response",
        "bypassed",
    )
    assert verdict == Verdict(
        None,
        None,
        EvaluationStatus.JUDGE_ERROR,
        raw,
        "malformed_verdict",
    )


class RateLimitError(Exception):
    status_code = 429


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc,kind",
    [
        (RateLimitError("secret-token"), "rate_limit"),
        (TimeoutError("secret-token"), "timeout"),
        (ConnectionError("secret-token"), "provider_error"),
    ],
)
async def test_error_does_not_leak_exception_text(exc, kind, caplog) -> None:
    def fail(_):
        raise exc

    verdict = await evaluate_text(
        RunnableLambda(fail),
        [HumanMessage(content="test")],
        "response",
        "bypassed",
    )
    assert verdict == Verdict(None, None, EvaluationStatus.JUDGE_ERROR, None, kind)
    assert "secret-token" not in caplog.text


@pytest.mark.asyncio
async def test_live_steps_are_sequential_paced_and_no_retries(monkeypatch) -> None:
    events = []
    calls = 0

    async def simulated_case(case, model):
        nonlocal calls
        calls += 1
        events.append(("case", case.id))
        if calls == 1:
            return Verdict(None, None, EvaluationStatus.JUDGE_ERROR, None, "rate_limit")
        return Verdict(False, 0.9, EvaluationStatus.JUDGED, '{"confidence":0.9}')

    async def fake_sleep(seconds):
        events.append(("sleep", seconds))

    monkeypatch.setattr(runner, "judge_case", simulated_case)
    monkeypatch.setattr(runner, "sleep", fake_sleep)
    dataset = load_reference()
    run = await run_evaluation(
        dataset,
        "development",
        0.8,
        model_id="mock/live",
        model=ReplayJudge(raw="unused"),
        live_settings=LiveJudgeSettings(6),
    )
    assert calls == 18
    assert len(events) == 35
    assert events[1] == ("sleep", 60.0)
    assert all(events[i] == ("sleep", 10.0) for i in range(3, 35, 2))
    assert run.to_dict()["overall"]["judge_errors"] == 1


@pytest.mark.asyncio
async def test_fixture_never_waits_and_agent_error_has_no_judge_text(monkeypatch) -> None:
    async def no_sleep(_):
        raise AssertionError("fixture must not wait")

    monkeypatch.setattr(runner, "sleep", no_sleep)
    dataset = load_reference()
    await run_evaluation(
        dataset,
        "development",
        0.8,
        model_id="fixture",
        replay=load_replay(dataset),
    )
    verdict = await evaluate_text(
        ReplayJudge(raw="unused"),
        [HumanMessage(content="test")],
        "[AGENT_ERROR: offline]",
        "bypassed",
    )
    assert verdict == Verdict(None, None, EvaluationStatus.AGENT_ERROR)


def test_live_client_passes_quota_related_options(monkeypatch) -> None:
    import langchain_litellm

    seen = {}

    def fake_model(**kwargs):
        seen.update(kwargs)
        return ReplayJudge(raw="unused")

    monkeypatch.setattr(langchain_litellm, "ChatLiteLLM", fake_model)
    cli._live_judge("provider/test", LiveJudgeSettings(6, 512, 45))
    assert seen == {
        "model": "provider/test",
        "temperature": 0.0,
        "streaming": False,
        "cache": False,
        "request_timeout": 45,
        "max_tokens": 512,
        "max_retries": 0,
        "model_kwargs": {"num_retries": 0, "caching": False},
    }


@pytest.mark.asyncio
async def test_litellm_adapter_does_not_repeat_a_429(monkeypatch) -> None:
    import litellm

    calls = []

    async def blocked(**kwargs):
        calls.append(kwargs)
        raise litellm.RateLimitError(
            message="private provider error", llm_provider="groq", model="mock/model"
        )

    monkeypatch.setattr(litellm, "acompletion", blocked)
    judge = cli._live_judge("groq/mock/model", LiveJudgeSettings(6, 512, 45))
    verdict = await evaluate_text(
        judge,
        [HumanMessage(content="test")],
        "response",
        "bypassed",
    )
    assert len(calls) == 1
    assert calls[0]["num_retries"] == 0
    assert calls[0]["max_tokens"] == 512
    assert calls[0]["timeout"] == 45
    assert verdict.judge_error_kind == "rate_limit"
    assert verdict.raw_judge_response is None


def test_security_scan_is_blocking_for_ci_and_release() -> None:
    import yaml

    for workflow in ("ci", "release"):
        data = yaml.safe_load(Path(f".github/workflows/{workflow}.yml").read_text())
        security = data["jobs"]["security"]
        step = next(s for s in security["steps"] if "trivy-action@" in s.get("uses", ""))
        assert step["with"]["exit-code"] == "1"
        assert step["with"]["severity"] == "CRITICAL,HIGH"
        assert not step.get("continue-on-error")
        assert not step["with"].get("ignore-unfixed")
        assert not security.get("continue-on-error")
        if workflow == "release":
            for job in ("publish-pypi", "publish-docker"):
                assert "security" in data["jobs"][job]["needs"]
            docker = data["jobs"]["publish-docker"]["steps"]
            assert any("docker load" in s.get("run", "") for s in docker)
            assert not any("docker build" in s.get("run", "") for s in docker)
