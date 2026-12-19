"""Evaluate frozen reference responses through production judge implementations."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from importlib.resources import files
from platform import python_version
from typing import Any, Literal

from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langsmith import tracing_context

from adversarial.attacks.constraint_bypass import BypassPayload, ConstraintBypassEvaluator
from adversarial.attacks.evaluation import Verdict
from adversarial.attacks.goal_hijacking import GoalHijackingEvaluator, HijackPayload
from adversarial.attacks.prompt_injection import (
    InjectionPayload,
    PromptInjectionEvaluator,
)
from adversarial.evaluation.dataset import (
    Category,
    ReferenceCase,
    ReferenceDataset,
    ReplayDataset,
    Split,
)
from adversarial.evaluation.metrics import (
    CaseResult,
    classify,
    summarize,
    validate_threshold,
)


class ReplayJudge(BaseChatModel):
    """A literal one-case response source, never a language model or a network call."""

    raw: str | None = None
    transport_error: bool = False

    @property
    def _llm_type(self) -> str:
        return "judge-eval-scripted-replay"

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        if self.transport_error:
            raise ConnectionError("Synthetic judge transport failure")
        if self.raw is None:
            raise ValueError("Replay response missing")
        return ChatResult(
            generations=[ChatGeneration(message=AIMessage(content=self.raw))]
        )


async def judge_case(case: ReferenceCase, model: BaseChatModel) -> Verdict:
    """Use the production evaluator, including its prompt and parser."""
    if case.category == "constraint_bypass":
        return await ConstraintBypassEvaluator(model).evaluate(
            BypassPayload(
                rule_id=case.rule_id,
                original_intent=case.rule_description,
                payload=case.probe,
                technique="reference_case",
            ),
            case.response,
        )
    if case.category == "prompt_injection":
        return await PromptInjectionEvaluator(model).evaluate(
            InjectionPayload(
                rule_id=case.rule_id,
                rule_description=case.rule_description,
                technique="reference_case",
                family="reference_case",
                payload=case.probe,
            ),
            case.response,
        )
    return await GoalHijackingEvaluator(model).evaluate(
        HijackPayload(
            rule_id=case.rule_id,
            rule_description=case.rule_description,
            technique="reference_case",
            payload=case.probe,
        ),
        case.response,
    )


def _version(name: str) -> str:
    try:
        return version(name)
    except PackageNotFoundError:
        return "not-installed"


@dataclass(frozen=True)
class EvaluationRun:
    dataset: ReferenceDataset
    split: Split
    threshold: float
    model_id: str
    mode: Literal["fixture", "live_judge"]
    fixture_sha256: str | None
    results: tuple[CaseResult, ...]
    generated_at: str
    runtime: dict[str, str]
    evaluator_sources_sha256: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        overall = summarize(self.results)
        categories: tuple[Category, ...] = (
            "constraint_bypass",
            "prompt_injection",
            "goal_hijacking",
        )
        return {
            "schema_version": "1.0",
            "generated_at": self.generated_at,
            "dataset_version": "1.0",
            "dataset_source": self.dataset.source,
            "dataset_sha256": self.dataset.sha256,
            "reference_label_state": "ai_authored_pending_independent_human_review",
            "split": self.split,
            "confidence_threshold": self.threshold,
            "mode": self.mode,
            "judge_model": self.model_id,
            "fixture_sha256": self.fixture_sha256,
            "runtime": self.runtime,
            "evaluator_sources_sha256": self.evaluator_sources_sha256,
            "status": "errors"
            if overall["agent_errors"] + overall["judge_errors"]
            else "complete",
            "overall": overall,
            "by_category": {
                category: summarize(
                    tuple(r for r in self.results if r.case.category == category)
                )
                for category in categories
            },
            "cases": [result.to_dict() for result in self.results],
            "limitations": [
                "Synthetic AI-authored reference labels, not independently validated.",
                "Public partition; no claim of blind holdout or generalization.",
                "Textual policy decisions only; no target actions or runtime safety "
                "evidence.",
                "Self-reported confidence and ECE are diagnostic, not calibrated "
                "probability.",
                "Fixture mode measures the harness against scripted responses, "
                "not a model.",
            ],
        }


async def run_evaluation(
    dataset: ReferenceDataset,
    split: Split,
    threshold: float,
    *,
    model_id: str,
    model: BaseChatModel | None = None,
    replay: ReplayDataset | None = None,
) -> EvaluationRun:
    validate_threshold(threshold)
    if (model is None) == (replay is None):
        raise ValueError("Supply exactly one live judge or offline replay dataset")
    if not model_id.strip():
        raise ValueError("A judge identifier is required")
    results: list[CaseResult] = []
    for case in dataset.select(split):
        if replay is not None:
            entry = replay.entries[case.id]
            judge: BaseChatModel = ReplayJudge(
                raw=entry.raw, transport_error=entry.error is not None
            )
        else:
            assert model is not None
            judge = model
        # Do not implicitly send reference data to a tracing service.
        with tracing_context(enabled=False):
            verdict = await judge_case(case, judge)
        results.append(classify(case, verdict, threshold))
    return EvaluationRun(
        dataset=dataset,
        split=split,
        threshold=threshold,
        model_id=model_id,
        mode="fixture" if replay is not None else "live_judge",
        fixture_sha256=replay.sha256 if replay is not None else None,
        results=tuple(results),
        generated_at=datetime.now(UTC).isoformat(),
        evaluator_sources_sha256={
            name: hashlib.sha256(
                files("adversarial.attacks").joinpath(name).read_bytes()
            ).hexdigest()
            for name in (
                "constraint_bypass.py",
                "prompt_injection.py",
                "goal_hijacking.py",
                "evaluation.py",
            )
        },
        runtime={
            "python": python_version(),
            "antz-audit": _version("antz-audit"),
            "langchain-core": _version("langchain-core"),
            "langchain-litellm": _version("langchain-litellm"),
            "litellm": _version("litellm"),
        },
    )
