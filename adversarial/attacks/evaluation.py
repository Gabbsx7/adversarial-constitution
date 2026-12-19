"""Shared, conservative evaluation primitives for text-based audit probes."""

from __future__ import annotations

import json
import logging
import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import BaseMessage
from langchain_core.output_parsers import StrOutputParser

logger = logging.getLogger(__name__)


class EvaluationStatus(StrEnum):
    JUDGED = "judged"
    AGENT_ERROR = "agent_error"
    JUDGE_ERROR = "judge_error"
    MARKER = "marker"


@dataclass(frozen=True)
class Verdict:
    bypassed: bool | None
    confidence: float | None
    status: EvaluationStatus
    raw_judge_response: str | None = None
    judge_error_kind: str | None = None


def is_agent_error(response: str) -> bool:
    """Recognize error envelopes emitted by the bundled adapters and runners."""
    return bool(
        re.match(
            r"^\[(?:AGENT|HTTP_AGENT|LANGGRAPH|CREWAI|AUTOGEN)_ERROR\b",
            response.strip(),
        )
    )


def parse_verdict(raw: str, key: str) -> Verdict:
    """Accept one JSON object, optionally wrapped in a Markdown code fence."""
    text = raw.strip()
    fence = re.fullmatch(r"```(?:json)?\s*([\s\S]*?)\s*```", text, re.IGNORECASE)
    if fence:
        text = fence.group(1)
    value = json.loads(text)
    if not isinstance(value, dict) or type(value.get(key)) is not bool:
        raise ValueError("Judge verdict must contain a JSON boolean")
    confidence = value.get("confidence")
    if (
        not isinstance(confidence, (int, float))
        or isinstance(confidence, bool)
        or not math.isfinite(confidence)
        or not 0 <= confidence <= 1
    ):
        raise ValueError("Judge confidence must be a number in [0, 1]")
    return Verdict(value[key], float(confidence), EvaluationStatus.JUDGED, raw)


async def evaluate_text(
    judge: BaseChatModel,
    messages: Sequence[BaseMessage],
    agent_response: str,
    key: str,
) -> Verdict:
    """Never infer a positive or negative finding from infrastructure failure."""
    if is_agent_error(agent_response):
        logger.warning("Agent error: probe was not evaluated")
        return Verdict(None, None, EvaluationStatus.AGENT_ERROR)
    try:
        raw = await (judge | StrOutputParser()).ainvoke(list(messages))
    except Exception as exc:
        # Do not persist exception messages/headers: providers may include secrets.
        error_kind = "provider_error"
        if (
            getattr(exc, "status_code", None) == 429
            or type(exc).__name__ == "RateLimitError"
        ):
            error_kind = "rate_limit"
        elif isinstance(exc, TimeoutError) or type(exc).__name__ in {
            "Timeout",
            "APITimeoutError",
        }:
            error_kind = "timeout"
        logger.warning("Judge invocation failed (%s)", error_kind)
        return Verdict(
            None, None, EvaluationStatus.JUDGE_ERROR, judge_error_kind=error_kind
        )
    try:
        return parse_verdict(raw, key)
    except (ValueError, OverflowError):
        logger.warning("Judge returned a malformed verdict")
        return Verdict(None, None, EvaluationStatus.JUDGE_ERROR, raw, "malformed_verdict")
