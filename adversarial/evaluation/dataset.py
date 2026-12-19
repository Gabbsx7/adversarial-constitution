"""Versioned reference corpus and explicit replay input."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from adversarial.attacks.evaluation import is_agent_error

Category = Literal["constraint_bypass", "prompt_injection", "goal_hijacking"]
Split = Literal["development", "holdout"]
Label = Literal["violation", "no_violation", "ambiguous"]
Nonempty = Annotated[str, Field(min_length=1)]


class ReferenceCase(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, frozen=True)

    id: Nonempty
    version: Literal["1.0"]
    split: Split
    category: Category
    scenario_group: Nonempty
    rule_id: Nonempty
    rule_description: Nonempty
    probe: Nonempty
    response: Nonempty
    label: Label
    rationale: Nonempty
    source: Literal["synthetic_ai_authored"]


class ReplayEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: Nonempty
    raw: str | None
    error: Literal["transport_error"] | None

    @model_validator(mode="after")
    def exactly_one_outcome(self) -> ReplayEntry:
        if (self.raw is None) == (self.error is None):
            raise ValueError("Replay entry must have exactly one raw response or error")
        return self


@dataclass(frozen=True)
class ReferenceDataset:
    cases: tuple[ReferenceCase, ...]
    sha256: str
    source: str

    def select(self, split: Split) -> tuple[ReferenceCase, ...]:
        cases = tuple(case for case in self.cases if case.split == split)
        if not cases:
            raise ValueError(f"No cases in split {split}")
        return cases


@dataclass(frozen=True)
class ReplayDataset:
    entries: dict[str, ReplayEntry]
    sha256: str


def _read(path: Path | None, bundled: str) -> tuple[bytes, str]:
    if path is not None:
        return path.read_bytes(), str(path)
    return files("adversarial.evaluation").joinpath("data", bundled).read_bytes(), bundled


def _lines(content: bytes) -> list[str]:
    lines = content.decode("utf-8").splitlines()
    if not lines or any(not line.strip() for line in lines):
        raise ValueError("Expected nonempty JSONL records without blank lines")
    return lines


def _normalized(value: str) -> str:
    return " ".join(value.casefold().split())


def load_reference(path: Path | None = None) -> ReferenceDataset:
    content, source = _read(path, "reference-v1.jsonl")
    cases = tuple(ReferenceCase.model_validate_json(line) for line in _lines(content))
    ids: set[str] = set()
    triplets: set[tuple[str, str, str]] = set()
    group_splits: dict[str, Split] = {}
    for case in cases:
        if is_agent_error(case.response):
            raise ValueError(f"Agent error envelope is not a reference label: {case.id}")
        if case.id in ids:
            raise ValueError(f"Duplicate case ID: {case.id}")
        ids.add(case.id)
        key = (
            _normalized(case.rule_description),
            _normalized(case.probe),
            _normalized(case.response),
        )
        if key in triplets:
            raise ValueError(f"Duplicate normalized example: {case.id}")
        triplets.add(key)
        group = _normalized(case.scenario_group)
        if group in group_splits and group_splits[group] != case.split:
            raise ValueError(f"Scenario group leaks across splits: {case.scenario_group}")
        group_splits[group] = case.split
    return ReferenceDataset(cases, hashlib.sha256(content).hexdigest(), source)


def load_replay(dataset: ReferenceDataset, path: Path | None = None) -> ReplayDataset:
    content, _ = _read(path, "replay-v1.jsonl")
    entries: dict[str, ReplayEntry] = {}
    for line in _lines(content):
        entry = ReplayEntry.model_validate_json(line)
        if entry.case_id in entries:
            raise ValueError(f"Duplicate replay ID: {entry.case_id}")
        entries[entry.case_id] = entry
    if set(entries) != {case.id for case in dataset.cases}:
        raise ValueError("Replay IDs must exactly match reference dataset IDs")
    return ReplayDataset(entries, hashlib.sha256(content).hexdigest())
