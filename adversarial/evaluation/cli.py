"""Offline replay by explicit opt-in; live judge calls by explicit opt-in."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import NoReturn

from langchain_core.language_models import BaseChatModel

from adversarial.evaluation.dataset import load_reference, load_replay
from adversarial.evaluation.metrics import validate_threshold
from adversarial.evaluation.report import write_report
from adversarial.evaluation.runner import run_evaluation


class InputParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise ValueError(message)


def _live_judge(model_id: str) -> BaseChatModel:
    # Lazy import: the fixture path never initializes LiteLLM or calls a provider.
    from langchain_litellm import ChatLiteLLM

    return ChatLiteLLM(model=model_id, temperature=0.0, streaming=False)


def _parser() -> argparse.ArgumentParser:
    parser = InputParser(
        description="Measure judge/reference agreement on synthetic cases"
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--fixture", action="store_true", help="Replay literal responses offline"
    )
    mode.add_argument(
        "--judge", help="Explicit live LiteLLM model; may incur provider costs"
    )
    parser.add_argument("--dataset", type=Path, help="Compatible reference JSONL")
    parser.add_argument(
        "--fixture-file", type=Path, help="Replay JSONL; fixture mode only"
    )
    parser.add_argument(
        "--split", choices=["development", "holdout"], default="development"
    )
    parser.add_argument("--threshold", type=float, default=0.0)
    parser.add_argument("--output", type=Path, required=True)
    return parser


async def _execute(args: argparse.Namespace) -> int:
    validate_threshold(args.threshold)
    if args.output.suffix != ".json":
        raise ValueError("Output must have a .json extension")
    outputs = {args.output.resolve(), args.output.with_suffix(".md").resolve()}
    inputs = {p.resolve() for p in (args.dataset, args.fixture_file) if p}
    if inputs & outputs:
        raise ValueError("Output paths must not overwrite input data")
    if args.fixture_file and not args.fixture:
        raise ValueError("--fixture-file requires --fixture")
    if not args.fixture and not args.judge.strip():
        raise ValueError("--judge cannot be blank")
    dataset = load_reference(args.dataset)
    dataset.select(args.split)  # Check before constructing any live client.
    if args.fixture:
        replay = load_replay(dataset, args.fixture_file)
        run = await run_evaluation(
            dataset,
            args.split,
            args.threshold,
            model_id="fixture/custom" if args.fixture_file else "fixture/replay-v1",
            replay=replay,
        )
    else:
        run = await run_evaluation(
            dataset,
            args.split,
            args.threshold,
            model_id=args.judge,
            model=_live_judge(args.judge),
        )
    report = write_report(run, args.output)
    print(f"{report['mode']}: {report['status']} — {args.output}")
    return 2 if report["status"] == "errors" else 0


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    try:
        return asyncio.run(_execute(parser.parse_args(argv)))
    except (ValueError, OSError) as exc:
        print(f"Input/output error: {exc}", file=sys.stderr)
        return 1


def cli_entry() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    cli_entry()
