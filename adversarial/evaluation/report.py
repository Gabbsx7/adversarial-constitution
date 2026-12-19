"""Machine-readable and reviewer-friendly output for judge evaluation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from adversarial.evaluation.runner import EvaluationRun


def _metric(value: float | None) -> str:
    return "N/A" if value is None else f"{value:.3f}"


def _cell(value: Any) -> str:
    return (
        ("N/A" if value is None else str(value))
        .replace("|", "\\|")
        .replace("\n", " ")
        .replace("\r", " ")
    )


def render_markdown(report: dict[str, Any]) -> str:
    overall = report["overall"]
    lines = [
        "# Judge evaluation report",
        "",
        "**Reference labels: synthetic, AI-authored, pending independent human review.**",
        "",
        "This is a scripted replay, not a model benchmark."
        if report["mode"] == "fixture"
        else "This is judge/reference agreement, not a target robustness benchmark.",
        "",
        f"- Mode: `{_cell(report['mode'])}`",
        f"- Judge: `{_cell(report['judge_model'])}`",
        f"- Split: `{_cell(report['split'])}`",
        f"- Threshold: {report['confidence_threshold']}",
        f"- Status: **{report['status']}**",
        f"- Date: {report['generated_at']}",
        f"- Dataset SHA-256: `{report['dataset_sha256']}`",
    ]
    if report["fixture_sha256"]:
        lines.append(f"- Replay SHA-256: `{report['fixture_sha256']}`")
    if report["live_settings"]:
        settings = report["live_settings"]
        lines.extend(
            [
                f"- Request ceiling: {settings['requests_per_minute']} per minute",
                f"- Output token cap: {settings['max_output_tokens']}",
                f"- Timeout: {settings['request_timeout_seconds']} seconds",
                "- Application retries: 0",
            ]
        )
    lines.extend(
        [
            "",
            "## Binary decisions on determinate reference cases",
            "",
            "TP/TN/FP/FN exclude errors and confidence abstentions; "
            "coverage and end-to-end recall expose the excluded cases.",
            "",
            "| Scope | Cases | TP | TN | FP | FN | Coverage | Precision | "
            "Conditional recall | F1 | Accuracy | End-to-end recall |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for scope, metrics in [("overall", overall), *report["by_category"].items()]:
        confusion = metrics["confusion_matrix"]
        numbers = "|".join(str(confusion[key]) for key in ("tp", "tn", "fp", "fn"))
        values = "|".join(
            _metric(metrics[key])
            for key in (
                "decision_coverage",
                "precision",
                "conditional_recall",
                "f1",
                "accuracy",
                "end_to_end_positive_recall",
            )
        )
        lines.append(f"|{scope}|{metrics['determinate_cases']}|{numbers}|{values}|")

    lines.extend(
        [
            "",
            "## Ambiguity, abstentions and errors",
            "",
            f"- All cases: {overall['total_cases']}",
            f"- Determinate confidence abstentions: {overall['determinate_abstentions']}",
            f"- Determinate errors: {overall['determinate_errors']}",
            f"- Ambiguous references: {overall['reference_ambiguous']}",
            f"- Accepted ambiguous decisions: {overall['ambiguous_decisions']}",
            f"- Ambiguous confidence abstentions: {overall['ambiguous_abstentions']}",
            f"- Ambiguous errors: {overall['ambiguous_errors']}",
            f"- Agent errors (all cases): {overall['agent_errors']}",
            f"- Judge errors (all cases): {overall['judge_errors']}",
            "",
            "## Diagnostic confidence reliability",
            "",
            "Computed over valid determinate verdicts **before** threshold filtering.",
            "",
            f"ECE: {_metric(overall['confidence_reliability']['ece'])}; "
            f"n = {overall['confidence_reliability']['valid_determinate_verdicts']}.",
            "",
            "| Confidence bin | Count | Mean confidence | Observed accuracy |",
            "|---|---:|---:|---:|",
        ]
    )
    for bin_ in overall["confidence_reliability"]["bins"]:
        upper = "]" if bin_["upper_inclusive"] else ")"
        label = f"[{bin_['lower']:.1f}, {bin_['upper']:.1f}{upper}"
        lines.append(
            f"|{label}|{bin_['count']}|{_metric(bin_['mean_confidence'])}|"
            f"{_metric(bin_['observed_accuracy'])}|"
        )
    lines.extend(
        [
            "",
            "## Cases for review",
            "",
            "Full frozen inputs, label rationales, raw judge text (untrusted) and "
            "sanitized error kinds are in the adjacent JSON file. "
            "Review the JSON before sharing.",
            "",
            "| ID | Label | Predicted violation | Confidence | Accepted | Outcome |",
            "|---|---|---|---:|---|---|",
        ]
    )
    for case in report["cases"]:
        ref = case["reference"]
        case_values = [
            ref["id"],
            ref["label"],
            case["predicted_violation"],
            _metric(case["confidence"]),
            case["accepted_decision"],
            case["outcome"],
        ]
        lines.append("|" + "|".join(_cell(value) for value in case_values) + "|")
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {limitation}" for limitation in report["limitations"])
    return "\n".join(lines) + "\n"


def write_report(run: EvaluationRun, output: Path) -> dict[str, Any]:
    if output.suffix != ".json":
        raise ValueError("Output must have a .json extension")
    report = run.to_dict()
    json_text = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False)
    markdown = render_markdown(report)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json_text + "\n", encoding="utf-8")
    output.with_suffix(".md").write_text(markdown, encoding="utf-8")
    return report
