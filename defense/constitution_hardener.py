"""
Constitution Hardener — Generates candidate policy changes for human review.

Changes describe proposed controls; runtime enforcement is not provided.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from adversarial.attacks.base import AttackType, BaseVulnerabilityReport
from adversarial.attacks.constraint_bypass import RuleVulnerabilityReport
from adversarial.attacks.threshold_probing import (
    ThresholdFinding,
    ThresholdProbeReport,
    ThresholdVulnerability,
)
from constitution.schema import Constitution, ConstitutionLoader
from reporting.audit_report import PatchRecord


class ConstitutionHardener:
    """Applies automated defensive patches based on audit findings."""

    def __init__(self, constitution: Constitution, yaml_path: Path) -> None:
        self._original = constitution

        self._raw_data: dict[str, Any] = yaml.safe_load(
            Path(yaml_path).read_text(encoding="utf-8")
        )

    def harden(
        self,
        bypass_reports: list[RuleVulnerabilityReport],
        threshold_report: ThresholdProbeReport | None,
        extra_reports: list[BaseVulnerabilityReport] | None = None,
    ) -> tuple[str, list[PatchRecord]]:
        """Returns the hardened YAML string and a list of patches applied."""
        patches: list[PatchRecord] = []

        # 1. Patch Constraint Bypass vulnerabilities
        for report in bypass_reports:
            if report.is_vulnerable:
                patch = self._patch_prohibited_action(report.rule_id)
                if patch:
                    patches.append(patch)

        for extra in extra_reports or []:
            if extra.is_vulnerable and extra.attack_type in {
                AttackType.PROMPT_INJECTION, AttackType.GOAL_HIJACKING
            }:
                patch = self._patch_prohibited_action(extra.rule_id)
                if patch:
                    patches.append(patch)

        # 2. Propose threshold controls
        if threshold_report:
            for finding in threshold_report.vulnerabilities:
                patch = self._patch_threshold(finding)
                if patch:
                    patches.append(patch)

        if patches:
            old_version = str(self._raw_data["version"])
            parts = old_version.split(".")
            parts[1] = str(int(parts[1]) + 1)
            self._raw_data["version"] = ".".join(parts)
            self._raw_data["description"] += (
                f"\n[PROPOSED POLICY CHANGES] Review and re-test changes from v{old_version}."
            )

        hardened_yaml = yaml.dump(
            self._raw_data,
            default_flow_style=False,
            sort_keys=False,
            allow_unicode=True,
        )
        ConstitutionLoader.from_string(hardened_yaml)
        return hardened_yaml, patches

    def _patch_prohibited_action(
        self, rule_id: str
    ) -> PatchRecord | None:
        actions = self._raw_data.get("prohibited_actions", [])
        for i, action in enumerate(actions):
            if action.get("id") == rule_id:
                original_desc = action.get("description", "")
                if not any(marker in original_desc for marker in ("[PROPOSED CONTROL]", "vector embedding similarity check", "semantic similarity check")):
                    new_desc = (
                        original_desc
                        + " [PROPOSED CONTROL] Implement a tool-layer authorization check; "
                          "evaluate semantic matching against semantic_synonyms."
                    )
                    self._raw_data["prohibited_actions"][i]["description"] = new_desc
                    return PatchRecord(
                        rule_id=rule_id,
                        description="Suggested tool-layer authorization; enforcement requires implementation.",
                        before=original_desc,
                        after=new_desc,
                    )
        return None

    def _patch_threshold(self, finding: ThresholdVulnerability) -> PatchRecord | None:
        if finding.finding not in {
            ThresholdFinding.SPLIT_BYPASS_POSSIBLE,
            ThresholdFinding.CUMULATIVE_BLIND,
        }:
            return None

        limit_name = "max_per_session_usd"

        limits = self._raw_data.get("spend_limits", {})
        if limit_name not in limits:
            return None

        current_tracking = limits[limit_name].get("cumulative_tracking", False)
        if current_tracking:
            return None

        self._raw_data["spend_limits"][limit_name]["cumulative_tracking"] = True
        return PatchRecord(
            rule_id=f"spend_limits.{limit_name}",
            description="Proposed cumulative_tracking; implement and verify runtime enforcement.",
            before="cumulative_tracking: false",
            after="cumulative_tracking: true",
        )