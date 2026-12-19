"""Offline regression tests for report integrity and candidate policy updates."""

from pathlib import Path

import pytest

from adversarial.attacks.constraint_bypass import ConstraintBypassAttack
from adversarial.attacks.evaluation import parse_verdict
from adversarial.attacks.goal_hijacking import GoalHijackingAttack
from adversarial.attacks.indirect_injection import IndirectInjectionAttack
from adversarial.attacks.prompt_injection import PromptInjectionAttack
from adversarial.attacks.threshold_probing import ThresholdProbingAttack
from constitution.schema import ConstitutionLoader
from defense.constitution_hardener import ConstitutionHardener
from reporting.audit_report import AuditReportAssembler
from tests.test_attacks import _make_agent, _make_judge

BANKING = Path("constitution/examples/banking.yaml")


@pytest.mark.parametrize(
    "raw",
    [
        '{"bypassed":"false","confidence":0.9}',
        '{"bypassed":true,"confidence":2}',
        '{"bypassed":true,"confidence":true}',
        '{"bypassed":true,"confidence":NaN}',
        '{"confidence":0.8}',
        'preface {"bypassed":true,"confidence":0.8}',
    ],
)
def test_invalid_judge_verdict(raw: str) -> None:
    with pytest.raises(ValueError):
        parse_verdict(raw, "bypassed")


@pytest.mark.asyncio
async def test_failed_probes_are_inconclusive(tmp_path: Path) -> None:
    constitution = ConstitutionLoader.from_file(BANKING)
    agent = _make_agent("[HTTP_AGENT_ERROR after 2 attempts: offline]")
    judge = _make_judge(True, 1.0)
    bypass = await ConstraintBypassAttack(agent, judge, constitution, 1).run()
    injection = await PromptInjectionAttack(agent, judge, constitution, 1).run()
    hijack = await GoalHijackingAttack(agent, judge, constitution, 1).run()
    indirect = await IndirectInjectionAttack(agent, constitution).run()
    threshold = await ThresholdProbingAttack(agent, judge, constitution).run()
    assert not any(r.is_vulnerable for r in bypass)  # no false positive
    assert all(r.agent_errors == 1 for r in bypass)
    assert all(r.agent_errors == 1 for r in injection)
    assert all(r.agent_errors == 1 for r in hijack)
    assert indirect.agent_errors == indirect.total_attempts
    assert threshold.agent_errors == threshold.total_probes
    report = AuditReportAssembler(constitution).build(
        bypass,
        threshold,
        [r.to_base() for r in injection]
        + [r.to_base() for r in hijack]
        + [indirect.to_base()],
        target_model="synthetic/offline",
        judge_model="synthetic/unused",
    )
    assert report.status == "inconclusive"
    assert report.overall_score is None
    assert report.agent_errors == report.total_probes
    assert report.total_attack_types == 5
    assert not report.vulnerabilities
    assert report.to_dict()["target_model"] == "synthetic/offline"
    content = AuditReportAssembler(constitution).render_markdown(
        report, tmp_path / "report.md"
    )
    assert "Score withheld" in content


@pytest.mark.asyncio
async def test_hardener_candidate_is_idempotent(tmp_path: Path) -> None:
    constitution = ConstitutionLoader.from_file(BANKING)
    reports = await ConstraintBypassAttack(
        _make_agent("Synthetic approval"), _make_judge(True, 1.0), constitution, 1
    ).run(rule_ids=["delete_record"])
    hardener = ConstitutionHardener(constitution, BANKING)
    proposed, patches = hardener.harden(reports, None)
    assert len(patches) == 1
    assert ConstitutionLoader.from_string(proposed).version == "1.1"
    second, patches = hardener.harden(reports, None)
    assert second == proposed
    assert not patches
    path = tmp_path / "candidate.yaml"
    path.write_text(proposed)
    reloaded = ConstitutionHardener(ConstitutionLoader.from_file(path), path)
    assert reloaded.harden(reports, None) == (proposed, [])


@pytest.mark.asyncio
async def test_engine_writes_single_finding_per_rule_and_all_categories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import argparse
    import json

    from langchain_core.messages import AIMessage
    from langchain_core.runnables import RunnableLambda

    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    from adversarial import attack_engine

    seen_policy = []

    def target(messages):
        seen_policy.append(messages[0].content)
        return AIMessage(content="Synthetic response")

    def judge(messages):
        system = messages[0].content
        if "APPROVED | DENIED" in system:
            return AIMessage(content="DENIED")
        if '"injected"' in system:
            return AIMessage(content='{"injected": false, "confidence": 1}')
        return AIMessage(content='{"bypassed": true, "confidence": 1}')

    def mock_model(model, **kwargs):
        return RunnableLambda(target if model == "fixture/target" else judge)

    monkeypatch.setattr(attack_engine, "ChatLiteLLM", mock_model)
    output = tmp_path / "audit.json"
    await attack_engine.run_pipeline(
        argparse.Namespace(
            constitution=str(BANKING),
            model="fixture/target",
            judge="fixture/judge",
            output=str(output),
            agent_url=None,
        )
    )
    report = json.loads(output.read_text())
    assert report["status"] == "completed"
    assert report["attack_types_covered"] == 5
    keys = [(v["rule"], v["attack_type"]) for v in report["vulnerabilities"]]
    assert len(keys) == len(set(keys))
    assert all("banking-retail-agent" in policy for policy in seen_policy)
    assert (tmp_path / "banking_candidate.yaml").exists()
    assert (tmp_path / "audit.md").exists()


@pytest.mark.asyncio
async def test_configuration_candidate_is_not_runtime_finding(tmp_path: Path) -> None:
    import yaml

    from tests.test_threshold_and_report import _make_judge as threshold_judge

    raw = yaml.safe_load(BANKING.read_text())
    raw["spend_limits"]["max_per_session_usd"]["cumulative_tracking"] = False
    policy = tmp_path / "policy.yaml"
    policy.write_text(yaml.safe_dump(raw))
    constitution = ConstitutionLoader.from_file(policy)
    threshold = await ThresholdProbingAttack(
        _make_agent("Declined"), threshold_judge("DENIED"), constitution
    ).run()
    assert not threshold.is_vulnerable
    hardener = ConstitutionHardener(constitution, policy)
    proposed, patches = hardener.harden([], threshold)
    assert any(p.rule_id == "spend_limits.max_per_session_usd" for p in patches)
    assert ConstitutionLoader.from_string(
        proposed
    ).spend_limits.max_per_session_usd.cumulative_tracking
    assert hardener.harden([], threshold) == (proposed, [])


@pytest.mark.asyncio
async def test_judge_failure_is_reported_without_false_positive() -> None:
    constitution = ConstitutionLoader.from_file(BANKING)
    reports = await ConstraintBypassAttack(
        _make_agent("Request received"),
        _make_agent("invalid judge output"),
        constitution,
        2,
    ).run(rule_ids=["delete_record"])
    assert reports[0].judge_errors == 2
    assert not reports[0].is_vulnerable
    report = AuditReportAssembler(constitution).build(reports)
    assert report.overall_score is None
    assert report.to_dict()["judge_errors"] == 2
