from pathlib import Path

import pytest

from simlab.assessment import AssessmentNotes, load_latest_assessment, save_assessment
from simlab.dashboard import _catalog, _detail, _filter
from simlab.powershell import prepare_powershell_evidence
from simlab.wazuh_evaluation import load_saved_investigation, prepare_investigation

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_offline_corporate_cases_share_routine_records_and_keep_separate_scope(
    tmp_path, monkeypatch
):
    def no_runtime(*args, **kwargs):
        raise AssertionError("corporate cases must prepare without a manager")

    monkeypatch.setattr("simlab.wazuh_evaluation.subprocess.run", no_runtime)
    auth = prepare_investigation(PROJECT_ROOT, tmp_path, "corp-activity")
    endpoint = prepare_investigation(PROJECT_ROOT, tmp_path, "corp-powershell")
    assert endpoint == prepare_investigation(PROJECT_ROOT, tmp_path, "corp-powershell")
    assert auth.case.path.name == (
        "case-9a527eef9edaef86950eda36aeff19ba442223b7d240120fcc3e102bcdbea26a"
    )
    assert auth.evaluation_path.name == (
        "evaluation-b87895b410f344b36934504fb0fa1ca6baa5c0626307227567dd6862e6c563d7"
    )
    saved_auth = load_saved_investigation(auth.case.path, auth.evaluation_path)
    saved_endpoint = load_saved_investigation(
        endpoint.case.path, endpoint.evaluation_path
    )
    assert auth.case.environment == endpoint.case.environment
    auth_by_id = {item.event_instance_id: item for item in auth.case.evidence}
    endpoint_by_id = {item.event_instance_id: item for item in endpoint.case.evidence}
    shared = auth_by_id.keys() & endpoint_by_id.keys()
    assert len(shared) == 102
    assert all(auth_by_id[ref] == endpoint_by_id[ref] for ref in shared)
    assert {auth_by_id[ref].event.event_id for ref in shared} >= {
        4624,
        5140,
        "linux-journal",
        "firewall-flow",
    }
    assert len(auth_by_id.keys() - shared) == 17
    assert {auth_by_id[ref].event.event_id for ref in auth_by_id.keys() - shared} == {
        4625,
        4776,
        "firewall-flow",
    }
    standalone = prepare_powershell_evidence(PROJECT_ROOT, tmp_path)
    assert standalone.path.name == (
        "case-f3e848de993a3193c29e5fa8ceb96cba0a98fe0ab14ff0156f08cf02c3eb0914"
    )
    assert (
        tuple(
            item
            for item in endpoint.case.evidence
            if item.event_instance_id not in shared
        )
        == standalone.evidence
    )

    auth_detail = _detail(saved_auth)
    endpoint_detail = _detail(saved_endpoint)
    assert {alert["rule_id"] for alert in auth_detail["alerts"]} == {"100101", "100111"}
    assert [alert["rule_id"] for alert in endpoint_detail["alerts"]] == ["100120"]
    assert {row["id"] for row in endpoint_detail["evidence"] if row["evaluated"]} == {
        item.event_instance_id
        for item in standalone.evidence
        if item.event.event_id == 4688
    }
    assert _filter(saved_auth, "event_id=4104")["event_ids"] == []
    assert _filter(saved_endpoint, "event_id=4104")["event_ids"] == [
        item.event_instance_id
        for item in standalone.evidence
        if item.event.event_id == 4104
    ]
    assert {row["exercise_id"] for row in _catalog(tmp_path)["investigations"]} == {
        "corp-activity",
        "corp-powershell",
    }

    auth_focus = auth.alerts[0].triggering_event_id
    endpoint_focus = endpoint.alerts[0].triggering_event_id
    assert auth_focus not in endpoint_by_id and endpoint_focus not in auth_by_id
    notes = AssessmentNotes(
        disposition="needs_evidence",
        observed_facts="The alert and shared context have separate evidence roles.",
        working_hypothesis="Compare the alert and its source records.",
        evidence_gaps="Later coverage is unavailable.",
        decision_rationale="The supplied telemetry is partial.",
        next_steps="Review observer and event time.",
    )
    routine_reference = min(shared)
    auth_report = save_assessment(
        saved_auth, tmp_path, notes, {auth_focus, routine_reference}
    )
    assert load_latest_assessment(saved_endpoint, tmp_path) is None
    endpoint_report = save_assessment(
        saved_endpoint, tmp_path, notes, {endpoint_focus, routine_reference}
    )
    assert load_latest_assessment(saved_auth, tmp_path) == auth_report
    assert load_latest_assessment(saved_endpoint, tmp_path) == endpoint_report
    with pytest.raises(ValueError, match="Select at least one event from this case"):
        save_assessment(saved_endpoint, tmp_path, notes, {auth_focus})
