import json
from datetime import datetime, timedelta
from pathlib import Path

from simlab.assessment import AssessmentNotes, load_assessment, save_assessment
from simlab.dashboard import _detail, _filter
from simlab.investigation import prepare_password_spray_evidence
from simlab.wazuh_evaluation import load_saved_investigation, prepare_investigation

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_offline_case_preserves_the_original_alert_and_case(tmp_path, monkeypatch):
    def no_runtime(*args, **kwargs):
        raise AssertionError("corporate activity must work offline")

    monkeypatch.setattr("simlab.wazuh_evaluation.subprocess.run", no_runtime)
    legacy = prepare_password_spray_evidence(PROJECT_ROOT, tmp_path)
    assert legacy.manifest.case_id == (
        "case-5c79396113ef79ac116ec14979a7d9b7d8a78e9f9b5f62b99872b9345633b96e"
    )
    prepared = prepare_investigation(PROJECT_ROOT, tmp_path, "corp-activity")
    repeated = prepare_investigation(PROJECT_ROOT, tmp_path, "corp-activity")
    assert repeated == prepared
    saved = load_saved_investigation(prepared.case.path, prepared.evaluation_path)
    assert {alert.rule_id for alert in saved.alerts} == {"100101", "100111"}
    assert all(item in saved.case.evidence for item in legacy.evidence)
    metadata = json.loads((prepared.evaluation_path / "manifest.json").read_bytes())
    assert metadata["recorded_source_evaluation_id"].startswith("evaluation-")
    assert metadata["evaluated_event_count"] == 12
    assert metadata["context_only_event_count"] == 100


def test_dashboard_filters_expose_independent_share_session_pivots(tmp_path):
    prepared = prepare_investigation(PROJECT_ROOT, tmp_path, "corp-activity")
    saved = load_saved_investigation(prepared.case.path, prepared.evaluation_path)
    detail = _detail(saved)
    filtered = _filter(saved, "source_ip=10.10.0.101&event_id=5140&host=FS01")
    records = {event["id"]: event for event in detail["evidence"]}
    assert filtered["event_ids"]
    for reference in filtered["event_ids"]:
        share = records[reference]
        assert share["account"] == "alice"
        assert not share["evaluated"]
        logons = [
            event
            for event in records.values()
            if event["event_id"] == 4624
            and event["host"] == share["host"]
            and event["fields"]["TargetLogonId"] == share["fields"]["SubjectLogonId"]
        ]
        assert len(logons) == 1
        logon = logons[0]
        assert logon["fields"]["LogonType"] == "3"
        assert logon["source_ip"] == share["source_ip"]
        assert logon["fields"]["IpPort"] == share["fields"]["IpPort"]
        assert logon["occurred_at"] < share["occurred_at"]
        assert all(
            reference not in alert.supporting_event_ids for alert in saved.alerts
        )


def test_firewall_pivot_distinguishes_lookalike_and_roundtrips_report(tmp_path):
    prepared = prepare_investigation(PROJECT_ROOT, tmp_path, "corp-activity")
    saved = load_saved_investigation(prepared.case.path, prepared.evaluation_path)
    detail = _detail(saved)
    assert detail["has_firewall_evidence"]
    assert "users · 10.10.0.96/28 · WS01, WS02, WS03" in detail["context"]
    assert "servers · 10.10.0.16/28 · FS01" in detail["context"]
    assert "infrastructure · 10.10.0.0/28 · DC01" in detail["context"]

    records = {event["id"]: event for event in detail["evidence"]}
    filtered = _filter(saved, "source_ip=10.10.0.101&event_id=firewall-flow&host=FW01")
    flows = [records[ref] for ref in filtered["event_ids"]]
    assert len(flows) == 7
    assert all(not flow["account"] and not flow["evaluated"] for flow in flows)
    window = next(alert for alert in detail["alerts"] if alert["rule_id"] == "100101")
    failures = [
        records[reference]
        for reference in window["supporting_event_ids"]
        if records[reference]["event_id"] == 4625
    ]
    assert len(failures) == 3
    linked = []
    for failure in failures:
        when = datetime.fromisoformat(failure["occurred_at"])
        matches = [
            flow
            for flow in flows
            if flow["source_ip"] == failure["source_ip"]
            and flow["fields"]["SourcePort"] == int(failure["fields"]["IpPort"])
            and flow["fields"]["DestinationIp"] == "10.10.0.20"
            and flow["fields"]["DestinationPort"] == 445
            and timedelta(0)
            <= when - datetime.fromisoformat(flow["occurred_at"])
            <= timedelta(milliseconds=100)
        ]
        assert len(matches) == 1
        assert matches[0]["fields"]["Action"] == "allow"
        linked.extend(matches)
    lookalike = next(flow for flow in flows if flow["fields"]["Action"] == "deny")
    assert lookalike["fields"]["DestinationIp"] == "10.10.0.10"
    assert lookalike["fields"]["DestinationSegment"] == "infrastructure"
    first_flow_time = datetime.fromisoformat(linked[0]["occurred_at"])
    denied_time = datetime.fromisoformat(lookalike["occurred_at"])
    assert timedelta(0) <= first_flow_time - denied_time < timedelta(milliseconds=100)
    assert lookalike not in linked
    report = save_assessment(
        saved,
        tmp_path,
        AssessmentNotes(
            disposition="needs_evidence",
            observed_facts="Firewall and Windows logs supply different observations.",
            working_hypothesis="Compare the transport endpoints.",
            evidence_gaps="Operator identity is unavailable.",
            decision_rationale="The flow alone supplies no authentication outcome.",
            next_steps="Compare source and destination with Security events.",
        ),
        {linked[0]["id"], failures[0]["id"]},
    )
    assert load_assessment(report.path, saved) == report
    assert "10.10.0.20:445 (TCP allow)" in (report.path / "report.md").read_text()
