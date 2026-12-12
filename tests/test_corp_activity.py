import json
from pathlib import Path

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
    assert metadata["context_only_event_count"] == 93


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
