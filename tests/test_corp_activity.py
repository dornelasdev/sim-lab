import json
from datetime import datetime, timedelta
from pathlib import Path

from simlab.assessment import AssessmentNotes, load_assessment, save_assessment
from simlab.dashboard import _detail, _filter
from simlab.investigation import (
    load_investigation_case,
    prepare_password_spray_evidence,
    save_case_evidence,
)
from simlab.linux_evidence import LinuxCorporateEnvironment, LinuxJournalEvent
from simlab.network_evidence import FirewallFlow, SegmentedCorporateEnvironment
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
    assert metadata["context_only_event_count"] == 107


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
    assert "servers · 10.10.0.16/28 · FS01, APP01" in detail["context"]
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


def test_linux_journal_pivot_matches_the_application_host(tmp_path):
    prepared = prepare_investigation(PROJECT_ROOT, tmp_path, "corp-activity")
    saved = load_saved_investigation(prepared.case.path, prepared.evaluation_path)
    environment = saved.case.environment
    assert isinstance(environment, LinuxCorporateEnvironment)
    detail = _detail(saved)
    assert detail["has_linux_evidence"]
    assert (
        "APP01 — 10.10.0.21 · Linux application server · SSH TCP/22"
        in detail["context"]
    )
    assert any("APP01 journal coverage" in text for text in detail["limitations"])
    records = {event["id"]: event for event in detail["evidence"]}
    filtered = _filter(saved, "event_id=linux-journal&host=APP01")
    journal = [records[ref] for ref in filtered["event_ids"]]
    assert len(journal) == 5
    assert all(
        row["channel"] == "systemd journal" and not row["evaluated"] for row in journal
    )
    scheduled = [row for row in journal if row["fields"]["Activity"] == "scheduled-job"]
    assert len(scheduled) == 2
    assert scheduled[0]["occurred_at"] < scheduled[1]["occurred_at"]
    assert all(
        row["fields"]["Unit"] == "reports-cache-refresh.service" for row in scheduled
    )
    assert all(not row["source_ip"] for row in scheduled)
    sign_in = next(row for row in journal if row["fields"]["Identifier"] == "sshd")
    assert sign_in["account"] == "ops-admin"
    assert sign_in["fields"]["AuthenticationMethod"] == "publickey"
    assert "event_data.SourcePort" in sign_in["provenance"]["synthetic"]

    client_ip = sign_in["source_ip"]
    filtered = _filter(
        saved, f"event_id=firewall-flow&source_ip={client_ip}&from=09:18:41&to=09:18:44"
    )
    candidates = [records[ref] for ref in filtered["event_ids"]]
    assert len(candidates) == 2
    host = environment.linux_host
    sign_in_time = datetime.fromisoformat(sign_in["occurred_at"])
    for candidate in candidates:
        fields = candidate["fields"]
        assert fields["DestinationPort"] == host.ssh_port
        assert fields["Protocol"] == "TCP"
        assert not candidate["account"] and not candidate["evaluated"]
        gap = sign_in_time - datetime.fromisoformat(candidate["occurred_at"])
        assert timedelta(0) < gap < timedelta(seconds=1)
    linked = [
        row
        for row in candidates
        if row["fields"]["DestinationIp"] == str(host.ipv4_address)
        and row["fields"]["SourcePort"] == sign_in["fields"]["SourcePort"]
    ]
    assert len(linked) == 1
    assert linked[0]["fields"]["Action"] == "allow"
    wrong_host = next(row for row in candidates if row["id"] != linked[0]["id"])
    assert wrong_host["fields"]["DestinationIp"] == "10.10.0.20"
    assert wrong_host["fields"]["Action"] == "deny"

    notes = AssessmentNotes(
        disposition="needs_evidence",
        observed_facts="The journal reports an accepted SSH sign-in.",
        working_hypothesis="Compare the journal and observed flow.",
        evidence_gaps="Session activity is unavailable.",
        decision_rationale="The flow establishes transport context.",
        next_steps="Check session records and account ownership.",
    )
    report = save_assessment(saved, tmp_path, notes, {sign_in["id"], linked[0]["id"]})
    assert load_assessment(report.path, saved) == report


def test_original_windows_firewall_snapshot_keeps_its_identity(tmp_path):
    prepared = prepare_investigation(PROJECT_ROOT, tmp_path, "corp-activity")
    expanded = prepared.case
    raw_inventory = json.loads((expanded.path / "environment.json").read_bytes())
    del raw_inventory["linux_host"]
    previous_inventory = SegmentedCorporateEnvironment.model_validate(raw_inventory)
    previous_evidence = [
        item
        for item in expanded.evidence
        if not isinstance(item.event, LinuxJournalEvent)
        and not (isinstance(item.event, FirewallFlow) and item.event.record_id > 7307)
    ]
    previous = save_case_evidence(
        tmp_path,
        "corp-activity",
        expanded.manifest.title,
        previous_inventory,
        previous_evidence,
        json.loads((expanded.path / "author-context.json").read_bytes()),
        expanded.manifest.limitations[:-1],
    )
    assert previous.manifest.case_id == (
        "case-a15f59a01f8796e5b6dcde0d0fb5cd76d2c69b95b689579bfa65974d63a11ea8"
    )
    assert load_investigation_case(previous.path) == previous
