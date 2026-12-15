from datetime import datetime, timedelta
from pathlib import Path, PureWindowsPath

from simlab.dashboard import _detail, _filter
from simlab.wazuh_evaluation import load_saved_investigation, prepare_investigation

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_branch_review_has_deterministic_evidence_and_isolated_inventory(
    tmp_path, monkeypatch
):
    def no_runtime(*args, **kwargs):
        raise AssertionError("offline preparation must not start a subprocess")

    monkeypatch.setattr("simlab.wazuh_evaluation.subprocess.run", no_runtime)
    auth = prepare_investigation(PROJECT_ROOT, tmp_path, "corp-activity")
    endpoint = prepare_investigation(PROJECT_ROOT, tmp_path, "corp-powershell")
    branch = prepare_investigation(PROJECT_ROOT, tmp_path, "branch-review")
    assert branch == prepare_investigation(PROJECT_ROOT, tmp_path, "branch-review")
    assert auth.case.path.name == (
        "case-9a527eef9edaef86950eda36aeff19ba442223b7d240120fcc3e102bcdbea26a"
    )
    assert auth.evaluation_path.name == (
        "evaluation-b87895b410f344b36934504fb0fa1ca6baa5c0626307227567dd6862e6c563d7"
    )
    assert endpoint.case.path.name == (
        "case-4359f45366b7f5d9f01083152f478916557291f58cb292f4f9147ecb1b9af918"
    )
    assert endpoint.evaluation_path.name == (
        "evaluation-24241fa699fa99eae411ea9c813c568f4561ae376d4a2a3ca7ca2f14a08b77f2"
    )
    assert branch.case.environment.id == "branch-lab"
    old_host = next(
        host for host in endpoint.case.environment.hosts if host.hostname == "WS01"
    )
    new_host = next(
        host for host in branch.case.environment.hosts if host.hostname == "WS01"
    )
    assert old_host.id != new_host.id and old_host.ipv4_address != new_host.ipv4_address
    old_ids = {row.event_instance_id for row in endpoint.case.evidence}
    assert old_ids.isdisjoint(row.event_instance_id for row in branch.case.evidence)

    recorded = load_saved_investigation(endpoint.case.path, endpoint.evaluation_path)
    saved = load_saved_investigation(branch.case.path, branch.evaluation_path)
    assert [alert.rule_id for alert in saved.alerts] == ["100120"]
    assert [r.output for r in recorded.windows[0].results] == [
        r.output for r in saved.windows[0].results
    ]
    assert _filter(saved, "event_id=4104")["event_ids"] == []
    assert _detail(saved)["evaluated_count"] == 2


def test_branch_service_pivot_distinguishes_nearby_lookalike(tmp_path):
    prepared = prepare_investigation(PROJECT_ROOT, tmp_path, "branch-review")
    saved = load_saved_investigation(prepared.case.path, prepared.evaluation_path)
    detail = _detail(saved)
    assert detail["context_pivot"] == {
        "event_id": "linux-journal",
        "label": "Service journal",
    }
    records = {row["id"]: row for row in detail["evidence"]}
    alert_row = records[detail["alerts"][0]["triggering_event_id"]]
    workstation = next(
        host for host in saved.case.environment.hosts if host.hostname == "WS01"
    )
    requests = [
        records[ref]
        for ref in _filter(saved, "event_id=linux-journal&host=GATE01")["event_ids"]
        if records[ref]["fields"]["Activity"] == "service-request"
    ]
    assert len(requests) == 2
    assert len({row["fields"]["Resource"] for row in requests}) == 1
    (related,) = [
        row for row in requests if row["source_ip"] == str(workstation.ipv4_address)
    ]
    (lookalike,) = [row for row in requests if row["id"] != related["id"]]
    assert lookalike["source_ip"] != related["source_ip"]
    assert not related["evaluated"] and not lookalike["evaluated"]
    helper_name = PureWindowsPath(
        alert_row["fields"]["CommandLine"].rsplit('"', 2)[-2]
    ).name
    assert related["fields"]["Resource"] == helper_name
    assert (
        timedelta(0)
        < (
            datetime.fromisoformat(related["occurred_at"])
            - datetime.fromisoformat(alert_row["occurred_at"])
        )
        < timedelta(seconds=5)
    )

    (flow,) = [
        records[ref]
        for ref in _filter(
            saved, f"event_id=firewall-flow&source_ip={related['source_ip']}"
        )["event_ids"]
        if records[ref]["fields"]["SourcePort"] == related["fields"]["SourcePort"]
    ]
    assert flow["fields"]["DestinationIp"] == "10.24.20.21"
    assert flow["fields"]["DestinationPort"] == 443
