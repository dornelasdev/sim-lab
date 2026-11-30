"""PowerShell scenario fidelity and integration without a running manager."""

import json
import re
from pathlib import Path
from types import SimpleNamespace
from xml.etree import ElementTree

from simlab.dashboard import _catalog, _detail, _load
from simlab.investigation import filter_investigation_evidence
from simlab.powershell import prepare_powershell_evidence
from simlab.telemetry.windows_security import (
    POWERSHELL_CHANNEL,
    Event4688Data,
)
from simlab.wazuh_evaluation import prepare_powershell_investigation

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_powershell_case_is_reproducible_with_two_cross_channel_pid_pairs(tmp_path):
    case = prepare_powershell_evidence(PROJECT_ROOT, tmp_path)
    assert case == prepare_powershell_evidence(PROJECT_ROOT, tmp_path)
    assert {item.host_id for item in case.evidence} == {"ws01"}
    assert [item.event.event_id for item in case.evidence] == [4688, 4104, 4688, 4104]
    for launch, script in zip(case.evidence[::2], case.evidence[1::2], strict=True):
        assert launch.event.channel == "Security"
        assert script.event.channel == POWERSHELL_CHANNEL
        assert isinstance(launch.event.data, Event4688Data)
        assert int(launch.event.data.new_process_id, 16) == script.event.process_id
        assert launch.event.occurred_at < script.event.occurred_at
    assert len(filter_investigation_evidence(case, event_id=4104)) == 2


def test_preparation_sends_only_process_events_and_loads_in_dashboard(
    tmp_path, monkeypatch
):
    rules_path = PROJECT_ROOT / "integrations/wazuh/rules/simlab_powershell_triage.xml"
    root = ElementTree.parse(rules_path).getroot()
    baseline = root.find("rule[@id='100119']")
    assert baseline is not None
    assert baseline.findtext("if_sid") == "67027"
    rule = root.find("rule[@id='100120']")
    assert rule is not None
    assert rule.findtext("if_sid") == "100119"
    fields = {
        field.attrib["name"]: field.text for field in root.findall("./rule/field")
    }

    def run(_command, **kwargs):
        request = json.loads(kwargs["input"])
        assert len(request["events"]) == 2
        assert (
            "/var/ossec/etc/rules/simlab_powershell_triage.xml"
            in (request["runtime_file_sha256"])
        )
        results = []
        for item in request["events"]:
            event = item["event"]["win"]
            assert event["system"]["eventID"] == "4688"
            assert event["system"]["severityValue"] == "AUDIT_SUCCESS"
            matches = all(
                re.search(pattern, event[group][name])
                for key, pattern in fields.items()
                for _, group, name in [key.split(".")]
            )
            details = {
                "id": rule.attrib["id"] if matches else "100119",
                "level": int(rule.attrib["level"]) if matches else 1,
                "description": "Test fixture",
            }
            results.append(
                {
                    "event_instance_id": item["event_instance_id"],
                    "processed_at": "2026-11-30T10:00:00Z",
                    "would_alert": matches,
                    "output": {
                        "rule": details,
                        "timestamp": "2026-11-30T10:00:00Z",
                        "full_log": json.dumps(item["event"]),
                    },
                }
            )
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"manager_version": "4.14.7", "results": results}),
        )

    monkeypatch.setattr("simlab.wazuh_evaluation.subprocess.run", run)
    prepared = prepare_powershell_investigation(PROJECT_ROOT, tmp_path)
    case_id = prepared.case.manifest.case_id
    evaluation_id = prepared.evaluation_path.name
    assert [alert.rule_id for alert in prepared.alerts] == ["100120"]
    assert _catalog(tmp_path)["investigations"][0]["exercise_id"] == "powershell-triage"
    detail = _detail(_load(tmp_path, case_id, evaluation_id))
    assert [row["evaluated"] for row in detail["evidence"]] == [
        True,
        False,
        True,
        False,
    ]
    assert detail["alerts"][0]["has_earlier_activity"]
    assert len(detail["alerts"][0]["supporting_event_ids"]) == 1
