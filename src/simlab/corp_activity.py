"""Build an offline corporate activity window around the original alert."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid5

from simlab.definition import read_yaml
from simlab.investigation import (
    _CASE_NAMESPACE,
    InvestigationCase,
    InvestigationEvidence,
    password_spray_records,
    save_case_evidence,
)
from simlab.linux_evidence import (
    LinuxApplicationHost,
    LinuxCorporateEnvironment,
    LinuxJournalEvent,
)
from simlab.network_evidence import FirewallFlow, SegmentedCorporateEnvironment
from simlab.powershell import powershell_records
from simlab.storage import canonical_json
from simlab.telemetry.authentication import EventFieldProvenance
from simlab.telemetry.windows_security import (
    Event4624Data,
    Event5140Data,
    WindowsSecurityEvent,
    create_windows_security_event,
)

_START = datetime(2026, 9, 14, 9, tzinfo=UTC)
_AUDIT_DOC = (
    "https://learn.microsoft.com/windows/security/threat-protection/auditing/event-"
)


def _record(event: WindowsSecurityEvent) -> InvestigationEvidence:
    envelope = frozenset(
        f"system.{name}"
        for name in (
            "provider_name",
            "provider_guid",
            "channel",
            "event_id",
            "version",
            "level",
            "task",
            "opcode",
            "keywords",
        )
    )
    unavailable = frozenset(
        {"system.process_id", "system.thread_id", "system.correlation_activity_id"}
    )
    fields = {
        *(f"system.{name}" for name in type(event).model_fields if name != "data"),
        *(f"event_data.{name}" for name in event.data.model_dump(by_alias=True)),
    }
    reference = uuid5(_CASE_NAMESPACE, canonical_json(event).decode())
    return InvestigationEvidence(
        event_instance_id=f"evidence-{reference}",
        host_id="fs01",
        event=event,
        field_provenance=EventFieldProvenance(
            documented=envelope,
            synthetic=fields - envelope - unavailable,
            unavailable=unavailable,
            documentation=(f"{_AUDIT_DOC}{event.event_id}",),
        ),
    )


def prepare_corp_activity_evidence(
    project_root: Path, output_root: str | Path
) -> InvestigationCase:
    """Keep the original event references and add ordinary network sessions."""

    environment, evidence, author_context = _corporate_records(
        project_root, include_authentication_focus=True
    )
    return save_case_evidence(
        output_root,
        "corp-activity",
        "Corporate activity — authentication alert",
        environment,
        evidence,
        author_context,
        (
            "A sampled synthetic window from 09:00 to 09:30 UTC; "
            "host logs are incomplete.",
            "Wazuh results are recorded from the original failure windows; routine "
            "activity is context only.",
            "The share audit records have no individual file-access details.",
            "Source process activity and human operator identity are unavailable.",
            "Firewall decisions describe observed network traffic; authentication "
            "outcome and account identity require other evidence.",
            "APP01 journal coverage is limited to selected application, scheduled-job, "
            "and SSH authentication records. Session activity is unavailable.",
        ),
    )


def prepare_corp_powershell_evidence(
    project_root: Path, output_root: str | Path
) -> InvestigationCase:
    """Include the original endpoint records alongside shared routine activity."""

    environment, evidence, author_context = _corporate_records(
        project_root, include_authentication_focus=False
    )
    _, endpoint, endpoint_context = powershell_records(project_root)
    evidence.extend(endpoint)
    evidence.sort(key=lambda item: item.event.occurred_at)
    return save_case_evidence(
        output_root,
        "corp-powershell",
        "Corporate activity — PowerShell alert on WS01",
        environment,
        evidence,
        [*author_context, *endpoint_context],
        (
            "Shared routine telemetry covers a sampled 09:00–09:30 UTC slice. "
            "Selected WS01 endpoint records resume at 10:20 UTC.",
            "The WS01 endpoint sample represents Windows PowerShell 5.1 with "
            "process creation auditing, command-line capture and script block logging.",
            "The recorded Wazuh test evaluated the two WS01 process creation events. "
            "Script blocks and routine telemetry are analyst context.",
            "Script text is inert exercise data. File provenance, delivery, script "
            "completion and follow-on activity are unavailable.",
        ),
    )


def _corporate_records(
    project_root: Path, *, include_authentication_focus: bool
) -> tuple[
    LinuxCorporateEnvironment, list[InvestigationEvidence], list[dict[str, str]]
]:
    environment, evidence, author_context = password_spray_records(project_root)
    if not include_authentication_focus:
        evidence = [
            item for item in evidence if item.event.event_id not in {4625, 4776}
        ]
        references = {item.event_instance_id for item in evidence}
        author_context = [
            item for item in author_context if item["event_instance_id"] in references
        ]
    template = next(item.event.data for item in evidence if item.event.event_id == 4624)
    assert isinstance(template, Event4624Data)
    ws = next(host for host in environment.hosts if host.id == "ws01")
    fs = next(host for host in environment.hosts if host.id == "fs01")
    domain = next(domain for domain in environment.domains if domain.id == fs.domain_id)
    # Keep the original three assets and addresses stable for saved cases.
    workstations = [
        ws,
        *(
            type(ws).model_validate(
                {
                    **ws.model_dump(),
                    "id": f"ws0{index}",
                    "hostname": f"WS0{index}",
                    "account_rid": 1001 + index,
                    "ipv4_address": f"10.10.0.{100 + index}",
                }
            )
            for index in (2, 3)
        ),
    ]
    environment.hosts.extend(workstations[1:])
    journal = read_yaml(project_root / "routes/corp-activity/linux-journal.yaml")
    networked = LinuxCorporateEnvironment.model_validate(
        {
            **environment.model_dump(),
            "network": read_yaml(project_root / "environments/corp-lab-network.yaml"),
            "linux_host": journal["host"],
        }
    )
    sessions = [
        (_START + timedelta(seconds=31 + 39 * index), 950 + 3 * index)
        for index in range(15)
    ] + [
        (_START + timedelta(minutes=15, seconds=32 + 57 * index), 1007 + 3 * index)
        for index in range(15)
    ]
    shares = (
        ("Finance", r"D:\Shares\Finance"),
        ("Ops", r"D:\Shares\Ops"),
        ("Staff", r"D:\Shares\Staff"),
    )
    for index, (at, record_id) in enumerate(sessions):
        account_index = (2 * index + index // 5) % 3
        account = environment.identities[account_index]
        source = workstations[account_index]
        source_ip = str(source.ipv4_address)
        source_port = str(52000 + index * 17)
        sid = f"{domain.sid}-{account.rid}"
        logon_id = hex(0x42400 + index * 19)
        logon = template.model_copy(
            update={
                "subject_user_sid": "S-1-0-0",
                "subject_user_name": "-",
                "subject_domain_name": "-",
                "subject_logon_id": "0x0",
                "target_user_sid": sid,
                "target_user_name": account.username,
                "target_logon_id": logon_id,
                "logon_type": "3",
                "logon_process_name": "Kerberos",
                "workstation_name": "-",
                "logon_guid": "{00000000-0000-0000-0000-000000000000}",
                "process_name": "-",
                "ip_address": source_ip,
                "ip_port": source_port,
                "elevated_token": "%%1843",
            }
        )
        for offset, (event_id, profile_id, data) in enumerate(
            (
                (4624, fs.event_profile_id, logon),
                *(
                    (
                        5140,
                        "windows-file-share-2025-01",
                        Event5140Data(
                            subject_user_sid=sid,
                            subject_user_name=account.username,
                            subject_domain_name=domain.netbios_name,
                            subject_logon_id=logon_id,
                            object_type="File",
                            ip_address=source_ip,
                            ip_port=source_port,
                            share_name=rf"\\*\{name}",
                            share_local_path=path,
                            access_mask="0x1",
                            access_list="%%4416",
                        ),
                    )
                    for name, path in (("IPC$", ""), shares[account_index])
                ),
            )
        ):
            event = create_windows_security_event(
                profile_id=profile_id,
                event_id=event_id,
                occurred_at=at + timedelta(milliseconds=80 * offset),
                record_id=record_id + offset,
                computer=f"{fs.hostname}.{domain.dns_name}",
                process_id=0,
                thread_id=0,
                data=data,
            )
            evidence.append(_record(event))

    evidence.extend(
        firewall_evidence(
            _corporate_flows(project_root, include_authentication_focus),
            networked,
        )
    )
    evidence.extend(linux_journal_evidence(journal["records"], networked.linux_host))
    evidence.sort(key=lambda item: item.event.occurred_at)
    return networked, evidence, author_context


def _corporate_flows(
    project_root: Path, include_authentication_focus: bool
) -> list[dict[str, Any]]:
    records = read_yaml(project_root / "routes/corp-activity/firewall.yaml")["flows"]
    selected = []
    for raw in records:
        fields = dict(raw)
        if (
            fields.pop("authentication_context", False)
            and not include_authentication_focus
        ):
            continue
        selected.append(fields)
    return selected


def firewall_evidence(
    records: list[dict[str, Any]], environment: SegmentedCorporateEnvironment
) -> list[InvestigationEvidence]:
    network = environment.network
    evidence = []
    for fields in records:
        event = FirewallFlow.model_validate(
            {**fields, "computer": network.firewall_name}
        )
        event.verify_segments(network)
        reference = uuid5(_CASE_NAMESPACE, canonical_json(event).decode())
        fields = event.data.model_dump(by_alias=True)
        evidence.append(
            InvestigationEvidence(
                event_instance_id=f"evidence-{reference}",
                host_id=network.firewall_id,
                event=event,
                field_provenance=EventFieldProvenance(
                    derived=frozenset(
                        {"event_data.SourceSegment", "event_data.DestinationSegment"}
                    ),
                    synthetic=frozenset(
                        {
                            *(
                                f"event_data.{name}"
                                for name in fields
                                if not name.endswith("Segment")
                            ),
                            *(
                                f"system.{name}"
                                for name in type(event).model_fields
                                if name != "data"
                            ),
                        }
                    ),
                    documentation=(),
                    notes=("Inert observation from the modeled firewall.",),
                ),
            )
        )
    return evidence


def linux_journal_evidence(
    records: list[dict[str, Any]], host: LinuxApplicationHost
) -> list[InvestigationEvidence]:
    evidence = []
    for raw in records:
        event = LinuxJournalEvent.model_validate({**raw, "computer": host.hostname})
        reference = uuid5(_CASE_NAMESPACE, canonical_json(event).decode())
        fields = event.data.model_dump(by_alias=True)
        evidence.append(
            InvestigationEvidence(
                event_instance_id=f"evidence-{reference}",
                host_id=host.id,
                event=event,
                field_provenance=EventFieldProvenance(
                    derived=frozenset({"system.computer"}),
                    synthetic=frozenset(
                        {
                            *(f"event_data.{name}" for name in fields),
                            "system.event_id",
                            "system.channel",
                            "system.occurred_at",
                            "system.record_id",
                        }
                    ),
                    documentation=("systemd.journal-fields(7)", "sshd(8)"),
                    notes=("Selected normalized synthetic journal fields.",),
                ),
            )
        )
    return evidence
