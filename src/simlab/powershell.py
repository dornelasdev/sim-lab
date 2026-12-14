"""Generate synthetic workstation telemetry for the PowerShell triage exercise."""

from datetime import timedelta
from pathlib import Path
from uuid import UUID, uuid5

from pydantic import AwareDatetime, Field

from simlab.definition import Definition, Identifier, read_yaml
from simlab.environment import (
    AuditCategory,
    AuditSetting,
    CorporateEnvironment,
    load_environment,
)
from simlab.investigation import (
    InvestigationCase,
    InvestigationEvidence,
    save_case_evidence,
)
from simlab.storage import canonical_json
from simlab.telemetry.authentication import EventFieldProvenance
from simlab.telemetry.windows_security import (
    WINDOWS_ENDPOINT_2025_01,
    Event4104Data,
    Event4688Data,
    WindowsSecurityEvent,
    create_windows_security_event,
)

_NAMESPACE = UUID("b63abd1c-d305-467b-bac1-5b4bbc5661db")
_POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
_PROCESS_DOC = (
    "https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688"
)
_SCRIPT_DOC = (
    "https://learn.microsoft.com/en-us/powershell/module/"
    "microsoft.powershell.core/about/about_logging?view=powershell-5.1"
)
_ENVELOPE = {
    "provider_name",
    "provider_guid",
    "channel",
    "event_id",
    "version",
    "level",
    "task",
    "opcode",
    "keywords",
}


class _Launch(Definition):
    id: Identifier
    offset_seconds: int = Field(ge=0)
    process_id: int = Field(gt=0)
    parent_process_id: int = Field(gt=0)
    parent_image: str
    script_path: str
    script_block: str


class _Route(Definition):
    host_id: Identifier
    identity_id: Identifier
    start_at: AwareDatetime
    launches: tuple[_Launch, _Launch]


def _provenance(event: WindowsSecurityEvent) -> EventFieldProvenance:
    process_creation = event.event_id == 4688
    derived = {"system.profile_id", "system.computer"}
    unavailable = {"system.correlation_activity_id", "system.thread_id"}
    if process_creation:
        derived.update(
            f"event_data.{name}"
            for name in ("SubjectUserSid", "SubjectUserName", "SubjectDomainName")
        )
        unavailable.add("system.process_id")
    documented = {f"system.{name}" for name in _ENVELOPE}
    fields = {
        *(f"system.{name}" for name in type(event).model_fields if name != "data"),
        *(f"event_data.{name}" for name in event.data.model_dump(by_alias=True)),
    }
    return EventFieldProvenance(
        documented=frozenset(documented),
        derived=frozenset(derived),
        synthetic=frozenset(fields - documented - derived - unavailable),
        unavailable=frozenset(unavailable),
        documentation=(_PROCESS_DOC if process_creation else _SCRIPT_DOC,),
    )


def prepare_powershell_evidence(
    project_root: str | Path, output_root: str | Path
) -> InvestigationCase:
    """Build two process/script pairs on WS01 using the corporate inventory."""

    environment, evidence, author_context = powershell_records(project_root)
    return save_case_evidence(
        output_root,
        "powershell-triage",
        "Unusual PowerShell launch on WS01",
        environment,
        evidence,
        author_context,
        (
            "Synthetic Windows workstation evidence models Windows PowerShell 5.1.",
            "The case assumes process creation auditing, command-line capture, "
            "and PowerShell Script Block Logging.",
            "Only 4688 process creation records are evaluated by Wazuh. "
            "4104 script blocks are supporting analyst context.",
            "Script text is inert exercise data. File provenance, email delivery, "
            "script completion, and subsequent activity are unavailable.",
        ),
    )


def powershell_records(
    project_root: str | Path,
) -> tuple[CorporateEnvironment, list[InvestigationEvidence], list[dict[str, str]]]:
    """Return the existing workstation records with their original references."""

    root = Path(project_root)
    environment = load_environment(root / "environments" / "corp-lab.yaml")
    route_path = root / "routes" / "endpoint" / "powershell-triage.yaml"
    route = _Route.model_validate(read_yaml(route_path))
    launches = sorted(route.launches, key=lambda item: item.offset_seconds)
    if (
        len({item.id for item in launches}) != 2
        or len({item.process_id for item in launches}) != 2
        or not 1 < launches[1].offset_seconds - launches[0].offset_seconds <= 60
    ):
        raise ValueError(
            "PowerShell triage requires two distinct launches 2–60s apart."
        )
    host = next((host for host in environment.hosts if host.id == route.host_id), None)
    identity = next(
        (user for user in environment.identities if user.id == route.identity_id),
        None,
    )
    if host is None or identity is None or identity.domain_id != host.domain_id:
        raise ValueError(
            "PowerShell triage requires a host and identity in the same domain."
        )
    domain = next(
        domain for domain in environment.domains if domain.id == host.domain_id
    )
    base_policy = next(
        policy
        for policy in environment.audit_policies
        if policy.id == host.audit_policy_id
    )
    policy = base_policy.model_copy(
        update={
            "id": "powershell-triage-workstation",
            "name": "PowerShell triage workstation audit policy",
            "settings": [
                *base_policy.settings,
                AuditSetting(
                    category=AuditCategory.PROCESS_CREATION, outcomes={"success"}
                ),
            ],
        }
    )
    profile_id = WINDOWS_ENDPOINT_2025_01.id
    endpoint = host.model_copy(
        update={"event_profile_id": profile_id, "audit_policy_id": policy.id}
    )
    environment = environment.model_copy(
        update={
            "hosts": [
                endpoint if item.id == endpoint.id else item
                for item in environment.hosts
            ],
            "audit_policies": [*environment.audit_policies, policy],
        }
    )

    evidence = []
    author_context = []
    computer = f"{host.hostname.lower()}.{domain.dns_name}"
    for index, launch in enumerate(launches):
        created = route.start_at + timedelta(seconds=launch.offset_seconds)
        process = Event4688Data(
            subject_user_sid=f"{domain.sid}-{identity.rid}",
            subject_user_name=identity.username,
            subject_domain_name=domain.netbios_name,
            subject_logon_id="0x57c29",
            new_process_id=hex(launch.process_id),
            new_process_name=_POWERSHELL,
            token_elevation_type="%%1938",
            process_id=hex(launch.parent_process_id),
            command_line=f'"{_POWERSHELL}" -File "{launch.script_path}"',
            target_user_sid="S-1-0-0",
            target_user_name="-",
            target_domain_name="-",
            target_logon_id="0x0",
            parent_process_name=launch.parent_image,
            mandatory_label="S-1-16-8192",
        )
        script = Event4104Data(
            message_number="1",
            message_total="1",
            script_block_text=launch.script_block,
            script_block_id=str(uuid5(_NAMESPACE, f"{launch.id}-script")),
            path=launch.script_path,
        )
        for event_id, occurred_at, record_id, process_id, data in (
            (4688, created, 4001 + index, 0, process),
            (
                4104,
                created + timedelta(seconds=1),
                7001 + index,
                launch.process_id,
                script,
            ),
        ):
            event = create_windows_security_event(
                profile_id=profile_id,
                event_id=event_id,
                occurred_at=occurred_at,
                record_id=record_id,
                computer=computer,
                process_id=process_id,
                thread_id=0,
                data=data,
            )
            identifier = f"evidence-{uuid5(_NAMESPACE, canonical_json(event).decode())}"
            evidence.append(
                InvestigationEvidence(
                    event_instance_id=identifier,
                    host_id=host.id,
                    event=event,
                    field_provenance=_provenance(event),
                )
            )
            author_context.append(
                {"event_instance_id": identifier, "launch_id": launch.id}
            )

    return environment, evidence, author_context
