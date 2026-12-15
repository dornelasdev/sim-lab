"""Prepare the branch-office investigation from inert evidence."""

from pathlib import Path
from uuid import uuid5

from simlab.corp_activity import firewall_evidence, linux_journal_evidence
from simlab.definition import read_yaml
from simlab.investigation import _CASE_NAMESPACE, InvestigationCase, save_case_evidence
from simlab.linux_evidence import LinuxCorporateEnvironment
from simlab.powershell import powershell_records


def prepare_branch_review_evidence(
    project_root: Path, output_root: str | Path
) -> InvestigationCase:
    environment = LinuxCorporateEnvironment.model_validate(
        read_yaml(project_root / "environments/branch-lab.yaml")
    )
    observations = read_yaml(project_root / "routes/branch-review/observations.yaml")
    workstation = next(host for host in environment.hosts if host.id == "branch-ws01")
    domain = next(
        domain for domain in environment.domains if domain.id == workstation.domain_id
    )
    _, existing, _ = powershell_records(project_root)
    endpoint = []
    for item in existing:
        if item.event.event_id != 4688:
            continue
        if (
            item.event.computer.casefold()
            != f"{workstation.hostname}.{domain.dns_name}".casefold()
        ):
            raise ValueError(
                "recorded process observer does not match branch inventory"
            )
        reference = uuid5(_CASE_NAMESPACE, f"{environment.id}:{item.event_instance_id}")
        endpoint.append(
            item.model_copy(
                update={
                    "event_instance_id": f"evidence-{reference}",
                    "host_id": workstation.id,
                }
            )
        )
    evidence = [
        *endpoint,
        *firewall_evidence(observations["flows"], environment),
        *linux_journal_evidence(observations["journal"], environment.linux_host),
    ]
    evidence.sort(key=lambda item: item.event.occurred_at)
    return save_case_evidence(
        output_root,
        "branch-review",
        "Branch office — workstation alert",
        environment,
        evidence,
        [],
        (
            "The original synthetic process records and their recorded Wazuh match "
            "are reused within a separate branch inventory and evidence scope.",
            "Endpoint coverage includes process creation. Script blocks, file "
            "contents and endpoint network telemetry are unavailable.",
            "Service records report client-supplied metadata. Firewall records "
            "describe transport. Neither source identifies the originating process.",
            "The case supplies a short sample. Operator identity, authorization "
            "and later workstation activity are unknown.",
        ),
    )
