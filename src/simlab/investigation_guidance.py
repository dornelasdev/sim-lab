"""Read-only analyst orientation, distinct from evidence and author answers."""

from simlab.environment import HostRole
from simlab.investigation import POWERSHELL_EXERCISES
from simlab.linux_evidence import LinuxCorporateEnvironment
from simlab.network_evidence import SegmentedCorporateEnvironment
from simlab.wazuh_evaluation import SavedInvestigation

WINDOWS_EVENT_NOTES = (
    "Windows Security event IDs\n"
    "Read the event's host, time, account, logon type, and outcome together. "
    "An event ID alone does not establish an attack.\n\n"
    "Present in this first case\n"
    "4624 — A logon session was created successfully on the recording host. "
    "Success alone does not establish unauthorized access.\n"
    "4625 — A logon attempt failed on the recording host. Read Status and "
    "SubStatus for the reason, plus LogonType for the access method.\n"
    "4768 — A Kerberos ticket-granting ticket (TGT) was requested; recorded "
    "on a domain controller. Check the result, not just the request.\n"
    "4769 — A Kerberos service ticket was requested; recorded on a domain "
    "controller. A ticket request is not proof that the service was accessed.\n"
    "4776 — NTLM credential validation by the authoritative system: a DC "
    "for domain accounts, the local computer for local accounts. It gives "
    "source workstation context, not the destination server.\n\n"
    "Other useful IDs — reference only, not added to this case\n"
    "4771 — Kerberos pre-authentication failed on a DC. Read FailureCode.\n"
    "4648 — Explicit credentials were used for a logon attempt. Can occur "
    "with RunAs or scheduled tasks; not automatically suspicious.\n"
    "4672 — Sensitive privileges assigned to a new logon session. Correlate "
    "the logon ID; not proof of privilege escalation.\n"
    "4688 — Process creation. Useful for identifying a source process; "
    "command-line visibility depends on audit configuration.\n"
    "4740 — Account lockout. Caller computer can help locate the source.\n\n"
    "Quick field reminders\n"
    "LogonType 2 = interactive; 3 = network; 10 = Remote Desktop. "
    "For 4625 these describe the failed attempt.\n"
    "4776 Status 0xC000006A = bad password; 0xC0000064 = unknown username; "
    "0xC0000234 = locked account; 0x0 = success.\n"
    "4625 can use generic Status 0xC000006D with a more specific SubStatus "
    "such as 0xC000006A. Read both.\n"
    "4771 uses Kerberos codes: 0x18 = invalid pre-authentication information, "
    "commonly an incorrect password. Do not reuse NTLM status mappings.\n\n"
    "These are Windows event IDs, not Wazuh rule IDs. Absence from this "
    "selected dataset is not proof that an event never occurred.\n"
    "Source: Microsoft Learn Windows Security auditing event documentation. "
    "Links and a compact table: docs/windows-event-reference.md."
)

POWERSHELL_EVENT_NOTES = (
    "Windows endpoint event IDs\n"
    "4688 records a new process in the Security log. Check NewProcessName, "
    "ParentProcessName, SubjectUserName, and the command line when available.\n"
    "4104 records the script block PowerShell processed. Check ScriptBlockText "
    "and Path in the PowerShell Operational log. The record alone does not show "
    "that the script completed or that every statement ran.\n\n"
    "Compare NewProcessId in 4688 (hexadecimal) with the System process ID "
    "in 4104 (decimal). Confirm host and nearby timestamps as well, since "
    "Windows can reuse process IDs."
)


def event_notes(investigation: SavedInvestigation | None) -> str:
    if investigation and investigation.case.manifest.exercise_id == "branch-review":
        return (
            "4688 records process creation, including the parent, account and command "
            "line when captured. Review service and firewall evidence by observer, "
            "event time and network endpoints. The sample has no script-block records."
        )
    if (
        investigation
        and investigation.case.manifest.exercise_id in POWERSHELL_EXERCISES
    ):
        return POWERSHELL_EVENT_NOTES
    if investigation and investigation.case.manifest.exercise_id == "corp-activity":
        return (
            WINDOWS_EVENT_NOTES
            + "\n\n5140 — A share was accessed in a network session. Compare "
            "Observer, SubjectLogonId, time and source IP with 4624 "
            "TargetLogonId on the same host. Share access has no file-level detail."
        )
    return WINDOWS_EVENT_NOTES


def investigation_context(investigation: SavedInvestigation) -> str:
    """Explain supplied inventory and investigation boundaries without a verdict."""

    environment = investigation.case.environment
    exercise_id = investigation.case.manifest.exercise_id
    branch = exercise_id == "branch-review"
    powershell = exercise_id in POWERSHELL_EXERCISES
    if branch:
        lines = [
            "Analyst brief — branch workstation triage",
            "",
            "Review the recorded process alert, then use the branch inventory "
            "and available service and firewall records to test your explanation.",
            "",
            *investigation.case.manifest.limitations,
            "",
            "Saved environment",
        ]
    elif powershell:
        lines = [
            "Analyst brief — Windows workstation triage",
            "",
            "A process creation match on WS01 needs review. Compare the "
            "two PowerShell launches and check which parent and script "
            "the supplied events support.",
            "",
            "Earlier activity shows what happened before the matched launch. "
            "Script blocks focuses on the 4104 records. Use All events "
            "to compare both channels on the same timeline.",
            "",
            "Record what you can establish from host, time, process IDs, "
            "and script text. Think about what would establish how the "
            "script arrived and whether the activity was authorized.",
            "",
            *investigation.case.manifest.limitations,
        ]
        if exercise_id == "powershell-triage":
            return "\n".join(lines)
        lines.extend(
            (
                "",
                "Both corporate cases share the routine records in the morning slice. "
                "Use the endpoint records around 10:20 UTC for the PowerShell pivot.",
                "",
                "Saved environment",
            )
        )
    else:
        lines = [
            "Analyst brief — inventory context, not event evidence",
            "",
            "Your task is to triage unexplained authentication activity. Establish "
            "what the records show, compare related activity, and decide what "
            "explanation or additional evidence you would need before closing.",
            "",
            "Saved environment",
        ]
    roles = {
        HostRole.DOMAIN_CONTROLLER: "domain controller / domain authentication",
        HostRole.WORKSTATION: "Windows workstation",
        HostRole.MEMBER_SERVER: "domain member server",
    }
    for domain in environment.domains:
        lines.append(f"Domain: {domain.netbios_name} ({domain.dns_name})")
    for host in environment.hosts:
        services = [
            f"{service.kind.value.upper()} on port {service.port}"
            for service in environment.services
            if service.host_id == host.id
        ]
        suffix = f"; {', '.join(services)}" if services else ""
        lines.append(
            f"{host.hostname} — {host.ipv4_address}; {roles[host.role]}{suffix}"
        )
    observed_hosts = [(host.hostname, host.ipv4_address) for host in environment.hosts]
    linux = (
        environment.linux_host
        if isinstance(environment, LinuxCorporateEnvironment)
        else None
    )
    if linux is not None:
        observed_hosts.append((linux.hostname, linux.ipv4_address))
        service = (
            "Linux service gateway"
            if branch
            else (f"Linux application server · SSH TCP/{linux.ssh_port}")
        )
        lines.append(f"{linux.hostname} — {linux.ipv4_address} · {service}")
    if isinstance(environment, SegmentedCorporateEnvironment):
        network = environment.network
        lines.extend(("", f"Modeled network observed by {network.firewall_name}"))
        for segment in network.segments:
            members = ", ".join(
                name for name, address in observed_hosts if address in segment.cidr
            )
            lines.append(f"{segment.id} · {segment.cidr} · {members}")
        lines.extend(
            (
                "Use the Firewall flow event filter to compare source and "
                "destination addresses, ports, and event times with host records.",
                "A firewall decision describes traffic. Use host logs for the "
                "authentication outcome and account.",
            )
        )
    if linux is not None and not branch:
        lines.extend(
            (
                "",
                f"Linux journal on {linux.hostname}",
                "Selected systemd journal records cover application health, "
                "a scheduled cache refresh, and SSH authentication.",
                "Find the SSH record under Linux journal. Its client address and "
                "port, nearby firewall observations, and the server address and "
                "listener in inventory help identify the same connection.",
            )
        )
    if powershell:
        return "\n".join(lines)
    lines.extend(
        (
            "Known domain identities: "
            + ", ".join(identity.username for identity in environment.identities),
            "Inventory does not establish who was at a keyboard, account "
            "privileges, workstation ownership, or authorization to access a share.",
            "",
            "Useful pivots — buttons below open filtered Evidence",
            "Source timeline: review all supplied records tied to the active "
            "match's source IP. Compare accounts, host observers, and spacing. "
            "An inventory-derived IP remains inventory context.",
            "Earlier activity: inspect the case before the active match's "
            "evaluation window begins, using original event time. "
            "Compare single-account and multi-account activity; "
            "earlier failures are not automatically benign.",
            "Successful logons: review all supplied 4624 records. Compare event "
            "time, account, observer, and LogonType before relating a success "
            "to failed attempts. This is a case-wide search, not post-alert proof.",
            "",
            "Context you would request — unavailable in this exercise",
            "Asset/user ownership and expected access; authorized jobs or change "
            "tickets; source endpoint processes; and later authentication logs. "
            "No ticket search, endpoint query, or collection is performed here. "
            "Write these as evidence gaps and proposed next steps, not findings.",
            "",
            "L1 decision support — no automatic verdict",
            "Escalate when suspicious activity remains unexplained and needs "
            "deeper validation or action beyond your available evidence/access. "
            "State the pattern and uncertainty; compromise need not be proven.",
            "Pending: more evidence needed records the unanswered question and "
            "what you would request. It does not claim that a request was sent.",
            "Close as benign only with a corroborated authorized explanation. "
            "Close as false positive only with evidence that the detection "
            "does not substantiate the suspected behavior. Missing logs alone "
            "do not justify either conclusion.",
            "",
            "Coverage reminder",
            *investigation.case.manifest.limitations,
            "The brief is not a normal-activity baseline or a scenario answer. "
            "There is no hidden user/IT response behind the pivot buttons.",
        )
    )
    return "\n".join(lines)
