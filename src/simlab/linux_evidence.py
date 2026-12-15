"""Modeled Linux application host and selected journal evidence."""

from ipaddress import IPv4Address
from typing import Annotated, Literal, Self

from pydantic import AwareDatetime, Field, model_validator

from simlab.definition import Definition, Identifier
from simlab.network_evidence import Port, SegmentedCorporateEnvironment

LINUX_JOURNAL_EVENT_ID = "linux-journal"


class LinuxApplicationHost(Definition):
    """A Linux inventory asset with its modeled SSH listener."""

    id: Identifier
    hostname: str = Field(min_length=1)
    ipv4_address: IPv4Address
    ssh_port: Port


class LinuxCorporateEnvironment(SegmentedCorporateEnvironment):
    """A segmented corporate case with one Linux application host."""

    linux_host: LinuxApplicationHost

    @model_validator(mode="after")
    def validate_linux_host(self) -> Self:
        linux = self.linux_host
        if linux.id == self.network.firewall_id or any(
            linux.id == host.id
            or linux.hostname.casefold() == host.hostname.casefold()
            or linux.ipv4_address == host.ipv4_address
            for host in self.hosts
        ):
            raise ValueError("Linux asset conflicts with an existing observer")
        if self.network.segment_for(linux.ipv4_address) != "servers":
            raise ValueError("Linux application server must be in the servers segment")
        return self


class LinuxServiceFields(Definition):
    """Selected application service and scheduled-job fields."""

    activity: Literal["service", "scheduled-job"] = Field(alias="Activity")
    unit: str = Field(alias="Unit")
    identifier: str = Field(alias="Identifier")
    message: str = Field(alias="Message")


class LinuxServiceRequestFields(Definition):
    """Selected client metadata recorded by a modeled application service."""

    activity: Literal["service-request"] = Field(alias="Activity")
    unit: str = Field(alias="Unit")
    identifier: str = Field(alias="Identifier")
    ip_address: IPv4Address = Field(alias="SourceIp")
    source_port: Port = Field(alias="SourcePort")
    resource: str = Field(alias="Resource")
    message: str = Field(alias="Message")


class LinuxSshFields(Definition):
    """Account and peer fields modeled from an OpenSSH sign-in record."""

    activity: Literal["admin-sign-in"] = Field(alias="Activity")
    unit: Literal["sshd.service"] = Field(alias="Unit")
    identifier: Literal["sshd"] = Field(alias="Identifier")
    account: str = Field(alias="Account", min_length=1)
    ip_address: IPv4Address = Field(alias="SourceIp")
    source_port: Port = Field(alias="SourcePort")
    authentication_method: Literal["publickey"] = Field(alias="AuthenticationMethod")
    message: str = Field(alias="Message")


class LinuxJournalEvent(Definition):
    """One normalized synthetic journal record for offline review."""

    event_id: Literal["linux-journal"] = LINUX_JOURNAL_EVENT_ID
    channel: Literal["systemd journal"] = "systemd journal"
    occurred_at: AwareDatetime
    record_id: int = Field(gt=0)
    computer: str
    data: Annotated[
        LinuxServiceFields | LinuxServiceRequestFields | LinuxSshFields,
        Field(discriminator="activity"),
    ]
