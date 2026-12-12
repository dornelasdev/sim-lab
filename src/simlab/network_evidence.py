"""Modeled corporate segments and passive firewall observation records."""

from ipaddress import IPv4Address, IPv4Network
from itertools import combinations
from typing import Annotated, Literal, Self

from pydantic import AwareDatetime, Field, model_validator

from simlab.definition import Definition, Identifier
from simlab.environment import CorporateEnvironment

FIREWALL_EVENT_ID = "firewall-flow"
Port = Annotated[int, Field(ge=1, le=65535)]


class NetworkSegment(Definition):
    """A named logical IPv4 segment in the modeled company."""

    id: Identifier
    cidr: IPv4Network


class CorporateNetwork(Definition):
    firewall_id: Identifier
    firewall_name: str
    segments: tuple[NetworkSegment, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_segments(self) -> Self:
        for first, second in combinations(self.segments, 2):
            if first.id == second.id or first.cidr.overlaps(second.cidr):
                raise ValueError("network segments must have distinct IDs and CIDRs")
        return self

    def segment_for(self, address: IPv4Address) -> str:
        for segment in self.segments:
            if address in segment.cidr:
                return segment.id
        raise ValueError(f"{address} is outside the modeled network segments")


class SegmentedCorporateEnvironment(CorporateEnvironment):
    """Preserve the original inventory shape for cases without a network model."""

    network: CorporateNetwork

    @model_validator(mode="after")
    def validate_network_inventory(self) -> Self:
        for host in self.hosts:
            if self.network.firewall_id == host.id:
                raise ValueError(
                    "firewall observer ID conflicts with an inventory host"
                )
            self.network.segment_for(host.ipv4_address)
        return self


class FirewallFields(Definition):
    """Transport endpoints and a firewall decision, without authentication data."""

    ip_address: IPv4Address = Field(alias="SourceIp")
    source_port: Port = Field(alias="SourcePort")
    destination_ip: IPv4Address = Field(alias="DestinationIp")
    destination_port: Port = Field(alias="DestinationPort")
    protocol: Literal["TCP"] = Field(alias="Protocol")
    action: Literal["allow", "deny"] = Field(alias="Action")
    source_segment: Identifier = Field(alias="SourceSegment")
    destination_segment: Identifier = Field(alias="DestinationSegment")


class FirewallFlow(Definition):
    """One inert, synthetic observation from the modeled firewall."""

    event_id: Literal["firewall-flow"] = FIREWALL_EVENT_ID
    channel: Literal["Firewall"] = "Firewall"
    occurred_at: AwareDatetime
    record_id: int = Field(gt=0)
    computer: str
    data: FirewallFields

    def verify_segments(self, network: CorporateNetwork) -> None:
        if self.data.source_segment != network.segment_for(
            self.data.ip_address
        ) or self.data.destination_segment != network.segment_for(
            self.data.destination_ip
        ):
            raise ValueError(
                "firewall record endpoints disagree with its segment labels"
            )
