"""Request models of the network kind (R61: lane-owned, not in api/schemas.py)."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, field_validator


class NetworkTargetThisMachine(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["this_machine"]


class NetworkTargetHost(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["host"]
    host: StrictStr = Field(min_length=1, max_length=255)


class NetworkProbesIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    banners: StrictBool = True
    http: StrictBool = True
    tls: StrictBool = True
    rate_limit: StrictBool = False


class NetworkScanCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["network"]
    target: NetworkTargetThisMachine | NetworkTargetHost = Field(discriminator="mode")
    attestation: dict[str, Any]
    probes: NetworkProbesIn = Field(default_factory=NetworkProbesIn)
    custom_ports: list[StrictInt] = Field(default_factory=list, max_length=20)

    @field_validator("custom_ports", mode="after")
    @classmethod
    def _ports_in_range_and_unique(cls, ports: list[int]) -> list[int]:
        if any(not 1 <= port <= 65535 for port in ports):
            raise ValueError("custom_ports must be between 1 and 65535")
        if len(set(ports)) != len(ports):
            raise ValueError("custom_ports must not repeat")
        return ports


class AllowlistIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: StrictStr = Field(min_length=1, max_length=255)
    confirm: StrictBool
