"""Small, protocol-neutral public models."""

from __future__ import annotations

from dataclasses import dataclass

VIPER_TCP_PORT = 64100


@dataclass(frozen=True, slots=True)
class DeviceAddress:
    """A locally reachable VIPER device endpoint."""

    host: str
    port: int = VIPER_TCP_PORT
