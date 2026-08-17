"""Local reachability helpers; UDP discovery is not yet protocol-proven."""

from __future__ import annotations

import asyncio

from aiocomelit_viper.models import DeviceAddress


async def probe(host: str, port: int = 64100, timeout: float = 1.0) -> bool:
    """Return whether a local TCP VIPER endpoint accepts a connection."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout
        )
    except (OSError, TimeoutError):
        return False
    del reader
    writer.close()
    await writer.wait_closed()
    return True


def endpoint(host: str, port: int = 64100) -> DeviceAddress:
    """Create a local endpoint descriptor without performing I/O."""
    return DeviceAddress(host, port)
