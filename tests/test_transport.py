from __future__ import annotations

import asyncio

from aiocomelit_viper.client import AsyncViperTransport
from aiocomelit_viper.protocol.command import make


async def test_transport_reads_exact_frame_boundaries() -> None:
    received: list[bytes] = []

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        received.append(await reader.readexactly(10))
        writer.write(make(b"one", (7, 8)) + make(b"two", (9, 10)))
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    transport = await AsyncViperTransport.connect("127.0.0.1", port)
    try:
        await transport.write(make(b"AA", (1, 2)))
        assert (await transport.read_frame()).payload == b"one"
        assert (await transport.read_frame()).payload == b"two"
        assert received == [make(b"AA", (1, 2))]
    finally:
        await transport.close()
        server.close()
        await server.wait_closed()
