import asyncio

from netprobe.probes import grab_banner
from netprobe.scanner import PortState, ScanConfig, scan


async def greeting_server(greeting: bytes) -> tuple[asyncio.Server, int]:
    """A server that talks first, like SSH or FTP."""

    async def handle(reader, writer):
        writer.write(greeting)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def http_server() -> tuple[asyncio.Server, int]:
    """A server that stays silent until it gets a request, like HTTP."""

    async def handle(reader, writer):
        request = await reader.readuntil(b"\r\n\r\n")
        if request.startswith(b"HEAD / HTTP/1.0"):
            writer.write(b"HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\n\r\n")
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


def test_grab_greeting_banner():
    async def main():
        server, port = await greeting_server(b"SSH-2.0-OpenSSH_9.6\r\n")
        async with server:
            return await grab_banner("127.0.0.1", port, timeout=2)

    assert asyncio.run(main()) == b"SSH-2.0-OpenSSH_9.6\r\n"


def test_grab_banner_sends_http_probe_to_silent_service():
    async def main():
        server, port = await http_server()
        async with server:
            return await grab_banner("127.0.0.1", port, timeout=0.5)

    assert asyncio.run(main()).startswith(b"HTTP/1.1 200 OK")


def test_grab_banner_on_closed_port_returns_none():
    async def main():
        server, port = await greeting_server(b"")
        server.close()
        await server.wait_closed()
        return await grab_banner("127.0.0.1", port, timeout=3)

    assert asyncio.run(main()) is None


def test_scan_fills_in_service_details():
    async def main():
        server, port = await greeting_server(b"SSH-2.0-OpenSSH_9.6p1\r\n")
        async with server:
            config = ScanConfig(timeout=2, retries=0)
            return [r async for r in scan([("localhost", "127.0.0.1")], [port], config)]

    [result] = asyncio.run(main())
    assert result.state is PortState.OPEN
    assert (result.service, result.product, result.version) == ("ssh", "OpenSSH", "9.6p1")
    assert result.banner == "SSH-2.0-OpenSSH_9.6p1"


def test_scan_without_banners_uses_port_table():
    async def main():
        server, port = await greeting_server(b"SSH-2.0-OpenSSH_9.6p1\r\n")
        async with server:
            config = ScanConfig(timeout=2, retries=0, grab_banners=False)
            return [r async for r in scan([("localhost", "127.0.0.1")], [port], config)]

    [result] = asyncio.run(main())
    assert result.banner is None
    assert result.product is None
