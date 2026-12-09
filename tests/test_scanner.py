import asyncio
import socket
import time

import pytest

from netprobe.scanner import (
    PortState,
    RateLimiter,
    ResolveError,
    ScanConfig,
    probe_port,
    resolve_host,
    scan,
)

# Windows retries SYNs to a closed port for ~2s before giving up, so closed-port
# tests need a timeout above that.
CLOSED_TIMEOUT = 3.0


def free_port() -> int:
    """Return a local port that nothing is listening on."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def start_server() -> tuple[asyncio.Server, int]:
    async def handle(reader, writer):
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def collect(targets, ports, config):
    return [result async for result in scan(targets, ports, config)]


def test_probe_open_port():
    async def main():
        server, port = await start_server()
        async with server:
            return await probe_port("127.0.0.1", port, timeout=2)

    state, latency = asyncio.run(main())
    assert state is PortState.OPEN
    assert latency is not None and latency >= 0


def test_probe_closed_port():
    state, latency = asyncio.run(probe_port("127.0.0.1", free_port(), CLOSED_TIMEOUT))
    assert state is PortState.CLOSED
    assert latency is None


def test_scan_reports_every_port():
    async def main():
        server, open_port = await start_server()
        closed_port = free_port()
        config = ScanConfig(timeout=CLOSED_TIMEOUT, concurrency=10, retries=0)
        async with server:
            results = await collect([("localhost", "127.0.0.1")], [open_port, closed_port], config)
        return open_port, closed_port, results

    open_port, closed_port, results = asyncio.run(main())
    states = {r.port: r.state for r in results}
    assert states == {open_port: PortState.OPEN, closed_port: PortState.CLOSED}
    assert all(r.host == "localhost" and r.ip == "127.0.0.1" for r in results)


def test_scan_with_nothing_to_do():
    assert asyncio.run(collect([], [80], ScanConfig())) == []


def test_rate_limiter_spaces_calls():
    async def main():
        limiter = RateLimiter(rate=20)  # one call every 50 ms
        start = time.monotonic()
        for _ in range(5):
            await limiter.wait()
        return time.monotonic() - start

    elapsed = asyncio.run(main())
    assert elapsed >= 0.19  # 4 gaps of 50 ms after the first call


def test_rate_limiter_rejects_bad_rate():
    with pytest.raises(ValueError):
        RateLimiter(rate=0)


def test_resolve_ip_and_localhost():
    assert asyncio.run(resolve_host("127.0.0.1")) == "127.0.0.1"
    assert asyncio.run(resolve_host("localhost")) in ("127.0.0.1", "::1")


def test_resolve_invalid_host():
    with pytest.raises(ResolveError):
        asyncio.run(resolve_host("this-host-does-not-exist.invalid"))


def test_scan_raises_instead_of_hanging_when_a_worker_crashes(monkeypatch):
    def broken_identify(port, banner):
        raise RuntimeError("boom")

    monkeypatch.setattr("netprobe.scanner.identify", broken_identify)

    async def main():
        server, port = await start_server()
        config = ScanConfig(timeout=2, retries=0, grab_banners=False)
        async with server:
            # wait_for makes a regression fail in 10s instead of hanging forever
            return await asyncio.wait_for(collect([("localhost", "127.0.0.1")], [port], config), 10)

    with pytest.raises(RuntimeError, match="boom"):
        asyncio.run(main())
