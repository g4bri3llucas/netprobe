"""Asynchronous TCP connect scanner."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import time
from collections.abc import AsyncIterator, Iterable
from dataclasses import dataclass
from enum import Enum


class PortState(str, Enum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


@dataclass(slots=True)
class PortResult:
    host: str
    ip: str
    port: int
    state: PortState
    latency_ms: float | None = None


@dataclass(slots=True)
class ScanConfig:
    timeout: float = 1.0
    concurrency: int = 500
    retries: int = 1
    rate: float | None = None


class ResolveError(Exception):
    """Raised when a hostname cannot be resolved."""


class RateLimiter:
    """Spaces calls evenly so that at most `rate` happen per second."""

    def __init__(self, rate: float) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        self._interval = 1.0 / rate
        self._next_slot = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        async with self._lock:
            now = time.monotonic()
            delay = self._next_slot - now
            if delay > 0:
                await asyncio.sleep(delay)
            self._next_slot = max(self._next_slot, now) + self._interval


async def resolve_host(host: str) -> str:
    """Resolve a hostname (or IP) to its first IP address."""
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ResolveError(f"could not resolve {host!r}: {exc.strerror}") from None
    return infos[0][4][0]


async def probe_port(ip: str, port: int, timeout: float) -> tuple[PortState, float | None]:
    """Try a full TCP handshake and classify the port."""
    start = time.perf_counter()
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except asyncio.TimeoutError:
        return PortState.FILTERED, None
    except ConnectionRefusedError:
        return PortState.CLOSED, None
    except OSError:
        return PortState.FILTERED, None

    latency_ms = (time.perf_counter() - start) * 1000
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()
    return PortState.OPEN, round(latency_ms, 2)


async def scan(
    targets: Iterable[tuple[str, str]],
    ports: Iterable[int],
    config: ScanConfig | None = None,
) -> AsyncIterator[PortResult]:
    """Scan every (host, ip) against every port and yield results as they finish.

    A fixed pool of workers pulls jobs from one shared generator, so memory use
    stays flat even for millions of host/port combinations.
    """
    config = config or ScanConfig()
    ports = list(ports)
    targets = list(targets)
    total = len(targets) * len(ports)
    if total == 0:
        return

    limiter = RateLimiter(config.rate) if config.rate else None
    jobs = ((host, ip, port) for host, ip in targets for port in ports)
    results: asyncio.Queue[PortResult | None] = asyncio.Queue()

    async def worker() -> None:
        for host, ip, port in jobs:
            state, latency = PortState.FILTERED, None
            for _attempt in range(config.retries + 1):
                if limiter:
                    await limiter.wait()
                state, latency = await probe_port(ip, port, config.timeout)
                if state is not PortState.FILTERED:
                    break
            await results.put(PortResult(host, ip, port, state, latency))
        await results.put(None)

    workers = [asyncio.create_task(worker()) for _ in range(min(config.concurrency, total))]
    finished = 0
    try:
        while finished < len(workers):
            item = await results.get()
            if item is None:
                finished += 1
            else:
                yield item
    finally:
        for task in workers:
            task.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
