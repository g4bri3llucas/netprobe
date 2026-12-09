"""Asynchronous TCP connect scanner."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import time
from collections.abc import AsyncIterator, Iterable
from dataclasses import dataclass
from enum import Enum

from netprobe.probes import grab_banner
from netprobe.services import identify, safe_text
from netprobe.tls import TLS_PORTS, TlsInfo, inspect_tls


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
    service: str | None = None
    product: str | None = None
    version: str | None = None
    banner: str | None = None
    tls: TlsInfo | None = None


@dataclass(slots=True)
class ScanConfig:
    timeout: float = 1.0
    concurrency: int = 500
    retries: int = 1
    rate: float | None = None
    grab_banners: bool = True
    banner_timeout: float = 2.0
    inspect_tls: bool = True
    tls_ports: frozenset[int] = TLS_PORTS
    cafile: str | None = None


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


async def enrich(result: PortResult, config: ScanConfig, limiter: RateLimiter | None) -> None:
    """Fill in service details for an open port: banner, fingerprint and TLS."""
    raw = None
    if config.grab_banners:
        if limiter:
            await limiter.wait()  # every extra connection counts towards the rate
        raw = await grab_banner(result.ip, result.port, result.host, config.banner_timeout)
    info = identify(result.port, raw)
    result.service, result.product, result.version = info.name, info.product, info.version
    result.banner = safe_text(raw) if raw else None

    if config.inspect_tls and result.port in config.tls_ports:
        if limiter:
            await limiter.wait()
        result.tls = await inspect_tls(
            result.ip, result.port, result.host, config.banner_timeout, config.cafile
        )
        if result.tls and result.service == "http":
            result.service = "https"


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
    results: asyncio.Queue[PortResult | Exception | None] = asyncio.Queue()

    async def worker() -> None:
        try:
            # Safe to share: next() on the generator never awaits, so no two
            # workers can be inside it at the same time.
            for host, ip, port in jobs:
                state, latency = PortState.FILTERED, None
                for _attempt in range(config.retries + 1):
                    if limiter:
                        await limiter.wait()
                    state, latency = await probe_port(ip, port, config.timeout)
                    if state is not PortState.FILTERED:
                        break
                result = PortResult(host, ip, port, state, latency)
                if state is PortState.OPEN:
                    await enrich(result, config, limiter)
                results.put_nowait(result)
        except Exception as exc:
            results.put_nowait(exc)
        finally:
            results.put_nowait(None)

    workers = [asyncio.create_task(worker()) for _ in range(min(config.concurrency, total))]
    finished = 0
    try:
        while finished < len(workers):
            item = await results.get()
            if item is None:
                finished += 1
            elif isinstance(item, Exception):
                raise item
            else:
                yield item
    finally:
        for task in workers:
            task.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
