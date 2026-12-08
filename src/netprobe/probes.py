"""Banner grabbing: read what a service says, or nudge it to talk."""

from __future__ import annotations

import asyncio
import contextlib

# Ports where the server waits for the client to speak first (HTTP).
HTTP_FIRST_PORTS = frozenset({80, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9200})

HTTP_PROBE = "HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: netprobe\r\n\r\n"


async def _read(reader: asyncio.StreamReader, max_bytes: int, timeout: float) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(max_bytes), timeout)
    except asyncio.TimeoutError:
        return b""


def _host_header(host: str) -> str:
    return f"[{host}]" if ":" in host else host


async def grab_banner(
    ip: str,
    port: int,
    host: str | None = None,
    timeout: float = 2.0,
    max_bytes: int = 1024,
) -> bytes | None:
    """Return the first bytes a service sends, or None if it stays silent.

    1. Wait for a greeting (SSH, FTP, SMTP, MySQL... talk first).
    2. If there is none, send a harmless HTTP HEAD request and read the reply.
    """
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None

    try:
        data = b"" if port in HTTP_FIRST_PORTS else await _read(reader, max_bytes, timeout)
        if not data:
            probe = HTTP_PROBE.format(host=_host_header(host or ip))
            writer.write(probe.encode("ascii", errors="ignore"))
            await writer.drain()
            data = await _read(reader, max_bytes, timeout)
        return data or None
    except OSError:
        return None
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()
