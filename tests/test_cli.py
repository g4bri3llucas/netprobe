import asyncio
import json
import threading

import pytest

from netprobe.cli import EXIT_ERROR, EXIT_OK, main


@pytest.fixture
def ssh_like_port():
    """Run a fake SSH server in a background thread, since main() starts its own event loop."""
    ready = threading.Event()
    state = {}

    async def serve():
        async def handle(reader, writer):
            writer.write(b"SSH-2.0-OpenSSH_9.6p1\r\n")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        state["port"] = server.sockets[0].getsockname()[1]
        state["stop"] = asyncio.Event()
        state["loop"] = asyncio.get_running_loop()
        ready.set()
        async with server:
            await state["stop"].wait()

    thread = threading.Thread(target=asyncio.run, args=(serve(),), daemon=True)
    thread.start()
    ready.wait(5)
    yield state["port"]
    state["loop"].call_soon_threadsafe(state["stop"].set)
    thread.join(5)


def test_scan_prints_table_and_saves_json(ssh_like_port, tmp_path, capsys):
    report = tmp_path / "scan.json"
    code = main(["scan", "127.0.0.1", "-p", str(ssh_like_port), "-o", str(report), "--no-color"])
    assert code == EXIT_OK

    table = capsys.readouterr().out
    assert "OpenSSH 9.6p1" in table

    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["port_spec"] == str(ssh_like_port)
    assert data["open_ports"][0]["service"] == "ssh"


@pytest.mark.parametrize("suffix", ["csv", "md"])
def test_format_comes_from_extension(ssh_like_port, tmp_path, suffix):
    report = tmp_path / f"scan.{suffix}"
    assert main(["scan", "127.0.0.1", "-p", str(ssh_like_port), "-o", str(report), "-q"]) == 0
    text = report.read_text(encoding="utf-8")
    assert "OpenSSH" in text


def test_quiet_prints_nothing(ssh_like_port, capsys):
    assert main(["scan", "127.0.0.1", "-p", str(ssh_like_port), "-q"]) == EXIT_OK
    assert capsys.readouterr().out == ""


def test_excluded_target_leaves_nothing_to_scan(capsys):
    code = main(["scan", "127.0.0.1", "--exclude", "127.0.0.0/8", "-p", "80"])
    assert code == EXIT_ERROR
    assert "no targets" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["scan", "999.1.1.1"], "invalid target"),
        (["scan", "127.0.0.1", "-p", "70000"], "out of range"),
        (["scan", "127.0.0.1", "-o", "report.txt"], "use --format"),
    ],
)
def test_bad_input_gives_a_clear_error(argv, message, capsys):
    assert main(argv) == EXIT_ERROR
    assert message in capsys.readouterr().err


def test_invalid_option_value_is_rejected_by_argparse(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["scan", "127.0.0.1", "--timeout", "0"])
    assert exc.value.code == 2
    assert "greater than zero" in capsys.readouterr().err
