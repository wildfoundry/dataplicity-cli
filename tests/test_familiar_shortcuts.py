import json
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import pytest
from typer.testing import CliRunner

from dataplicity_cli.cli import app
from dataplicity_cli.remote_access import CommandTimeoutError


@pytest.fixture
def invoke(tmp_path):
    runner = CliRunner()

    def run(*args):
        return runner.invoke(app, ["--config", str(tmp_path / "config.json"), *args])

    return run


def test_status_uses_existing_inventory_filters(invoke):
    with patch("dataplicity_cli.cli.devices_list") as list_devices:
        result = invoke("--json", "status", "--search", "gateway", "--page-size", "12", "--online-only")

    assert result.exit_code == 0, result.output
    assert list_devices.call_args.args[0].obj.json_output
    assert list_devices.call_args.kwargs == {"search": "gateway", "page_size": 12, "online_only": True}


def test_netcheck_uses_existing_doctor(invoke):
    check = Mock(status_code=200, ok=True)
    with patch("dataplicity_cli.cli.ApiClient.get", return_value=check) as get:
        result = invoke("--json", "netcheck")

    assert json.loads(result.output)["checks"][1]["name"] == "gateway_reachable"
    get.assert_any_call("/developers/schema/")


@pytest.mark.parametrize(
    ("args", "expected_user"),
    [
        (["ssh", "support@gateway-id"], "support"),
        (["ssh", "gateway-id", "--user", "support"], "support"),
        (["devices", "ssh", "gateway-id", "--user", "support"], "support"),
    ],
)
def test_ssh_shortcut_uses_existing_ssh_flow(invoke, args, expected_user):
    ready_event = type("ListenerReady", (), {"kind": "listener_started"})()

    async def forward(*args, event_callback, **kwargs):
        event_callback(ready_event)

    session = AsyncMock()
    session.wait_for_identity.return_value = "identity"
    proc = AsyncMock()
    proc.wait.return_value = 0
    response = Mock(ok=True, data={"port": 2})
    with (
        patch("dataplicity_cli.cli._require_auth"),
        patch("dataplicity_cli.cli.shutil.which", return_value="/usr/bin/ssh"),
        patch("dataplicity_cli.cli._resolve_local_port", return_value=2022),
        patch("dataplicity_cli.cli._resolve_m2m_url", new=AsyncMock(return_value="wss://example.test")),
        patch("dataplicity_cli.cli._m2m_client", return_value=session),
        patch("dataplicity_cli.cli._open_remote_access_port", return_value=response) as open_port,
        patch("dataplicity_cli.remote_access.run_port_forward", side_effect=forward),
        patch("dataplicity_cli.cli.asyncio.create_subprocess_exec", return_value=proc) as ssh,
    ):
        result = invoke(*args, "--identity-file", "test_key", "--strict-host-key-checking", "--remote-command", "uptime")

    assert result.exit_code == 0, result.output
    assert open_port.call_args.args[1] == "gateway-id"
    ssh.assert_awaited_once_with(
        "ssh", "-p", "2022", "-i", str(Path("test_key")), f"{expected_user}@127.0.0.1", "uptime"
    )
    session.close.assert_awaited_once()


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["ssh", "@gateway-id"], "Use USER@HASH"),
        (["ssh", "support@"], "Use USER@HASH"),
        (["ssh", "support@gateway-id", "--user", "other"], "Conflicting SSH usernames"),
    ],
)
def test_ssh_rejects_ambiguous_target(invoke, args, message):
    with patch("dataplicity_cli.cli._require_auth"), patch("dataplicity_cli.cli._resolve_local_port") as port:
        result = invoke(*args)

    assert result.exit_code == 2
    assert message in result.output
    port.assert_not_called()


@pytest.mark.parametrize("response", ["reply", "echo", "offline", "timeout", "empty"])
def test_ping_requires_a_live_reply(invoke, response):
    token = "a1" * 12

    async def run_command(state, device_hash, command, timeout_seconds, connect_timeout):
        assert device_hash == "gateway-id"
        assert (timeout_seconds, connect_timeout) == (3, 4)
        reply = f"dp-ping-{token}"
        assert reply not in command
        assert "hostname" not in command
        if response == "offline":
            raise RuntimeError("Device is offline or unavailable for Remote Access.")
        if response == "timeout":
            raise CommandTimeoutError("Retry with --no-timeout.")
        return {"reply": f"{command}\r\n{reply}\r\n", "echo": command, "empty": ""}[response]

    with (
        patch("dataplicity_cli.cli._require_auth"),
        patch("dataplicity_cli.cli.secrets.token_hex", return_value=token),
        patch("dataplicity_cli.cli._run_device_command", side_effect=run_command),
    ):
        result = invoke("--json", "ping", "gateway-id", "--timeout", "3", "--connect-timeout", "4")

    payload = json.loads(result.output)
    assert payload["device_hash"] == "gateway-id"
    assert payload["ok"] is (response == "reply")
    assert result.exit_code == (0 if response == "reply" else 1)
    if response == "reply":
        assert payload["elapsed_ms"] >= 0
    elif response == "offline":
        assert "offline or unavailable" in payload["detail"]
    elif response == "timeout":
        assert payload["detail"] == "The device terminal did not reply within 3s."
    else:
        assert "did not return the probe reply" in payload["detail"]
