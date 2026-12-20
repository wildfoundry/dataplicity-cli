"""CLI transport tests. No shared catalogue fixtures or second tool definitions."""

import json
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from dataplicity_cli.api import ApiClient, ApiResponse
from dataplicity_cli.cli import app
from dataplicity_cli.config import Config

REQUEST = {"jsonrpc": "2.0", "method": "tools/list", "id": 1}
REPLY = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "new_tool"}]}}


@pytest.fixture
def account(tmp_path):
    path = tmp_path / "config.json"
    config = Config(install_id="test")
    config.install_user_tokens("test-access", "test-refresh")
    config.save(path)
    return path


def invoke(account, *args, stdin=None):
    return CliRunner().invoke(app, ["--config", str(account), "mcp", *args], input=stdin)


def test_catalogue_and_call_are_generic(account):
    with patch.object(ApiClient, "request", return_value=ApiResponse(True, 200, REPLY, "")) as send:
        result = invoke(account, "tools", "--cursor", "page")
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout) == REPLY["result"]
        send.assert_called_once_with("POST", "/api/mcp/", json_data={
            "request": {**REQUEST, "params": {"cursor": "page"}}, "allow_writes": False,
        }, timeout=60)
        result = invoke(account, "call", "new_tool", "--arguments", '{"active":false}', "--allow-writes")
        assert result.exit_code == 0, result.output
        assert send.call_args.kwargs["json_data"] == {
            "request": {**REQUEST, "method": "tools/call",
                        "params": {"name": "new_tool", "arguments": {"active": False}}},
            "allow_writes": True,
        }


def test_stdio_keeps_credentials_and_write_mode_out_of_protocol(account):
    message = {**REQUEST, "allow_writes": True, "headers": {"Authorization": "untrusted"}}
    lines = [{"jsonrpc": "2.0", "method": "notifications/initialized"},
             {"jsonrpc": "2.0", "method": "tools/call"}, message]
    with patch.object(ApiClient, "request", return_value=ApiResponse(True, 200, REPLY, "")) as send:
        result = invoke(account, "serve", stdin="".join(json.dumps(row) + "\n" for row in lines))
        assert result.exit_code == 0, result.output
        assert result.stdout.splitlines() == [json.dumps(REPLY, separators=(",", ":"))]
        send.assert_called_once_with("POST", "/api/mcp/", json_data={
            "request": message, "allow_writes": False,
        }, timeout=60)


def test_stdio_recovers_after_bad_input(account):
    lines = ["bogus", "[]", '{"x":NaN}', '{"x":1e9999}', "x" * 70000,
             json.dumps({**REQUEST, "id": False}), json.dumps({**REQUEST, "x": "a" * 65450}),
             json.dumps(REQUEST)]
    with patch.object(ApiClient, "request", return_value=ApiResponse(True, 200, REPLY, "")) as send:
        result = invoke(account, "serve", "--allow-writes", stdin="\n".join(lines) + "\n")
        assert result.exit_code == 0, result.output
        replies = [json.loads(line) for line in result.stdout.splitlines()]
        assert [r["error"]["code"] for r in replies[:-1]] == [-32700] * 4 + [-32600] * 3
        assert replies[-1] == REPLY
        assert send.call_count == 1
        assert send.call_args.kwargs["json_data"]["allow_writes"]


@pytest.mark.parametrize("status", [0, 401, 403, 404, 502, 200])
def test_transport_failures_and_wrong_reply_ids_never_echo_raw_responses(account, status):
    response = ApiResponse(status == 200, status, {**REPLY, "id": True}, "private")
    with patch.object(ApiClient, "request", return_value=response) as send:
        result = invoke(account, "serve", stdin=json.dumps(REQUEST))
        assert json.loads(result.stdout)["error"]["code"] == -32000
        assert "private" not in result.output
        send.assert_called_once()
        assert invoke(account, "tools").exit_code == 1


def test_requires_user_and_object_arguments(account):
    with patch.object(ApiClient, "request") as send:
        assert invoke(account, "call", "new_tool", "--arguments", "[]").exit_code == 2
        config = Config.load(account)
        config.install_api_key("test-key")
        config.save(account)
        result = invoke(account, "serve", stdin=json.dumps(REQUEST))
        assert result.exit_code == 2
        assert "auth sso" in result.stderr
        assert not result.stdout
        send.assert_not_called()


def test_tool_error_sets_exit_status(account):
    response = ApiResponse(True, 200, {**REPLY, "result": {"isError": True}}, "")
    with patch.object(ApiClient, "request", return_value=response):
        assert invoke(account, "call", "new_tool").exit_code == 1


def test_account_switch_stops_the_running_connector(account):
    first = Config.load(account)
    api = ApiClient(first)
    replacement = Config.load(account)
    replacement.install_user_tokens("other-access", "other-refresh")
    replacement.save(account)
    with patch.object(api.session, "request") as send, patch("dataplicity_cli.cli.ApiClient", return_value=api):
        result = invoke(account, "serve", stdin=json.dumps(REQUEST))
        assert json.loads(result.stdout)["error"]["code"] == -32000
        send.assert_not_called()
