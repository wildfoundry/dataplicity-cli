import asyncio
import base64
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, Mock, patch
from uuid import uuid4

import pytest
from typer.testing import CliRunner

from dataplicity_cli import cli
from dataplicity_cli.api import ApiClient, ApiResponse
from dataplicity_cli.config import Config
from dataplicity_cli.vps import VPSError, Workspace
from dataplicity_cli.vps_commands import READS, WRITES, document, verify_identity

ORG = "e" * 64
BASE = f"/api/vps/organisations/{ORG}/"
ID, POINT = str(uuid4()), str(uuid4())
PATH = BASE + f"servers/{ID}/"
ROW = dict(id=ID, name="web", state="running", desired_revision=8, observed_revision=8,
           backups=[{"id": POINT}], resize_classes=["large"], recovery_console=True,
           managed_ssh_key_fingerprints=["old"])
CAT = dict(organisation=ORG, capabilities={"private_ssh_url": "wss://relay.example.org/m2m/"})
POLICY = dict(revision=3, can_manage=True, can_request=True, reset_console_password=True, replace_admin_ssh_key=True)
HANDLE = "a" * 43
PROOF = HANDLE + "." + "b" * 43
EXPIRY = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
CHALLENGE = dict(challenge=HANDLE, expires_at=EXPIRY, method="core_password")
PUBLIC = "ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))).decode()


def ok(data):
    return ApiResponse(True, 200, data, "")


def inventory(**fields):
    return ok(dict(servers=[dict(ROW, **fields)], catalogue=CAT))


@pytest.fixture
def run(tmp_path):
    config = tmp_path / "config.json"
    Config(base_url="https://gateway.example.org", auth_method="jwt", access_token="fake",
           last_email="user@example.org").save(config)

    def invoke(*args, responses=(), human=False, stdin=None, org=ORG):
        with patch.object(ApiClient, "request", side_effect=responses) as request:
            result = CliRunner().invoke(cli.app, ["--config", str(config), *([] if human else ["--json"]),
                                                  "vps", *args, "--org", org], input=stdin)
        assert result.exit_code in (0, 1, 3), (result.output, result.exception)
        if result.exit_code:
            assert isinstance(result.exception, SystemExit), result.exception
        return result, request
    return invoke


def test_requires_human_login_and_exact_organisation(run, tmp_path):
    result, request = run("networks", "list", org="../other")
    assert result.exit_code == 1 and not request.called
    result, request = run("shutdown", ID, "--yes", responses=[ok(dict(catalogue=dict(CAT, organisation="foreign"),
                                                                      servers=[dict(ROW, actions=["shutdown"])]))])
    assert result.exit_code == 1 and request.call_count == 1
    config = Config.load(tmp_path / "config.json")
    config.install_api_key("fake")
    config.save(tmp_path / "config.json")
    for args in (("networks", "list"), ("shutdown", ID, "--yes"), ("pools", "create", "-f", "-", "--yes")):
        result, request = run(*args)
        assert "user login" in result.output and not request.called


@pytest.mark.parametrize("command,permission,extra,fields", [
    ("start", "boot", [], {}), ("shutdown", "shutdown", [], {}), ("reboot", "reboot", [], {}),
    ("hard-reset", "hard_reset", [], {}), ("refresh-ip", "refresh_ip", [], {}),
    ("decommission", "decommission", [], {"disk_disposition": "retain"}),
    ("backup", "backup", [], {}), ("release-sandbox", "release_sandbox", [], {}),
    ("repair-guest-lens", "repair_guest_lens", [], {}),
    ("resize", "resize", ["--size", "large"], {"instance_class": "large"}),
    ("restore", "restore", ["--backup", POINT, "--name", "copy"], {"backup_id": POINT, "name": "copy"}),
])
def test_lifecycle_contract(run, command, permission, extra, fields):
    row = inventory(actions=[permission], state="decommissioned" if command == "restore" else "stopped")
    result, send = run(command, "web", *extra, "--yes", "--idempotency-key", "test-1",
                       responses=[row, ok({"operation_id": POINT})])
    assert json.loads(result.output) == {"operation_id": POINT, "idempotency_key": "test-1"}
    params = {"view": "servers"}
    if command not in ("resize", "restore", "decommission", "repair-guest-lens"):
        params["target"] = "web"
    assert send.call_args_list[0].kwargs["params"] == (None if command == "resize" else params)
    send.assert_called_with("POST", PATH + command + "/", json_data=dict(fields, expected_revision=8),
                            headers={"Idempotency-Key": "test-1"})


def test_fail_closed_before_write(run):
    for changes, args in [
        ({}, ["shutdown"]), ({"actions": "shutdown"}, ["shutdown"]), ({"desired_revision": True}, ["shutdown"]),
        ({"kind": "operator"}, ["shutdown"]), ({"kind": "runner"}, ["shutdown"]),
        ({}, ["resize", "--size", "unknown"]), ({}, ["restore", "--backup", str(uuid4()), "--name", "copy"]),
        ({}, ["restore", "--backup", POINT, "--name", "../copy"]), ({}, ["shutdown", "--idempotency-key", "bad key"]),
    ]:
        row = dict(actions=["shutdown", "resize", "restore"])
        row.update(changes)
        if not changes and args == ["shutdown"]:
            row.pop("actions")
        result, send = run(args[0], ID, *args[1:], "--yes", responses=[inventory(**row)])
        assert result.exit_code == 1 and send.call_count == 1
    for rows in ([ROW, ROW], [dict(ROW, state="decommissioned")]):
        result, send = run("start", "web", "--yes", responses=[ok(dict(catalogue=CAT, servers=rows))])
        assert result.exit_code == 1 and send.call_count == 1
    result, send = run("reboot", "web", responses=[inventory(actions=["reboot"])])
    assert "--yes" in result.output and send.call_count == 1
    result, send = run("decommission", ID, "--yes", responses=[inventory(kind="runner", actions=["decommission"]), ok({})])
    assert result.exit_code == 0 and send.call_count == 2


@pytest.mark.parametrize("status", [0, 403, 404, 409, 503])
def test_gateway_denial_and_ambiguous_writes_never_replayed(run, status):
    result, send = run("reboot", ID, "--yes", responses=[inventory(actions=["reboot"]),
                       ApiResponse(False, status, {"password": "hidden"}, "hidden")])
    assert not json.loads(result.output)["ok"] and "hidden" not in result.output and send.call_count == 2


def test_server_queries_and_guest_log_install(run):
    for name in ("workspace", "backups", "show"):
        result, send = run(name, *([] if name == "workspace" else [ID]), responses=[inventory()])
        assert POINT in result.output and send.call_count == 1
    for command, path in [(["usage", ID], "usage/"), (["logs", ID, "--source"], "logs/"),
                          (["install-logs", ID, "--yes"], "logs/install/")]:
        result, send = run(*command, responses=[inventory(), ok({"status": "ready", "secret": "hidden"})], human=True)
        assert "ready" in result.output and "hidden" not in result.output
        assert send.call_args.args == ("POST" if "install" in path else "GET", PATH + path)
        if command[0] == "logs":
            assert send.call_args.kwargs["params"] == {"view": "source"}


@pytest.mark.parametrize("name", READS)
def test_resources_get_only_scoped_paths(run, name):
    route, filters = READS[name]
    args = [ID] if "{id}" in route else []
    params = {f: "value" for f in filters.split()}
    for field in params:
        args += ["-p", field + "=value"]
    result, send = run(*name.split(), *args, responses=[ok({"data": [{"password_sha256": "hidden"}]})])
    assert json.loads(result.output) == {"data": [{}]}
    if name == "networks ranges":
        params["view"] = "ranges"
    send.assert_called_once_with("GET", BASE + route.partition("?")[0].format(id=ID), params=params or None, timeout=45)


@pytest.mark.parametrize("name", WRITES)
def test_resource_write_contract(run, name):
    method, route, keyed, fields = WRITES[name]
    args = [ID] if "{id}" in route else []
    body = {fields.split()[0]: "value"}
    if name == "redis create":
        body["password_sha256"] = "b" * 64
    if name == "postgres create":
        body["verifier"] = "precomputed"
    headers = {}
    if keyed:
        args.extend(["--idempotency-key", POINT])
        headers["Idempotency-Key"] = POINT
    result, send = run(*name.split(), *args, "--yes", "-f", "-", stdin=json.dumps(body),
                       responses=[ApiResponse(True, 204, None, "")])
    assert json.loads(result.output)["ok"]
    send.assert_called_once_with(method, BASE + route.format(id=ID), json_data=body, headers=headers)


def test_filters_and_documents_cannot_change_scope(run, tmp_path):
    for args in (["monitors", "list", "-p", "org=other"], ["monitors", "list", "-p", "offset=1", "-p", "offset=2"],
                 ["networks", "list", "--resource", ID], ["networks", "create", "--resource", ID, "-f", "-"],
                 ["pools", "create", "-f", "-", "--idempotency-key", "bad"]):
        result, send = run(*args)
        assert result.exit_code == 1 and not send.called
    result, send = run("networks", "list", responses=[ok({"catalogue": {"organisation": "other"}})])
    assert result.exit_code == 1 and send.call_count == 1
    file = tmp_path / "body.json"
    for raw in ("not JSON", "[]", '{"password":"hidden"}', '{"org":"other"}', '{"id":NaN}', '{"id":1,"id":2}'):
        file.write_text(raw)
        with pytest.raises(VPSError):
            document(str(file), "id")
    file.write_text(json.dumps({"region_id": ID}))
    result, send = run("gateways", "create", "-f", str(file), "--yes", responses=[ok({"id": ID})])
    assert json.loads(result.output)["id"] == ID and send.call_args.args == ("POST", BASE + "gateways/")


def test_transient_checks_placement_and_multiple_keys(run, tmp_path):
    key = tmp_path / "key.pub"
    key.write_text(PUBLIC)
    other = tmp_path / "other.pub"
    other.write_text(PUBLIC[:-4] + "AAAA")
    size = dict(id="small", region_id=ID, available=True, network_ids=[ID], image_ids=["linux"], template_ids=["base"])
    cat = dict(CAT, digest="x", sizes=[size], capabilities=dict(create=True, paste_ssh_key=True),
               networks=[dict(id=ID, status="ready", name="net", environment="test", revision=2, region_id=ID)],
               templates=[dict(id="base", kind="server")])
    data = ok(dict(catalogue=cat, servers=[]))
    args = ["create", "vm", "--no-wait", "--transient", "--public-key", str(key), "--public-key"]
    assert not run(*args, str(key))[1].called
    assert run(*args, str(other), responses=[data])[0].exit_code == 1
    size["transient_supported"] = True
    result, send = run(*args, str(other), responses=[data, ok(dict(id=ID, operation_id=POINT))])
    assert result.exit_code == 0
    body = send.call_args.kwargs["json_data"]
    assert body["transient"] is True and body["ssh_public_keys"] == [PUBLIC, other.read_text()]


def test_recovery_owner_policy_and_independent_controls(run):
    result, send = run("recovery-policy", ID, responses=[inventory()])
    assert result.exit_code == 1
    result, send = run("recovery-policy", ID, responses=[inventory(credential_recovery_policy=POLICY)])
    assert json.loads(result.output) == POLICY and send.call_count == 1
    result, send = run("recovery-policy", ID, "--allow-key", "--yes",
                       responses=[inventory(credential_recovery_policy=dict(POLICY, can_manage=False))])
    assert "owner" in result.output and send.call_count == 1
    result, send = run("recovery-policy", ID, "--deny-reset", "--yes",
                       responses=[inventory(credential_recovery_policy=POLICY), ok({"revision": 4})])
    assert result.exit_code == 0 and send.call_args.args == ("POST", PATH + "credential-recovery-policy/")
    assert send.call_args.kwargs["json_data"] == dict(expected_revision=8, expected_policy_revision=3,
                                                     reset_console_password=False, replace_admin_ssh_key=True)


def test_sensitive_commands_reject_nonterminal(run):
    for args in (["console", ID], ["reset-console-password", ID], ["reveal-console-password", ID, POINT]):
        result, send = run(*args)
        assert "interactive terminal" in result.output and not send.called


@pytest.fixture
def terminal():
    with patch("dataplicity_cli.vps_commands.require_terminal"), patch("dataplicity_cli.vps_commands.confirm"), \
            patch("typer.prompt", return_value="redacted"):
        yield


def test_console_checks_admission_and_stops_on_error(run, terminal):
    with patch.object(cli, "_vps_session", new=AsyncMock(side_effect=[OSError("hidden"), VPSError("denied"), None])) as session:
        assert "unavailable" in run("console", ID, responses=[inventory(recovery_console=False)])[0].output
        assert "relay" in run("console", ID, responses=[ok(dict(servers=[ROW], catalogue=dict(CAT, capabilities={})))])[0].output
        assert not session.called
        assert "disconnected" in run("console", ID, responses=[inventory()])[0].output
        assert "denied" in run("console", ID, responses=[inventory()])[0].output
        assert run("console", ID, responses=[inventory()])[0].exit_code == 0
        assert session.await_args.kwargs["console"] and session.await_args.args[1] == ID


def test_console_lease_revocation_closes_stream_and_never_requests_ssh():
    async def scenario():
        api = Mock()
        api.request.side_effect = [ok(dict(session="s")), ok(dict(session="s", port=9, lease_seconds=0.03)),
                                   ApiResponse(False, 403, {}, ""), ok({})]
        relay = AsyncMock()
        relay.wait_for_binding.return_value = ("identity", "proof")
        closed = asyncio.Event()

        async def stream(client, port, *, escape_key):
            assert client is relay and port == 9 and escape_key == b"\x1d"
            try:
                await asyncio.sleep(10)
            finally:
                closed.set()

        with patch("dataplicity_cli.tunnel_transport.TunnelM2MClient", return_value=relay), \
                patch("dataplicity_cli.remote_access.run_terminal_session", side_effect=stream), \
                pytest.raises(VPSError, match="permission"):
            await cli._vps_session(Workspace(api, ORG), ID, "wss://relay.example.org/", None, 4, console=True)
        assert closed.is_set()
        relay.close.assert_awaited()
        calls = api.request.call_args_list
        assert all(call.args == ("POST", PATH + "recovery/") for call in calls)
        assert [call.kwargs["json_data"] for call in calls] == [
            dict(mode="open", identity="identity", challenge="proof"),
            dict(mode="renew", session="s"), dict(mode="renew", session="s"), dict(mode="close", session="s")]
    asyncio.run(scenario())


def test_credential_requests_are_bound_and_redacted(run, terminal, tmp_path):
    key_file = tmp_path / "test.pub"
    key_file.write_text(PUBLIC + " ignored")
    request = inventory(credential_recovery_policy=POLICY)
    mfa = ApiResponse(False, 400, {"error_code": "mfa_required", "mfa": {"available_types": ["TOTP"]}}, "")
    waiting = ApiResponse(False, 503, {"detail": "The enrolled account manager has not confirmed this request."}, "")
    with patch("dataplicity_cli.vps_commands.sleep"):
        result, send = run("replace-admin-ssh-key", ID, "--fingerprint", "old", "--public-key", str(key_file),
                           human=True, responses=[request, ok(CHALLENGE), mfa, ok(dict(approval=PROOF)), waiting,
                                                  ok(dict(operation_id=POINT, password="hidden"))])
    assert POINT in result.output and all(word not in result.output for word in (PROOF, HANDLE, "redacted", "hidden"))
    _, start, login, factor, first, retry = send.call_args_list
    assert start.args == ("POST", PATH + "credential-recovery-challenge/")
    assert login.args == factor.args == ("POST", "/api/token/")
    assert factor.kwargs["json_data"]["mfa_type"] == "TOTP"
    assert factor.kwargs["json_data"]["vps_credential_challenge"] == HANDLE
    assert first == retry and first.args == ("POST", PATH + "replace-admin-ssh-key/")
    assert first.kwargs["headers"] == {**start.kwargs["headers"], "X-VPS-Recovery-Token": PROOF}
    assert first.kwargs["json_data"] == start.kwargs["json_data"]["request"] == {
        "expected_revision": 8, "expected_key_fingerprint": "old", "ssh_public_key": PUBLIC}
    assert not first.kwargs["allow_refresh"]


def test_recovery_cancellation_and_invalid_proofs(run, terminal):
    request = inventory(credential_recovery_policy=POLICY)
    assert "consent" in run("reset-console-password", ID, responses=[inventory()])[0].output
    assert "fingerprint" in run("replace-admin-ssh-key", ID, "--fingerprint", "other", "--public-key", "missing",
                                responses=[request])[0].output
    assert "Invalid recovery" in run("reset-console-password", ID,
                                      responses=[request, ok(dict(CHALLENGE, challenge="bad"))])[0].output
    for responses in ([ok(dict(CHALLENGE, method="other"))], [ok(CHALLENGE), ok({"approval": "bad"})],
                      [ok(CHALLENGE), ok({"approval": PROOF}), ApiResponse(False, 403, {}, "")]):
        result, send = run("reset-console-password", ID, responses=[request, *responses])
        assert result.exit_code == 1 and HANDLE not in result.output
        assert send.call_args.args == ("POST", PATH + "credential-recovery-challenge/cancel/")
    with patch("dataplicity_cli.vps_commands.now", side_effect=[0, 1e12]):
        result, send = run("reset-console-password", ID,
                           responses=[request, ok(CHALLENGE), ok({"approval": PROOF}), ok({})])
        assert "expired" in result.output and send.call_args.args[1].endswith("/cancel/")
    with patch.object(ApiClient, "request", return_value=ApiResponse(False, 400, {"error_code": "mfa_required"}, "")):
        with pytest.raises(VPSError, match="dashboard"):
            verify_identity(Workspace(ApiClient(Config()), ORG), HANDLE)


def test_one_time_reveal_requires_valid_response(run, terminal):
    for value in ("temporary-value", "\033unsafe"):
        result, send = run("reveal-console-password", ID, POINT, human=True,
                           responses=[inventory(credential_recovery_policy=POLICY), ok(dict(password=value))])
        assert (value in result.output) == (value == "temporary-value")
        send.assert_called_with("POST", PATH + f"reset-console-password/{POINT}/reveal/", json_data={}, allow_refresh=False)


def test_database_builds_generate_only_in_terminal(run, terminal):
    import hashlib
    import hmac

    for service in ("redis", "postgres"):
        with patch("typer.confirm", return_value=True), patch(
                "dataplicity_cli.vps_commands.secrets.token_hex", return_value=bytes(range(32)).hex()) as random_hex:
            result, send = run(service, "create", "--yes", "-f", "-", stdin='{"name":"test"}',
                               human=True, responses=[ok({"state": "building"})])
        password = result.stderr.splitlines()[1]
        body = send.call_args.kwargs["json_data"]
        assert password not in str(body) and password not in result.stdout
        if service == "redis":
            random_hex.assert_called_with(32)
            assert password == bytes(range(32)).hex()
            assert body["password_sha256"] == "6c86c6aac5fb24bcf5d9939cb7d7d5645ce39418f449e03b262dd4fa14b4b92b"
        else:
            kind, params, hashes = body["verifier"].split("$")
            assert kind == "SCRAM-SHA-256"
            count, salt = params.split(":")
            key = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt), int(count))
            stored, server_key = map(base64.b64decode, hashes.split(":"))
            assert stored == hashlib.sha256(hmac.digest(key, b"Client Key", "sha256")).digest()
            assert server_key == hmac.digest(key, b"Server Key", "sha256")
    with patch("typer.confirm", return_value=False):
        result, send = run("redis", "create", "--yes", "-f", "-", stdin='{"name":"test"}', human=True)
        assert "cancelled" in result.output and not send.called


def test_missing_verifier_is_not_generated_in_json_mode(run):
    result, send = run("postgres", "create", "--yes", "-f", "-", stdin='{"name":"test"}')
    assert not send.called and "terminal" in result.output


def paged(cursor=None, **fields):
    return ok(dict(servers=[dict(ROW, **fields)], server_next=cursor,
                   catalogue=dict(CAT, capabilities={"operation_lookup": True, "credential_browser_review": True})))


def event(status="succeeded", **kwargs):
    return dict(dict(operation_id=POINT, action="boot", state=status, created_at="2026-01-02T00:00:00Z"), **kwargs)


def history(*events, cursor=None, server=ID):
    return ok(dict(organisation=ORG, name="web", id=server, state="running", next=cursor,
                   recent_operations=list(events)))


def test_server_pages_and_scope(run):
    result, send = run("list", "--name", "WEB", "--state", "running",
                       responses=[paged(ID), paged(id=POINT, name="db")])
    assert json.loads(result.output)["servers"] == [ROW]
    assert send.call_args.kwargs["params"] == {"view": "servers", "after": ID}
    result, send = run("list", "--page", responses=[paged(ID)])
    assert json.loads(result.output)["next"] == ID and send.call_count == 1
    result, send = run("list", "--after", ID, responses=[paged(id=POINT)])
    assert json.loads(result.output)["next"] is None and send.call_args.kwargs["params"]["after"] == ID
    for last in (inventory(), paged(ID), ok(dict(servers=[], catalogue=dict(CAT, organisation="other")))):
        assert run("list", responses=[paged(ID), last])[0].exit_code == 1


def test_history_filters_limit_and_resume(run):
    a = event(created_at="2026-01-03T00:00:00Z")
    b = event(action="shutdown")
    c = event("failed", operation_id=ID)
    d = event(created_at="2026-01-01T00:00:00Z")
    result, send = run("history", "web", "--since", "2026-01-02", "--until", "2026-01-03",
                       "--action", "start", "--status", "succeeded", "--limit", "1",
                       responses=[history(a, b, c, cursor=ID), history(event(), d)])
    assert json.loads(result.output)["recent_operations"] == [event()]
    assert json.loads(result.output)["next"] == POINT
    assert send.call_args.kwargs["params"] == dict(target=ID, view="history", after=ID)
    result, _ = run("history", ID, "--after", POINT, "--since", "2026-01-02", responses=[history(d)])
    assert json.loads(result.output)["recent_operations"] == []
    result, _ = run("history", "web", responses=[inventory(more_history=True), history(event())])
    assert json.loads(result.output)["next"] is None
    result, _ = run("history", "web", "--limit", "1", responses=[history(event())], human=True)
    assert "Start server" in result.output and "Continue" not in result.output
    for args in (["--since", "2026-01-03T04:00:00"], ["--since", "2026-01-02", "--until", "2026-01-01"]):
        result, send = run("history", ID, *args)
        assert result.exit_code == 1 and not send.called
    for pages in ([inventory()], [history(cursor=ID), history(cursor=ID)],
                  [history(cursor=ID), history(server=POINT)]):
        assert run("history", "web", "--all", responses=pages)[0].exit_code == 1


def test_preview_never_dispatches(run):
    result, send = run("shutdown", ID, "--dry-run", responses=[inventory(actions=["shutdown"]),
                       ok(dict(validated=["grant", "request_fields", "target_revision"], action="shutdown"))])
    assert send.call_args.args == ("POST", BASE + "preview/")
    assert json.loads(result.output)["submitted"] is False
    result, send = run("shutdown", ID, "--dry-run", "--idempotency-key", "bad key",
                       responses=[inventory(actions=["shutdown"])])
    assert result.exit_code == 1 and send.call_count == 1
    result, send = run("shutdown", ID, "--dry-run", responses=[inventory(actions=["shutdown"]), ok({})])
    assert result.exit_code == 1 and send.call_count == 2
    result, send = run("install-logs", ID, "--dry-run", responses=[inventory(), ok(dict(
        validated=["grant", "request_fields", "target_revision"], action="guest.install"))])
    assert not json.loads(result.output)["submitted"] and send.call_args.args[1] == BASE + "preview/"
    for command in (["recovery-policy", ID, "--deny-key"], ["reset-console-password", ID]):
        result, send = run(*command, "--dry-run", responses=[inventory(credential_recovery_policy=POLICY)])
        assert not json.loads(result.output)["submitted"] and send.call_count == 1
    result, send = run("networks", "create", "--dry-run", "-f", "-", stdin='{"name":"preview"}')
    assert json.loads(result.output)["validated"] == ["local_field_names"] and not send.called


def test_rate_limited_reads_keep_cursor_and_do_not_resubmit_changes(run):
    limited = ApiResponse(False, 429, {}, "", retry_after=15)
    with patch("dataplicity_cli.vps.time.sleep") as pause:
        result, send = run("list", "--after", ID, responses=[limited, paged()])
        assert result.exit_code == 0
        pause.assert_called_once_with(15)
        assert send.call_args_list[0] == send.call_args_list[1]
        assert send.call_args.kwargs["params"]["after"] == ID
        result, send = run("list", responses=[limited, limited])
        assert result.exit_code == 1 and send.call_count == 2 and "15 seconds" in result.output
        result, send = run("shutdown", ID, "--yes", responses=[inventory(actions=["shutdown"]), limited])
        assert result.exit_code == 1 and send.call_count == 2
        assert pause.call_count == 2
    with patch("dataplicity_cli.vps_commands.sleep") as pause:
        result, send = run("wait", POINT, responses=[limited, history(event())])
        assert result.exit_code == 0 and send.call_count == 2
        pause.assert_called_once_with(15)
    with patch("dataplicity_cli.vps_commands.monotonic", side_effect=[0, 0, 1, 5]), \
            patch("dataplicity_cli.vps_commands.sleep") as pause:
        result, send = run("wait", POINT, "--timeout", "5", responses=[limited])
        pause.assert_called_once_with(4)
        assert result.exit_code == 3 and send.call_count == 1 and POINT in result.output


def test_receipt_wait_and_resume(run):
    result, send = run("shutdown", ID, "--wait", "--yes", responses=[inventory(actions=["shutdown"])])
    assert result.exit_code == 1 and send.call_count == 1
    with patch("dataplicity_cli.vps_commands.sleep"):
        result, send = run("start", ID, "--wait", "--yes", human=True,
                           responses=[paged(actions=["boot"]), ok({"operation_id": POINT}),
                                      history(event("queued")), history(event())])
    assert "succeeded" in result.output
    assert send.call_args.kwargs["params"] == {"view": "history", "operation": POINT}
    assert sum(call.args[0] == "POST" for call in send.call_args_list) == 1
    for page in (history(event("failed")), history(event(operation_id=ID)), history(),
                 ApiResponse(False, 403, {}, "")):
        result, _ = run("wait", POINT, responses=[page])
        assert result.exit_code == 1 and not json.loads(result.output)["ok"]
    result, _ = run("wait", POINT, human=True, responses=[history(event("failed", error_code="reboot_timeout"))])
    assert "reboot_timeout" in result.output
    with patch("dataplicity_cli.vps_commands.monotonic", side_effect=[0, 2]):
        result, _ = run("wait", POINT, "--timeout", "1", human=True)
        assert result.exit_code == 3 and POINT in result.output
    with patch("dataplicity_cli.vps_commands.monotonic", side_effect=[0, 2]):
        result, _ = run("wait", POINT, "--timeout", "1")
        assert result.exit_code == 3 and json.loads(result.output)["timed_out"]


def test_permissions_explain_denials(run):
    assert run("permissions", responses=[inventory()])[0].exit_code == 1
    for fields in (dict(transient=True), dict(backups=[]), dict(observed_revision=5)):
        data = paged(actions=["shutdown"], **fields)
        data.data["permissions"] = dict(role="operator", capabilities=["servers.write"],
                                        missing={"hard_reset": ["servers.recover"]})
        result, send = run("permissions", ID, responses=[data])
        assert send.call_args.kwargs["params"] == {"permissions": "1"}
        denied = json.loads(result.output)["unavailable"]
        assert "shutdown" not in denied and denied["hard-reset"] == "Requires servers.recover"
        result, _ = run("permissions", ID, responses=[data], human=True)
        assert "Available actions" in result.output


def test_browser_only_passes_request_code_to_terminal(run, terminal, tmp_path):
    command = ["reset-console-password", ID, "--browser", "--wait"]
    unsupported, send = run(*command, human=True, responses=[inventory(credential_recovery_policy=POLICY)])
    assert "--browser" in unsupported.output and send.call_count == 1
    data = paged(credential_recovery_policy=POLICY)
    with patch("webbrowser.open") as browser, patch("typer.prompt", return_value="b" * 43):
        result, _ = run(*command, human=True, responses=[data, ok(CHALLENGE),
                        ok(dict(operation_id=POINT)), history(event())])
        assert result.exit_code == 0 and "trusted dashboard" in result.output and "cliRecovery=1" in result.output
        browser.assert_not_called()
    config = Config.load(tmp_path / "config.json")
    config.base_url = "https://gateway.dataplicity.com"
    config.save(tmp_path / "config.json")
    with patch("webbrowser.open") as browser, patch("typer.prompt", return_value="b" * 43):
        result, send = run(*command, human=True, responses=[data, ok(CHALLENGE),
            ok(dict(operation_id=POINT)), history(event())])
        assert result.exit_code == 0 and HANDLE in result.output and "b" * 43 not in result.output
        browser.assert_called_once_with(f"https://www.dataplicity.com/organisations/{ORG}/servers?server={ID}&cliRecovery=1")
        headers = send.call_args_list[2].kwargs["headers"]
        assert headers["Idempotency-Key"].startswith("cli-browser-") and headers["X-VPS-Recovery-Token"] == PROOF
    with patch("webbrowser.open"):
        result, send = run(*command, human=True, responses=[data, ok(CHALLENGE), ok({})])
        assert result.exit_code == 1 and send.call_args.args[1].endswith("/cancel/")


def test_install_wait_only_tracks_the_current_issuer(run):
    args = ("install-logs", ID, "--wait", "--yes")
    result, send = run(*args, responses=[paged(), ok({"status": "installing", "operation_id": POINT}),
                                         history(event(action="guest.install"))])
    assert result.exit_code == 0 and send.call_args_list[1].args[1].endswith("?receipt=1")
    result, send = run(*args, responses=[paged(), ok({"status": "installing"})])
    assert result.exit_code == 1 and send.call_count == 2 and "in progress" in result.output


def test_human_show_and_organisation_capabilities(run):
    data = inventory(credential_recovery_policy=POLICY, address="192.0.2.3", actions=["shutdown"])
    data.data["permissions"] = dict(role="viewer", capabilities=["servers.read"], missing={"boot": ["servers.write"]})
    result, _ = run("show", ID, responses=[data], human=True)
    assert all(value in result.output for value in ("192.0.2.3", "shutdown", "old", "consent: yes"))
    result, _ = run("permissions", responses=[data], human=True)
    assert "requires servers.write" in result.output


def test_history_uses_cli_action_names_and_does_not_count_pending_as_completed(run):
    result, _ = run("history", ID, "--action", "replace-admin-ssh-key", "--status", "completed",
                    responses=[history(event("queued", action="replace_ssh_key"),
                                       event("applied", action="replace_ssh_key", operation_id=ID))])
    assert [item["operation_id"] for item in json.loads(result.output)["recent_operations"]] == [ID]


def test_resource_preview_does_not_echo_nested_data_or_contact_service(run):
    result, send = run("applications", "apply", "--dry-run", "-f", "-",
                       stdin='{"action":"policy","policy":{"config":"sensitive-example"}}')
    assert result.exit_code == 0 and "sensitive-example" not in result.output and not send.called
