import asyncio
import base64
import json
from unittest.mock import AsyncMock, Mock, patch
from uuid import uuid4

import pytest
from typer.testing import CliRunner

from dataplicity_cli.api import ApiResponse
from dataplicity_cli.cli import app, _vps_session
from dataplicity_cli.config import Config
from dataplicity_cli.vps import Workspace, VPSError, builds, check_build, public_key, response_data


ORG = 'f' * 64
ID = str(uuid4())
NET = str(uuid4())
KEY = 'ssh-ed25519 ' + base64.b64encode(b'\0\0\0\x0bssh-ed25519\0\0\0\x20' + bytes(range(32))).decode()
SIZE = dict(available=True, id='small', region_id='region', network_ids=[NET], template_ids=['linux'], image_ids=['ubuntu'])
CAT = dict(organisation=ORG, digest='a'*64, capabilities=dict(create=True, paste_ssh_key=True,
    private_ssh_url='wss://router.example.org/m2m/'), templates=[dict(id='linux', kind='server')],
    networks=[dict(name='test', id=NET, region_id='region', region_name='Region', status='ready',
                   revision=4, environment='development')], sizes=[SIZE])
SERVER = dict(name='web-01', id=ID, state='running', operation_id='op', operation_state='applied',
              address='10.0.0.22', network_attached=True, desired_revision=1, observed_revision=1, private_ssh=True)
DATA = dict(catalogue=CAT, servers=[SERVER])


def ok(data):
    return ApiResponse(True, 200, data, '')


@pytest.fixture
def run(tmp_path):
    cfg = tmp_path / 'cli.json'
    Config(base_url='https://gateway.example.org', auth_method='jwt', access_token='fake').save(cfg)
    return lambda *args: CliRunner().invoke(app, ['--config', str(cfg), *args])


def test_create_using_exact_placement_and_public_key(run, tmp_path):
    pub = tmp_path / 'key.pub'
    pub.write_text(KEY + ' laptop\n')
    with patch('dataplicity_cli.api.ApiClient.request', side_effect=[
            ok(DATA), ok(dict(id=ID, operation_id='op', duplicate=False)), ok(DATA)]) as send:
        result = run('--json', 'vps', 'create', 'web-01', '--org', ORG, '--network', 'test', '--size', 'small',
                     '--public-key', str(pub), '--idempotency-key', 'request-1')
    assert result.exit_code == 0, (result.output, result.exception)
    assert json.loads(result.output)['ready']
    call = send.call_args_list[1]
    assert call.args == ('POST', f'/api/vps/organisations/{ORG}/servers/')
    assert call.kwargs['headers'] == {'Idempotency-Key': 'request-1'}
    assert call.kwargs['json_data'] == dict(name='web-01', ssh_public_keys=[KEY], region_id='region', network_id=NET,
        environment='development', expected_network_revision=4, image='ubuntu', template='linux',
        instance_class='small', catalogue_digest='a'*64)


def test_checks_and_rejections(run, tmp_path):
    path = tmp_path / 'key'
    with pytest.raises(VPSError):
        public_key(path)
    for text in ['-----BEGIN OPENSSH PRIVATE KEY-----', KEY + '\n' + KEY, 'ssh-ed25519 ' + 'a'*68]:
        path.write_text(text)
        with pytest.raises(VPSError):
            public_key(path)
    assert list(builds(dict(CAT, sizes=[dict(SIZE, available=False), dict(SIZE, runner_registration={}),
                dict(SIZE, network_ids=['foreign']), dict(SIZE, region_id='other')]))) == []
    with pytest.raises(VPSError):
        Workspace(None, '../other')
    workspace = Workspace(Mock(), ORG)
    workspace.api.request.return_value = ok(dict(DATA, catalogue=dict(CAT, organisation='foreign')))
    with pytest.raises(VPSError):
        workspace.read()
    for name, key in [('bad/name', 'ok'), ('good', 'bad\nkey')]:
        with pytest.raises(VPSError):
            workspace.create({}, name, KEY, key)
    for response in [ApiResponse(False, 403, {}, ''), ApiResponse(False, 409, dict(detail='Busy'), '')]:
        with pytest.raises(VPSError):
            response_data(response)
    for updates in [dict(operation_id='other'), dict(operation_state='failed')]:
        with pytest.raises(VPSError):
            check_build(dict(SERVER, **updates), 'op')
    assert not check_build(dict(SERVER, state='pending'), 'op')
    assert not check_build(dict(SERVER, observed_revision=0), 'op')
    assert not check_build(dict(SERVER, operation_state='accepted'), 'op')
    with patch('dataplicity_cli.api.ApiClient.request', return_value=ApiResponse(False, 404, {}, '')) as req:
        result = run('--json', 'vps', 'list', '--org', ORG)
        assert result.exit_code == 1 and not json.loads(result.output)['ok']
        req.assert_called_once()


def test_ssh_name_binds_vm_identity_and_preserves_device_route(run):
    with patch('dataplicity_cli.api.ApiClient.request', side_effect=[
            ok({'organisation': {'hash_id': ORG}}), ok(DATA)]), \
            patch('dataplicity_cli.cli.shutil.which', return_value='ssh'), \
            patch('dataplicity_cli.cli._vps_session', new=AsyncMock(return_value=0)) as session:
        result = run('ssh', 'web-01')
        assert result.exit_code == 0, (result.output, result.exception)
        args = session.await_args.args
        assert args[1] == ID and 'vmadmin' in args[3]
        assert f'HostKeyAlias=vps-{ID}.{ORG}.dataplicity' in args[3]
        assert 'StrictHostKeyChecking=ask' in args[3]
    with patch('dataplicity_cli.cli._resolve_local_port', return_value=2022), patch('dataplicity_cli.cli._resolve_m2m_url', side_effect=RuntimeError('legacy')) as legacy, \
            patch('dataplicity_cli.cli.shutil.which', return_value='ssh'):
        assert run('ssh', ORG).exit_code == 1
        legacy.assert_awaited_once()


def test_ssh_lease_denial_closes_relay():
    async def scenario():
        workspace = Workspace(Mock(), ORG)
        workspace.api.config.install_id = 'install'
        workspace.api.request.side_effect = [ok(dict(session='sid')), ok(dict(port=9, session='sid', lease_seconds=.03)),
            ApiResponse(False, 403, {}, ''), ok({})]
        client = AsyncMock()
        client.wait_for_binding.return_value = ('identity', 'challenge')
        async def native(*args):
            await asyncio.sleep(10)
        with patch('dataplicity_cli.tunnel_transport.TunnelM2MClient', return_value=client), \
                patch('dataplicity_cli.cli._vps_native_ssh', side_effect=native):
            with pytest.raises(VPSError, match='permission'):
                await _vps_session(workspace, ID, 'wss://router.example.org/m2m/', [], 4)
        client.close.assert_awaited_once()
        calls = [item.kwargs['json_data'] for item in workspace.api.request.call_args_list]
        assert [c['mode'] for c in calls] == ['open', 'renew', 'renew', 'close']
        assert all(c['transport'] == 'ssh' and 'address' not in c for c in calls)
    asyncio.run(scenario())


def test_only_retries_explicit_busy_rollbacks_with_identical_intent():
    busy = ApiResponse(False, 409, {"detail": "The VPS workspace is busy. Try again."}, "")
    api = Mock()
    workspace = Workspace(api, ORG)
    selection = next(builds(CAT))
    api.request.side_effect = [busy, busy, ok({"id": ID})]
    with patch("dataplicity_cli.vps.time.sleep") as sleep:
        assert workspace.create(selection, "web", KEY, "once") == {"id": ID}
        assert sleep.call_count == 2
        assert api.request.call_args_list == [api.request.call_args] * 3
        assert api.request.call_args.kwargs["headers"] == {"Idempotency-Key": "once"}
        api.request.reset_mock()
        api.request.side_effect = [busy] * 4
        with pytest.raises(VPSError, match="busy"):
            workspace.read()
        assert api.request.call_count == 4
    for error in (ApiResponse(False, 409, {"detail": "Availability changed."}, ""),
                  ApiResponse(False, 0, None, ""), ApiResponse(False, 403, busy.data, "")):
        api.request.reset_mock()
        api.request.side_effect = [error]
        with pytest.raises(VPSError):
            workspace.create(selection, "web", KEY, "once")
        api.request.assert_called_once()


def test_identity_busy_can_resume_status_checks_but_never_reposts_create():
    busy = ApiResponse(False, 503, {"detail": "Account identity state is busy. Retry this operation."}, "")
    api = Mock()
    workspace = Workspace(api, ORG)
    api.request.side_effect = [busy, ok(DATA), busy]
    with patch("dataplicity_cli.vps.time.sleep") as sleep:
        assert workspace.read() == DATA
        with pytest.raises(VPSError, match="identity state"):
            workspace.create(next(builds(CAT)), "web", KEY, "once")
        sleep.assert_called_once()
    assert [call.args[0] for call in api.request.call_args_list] == ["GET", "GET", "POST"]


def test_human_status_keeps_guest_state_separate_from_operation(run, monkeypatch, tmp_path):
    pending = dict(SERVER, state="pending", operation_state="claimed", address=None, network_attached=False)
    data = dict(DATA, servers=[pending, dict(SERVER, name="web-02")])
    monkeypatch.setenv("COLUMNS", "80")
    with patch("dataplicity_cli.api.ApiClient.request", return_value=ok(data)):
        result = run("vps", "list", "--org", ORG)
        assert result.exit_code == 0, result.output
        assert all(x in result.output for x in ("Last operation", "Pending", "Picked up by host", "Running", "Completed"))
        raw = run("--json", "vps", "list", "--org", ORG)
        assert json.loads(raw.output)["servers"] == data["servers"]
    pub = tmp_path / "test.pub"
    pub.write_text(KEY)
    with patch("dataplicity_cli.api.ApiClient.request", side_effect=[
            ok(DATA), ok(dict(id=ID, operation_id="op")), ok(data), ok(DATA)]), patch("dataplicity_cli.cli.time.sleep"):
        created = run("vps", "create", "web-01", "--org", ORG, "--public-key", str(pub))
        assert created.exit_code == 0, created.output
        assert "Picked up by host" in created.output and "Completed" in created.output
        assert "web-01 is running at 10.0.0.22" in created.output
        assert "dataplicity ssh web-01 -i " in created.output


def test_read_only_history_by_name_and_uuid_preserves_raw_status(run):
    events = [dict(action="boot", state="applied", created_at="2026-07-01T03:00:00Z"),
              dict(action="create", state="outcome-unknown", created_at="2026-06-01T03:00:00+00:00")]
    old = dict(SERVER, state="decommissioned", recent_operations=events)
    with patch("dataplicity_cli.api.ApiClient.request", return_value=ok(dict(DATA, servers=[old]))) as api:
        human = run("vps", "history", "web-01", "--org", ORG)
        assert human.exit_code == 0, (human.output, human.exception)
        assert "Start server" in human.output and "Completed" in human.output
        assert "Create server" in human.output and "Awaiting confirmation" in human.output
        raw = run("--json", "vps", "history", ID, "--org", ORG)
        assert json.loads(raw.output)["recent_operations"] == events
        assert all(c.args[0] == "GET" for c in api.call_args_list)
        api.return_value = ok(dict(DATA, servers=[old, dict(SERVER, id=str(uuid4()))]))
        assert run("vps", "history", "web-01", "--org", ORG).exit_code == 1
        api.return_value = ok(DATA)
        assert "No recent operations" in run("vps", "history", ID, "--org", ORG).output


def test_readable_build_choice(run):
    cat = dict(CAT, images=[dict(id="ubuntu", name="Ubuntu", version="26.04")],
               sizes=[dict(SIZE, vcpus=1, memory_mib=2048, disk_gib=24)])
    with patch("dataplicity_cli.api.ApiClient.request", return_value=ok(dict(DATA, catalogue=cat))):
        result = run("vps", "options", "--org", ORG)
        assert "Ubuntu 26.04" in result.output and "2 GiB RAM" in result.output and NET not in result.output


def test_setup_retry_is_limited_to_the_failed_lens_guest(run):
    failed = dict(SERVER, state="failed", operation_state="failed", operation_error="guest_lens_failed",
                  actions=["boot"], observed_power="running", observed_revision=0, desired_revision=1,
                  recent_operations=[dict(action="create", state="failed", created_at="2026-05-01T00:00:00Z")])
    data = dict(DATA, servers=[failed])
    with patch("dataplicity_cli.api.ApiClient.request", return_value=ok(data)) as req:
        assert "Lens setup failed" in run("vps", "list", "--org", ORG).output
        assert "retry-setup web-01" in run("vps", "history", ID, "--org", ORG).output
        for change in (dict(actions=[]), dict(observed_power="unknown"), dict(operation_error="other"),
                       dict(state="running"), dict(observed_revision=1)):
            req.return_value = ok(dict(DATA, servers=[dict(failed, **change)]))
            assert run("vps", "retry-setup", ID, "--org", ORG).exit_code == 1
        assert all(c.args[0] == "GET" for c in req.call_args_list)
        req.side_effect = [ok(data), ok(dict(id=ID, operation_id="retry"))]
        assert run("vps", "retry-setup", ID, "--org", ORG).exit_code == 0
        assert req.call_args.args == ("POST", f"/api/vps/organisations/{ORG}/servers/{ID}/start/")
        assert req.call_args.kwargs["json_data"] == {"expected_revision": 1}
        assert req.call_args.kwargs["headers"] == {"Idempotency-Key": f"retry-lens-{ID}-1"}


def test_history_keeps_setup_retries_distinct_after_recovery(run):
    events = [dict(action="boot", state="applied", created_at="2026-07-01T03:00:00Z"),
              dict(action="create", state="failed", created_at="2026-06-01T03:00:00Z")]
    with patch("dataplicity_cli.api.ApiClient.request") as req:
        req.return_value = ok(dict(DATA, servers=[dict(SERVER, recent_operations=events)]))
        output = run("vps", "history", ID, "--org", ORG).output
        assert "Retry Lens setup" in output and "Completed" in output
        events[1]["error_code"] = "guest_lens_failed"
        events.insert(0, dict(events[0], setup_retry=True))
        req.return_value = ok(dict(DATA, servers=[dict(SERVER, recent_operations=events)]))
        output = run("vps", "history", ID, "--org", ORG).output
        assert output.count("Retry Lens setup") == 2 and "Lens setup failed" in output


def test_history_and_ssh_use_one_fresh_target_read_after_org_discovery(run):
    profile = ok({"organisation": {"hash_id": ORG}})
    disabled = ok(dict(DATA, servers=[dict(SERVER, private_ssh=False)]))
    relay_down = ok(dict(DATA, catalogue=dict(CAT, capabilities={})))
    with patch("dataplicity_cli.api.ApiClient.request", side_effect=[profile, ok(DATA), disabled, relay_down]) as api, \
            patch('dataplicity_cli.cli.shutil.which', return_value='ssh'), \
            patch("dataplicity_cli.cli._vps_session", new=AsyncMock()) as session:
        result = run("--json", "vps", "history", "web-01")
        assert result.exit_code == 0 and json.loads(result.output)["id"] == ID
        assert api.call_args.kwargs["params"] == {"view": "servers", "target": "web-01"}
        for expected in ("hasn't enabled private SSH", "relay is unavailable"):
            result = run("ssh", ID)
            assert result.exit_code == 1 and expected in result.output and "No SSH key was tried" in result.output
            assert api.call_args.kwargs["params"] == {"view": "servers", "target": ID}
        assert api.call_count == 4
        session.assert_not_awaited()


def test_org_hint_expires_and_does_not_cross_a_login(tmp_path):
    path = tmp_path / "cli.json"
    config = Config(auth_method="jwt", access_token="one")
    config.save(path)
    owner = config.capture_owner()
    config.remember_vps_org(owner, ORG, 10)
    assert config.vps_org_hint(owner, 309) == ORG
    assert config.vps_org_hint(owner, 310) is None
    assert config.vps_org_hint(owner, 9) is None
    assert config.vps_org_hint(owner, 310, ssh=True) == ORG
    assert config.vps_org_hint(owner, 86410, ssh=True) is None
    config.install_user_tokens("two", None)
    config.save(path)
    assert config.vps_org_hint(config.capture_owner(), 11) is None
    assert config.vps_org_hint(config.capture_owner(), 11, ssh=True) is None


def test_target_read_shares_one_budget_across_busy_retries():
    api = Mock()
    api.request.return_value = ApiResponse(False, 409, {"detail": "The VPS workspace is busy. Try again."}, "")
    with patch("dataplicity_cli.vps.time.monotonic", side_effect=[0, 12, 19]), \
            patch("dataplicity_cli.vps.time.sleep") as pause, pytest.raises(VPSError, match="busy"):
        Workspace(api, ORG).read(timeout=20, target=ID)
    assert api.request.call_count == 2
    assert api.request.call_args.kwargs["timeout"] == pytest.approx(7.6)
    pause.assert_called_once_with(0.4)


def test_auto_identity_requires_the_guest_fingerprint_and_respects_explicit_identity(run, tmp_path):
    import hashlib
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(KEY.split()[1])).digest()).decode().rstrip("=")
    private = tmp_path / ".ssh" / "id_ed25519_dataplicity"
    private.parent.mkdir()
    private.write_text("test-only")
    private.with_suffix(".pub").write_text(KEY)
    with patch("dataplicity_cli.api.ApiClient.request") as api, patch('pathlib.Path.home', return_value=tmp_path), \
            patch("dataplicity_cli.cli.shutil.which", return_value="ssh"), \
            patch("dataplicity_cli.cli._vps_session", new=AsyncMock(return_value=0)) as session:
        for known, explicit, expected in [(["other"], [], None), ([fingerprint], [], str(private)),
                                           ([fingerprint], ["-i", "alternate"], "alternate")]:
            api.return_value = ok(dict(DATA, servers=[dict(SERVER, managed_ssh_key_fingerprints=known)]))
            result = run("ssh", "web-01", "--org", ORG, *explicit)
            assert result.exit_code == 0, (result.output, result.exception)
            args = session.await_args.args[3]
            assert (args[args.index("-i")+1] if "-i" in args else None) == expected


def test_ssh_renewal_only_retries_known_conflicts_within_one_budget():
    api = Mock()
    w = Workspace(api, ORG)
    busy = ApiResponse(False, 503, {"detail": "Account identity state is busy. Retry this operation."}, "")
    conflict = ApiResponse(False, 409, {"detail": "The VPS workspace is busy. Try again."}, "")
    api.request.side_effect = [busy, conflict, ok({"session": "s", "port": 23})]
    with patch("dataplicity_cli.vps.time.sleep"), patch("dataplicity_cli.vps.time.monotonic", side_effect=[0, 1, 3]):
        assert w.channel(ID, "renew", session="s")["port"] == 23
    assert [item.kwargs["timeout"] for item in api.request.call_args_list] == [25, 23.6, 21]
    for item in api.request.call_args_list:
        assert item.kwargs["json_data"] == dict(session="s", mode="renew", transport="ssh")
    for mode, failure in [("open", busy), ("close", conflict), ("renew", ApiResponse(False, 403, {}, "")),
                          ("renew", ApiResponse(False, 0, None, ""))]:
        api.request.reset_mock()
        api.request.side_effect = [failure]
        with pytest.raises(VPSError):
            w.channel(ID, mode)
        api.request.assert_called_once()
        assert api.request.call_args.kwargs["timeout"] == (8 if mode == "close" else 25)


def test_ssh_and_build_refresh_short_tokens_before_admission(run):
    api = Mock()
    api.request.return_value = ok({"id": ID})
    Workspace(api, ORG).create(next(builds(CAT)), "web", KEY, "once")
    api.ensure_fresh_access_token.assert_called_once_with(skew_seconds=180)
    with patch("dataplicity_cli.api.ApiClient.request", return_value=ok(DATA)), \
            patch("dataplicity_cli.cli.shutil.which", return_value="ssh"), \
            patch("dataplicity_cli.api.ApiClient.ensure_fresh_access_token") as refresh, \
            patch("dataplicity_cli.cli._vps_session", new=AsyncMock(return_value=0)):
        assert run("ssh", ID, "--org", ORG).exit_code == 0
        refresh.assert_called_once_with(skew_seconds=240)


def test_vps_errors_keep_the_failing_step_and_hide_untrusted_transport_text(run):
    timeout = ApiResponse(False, 0, None, "The API request timed out.")
    with patch("dataplicity_cli.api.ApiClient.request", return_value=timeout) as api:
        result = run("ssh", ID)
        assert "Organisation lookup timed out" in result.output
        api.assert_called_once()
        result = run("ssh", ID, "--org", ORG)
        assert "VPS lookup timed out" in result.output

    api = Mock()
    for mode, message in (("open", "SSH setup"), ("renew", "SSH renewal"), ("close", "SSH close")):
        api.request.reset_mock()
        api.request.return_value = timeout
        with pytest.raises(VPSError, match=message + " timed out"):
            Workspace(api, ORG).channel(ID, mode)
        api.request.assert_called_once()
    changed = "The saved account changed. Start this command again."
    with pytest.raises(VPSError, match="saved account changed"):
        response_data(ApiResponse(False, 0, None, changed))
    for status, expected in ((0, "before the Dataplicity API"), (502, "HTTP 502")):
        with pytest.raises(VPSError, match=expected) as error:
            response_data(ApiResponse(False, status, None, "sensitive transport details"))
        assert "sensitive" not in str(error.value)


def test_ssh_close_waits_for_inflight_renewal_after_stream_disconnect():
    import threading

    async def scenario():
        workspace = Mock()
        workspace.api.config.install_id = "install"
        in_progress = threading.Event()
        release = threading.Event()
        calls = []

        def channel(server, mode, **fields):
            calls.append(mode)
            if mode == "open":
                return {"session": "sid"}
            if mode == "renew" and calls.count("renew") == 2:
                in_progress.set()
                assert release.wait(5)
                calls.append("finished")
            return dict(session="sid", port=9, lease_seconds=0.03)

        workspace.channel.side_effect = channel
        client = AsyncMock()
        client.wait_for_binding.return_value = ("identity", "challenge")

        async def native(*args):
            assert await asyncio.to_thread(in_progress.wait, 5)
            return 0

        async def release_later():
            assert await asyncio.to_thread(in_progress.wait, 5)
            await asyncio.sleep(0.1)
            client.close.assert_not_awaited()
            release.set()

        with patch("dataplicity_cli.tunnel_transport.TunnelM2MClient", return_value=client), \
                patch("dataplicity_cli.cli._vps_native_ssh", side_effect=native):
            status, _ = await asyncio.wait_for(asyncio.gather(
                _vps_session(workspace, ID, "wss://router.example.org/m2m/", [], 4), release_later()), 8)
        assert status == 0
        assert calls == ["open", "renew", "renew", "finished", "close"]
        client.close.assert_awaited_once()

    asyncio.run(scenario())


def test_ssh_restarts_only_rejected_handshakes_with_new_proofs():
    api = Mock()
    api.config.install_id = "install"
    clients = [AsyncMock() for _ in range(3)]
    for n, client in enumerate(clients):
        client.wait_for_binding.return_value = (f"identity{n}", f"challenge{n}")
    busy = ApiResponse(False, 503, {"detail": "Account identity state is busy. Retry this operation."}, "")
    conflict = ApiResponse(False, 409, {"detail": "The VPS workspace is busy. Try again."}, "")
    api.request.side_effect = [busy, conflict, ok({"session": "s"}),
                               ok(dict(session="s", port=8, lease_seconds=45)), ok({})]
    with patch("dataplicity_cli.tunnel_transport.TunnelM2MClient", side_effect=clients), \
            patch("dataplicity_cli.cli._vps_native_ssh", new=AsyncMock(return_value=0)) as native:
        assert asyncio.run(_vps_session(Workspace(api, ORG), ID, "wss://router.example.org/m2m/", [], 40)) == 0
    native.assert_awaited_once_with(clients[-1], 8, [])
    for client in clients:
        client.close.assert_awaited_once()
    calls = [call.kwargs for call in api.request.call_args_list]
    assert [c["json_data"]["mode"] for c in calls] == ["open", "open", "open", "renew", "close"]
    assert 25 < calls[2]["timeout"] < calls[1]["timeout"] < calls[0]["timeout"] <= 40
    for n in range(3):
        assert calls[n]["json_data"] == dict(mode="open", transport="ssh",
                                             identity=f"identity{n}", challenge=f"challenge{n}")


@pytest.mark.parametrize("failure,seconds,expected", [
    (ApiResponse(False, 0, None, "The API request timed out."), 60, "timed out"),
    (ApiResponse(False, 503, {}, ""), 60, "503"),
    (ApiResponse(False, 403, {}, ""), 60, "permission"),
    (ApiResponse(False, 409, {"detail": "different conflict"}, ""), 60, "different conflict"),
    (ApiResponse(False, 503, {"detail": "The VPS workspace is busy. Try again."}, ""), 60, "busy"),
    (ApiResponse(False, 409, {"detail": "The VPS workspace is busy. Try again."}, ""), 2, "busy"),
    (ApiResponse(False, 409, {"detail": "The VPS workspace is busy. Try again."}, ""), 60, "fresh relay"),
])
def test_ssh_never_replays_a_proof(failure, seconds, expected):
    api = Mock()
    api.config.install_id = "install"
    api.request.return_value = failure
    clients = [AsyncMock(), AsyncMock()]
    for client in clients:
        client.wait_for_binding.return_value = ("identity", "challenge")
    with patch("dataplicity_cli.tunnel_transport.TunnelM2MClient", side_effect=clients) as factory, \
            pytest.raises(VPSError, match=expected):
        asyncio.run(_vps_session(Workspace(api, ORG), ID, "wss://router.example.org/m2m/", [], seconds))
    assert factory.call_count == (2 if expected == "fresh relay" else 1)
    api.request.assert_called_once()
    assert 0 < api.request.call_args.kwargs["timeout"] <= min(seconds, 45)
    for client in clients[:factory.call_count]:
        client.close.assert_awaited_once()


@pytest.mark.parametrize("ready", [True, False])
def test_default_ssh_resolves_and_binds_in_one_request(tmp_path, ready):
    cfg = tmp_path / 'cli.json'
    Config(auth_method='jwt', access_token='fake').save(cfg)
    relay = AsyncMock()
    relay.wait_for_binding.return_value = ("identity", "challenge")
    relay.channel_announced = asyncio.Event()
    relay.channel_announced.set()
    grant = dict(session="s", lease_seconds=45, port=8)
    opened = dict(grant, organisation=ORG, server=dict(id=ID, name="web-01"))
    if not ready:
        del opened["port"]
    replies = [ok(opened)] + ([] if ready else [ok(grant)]) + [ok({})]
    with patch("dataplicity_cli.api.ApiClient.request", side_effect=replies) as api, \
            patch("dataplicity_cli.cli.shutil.which", return_value="ssh"), \
            patch("dataplicity_cli.tunnel_transport.TunnelM2MClient", return_value=relay) as connect, \
            patch("dataplicity_cli.cli._vps_native_ssh", new=AsyncMock(return_value=0)) as native:
        target = "web-01" if ready else ID
        result = CliRunner().invoke(app, ["--config", str(cfg), "ssh", "vmadmin@" + target, "--org", ORG,
                                          "-i", str(tmp_path / "key"), "--strict-host-key-checking"])
    assert result.exit_code == 0, result.output
    assert connect.call_args.args[0].startswith("wss://m2m.dataplicity.com/m2m/")
    assert api.call_args_list[0].args == ("POST", f"/api/vps/organisations/{ORG}/ssh/")
    assert api.call_args_list[0].kwargs["json_data"] == dict(
        target=target, mode="open", transport="ssh", identity="identity", challenge="challenge")
    assert [c.kwargs["json_data"]["mode"] for c in api.call_args_list] == (
        ["open", "close"] if ready else ["open", "renew", "close"])
    assert all(c.args[1].endswith(f"/servers/{ID}/recovery/") for c in api.call_args_list[1:])
    client, port, args = native.await_args.args
    assert client is relay and port == 8 and f"HostKeyAlias=vps-{ID}.{ORG}.dataplicity" in args
    assert "StrictHostKeyChecking=yes" in args and str(tmp_path / "key") in args and "ForwardAgent=no" in args


@pytest.mark.parametrize("org,name", [(ORG, "wrong"), ("a"*64, "web-01")])
def test_direct_ssh_rejects_wrong_target_before_native_connection(org, name):
    api, relay = Mock(), AsyncMock()
    relay.wait_for_binding.return_value = ("identity", "challenge")
    api.request.return_value = ok(dict(session="s", port=8, lease_seconds=45, organisation=org,
                                       server=dict(id=ID, name=name)))
    with patch("dataplicity_cli.tunnel_transport.TunnelM2MClient", return_value=relay), \
            patch("dataplicity_cli.cli._vps_native_ssh") as native, pytest.raises(VPSError, match="Unexpected"):
        asyncio.run(_vps_session(Workspace(api, ORG), None, "wss://router.example.org/", Mock(), 4, target="web-01"))
    native.assert_not_called()
    relay.close.assert_awaited_once()

@pytest.mark.parametrize("session", ["s", "changed"])
def test_ssh_announcement_wakes_confirmation_and_never_supplies_a_port(session):
    async def scenario():
        api, relay = Mock(), AsyncMock()
        relay.wait_for_binding.return_value = ("identity", "challenge")
        relay.channel_announced = asyncio.Event()
        api.request.side_effect = [ok(dict(session="s", organisation=ORG, lease_seconds=45,
                                           server=dict(id=ID, name="web-01"))),
                                   ok(dict(session=session, port=73, lease_seconds=45)), ok({})]
        with patch("dataplicity_cli.tunnel_transport.TunnelM2MClient", return_value=relay), \
                patch("dataplicity_cli.cli._vps_native_ssh", new=AsyncMock(return_value=0)) as native:
            connection = asyncio.create_task(_vps_session(Workspace(api, ORG), None,
                        "wss://router.example.org/", lambda row: [], 10, target="web-01"))
            for _ in range(100):
                if api.request.called:
                    break
                await asyncio.sleep(0.01)
            native.assert_not_called()
            relay.channel_announced.set()
            if session == "s":
                assert await asyncio.wait_for(connection, 1) == 0
                native.assert_awaited_once_with(relay, 73, [])
            else:
                with pytest.raises(VPSError, match="access changed"):
                    await asyncio.wait_for(connection, 1)
                native.assert_not_called()
            assert [c.kwargs["json_data"]["mode"] for c in api.request.call_args_list] == ["open", "renew", "close"]
    asyncio.run(scenario())


def test_create_preview_validates_without_submitting(run, tmp_path):
    pub = tmp_path / 'key.pub'
    pub.write_text(KEY)
    with patch('dataplicity_cli.api.ApiClient.request', side_effect=[
            ok(DATA), ok(dict(action='create', validated=['grant', 'request_fields']))]) as send:
        result = run('--json', 'vps', 'create', 'web-01', '--org', ORG, '--public-key', str(pub), '--dry-run')
    assert not json.loads(result.output)['submitted']
    assert send.call_args.args[1].endswith('/preview/')


def test_ssh_refresh_overlaps_connect_but_precedes_admission():
    import threading
    connecting = threading.Event()
    refreshing = threading.Event()
    fresh = threading.Event()
    api, relay = Mock(), AsyncMock()

    def refresh(*, skew_seconds):
        refreshing.set()
        assert connecting.wait(2)
        fresh.set()
        return True

    async def connect():
        connecting.set()
        assert await asyncio.to_thread(refreshing.wait, 2)

    def send(*args, **kwargs):
        assert fresh.is_set()
        return ok(dict(session="s", port=8, lease_seconds=45, organisation=ORG,
                       server=dict(id=ID, name="web-01")))

    api.ensure_fresh_access_token.side_effect = refresh
    api.request.side_effect = send
    relay.connect.side_effect = connect
    relay.wait_for_binding.return_value = ("identity", "challenge")
    with patch("dataplicity_cli.tunnel_transport.TunnelM2MClient", return_value=relay), \
            patch("dataplicity_cli.cli._vps_native_ssh", new=AsyncMock(return_value=0)):
        assert asyncio.run(_vps_session(Workspace(api, ORG), None, "wss://m2m.dataplicity.com/m2m/",
                                        Mock(), 4, target="web-01")) == 0
    api.ensure_fresh_access_token.assert_called_once_with(skew_seconds=240)
    assert [c.kwargs["json_data"]["mode"] for c in api.request.call_args_list] == ["open", "close"]


def test_refresh_error_closes_relay_without_presenting_challenge():
    api, relay = Mock(), AsyncMock()
    api.ensure_fresh_access_token.side_effect = RuntimeError("refresh failed")
    relay.wait_for_binding.return_value = ("identity", "challenge")
    with patch("dataplicity_cli.tunnel_transport.TunnelM2MClient", return_value=relay), \
            pytest.raises(RuntimeError, match="refresh failed"):
        asyncio.run(_vps_session(Workspace(api, ORG), None, "wss://m2m.dataplicity.com/m2m/",
                                 Mock(), 4, target="web-01"))
    api.request.assert_not_called()
    relay.close.assert_awaited_once()
