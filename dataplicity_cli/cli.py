from __future__ import annotations

import asyncio
import datetime as dt
import html
import json
import os
import queue
import re
import secrets
import shutil
import shlex
import socket
import sys
import threading
import time
import webbrowser
from contextlib import asynccontextmanager, nullcontext, suppress
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import UUID
from typing import Any, AsyncIterator, Dict, List, NoReturn, Optional, Set, Tuple
from urllib.parse import parse_qs, urlparse

import typer
from typer.core import TyperGroup
from rich.console import Console
from rich.live import Live
from rich.markup import escape
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text

from .terminal import THEME, status_style
from . import vps_commands

from . import __version__
from .api import ApiClient, ApiResponse
from .client_identity import identity_headers
from .config import Config, ConfigError, default_config_path
from .native_auth import NativeLogin, identity_origin
from .m2m import M2MClient
from . import mcp


class _SafeConfigGroup(TyperGroup):
    def invoke(self, ctx):
        try:
            return super().invoke(ctx)
        except ConfigError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1) from None


app = typer.Typer(
    cls=_SafeConfigGroup,
    pretty_exceptions_show_locals=False,
    add_completion=True,
    invoke_without_command=True,
    help=(
        "Dataplicity CLI\n\n"
        "Fast access to auth, devices, and remote operations.\n"
        "Use `dataplicity setup` for guided first-time configuration.\n\n"
        "Examples:\n"
        "  dataplicity setup\n"
        "  dataplicity ls --online-only\n"
        "  dataplicity connect\n"
        "  dataplicity whoami"
    ),
)
auth_app = typer.Typer(help="Authentication commands")
vps_app = vps_commands.app
orgs_app = typer.Typer(help="Organisation commands")
devices_app = typer.Typer(help="Device commands")
devices_history_app = typer.Typer(help="Device history commands", no_args_is_help=True)
config_app = typer.Typer(help="Configuration commands")
api_app = typer.Typer(help="Raw API commands")
endpoint_monitors_app = typer.Typer(help="Endpoint monitor commands")
user_impact_app = typer.Typer(help="User impact commands")
heartbeat_monitors_app = typer.Typer(help="Heartbeat monitor commands")
fleet_jobs_app = typer.Typer(help="Fleet job commands")
logging_app = typer.Typer(help="Logging commands", no_args_is_help=True)
tunnel_app = typer.Typer(help="Private named CLI-to-CLI TCP tunnels", no_args_is_help=True)
tunnel_token_app = typer.Typer(help="Manage scoped publisher credentials", no_args_is_help=True)
_EMBEDDED_SHELL_DISPATCH = False

LOGGING_MAX_OUTPUT_ITEMS = 1000
LOGGING_MAX_FIELD_CHARS = 2000

app.add_typer(vps_app, name="vps")
app.add_typer(auth_app, name="auth")
app.add_typer(orgs_app, name="org")
app.add_typer(devices_app, name="devices")
devices_app.add_typer(devices_history_app, name="history")
app.add_typer(config_app, name="config")
app.add_typer(api_app, name="api")
app.add_typer(endpoint_monitors_app, name="endpoint-monitors")
app.add_typer(user_impact_app, name="user-impact")
app.add_typer(heartbeat_monitors_app, name="heartbeat-monitors")
app.add_typer(fleet_jobs_app, name="fleet-jobs")
app.add_typer(logging_app, name="logging")
app.add_typer(tunnel_app, name="tunnel")
tunnel_app.add_typer(tunnel_token_app, name="token")


@dataclass
class AppContext:
    config: Config
    config_path: Path
    console: Console
    json_output: bool
    debug: bool
    api: ApiClient


def _ctx(ctx: typer.Context) -> AppContext:
    if not ctx.obj:
        raise typer.Exit(code=1)
    return ctx.obj


@asynccontextmanager
async def _jwt_keepalive(state: AppContext, api: Optional[ApiClient] = None) -> AsyncIterator[None]:
    """Renew only the credential realm actually running the long command."""
    selected = api if api is not None else state.api
    selected_config = selected.config if api is not None else state.config
    if selected_config.auth_method != "jwt" or not selected_config.refresh_token:
        yield
        return
    task = asyncio.create_task(selected.maintain_fresh_access_token())
    try:
        yield
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def _m2m_client(state: AppContext, ws_url: str) -> M2MClient:
    return M2MClient(ws_url, extra_headers=identity_headers(state.config.install_id))


def _tunnel_control(state: AppContext, organisation: Optional[str], token: Optional[str] = None) -> Any:
    from .tunnels import TunnelAPI, TunnelError

    if not organisation:
        if token:
            raise TunnelError("Use --org <organisation-hash> with a publisher token.")
        if state.config.auth_method != "jwt" or not state.config.access_token:
            raise TunnelError("Run dataplicity auth login to use development tunnels.")
        response = state.api.get("/api/development-tunnels/organisations/")
        if not response.ok:
            raise TunnelError("Unable to select an organisation. Sign in again or supply --org.")
        rows = _extract_orgs(response.data)
        if len(rows) != 1:
            raise TunnelError("Select an organisation with --org <organisation-hash>.")
        organisation = str(rows[0].get("hash_id") or "")
    api = state.api
    return TunnelAPI(api, organisation, token=token)


def _tunnel_failure(state: AppContext, exc: Exception, json_output: bool = False) -> NoReturn:
    from .tunnels import TunnelError

    message = str(exc) if isinstance(exc, TunnelError) else (
        "Unable to bind the local port or reach the secure relay. Check connectivity and whether the port is already in use."
        if isinstance(exc, OSError) else "Tunnel operation failed. Check your session and relay availability."
    )
    if state.json_output or json_output:
        _print_json({"ok": False, "detail": message})
    else:
        _show_error(state.console, message)
    raise typer.Exit(code=1)


def _tunnel_progress(state: AppContext, event: dict) -> None:
    if state.json_output:
        sys.stdout.write(json.dumps(event) + "\n")
        sys.stdout.flush()
    elif event["event"] in {"published", "listener_started", "reconnecting", "connection_rejected"}:
        state.console.print(Text(f"{event['event']}: {event.get('name', '')} {event.get('detail', '')}", style=status_style(event["event"].replace("_", " "))))


def _run_tunnel_command(state: AppContext, name: str, operation: Any, *, session: Any = None, plain: bool = False) -> None:
    import signal

    from contextlib import nullcontext

    interactive = bool(session is not None and state.console.is_terminal and not state.console.is_dumb_terminal and not state.json_output and not plain)
    async def run() -> None:
        loop = asyncio.get_running_loop()
        task = asyncio.current_task()
        previous = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, lambda _signum, _frame: loop.call_soon_threadsafe(task.cancel))
        live = Live(session.stats.render(session.control.organisation, state.console.width, state.console.height),
                    console=state.console, auto_refresh=False, screen=True, vertical_overflow="crop") if interactive else None
        async def refresh() -> None:
            while True:
                ws = getattr(session.m2m, "ws", None)
                session.stats.sample(getattr(ws, "latency", 0.0))
                live.update(session.stats.render(session.control.organisation, state.console.width, state.console.height), refresh=True)
                await asyncio.sleep(1)
        try:
            async with _jwt_keepalive(state, session.control.api if session is not None else None):
                with live if live is not None else nullcontext():
                    refresh_task = asyncio.create_task(refresh()) if live is not None else None
                    try:
                        await operation
                    except asyncio.CancelledError:
                        if session is not None:
                            session._emit({"event": "stopped", "name": name})
                        else:
                            _tunnel_progress(state, {"event": "stopped", "name": name})
                    except Exception as exc:
                        if session is not None:
                            from .tunnels import TunnelError
                            session.stats.record({"event": "error", "detail": str(exc) if isinstance(exc, TunnelError) else "Tunnel operation failed. Check the local port and connectivity."})
                        raise
                    finally:
                        if refresh_task is not None:
                            refresh_task.cancel()
                            await asyncio.gather(refresh_task, return_exceptions=True)
                            live.update(session.stats.render(session.control.organisation, state.console.width, state.console.height), refresh=True)
        finally:
            signal.signal(signal.SIGTERM, previous)

    asyncio.run(run())


@tunnel_app.command("ls")
def tunnel_list(
    ctx: typer.Context,
    organisation: Optional[str] = typer.Option(None, "--org", help="Organisation hash; required for multi-org accounts"),
    json_output: bool = typer.Option(False, "--json", help="JSON active inventory"),
    search: Optional[str] = typer.Option(None, "--search", help="Filter active tunnel names"),
    page: int = typer.Option(1, min=1),
) -> None:
    """List active services you are authorised to inspect."""
    state = _ctx(ctx)
    try:
        control = _tunnel_control(state, organisation)
        payload = control.request("GET", "", params={"search": search or "", "page": page})
    except Exception as exc:
        _tunnel_failure(state, exc, json_output)
    if state.json_output or json_output:
        _print_json(payload)
        return
    rows = payload.get("results", []) if isinstance(payload, dict) else payload
    table = Table(title="Development Tunnels — Active")
    for label in ("Name", "Publisher", "Target port", "Connections", "Bytes"):
        table.add_column(label)
    for row in rows or []:
        publisher = row.get("publisher", {})
        identity = publisher.get("display_name") or publisher.get("label") or publisher.get("type", "") if isinstance(publisher, dict) else publisher
        table.add_row(escape(str(row.get("name", ""))), escape(str(identity)), str(row.get("target_port", row.get("port", ""))), str(row.get("connection_count", row.get("active_consumers", 0))), str(row.get("bytes_transferred", 0)))
    state.console.print(table)
    if not rows:
        state.console.print("No active tunnels. Publish a service with dataplicity tunnel publish test-api --port 3000.")


@tunnel_app.command("publish")
def tunnel_publish(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Organisation-scoped service name"),
    port: int = typer.Option(..., "--port", min=1, max=65535, help="Local loopback TCP service port"),
    organisation: Optional[str] = typer.Option(None, "--org", help="Organisation hash"),
    token_env: Optional[str] = typer.Option(None, "--token-env", help="Environment VARIABLE containing a scoped publisher token"),
    token_stdin: bool = typer.Option(False, "--token-stdin", help="Read a scoped publisher token from standard input"),
    plain: bool = typer.Option(False, "--plain", help="Event logs instead of the live terminal dashboard"),
) -> None:
    """Publish localhost TCP privately; Ctrl+C stops the current registration.

    dataplicity tunnel publish test-api --port 3000
    dataplicity tunnel publish test-api --port 3000 --org ORG --token-env DATAPLICITY_TUNNEL_TOKEN
    """
    from .tunnels import TunnelError, TunnelSession

    state = _ctx(ctx)
    try:
        if token_env and token_stdin:
            raise TunnelError("Choose either --token-env or --token-stdin.")
        token = None
        if token_env:
            token = os.environ.get(token_env, "").strip()
        elif token_stdin:
            if sys.stdin.isatty():
                raise TunnelError("Pipe the publisher token into stdin; use auth login for interactive publishing.")
            token = sys.stdin.readline(4097).strip()
        if (token_env or token_stdin) and (not token or len(token) > 4096 or any(c.isspace() for c in token)):
            raise TunnelError("The publisher token input is empty or invalid.")
        control = _tunnel_control(state, organisation, token)
        session = TunnelSession(control, name, lambda event: _tunnel_progress(state, event) if plain or state.json_output or not state.console.is_terminal or state.console.is_dumb_terminal else None)
        _run_tunnel_command(state, name, session.publish(port), session=session, plain=plain)
    except KeyboardInterrupt:
        _tunnel_progress(state, {"event": "stopped", "name": name})
    except Exception as exc:
        _tunnel_failure(state, exc)


@tunnel_app.command("connect")
def tunnel_connect(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Named private service"),
    local_port: int = typer.Option(..., "--local-port", min=1, max=65535, help="Consumer loopback port (127.0.0.1 only)"),
    plain: bool = typer.Option(False, "--plain", help="Event logs instead of the live terminal dashboard"),
    organisation: Optional[str] = typer.Option(None, "--org", help="Organisation hash"),
) -> None:
    """Forward 127.0.0.1:<local-port> to an authorised named service."""
    from .tunnels import TunnelSession

    state = _ctx(ctx)
    try:
        session = TunnelSession(_tunnel_control(state, organisation), name, lambda event: _tunnel_progress(state, event) if plain or state.json_output or not state.console.is_terminal or state.console.is_dumb_terminal else None)
        _run_tunnel_command(state, name, session.connect(local_port), session=session, plain=plain)
    except KeyboardInterrupt:
        _tunnel_progress(state, {"event": "stopped", "name": name})
    except Exception as exc:
        _tunnel_failure(state, exc)


@tunnel_token_app.command("create")
def tunnel_token_create(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Exact publisher name scope"),
    port: List[int] = typer.Option(..., "--port", min=1, max=65535, help="Allowed target port; repeat for multiple allowed ports"),
    organisation: Optional[str] = typer.Option(None, "--org"),
    label: Optional[str] = typer.Option(None, "--label"),
    replace: bool = typer.Option(False, "--allow-replace", help="Permit replacing this exact name's current publisher"),
    expires_at: Optional[str] = typer.Option(None, "--expires-at", help="ISO-8601 expiry (defaults to 24 hours)"),
) -> None:
    """Issue a scoped credential. Its secret is written to stdout exactly once."""
    from .tunnels import validate_name

    state = _ctx(ctx)
    try:
        control = _tunnel_control(state, organisation)
        payload = {"name": validate_name(name), "ports": port, "label": label or name, "can_replace": replace}
        payload["expires_at"] = expires_at or (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)).isoformat()
        issued = control.request("POST", "credentials/", payload=payload)
    except Exception as exc:
        _tunnel_failure(state, exc)
    # Intentionally bypass general API redaction solely for one-time issuance.
    if state.json_output:
        sys.stdout.write(json.dumps(issued) + "\n")
    else:
        sys.stdout.write(str(issued["secret"]) + "\n")


@tunnel_token_app.command("ls")
def tunnel_token_list(
    ctx: typer.Context,
    organisation: Optional[str] = typer.Option(None, "--org"),
) -> None:
    """List publisher credential metadata; stored secrets are never available."""
    state = _ctx(ctx)
    try:
        payload = _tunnel_control(state, organisation).request("GET", "credentials/")
    except Exception as exc:
        _tunnel_failure(state, exc)
    _print_json(payload)


@tunnel_token_app.command("rotate")
def tunnel_token_rotate(
    ctx: typer.Context,
    credential: str = typer.Argument(..., help="Credential UUID"),
    organisation: Optional[str] = typer.Option(None, "--org"),
) -> None:
    """Revoke the old secret and print its replacement exactly once."""
    import uuid
    state = _ctx(ctx)
    try:
        identifier = str(uuid.UUID(credential))
        issued = _tunnel_control(state, organisation).request("POST", f"credentials/{identifier}/rotate/")
    except Exception as exc:
        _tunnel_failure(state, exc)
    sys.stdout.write(json.dumps(issued) + "\n" if state.json_output else str(issued["secret"]) + "\n")


@tunnel_token_app.command("revoke")
def tunnel_token_revoke(
    ctx: typer.Context,
    credential: str = typer.Argument(..., help="Credential UUID"),
    organisation: Optional[str] = typer.Option(None, "--org"),
) -> None:
    """Revoke this publisher credential and its live server routing authority."""
    import uuid
    state = _ctx(ctx)
    try:
        identifier = str(uuid.UUID(credential))
        _tunnel_control(state, organisation).request("DELETE", f"credentials/{identifier}/")
    except Exception as exc:
        _tunnel_failure(state, exc)
    if state.json_output:
        _print_json({"ok": True, "revoked": identifier})
    else:
        state.console.print("Publisher credential revoked.")


def _embedded_shell_command_tree() -> Dict[str, List[str]]:
    top_level: Set[str] = {"help", "exit", "quit"}
    grouped: Dict[str, List[str]] = {}
    for command in app.registered_commands:
        if command.name:
            top_level.add(command.name)
    for group in app.registered_groups:
        if not group.name:
            continue
        top_level.add(group.name)
        grouped[group.name] = sorted(
            {
                command.name
                for command in group.typer_instance.registered_commands
                if command.name
            }
        )
    grouped["__top__"] = sorted(top_level)
    return grouped


def _run_embedded_shell(state: AppContext) -> None:
    try:
        import readline  # type: ignore
    except Exception:  # pragma: no cover - platform dependent
        readline = None
    command_tree = _embedded_shell_command_tree()
    global_options = ["--help", "--version", "--json", "--config", "--base-url"]
    top_level = sorted(set(command_tree.get("__top__", [])) | set(global_options))

    if readline is not None:
        def completer(text: str, state_index: int) -> Optional[str]:
            buffer = readline.get_line_buffer()
            end_index = readline.get_endidx()
            prefix = buffer[:end_index]
            at_token_boundary = prefix.endswith((" ", "\t"))
            try:
                tokens = shlex.split(prefix)
            except ValueError:
                tokens = prefix.split()

            candidates: List[str] = []
            if not tokens:
                candidates = top_level
            elif len(tokens) == 1:
                first = tokens[0]
                if at_token_boundary and first in command_tree:
                    candidates = command_tree[first]
                elif at_token_boundary and first.startswith("-"):
                    candidates = global_options
                else:
                    candidates = [item for item in top_level if item.startswith(first)]
            elif tokens and tokens[0] in command_tree:
                if len(tokens) == 2 and not at_token_boundary:
                    second = tokens[1]
                    candidates = [item for item in command_tree[tokens[0]] if item.startswith(second)]
                elif len(tokens) == 2 and at_token_boundary:
                    candidates = command_tree[tokens[0]]

            if state_index < len(candidates):
                return candidates[state_index]
            return None

        readline.set_completer(completer)
        readline.parse_and_bind("tab: complete")

    state.console.print("[bold]Dataplicity interactive shell[/bold]")
    state.console.print("Type [cyan]help[/cyan] for usage, [cyan]exit[/cyan] to quit.")

    while True:
        try:
            raw = input("dataplicity> ").strip()
        except EOFError:
            state.console.print()
            break
        except KeyboardInterrupt:
            state.console.print()
            continue

        if not raw:
            continue
        if raw in {"exit", "quit"}:
            break
        if raw in {"help", "?"}:
            raw = "--help"

        try:
            args = shlex.split(raw)
        except ValueError as exc:
            _show_error(state.console, f"Unable to parse command: {exc}")
            continue

        if args and args[0] == "dataplicity":
            args = args[1:]
        if not args:
            continue

        global _EMBEDDED_SHELL_DISPATCH
        _EMBEDDED_SHELL_DISPATCH = True
        try:
            app(args=args, prog_name="dataplicity", standalone_mode=False)
        except typer.Exit:
            pass
        except Exception as exc:
            _show_error(state.console, str(exc))
        finally:
            _EMBEDDED_SHELL_DISPATCH = False


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"dataplicity-cli {__version__}")
        raise typer.Exit()


SENSITIVE_KEYS = {
    "access",
    "refresh",
    "api_key",
    "apiKey",
    "token",
    "secret",
    "password",
    "mfa_code",
    "mfa_token",
    "mfa_credential",
    "private_key",
    "provisioning_key",
    "verification_token",
    "approval",
    "challenge",
    "password_sha256",
    "verifier",
}


def _sanitize_payload(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _sanitize_payload(val)
            for key, val in value.items()
            if key not in SENSITIVE_KEYS
        }
    if isinstance(value, list):
        return [_sanitize_payload(item) for item in value]
    return value


def _print_json(data: Any) -> None:
    sys.stdout.write(json.dumps(_sanitize_payload(data), indent=2) + "\n")


def _show_error(console: Console, message: str) -> None:
    console.print(f"[red]Error:[/red] {escape(str(message))}")


def _extract_sso_tokens(payload: Any) -> Tuple[Optional[str], Optional[str]]:
    if not isinstance(payload, dict):
        return None, None
    tokens = payload.get("tokens") if isinstance(payload.get("tokens"), dict) else None
    access = tokens.get("access") if tokens else None
    refresh = tokens.get("refresh") if tokens else None
    access = access or payload.get("access") or payload.get("token")
    refresh = refresh or payload.get("refresh")
    return access, refresh


class _SsoCallbackListener:
    def __init__(self) -> None:
        self._queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=1)
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.callback_url: Optional[str] = None
        self.login: Optional[NativeLogin] = None
        self._nonce = secrets.token_urlsafe(32)

    def start(self) -> bool:
        payload_queue = self._queue
        listener = self
        capture_lock = threading.Lock()
        captured = False

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # pragma: no cover
                return

            def _write_html(self, status: int, message: str) -> None:
                tone = "info"
                if status >= 400:
                    tone = "error"
                elif "received" in message.lower() or "complete" in message.lower():
                    tone = "success"
                badge = {
                    "info": "Waiting",
                    "success": "Success",
                    "error": "Issue",
                }[tone]
                escaped_message = html.escape(message)
                body = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Dataplicity CLI Authentication</title>
  <style>
    :root {{
      --dp-primary: #1976d2;
      --dp-appbar-bg: linear-gradient(90deg, #2e638c 0%, #5156a2 50%);
      --dp-success: #28a745;
      --dp-error: #dc3545;
      --dp-text: #2d3748;
      --dp-muted: #6c757d;
      --dp-surface: #ffffff;
      --dp-background: #f7f9fb;
      --dp-border: #dee2e6;
      --shadow-md: 0 10px 28px rgba(0, 0, 0, 0.12);
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      font-family: Lato, "Segoe UI", Arial, sans-serif;
      color: var(--dp-text);
      background:
        radial-gradient(1200px 550px at 5% -10%, rgba(80, 86, 162, 0.2) 0%, rgba(80, 86, 162, 0) 60%),
        radial-gradient(900px 400px at 95% 0%, rgba(25, 118, 210, 0.2) 0%, rgba(25, 118, 210, 0) 65%),
        var(--dp-background);
      display: grid;
      place-items: center;
      padding: 28px;
    }}
    .shell {{
      width: min(720px, 100%);
      border-radius: 16px;
      overflow: hidden;
      border: 1px solid var(--dp-border);
      box-shadow: var(--shadow-md);
      background: var(--dp-surface);
    }}
    .header {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      padding: 18px 22px;
      background: var(--dp-appbar-bg);
      color: #fff;
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 12px;
      font-weight: 700;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      font-size: 0.93rem;
    }}
    .brand svg {{
      width: 30px;
      height: 30px;
      border-radius: 8px;
      flex: 0 0 auto;
      box-shadow: 0 2px 8px rgba(0, 0, 0, 0.2);
    }}
    .chip {{
      border-radius: 999px;
      font-size: 0.78rem;
      padding: 0.36rem 0.68rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      border: 1px solid rgba(255, 255, 255, 0.25);
      background: rgba(255, 255, 255, 0.12);
    }}
    .content {{ padding: 30px 26px 24px; }}
    h1 {{
      margin: 0 0 10px;
      font-size: clamp(1.35rem, 2.5vw, 1.75rem);
      line-height: 1.25;
      font-weight: 700;
    }}
    p {{
      margin: 0;
      color: var(--dp-muted);
      font-size: 1rem;
      line-height: 1.55;
    }}
    .hint {{
      margin-top: 18px;
      display: inline-block;
      border-radius: 10px;
      border: 1px solid var(--dp-border);
      background: #fbfcff;
      padding: 0.7rem 0.9rem;
      color: #4a5568;
      font-size: 0.92rem;
    }}
    .tone-info .status-accent {{ color: var(--dp-primary); }}
    .tone-success .status-accent {{ color: var(--dp-success); }}
    .tone-error .status-accent {{ color: var(--dp-error); }}
  </style>
</head>
<body>
  <main class="shell tone-{tone}">
    <section class="header">
      <div class="brand">
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 70.46 70.46" aria-hidden="true">
          <rect fill="#f4b321" x="0" y="0" width="70.46" height="70.46" rx="18" />
          <g transform="translate(6 -2)">
            <circle fill="#f4b321" cx="30.33" cy="40.12" r="30.33" />
            <path d="M57.36,29.8c-3.23-1.55-5.66-3.16-7.46-3.71l-.16-.25A19.83,19.83,0,0,0,40.94,6.07c7.49-2.27,8.61-4.49,8.61-4.49A48.11,48.11,0,0,1,39.9,3.41C44.2,1.35,43.79,0,43.79,0c-2.66,1.63-11.07,2.59-14,2.88a19.81,19.81,0,0,0-19.12,23.4,23.34,23.34,0,1,0,43,12.52c0-.24,0-.47,0-.7l.68.35c5.8,2.78,11.8,2.32,13.4-1S63.16,32.57,57.36,29.8Z" />
            <path fill="#fff" d="M49.53,52.08a19.84,19.84,0,0,0-6.71-21.65,11.07,11.07,0,0,0,2.93-7.77c0-5.44-3.39-9.84-7.58-9.84A6.74,6.74,0,0,0,33,15.5c-1.47-4-4.63-6.83-8.3-6.83-5.07,0-9.18,5.34-9.18,11.92A13.42,13.42,0,0,0,19,30a20,20,0,0,0-3.16,2.85c.68,1.85,1.29,4.39,2.3,7.28,2.36,6.7,6,12.71,2.15,14.07-3,1.06-6.77-1.36-9.39-5.68a19.75,19.75,0,0,0,1.32,5.08,23.33,23.33,0,0,0,37.26-1.49Z" />
            <path d="M24.15,16.58a3.3,3.3,0,0,0-1.12.2,1.45,1.45,0,1,1-2,2,3.31,3.31,0,1,0,3.11-2.19Z" />
            <path d="M37.31,17a3.3,3.3,0,0,0-1.12.2,1.45,1.45,0,1,1-2,2A3.31,3.31,0,1,0,37.31,17Z" />
            <path fill="#f4b321" d="M38.44,26.26S33.67,23.53,31,23.53s-7.45,2.73-7.45,2.73,3.91,5.09,7.45,5.09S38.44,26.26,38.44,26.26Z" />
          </g>
        </svg>
        <span>Dataplicity CLI</span>
      </div>
      <span class="chip">{badge}</span>
    </section>
    <section class="content">
      <h1 class="status-accent">{escaped_message}</h1>
      <p>Finish the sign-in flow in your browser. This tab is only used for the secure callback.</p>
      <p class="hint">You can close this tab and return to your terminal.</p>
    </section>
  </main>
</body>
</html>
""".encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                nonlocal captured
                try:
                    parsed = urlparse(self.path)
                except ValueError:
                    self._write_html(400, "Invalid authentication callback.")
                    return
                path = "/" + listener._nonce
                if (len(self.path) > 4096 or parsed.scheme or parsed.netloc or parsed.fragment
                        or self.headers.get_all("Host") != [f"127.0.0.1:{self.server.server_port}"]):
                    self._write_html(400, "Invalid authentication callback.")
                    return
                if parsed.path == path + "/complete" and not parsed.query and captured:
                    self._write_html(200, "Sign-in handoff received.")
                    return
                values = parse_qs(parsed.query, keep_blank_values=True)
                if (parsed.path != path or listener.login is None
                        or any(len(value) != 1 for value in values.values())):
                    self._write_html(400, "Invalid authentication callback.")
                    return
                payload = {key: value[0] for key, value in values.items()}
                if listener.login.accept_payload(payload) is None:
                    self._write_html(400, "Invalid authentication callback.")
                    return
                with capture_lock:
                    if captured:
                        self._write_html(410, "Authentication callback already received.")
                        return
                    captured = True
                    payload_queue.put_nowait(payload)
                self.send_response(303)
                self.send_header("Location", path + "/complete")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                self._write_html(405, "Use the browser authentication callback.")

        try:
            self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        except OSError:
            return False
        host, port = self._server.server_address[:2]
        self.callback_url = f"http://{host}:{port}/{self._nonce}"
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
        self._thread.start()
        return True

    def wait_for_payload(self, timeout_seconds: float) -> Optional[Dict[str, Any]]:
        try:
            return self._queue.get(timeout=timeout_seconds)
        except queue.Empty:
            return None

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        if self._thread:
            self._thread.join(timeout=1.0)


def _apply_tokens_or_none(state: AppContext, payload: Any) -> bool:
    access, refresh = _extract_sso_tokens(payload)
    if not access:
        return False
    state.config.install_user_tokens(access, refresh)
    state.config.save(state.config_path)
    state.api = ApiClient(state.config)
    return True


def _anonymous_identity_api(state: AppContext, origin: str) -> ApiClient:
    # Never borrow or rotate an existing account's credentials to complete a
    # different account's primary login. The callback cannot supply this origin.
    return ApiClient(Config(base_url=identity_origin(origin), install_id=state.config.install_id))


def _exchange_native_callback(state: AppContext, listener: _SsoCallbackListener, payload: Any) -> bool:
    if listener.login is None:
        return False
    try:
        if identity_origin(state.config.base_url) != listener.login.origin:
            return False
    except ValueError:
        return False
    fields = listener.login.exchange_fields(payload)
    if fields is None:
        return False
    response = _anonymous_identity_api(state, listener.login.origin).post(
        "/api/auth/native/token/", json_data=fields,
    )
    access, refresh = _extract_sso_tokens(response.data)
    return bool(response.ok and isinstance(access, str) and access
                and isinstance(refresh, str) and refresh and _apply_tokens_or_none(state, response.data))


def _attempt_sso_auto_complete(
    state: AppContext,
    listener: Optional[_SsoCallbackListener],
    *,
    timeout_seconds: int,
) -> bool:
    if listener is None:
        return False
    deadline = time.monotonic() + max(timeout_seconds, 1)
    while time.monotonic() < deadline:
        payload = listener.wait_for_payload(timeout_seconds=1.0)
        if payload:
            return _exchange_native_callback(state, listener, payload)
    return False


def _coerce_timeout_seconds(value: Any, default: int = 180) -> int:
    try:
        timeout = int(value)
    except (TypeError, ValueError):
        return default
    return max(timeout, 1)


def _first_text(value: Any) -> Optional[str]:
    if isinstance(value, str):
        text = value.strip()
        return text or None
    if isinstance(value, list):
        for item in value:
            text = _first_text(item)
            if text:
                return text
    return None


def _extract_error_code(response_data: Any) -> Optional[str]:
    if not isinstance(response_data, dict):
        return None
    return _first_text(response_data.get("error_code") or response_data.get("code"))


def _extract_mfa_payload(response_data: Any) -> Dict[str, Any]:
    if not isinstance(response_data, dict):
        return {}
    mfa = response_data.get("mfa")
    if isinstance(mfa, list) and mfa:
        mfa = mfa[0]
    return mfa if isinstance(mfa, dict) else {}


def _mfa_available_types(mfa: Dict[str, Any]) -> List[str]:
    raw = mfa.get("available_types") or []
    if isinstance(raw, str):
        raw = [raw]
    types: List[str] = []
    if isinstance(raw, list):
        for item in raw:
            text = _first_text(item)
            if text:
                normalized = text.upper()
                if normalized not in types:
                    types.append(normalized)
    preferred = _first_text(mfa.get("type"))
    if preferred:
        preferred = preferred.upper()
        if preferred not in types:
            types.insert(0, preferred)
    return types


def _cli_mfa_type(requested: Optional[str], available: List[str]) -> str:
    requested_type = (requested or "").strip().upper()
    if requested_type:
        return requested_type
    if "TOTP" in available:
        return "TOTP"
    if available:
        return available[0]
    return "TOTP"


def _webauthn_unsupported_message() -> str:
    return (
        "This account requires a security key (WebAuthn), which cannot be completed in the terminal. "
        "Complete MFA in the browser when the CLI opens a login URL, or add an authenticator app "
        "and retry with `--mfa-code`."
    )


def _second_factor_login_hint(*, has_totp: bool, browser_login_url: Optional[str] = None) -> str:
    if browser_login_url:
        return (
            "Multi-factor authentication required. Complete sign-in in the browser, "
            "or pass an authenticator app code with the login command."
        )
    if has_totp:
        return (
            "Multi-factor authentication required. Pass an authenticator app code with the login command, "
            "or run `dataplicity auth login` without `--json` to complete verification in the browser."
        )
    return (
        "Multi-factor authentication required. Security-key verification must be completed in the browser. "
        "Run `dataplicity auth login` without `--json`."
    )


def _looks_like_cli_login_url(url: str) -> bool:
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    return any(key in query for key in ("native_request",))


def _browser_login_url_from_bootstrap(data: Any) -> Optional[str]:
    if not isinstance(data, dict):
        return None
    status = str(data.get("status") or "").strip()
    url = _first_text(data.get("redirect_url") or data.get("login_url") or data.get("browser_login_url"))
    if not url:
        return None
    try:
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            return None
    except ValueError:
        return None
    if status in {"sso_redirect", "cli_browser_login"}:
        return url
    if status == "password" and _looks_like_cli_login_url(url):
        return url
    return None


def _bootstrap_cli_login(
    state: AppContext,
    email: str,
    *,
    listener: Optional[_SsoCallbackListener] = None,
) -> ApiResponse:
    payload: Dict[str, Any] = {"email": email}
    try:
        origin = identity_origin(state.config.base_url)
    except ValueError as exc:
        if listener is not None:
            listener.stop()
        _fail_login(state, str(exc))
    if listener is not None and listener.callback_url:
        if listener.login is None:
            listener.login = NativeLogin(origin, listener.callback_url)
        payload.update(listener.login.discovery_fields())
        origin = listener.login.origin
    return _anonymous_identity_api(state, origin).post("/api/auth/bootstrap/", json_data=payload)


def _start_cli_callback_listener() -> Optional[_SsoCallbackListener]:
    listener = _SsoCallbackListener()
    if listener.start() and listener.callback_url:
        return listener
    listener.stop()
    return None


def _complete_loopback_browser_login(
    state: AppContext,
    *,
    email: str,
    redirect_url: str,
    listener: Optional[_SsoCallbackListener],
    timeout_seconds: int,
    preferred_method: str,
    success_detail: str,
) -> bool:
    try:
        webbrowser.open(redirect_url)
        if not state.json_output:
            state.console.print("Waiting for browser sign-in to complete...")
        if _attempt_sso_auto_complete(state, listener, timeout_seconds=timeout_seconds):
            state.config.last_email = email
            state.config.preferred_login_method = preferred_method
            state.config.save(state.config_path)
            if state.json_output:
                _print_json({"ok": True, "detail": success_detail})
            else:
                state.console.print(f"[green]{success_detail}.[/green]")
            return True
    finally:
        if listener:
            listener.stop()
    return False


def _attempt_password_browser_login(
    state: AppContext,
    email: str,
    *,
    timeout: int = 180,
) -> bool:
    """Complete password+MFA in the browser when the gateway issues a CLI login URL.

    Returns False when bootstrap stays ``status: password`` with no loopback login URL,
    so callers can fall back to ``--mfa-code`` / an authenticator prompt.
    """
    timeout_seconds = _coerce_timeout_seconds(timeout)
    listener = _start_cli_callback_listener()
    callback_url = listener.callback_url if listener else None
    response = _bootstrap_cli_login(state, email, listener=listener)
    if not response.ok:
        if listener:
            listener.stop()
        return False
    redirect_url = _browser_login_url_from_bootstrap(response.data)
    if not redirect_url:
        if listener:
            listener.stop()
        return False
    if not state.json_output:
        if callback_url:
            state.console.print(f"Listening for login callback on [blue]{callback_url}[/blue]")
        state.console.print(
            "[yellow]Multi-factor authentication required.[/yellow] Redirecting to browser sign-in..."
        )
    if _complete_loopback_browser_login(
        state,
        email=email,
        redirect_url=redirect_url,
        listener=listener,
        timeout_seconds=timeout_seconds,
        preferred_method="email-password",
        success_detail="Logged in",
    ):
        return True
    return False


def _password_login_payload(
    email: str,
    password: str,
    *,
    mfa_code: Optional[str] = None,
    mfa_type: Optional[str] = None,
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {"email": email, "password": password}
    code = (mfa_code or "").strip()
    method = (mfa_type or "").strip().upper()
    if code:
        payload["mfa_code"] = code
        payload["mfa_type"] = method or "TOTP"
    elif method:
        payload["mfa_type"] = method
    return payload


def _fail_login(
    state: AppContext,
    message: str,
    *,
    extra: Optional[Dict[str, Any]] = None,
    code: int = 1,
) -> None:
    if state.json_output:
        payload: Dict[str, Any] = {"ok": False, "detail": message}
        if extra:
            payload.update(extra)
        _print_json(payload)
    else:
        _show_error(state.console, message)
    raise typer.Exit(code=code)


def _friendly_response_message(default_message: str, response_data: Any, response_text: str) -> str:
    detail = None
    if isinstance(response_data, dict):
        detail = _first_text(
            response_data.get("detail") or response_data.get("error") or response_data.get("message")
        )
        if detail is None:
            detail = _first_text(response_data.get("non_field_errors"))
        # Do not copy credential-named field values (password, mfa_*, etc.) into stdout/logs.
    message = detail or response_text or default_message
    if _looks_like_invalid_auth_message(message):
        return "Saved login appears expired or invalid. Run `dataplicity setup` to sign in again."
    return message


def _debug_api_request(
    state: AppContext,
    *,
    method: str,
    path: str,
    params: Optional[Dict[str, Any]] = None,
    json_data: Optional[Dict[str, Any]] = None,
    data: Optional[Dict[str, Any]] = None,
) -> None:
    if not state.debug:
        return
    if path.startswith("http://") or path.startswith("https://"):
        url = path
    else:
        url = f"{state.config.base_url.rstrip('/')}/{path.lstrip('/')}"
    payload: Dict[str, Any] = {"method": method.upper(), "url": url}
    if params:
        payload["params"] = _sanitize_payload(params)
    if json_data:
        payload["json"] = _sanitize_payload(json_data)
    if data:
        payload["data"] = _sanitize_payload(data)
    sys.stderr.write(f"[debug] API request {json.dumps(payload, sort_keys=True)}\n")


def _normalize_email(value: Optional[str]) -> str:
    return str(value or "").strip().lower()


def _remember_login_preference(state: AppContext, *, email: Optional[str], method: str) -> None:
    normalized_email = _normalize_email(email)
    if normalized_email:
        state.config.last_email = normalized_email
    state.config.preferred_login_method = method
    state.config.save(state.config_path)


def _resolve_email_for_auth(
    state: AppContext,
    *,
    provided_email: Optional[str],
    prompt_label: str = "Email",
) -> str:
    normalized_provided = _normalize_email(provided_email)
    if normalized_provided:
        return normalized_provided
    remembered_email = _normalize_email(state.config.last_email)
    if state.json_output:
        message = "Email is required in --json mode. Pass `--email`."
        _print_json({"ok": False, "detail": message})
        raise typer.Exit(code=2)
    if remembered_email:
        entered = typer.prompt(prompt_label, default=remembered_email)
        return _normalize_email(entered) or remembered_email
    entered = typer.prompt(prompt_label)
    normalized_entered = _normalize_email(entered)
    if normalized_entered:
        return normalized_entered
    _show_error(state.console, "Email is required.")
    raise typer.Exit(code=2)


def _looks_like_invalid_auth_message(message: str) -> bool:
    normalized = (message or "").strip().lower()
    if not normalized:
        return False
    markers = (
        "token not valid",
        "not valid for any token type",
        "invalid token",
        "token is invalid or expired",
        "token has expired",
        "signature has expired",
        "expired token",
        "authentication credentials were not provided",
    )
    return any(marker in normalized for marker in markers)


def _format_rate(bytes_per_second: float) -> str:
    value = float(bytes_per_second)
    units = ["B/s", "KiB/s", "MiB/s", "GiB/s"]
    for unit in units:
        if abs(value) < 1024 or unit == units[-1]:
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} GiB/s"


def _format_bytes(total_bytes: int) -> str:
    value = float(total_bytes)
    units = ["B", "KiB", "MiB", "GiB", "TiB"]
    for unit in units:
        if abs(value) < 1024 or unit == units[-1]:
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} TiB"


def _sparkline(values: List[float], width: int = 28) -> str:
    bars = "▁▂▃▄▅▆▇█"
    if width <= 0:
        return ""
    if not values:
        return bars[0] * width
    sample = values[-width:]
    if len(sample) < width:
        sample = ([sample[0]] * (width - len(sample))) + sample
    low = min(sample)
    high = max(sample)
    if high <= low:
        return bars[0] * width
    out = []
    for value in sample:
        idx = int((value - low) / (high - low) * (len(bars) - 1))
        idx = max(0, min(idx, len(bars) - 1))
        out.append(bars[idx])
    return "".join(out)


def _extract_port_numbers(value: Any) -> Set[int]:
    found: Set[int] = set()
    if isinstance(value, int):
        if value == -1:
            found.add(-1)
        elif 1 <= value <= 65535:
            found.add(value)
    elif isinstance(value, str):
        text = value.strip()
        if "-" in text:
            left, _, right = text.partition("-")
            try:
                low = int(left.strip())
                high = int(right.strip())
            except ValueError:
                return found
            low, high = min(low, high), max(low, high)
            if 1 <= low <= 65535 and 1 <= high <= 65535:
                size = high - low + 1
                if size <= 4096:
                    found.update(range(low, high + 1))
        else:
            for token in text.replace(",", " ").split():
                try:
                    number = int(token)
                except ValueError:
                    continue
                if number == -1:
                    found.add(-1)
                elif 1 <= number <= 65535:
                    found.add(number)
    elif isinstance(value, dict):
        low = value.get("start") or value.get("min") or value.get("from")
        high = value.get("end") or value.get("max") or value.get("to")
        if isinstance(low, int) and isinstance(high, int):
            low, high = min(low, high), max(low, high)
            if 1 <= low <= 65535 and 1 <= high <= 65535:
                size = high - low + 1
                if size <= 4096:
                    found.update(range(low, high + 1))
    return found


def _extract_port_forwarding_ports(payload: Any) -> Optional[List[int]]:
    if not isinstance(payload, dict):
        return None
    if "port_forwarding_ports" not in payload:
        return None
    value = payload.get("port_forwarding_ports")
    if isinstance(value, list):
        found: Set[int] = set()
        for item in value:
            found.update(_extract_port_numbers(item))
        ports = sorted(port for port in found if port == -1 or 1 <= port <= 65535)
        return ports
    found = _extract_port_numbers(value)
    if not found:
        return []
    return sorted(port for port in found if port == -1 or 1 <= port <= 65535)


def _load_user_profile_payload(state: AppContext) -> Optional[Dict[str, Any]]:
    primary = state.api.get("/api/users/me/")
    if primary.ok and isinstance(primary.data, dict):
        return primary.data
    legacy = state.api.get("/profile/")
    if legacy.ok and isinstance(legacy.data, dict):
        return legacy.data
    return None


def _find_allowed_ports(payload: Any) -> Set[int]:
    allowed: Set[int] = set()
    queue_items: List[Any] = [payload]
    while queue_items:
        current = queue_items.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                key_text = str(key).lower()
                if key_text in {
                    "allowed_ports",
                    "supported_ports",
                    "forwardable_ports",
                    "redirect_ports",
                    "port_whitelist",
                    "ports_allowed",
                    "allowed_port_ranges",
                    "supported_port_ranges",
                } or ("port" in key_text and ("allow" in key_text or "support" in key_text or "entitle" in key_text)):
                    allowed.update(_extract_port_numbers(value))
                    if isinstance(value, list):
                        for item in value:
                            allowed.update(_extract_port_numbers(item))
                if isinstance(value, (dict, list)):
                    queue_items.append(value)
        elif isinstance(current, list):
            queue_items.extend(current)
    return {port for port in allowed if port == -1 or 1 <= port <= 65535}


def _find_plan_label(payload: Any) -> Optional[str]:
    queue_items: List[Any] = [payload]
    while queue_items:
        current = queue_items.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                key_text = str(key).lower()
                if key_text in {"plan", "plan_name", "subscription", "tier", "package"}:
                    if isinstance(value, str) and value.strip():
                        return value.strip()
                    if isinstance(value, dict):
                        name = value.get("name") or value.get("plan_name") or value.get("tier")
                        if isinstance(name, str) and name.strip():
                            return name.strip()
                if isinstance(value, (dict, list)):
                    queue_items.append(value)
        elif isinstance(current, list):
            queue_items.extend(current)
    return None


def _discover_port_forward_capabilities(state: AppContext, device_hash: str) -> Dict[str, Any]:
    sources: List[Any] = []
    profile_payload = _load_user_profile_payload(state)
    if profile_payload:
        sources.append(profile_payload)
    device_response = state.api.get(f"/api/developer/devices/{device_hash}/")
    if device_response.ok:
        sources.append(device_response.data)
    allowed_ports: Set[int] = set()
    plan_label: Optional[str] = None
    for payload in sources:
        if plan_label is None:
            plan_label = _find_plan_label(payload)
        profile_ports = _extract_port_forwarding_ports(payload)
        if profile_ports is not None:
            allowed_ports.update(profile_ports)
        allowed_ports.update(_find_allowed_ports(payload))
    all_ports_allowed = -1 in allowed_ports
    if all_ports_allowed:
        allowed_ports.discard(-1)
    return {
        "plan_label": plan_label,
        "allowed_ports": sorted(allowed_ports),
        "all_ports_allowed": all_ports_allowed,
        "source_count": len(sources),
    }


@dataclass
class _PortForwardDashboard:
    device_hash: str
    local_port: int
    remote_port: int
    plan_label: Optional[str]
    allowed_ports: List[int]
    all_ports_allowed: bool = False
    started_at: float = field(default_factory=time.monotonic)
    up_total_bytes: int = 0
    down_total_bytes: int = 0
    up_sample_bytes: int = 0
    down_sample_bytes: int = 0
    last_sample_at: float = field(default_factory=time.monotonic)
    up_history: List[float] = field(default_factory=list)
    down_history: List[float] = field(default_factory=list)
    active_clients: int = 0
    total_connections: int = 0
    rejected_connections: int = 0
    connection_started_at: Dict[str, float] = field(default_factory=dict)
    first_byte_latencies_ms: List[float] = field(default_factory=list)
    protocols_seen: List[str] = field(default_factory=list)
    listener_ready: bool = False
    listener_detail: str = ""
    stop_reason: str = "running"

    def apply_event(self, event: Any) -> None:
        kind = getattr(event, "kind", "")
        timestamp = float(getattr(event, "timestamp", time.monotonic()))
        bytes_count = int(getattr(event, "bytes_count", 0))
        detail = str(getattr(event, "detail", ""))
        if kind == "listener_started":
            self.listener_ready = True
            self.listener_detail = detail
            return
        if kind == "listener_stopped":
            self.listener_ready = False
            self.stop_reason = "stopped"
            return
        if kind == "connection_opened":
            self.active_clients += 1
            self.total_connections += 1
            self.connection_started_at[detail] = timestamp
            return
        if kind == "connection_closed":
            self.active_clients = max(0, self.active_clients - 1)
            if detail:
                self.connection_started_at.pop(detail, None)
            return
        if kind == "connection_rejected":
            self.rejected_connections += 1
            return
        if kind == "first_remote_byte":
            started_at = self.connection_started_at.get(detail)
            if started_at is None and self.connection_started_at:
                started_at = next(iter(self.connection_started_at.values()))
            if started_at is None:
                return
            latency_ms = (timestamp - started_at) * 1000.0
            self.first_byte_latencies_ms.append(latency_ms)
            self.first_byte_latencies_ms = self.first_byte_latencies_ms[-64:]
            return
        if kind == "bytes_up":
            self.up_total_bytes += bytes_count
            self.up_sample_bytes += bytes_count
            return
        if kind == "bytes_down":
            self.down_total_bytes += bytes_count
            self.down_sample_bytes += bytes_count
            return
        if kind == "protocol_detected" and detail:
            if detail not in self.protocols_seen:
                self.protocols_seen.append(detail)
                self.protocols_seen = self.protocols_seen[-8:]

    def tick(self) -> None:
        now = time.monotonic()
        elapsed = max(now - self.last_sample_at, 1e-6)
        self.up_history.append(self.up_sample_bytes / elapsed)
        self.down_history.append(self.down_sample_bytes / elapsed)
        self.up_history = self.up_history[-120:]
        self.down_history = self.down_history[-120:]
        self.up_sample_bytes = 0
        self.down_sample_bytes = 0
        self.last_sample_at = now

    def render(self) -> Table:
        uptime = max(time.monotonic() - self.started_at, 0.0)
        latest_up = self.up_history[-1] if self.up_history else 0.0
        latest_down = self.down_history[-1] if self.down_history else 0.0
        p95 = 0.0
        if self.first_byte_latencies_ms:
            ordered = sorted(self.first_byte_latencies_ms)
            idx = int(0.95 * (len(ordered) - 1))
            p95 = ordered[idx]

        table = Table(title="Port Forward Live", expand=True)
        table.add_column("Metric")
        table.add_column("Value", overflow="fold")
        table.add_row("Path", f"localhost:{self.local_port} -> device:{self.remote_port} ({self.device_hash})")
        table.add_row("Uptime", f"{uptime:.1f}s")
        table.add_row("Status", "listening" if self.listener_ready else self.stop_reason)
        if self.plan_label:
            table.add_row("Plan", self.plan_label)
        if self.all_ports_allowed:
            table.add_row("Allowed remote ports", "All ports allowed")
        elif self.allowed_ports:
            if len(self.allowed_ports) <= 16:
                table.add_row("Allowed remote ports", ", ".join(str(port) for port in self.allowed_ports))
            else:
                preview = ", ".join(str(port) for port in self.allowed_ports[:16])
                table.add_row("Allowed remote ports", f"{preview}, ... ({len(self.allowed_ports)} total)")
        else:
            table.add_row("Allowed remote ports", "Unknown (not advertised by API payload)")
        table.add_row(
            "Connections",
            f"{self.total_connections} opened, {self.active_clients} active, {self.rejected_connections} rejected",
        )
        table.add_row(
            "Traffic",
            f"up { _format_bytes(self.up_total_bytes) } / down { _format_bytes(self.down_total_bytes) }",
        )
        table.add_row(
            "Throughput",
            f"up { _format_rate(latest_up) }  { _sparkline(self.up_history) }\n"
            f"down { _format_rate(latest_down) }  { _sparkline(self.down_history) }",
        )
        table.add_row("First-byte latency (p95)", f"{p95:.1f} ms")
        if self.protocols_seen:
            table.add_row("Detected traffic", ", ".join(self.protocols_seen))
            if "HTTP request" in self.protocols_seen or "HTTP response" in self.protocols_seen:
                table.add_row("HTTP hint", "Use a browser or curl against localhost to validate status and latency.")
            if "TLS" in self.protocols_seen:
                table.add_row("TLS hint", "TLS traffic detected; certificate/SNI issues happen at application layer.")
            if "SSH" in self.protocols_seen:
                table.add_row("SSH hint", "SSH detected; test with `ssh -p <local-port> user@127.0.0.1`.")
        return table


def _is_configured_for_auth(config: Config) -> bool:
    if config.auth_method == "jwt" and bool(config.access_token):
        return True
    if config.auth_method == "api_key" and bool(config.api_key):
        return True
    return False


def _require_auth(ctx: AppContext) -> None:
    if ctx.config.auth_method == "jwt" and ctx.config.access_token:
        return
    if ctx.config.auth_method == "api_key" and ctx.config.api_key:
        return
    message = "Authentication required. Use `dataplicity auth sso`, `dataplicity auth login`, or `dataplicity auth api-key`."
    if ctx.json_output:
        _print_json({"ok": False, "detail": message})
    else:
        _show_error(ctx.console, message)
    raise typer.Exit(code=2)


def _jwt_session_still_valid(ctx: AppContext) -> bool:
    if not (ctx.config.auth_method == "jwt" and ctx.config.access_token):
        return False
    probe = ctx.api.get("/api/developer/devices/", params={"page_size": 1})
    if probe.ok:
        return True
    raw_message = probe.text or ""
    if isinstance(probe.data, dict):
        detail = probe.data.get("detail") or probe.data.get("error") or probe.data.get("message")
        if isinstance(detail, str) and detail.strip():
            raw_message = detail.strip()
        else:
            non_field = probe.data.get("non_field_errors")
            if isinstance(non_field, list) and non_field:
                raw_message = str(non_field[0])
    return not _looks_like_invalid_auth_message(raw_message)


def _extract_devices(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, dict):
        devices: List[Dict[str, Any]] = []
        primary = payload.get("devices")
        limited = payload.get("limited_devices")
        if isinstance(primary, list):
            devices.extend(item for item in primary if isinstance(item, dict))
        if isinstance(limited, list):
            devices.extend(item for item in limited if isinstance(item, dict))
        if devices:
            return devices
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    return []


def _device_hash(device: Dict[str, Any]) -> str:
    return str(device.get("hash_id") or device.get("serial") or "").strip()


def _device_name(device: Dict[str, Any]) -> str:
    return str(device.get("name") or "").strip()


def _device_is_online(device: Dict[str, Any]) -> bool:
    if isinstance(device.get("is_online"), bool):
        return bool(device.get("is_online"))
    if isinstance(device.get("online"), bool):
        return bool(device.get("online"))
    return str(device.get("status") or "").strip().lower() == "online"


def _device_is_active(device: Dict[str, Any]) -> bool:
    if isinstance(device.get("is_active"), bool):
        return bool(device.get("is_active"))
    if isinstance(device.get("enabled"), bool):
        return bool(device.get("enabled"))
    return True


def _sort_devices_for_display(devices: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(
        devices,
        key=lambda d: (
            not _device_is_active(d),
            not _device_is_online(d),
            str(d.get("name") or "").lower(),
            _device_hash(d).lower(),
        ),
    )


def _connection_quality_points(payload: Any) -> List[Dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    points = payload.get("points")
    if not isinstance(points, list):
        return []
    return [point for point in points if isinstance(point, dict)]


def _quality_status_rank(status: str) -> int:
    normalized = str(status or "").strip().lower()
    if normalized == "good":
        return 0
    if normalized == "degraded":
        return 1
    if normalized == "poor":
        return 2
    return 3


def _quality_status_style(status: str) -> str:
    normalized = str(status or "").strip().lower()
    if normalized == "good":
        return "green"
    if normalized == "degraded":
        return "yellow"
    if normalized == "poor":
        return "red"
    return "dim"


def _bucket_quality_points(points: List[Dict[str, Any]], width: int) -> List[List[Dict[str, Any]]]:
    if not points:
        return []
    width = max(1, int(width))
    chunk_size = max(1, (len(points) + width - 1) // width)
    buckets: List[List[Dict[str, Any]]] = []
    for index in range(0, len(points), chunk_size):
        buckets.append(points[index : index + chunk_size])
    return buckets


def _render_quality_status_bar(points: List[Dict[str, Any]], width: int = 48) -> str:
    buckets = _bucket_quality_points(points, width)
    if not buckets:
        return "[dim](no data)[/dim]"
    segments: List[str] = []
    for bucket in buckets:
        statuses = [str(point.get("status") or "unknown").strip().lower() for point in bucket]
        worst = max(statuses, key=_quality_status_rank, default="unknown")
        style = _quality_status_style(worst)
        segments.append(f"[{style}]█[/{style}]")
    return "".join(segments)


def _render_latency_sparkline(points: List[Dict[str, Any]], width: int = 48) -> str:
    buckets = _bucket_quality_points(points, width)
    if not buckets:
        return "[dim](no data)[/dim]"
    levels = "▁▂▃▄▅▆▇█"
    latencies: List[Optional[float]] = []
    bucket_statuses: List[str] = []
    for bucket in buckets:
        samples: List[float] = []
        statuses: List[str] = []
        for point in bucket:
            raw = point.get("latency_ms")
            if isinstance(raw, (int, float)):
                samples.append(float(raw))
            statuses.append(str(point.get("status") or "unknown").strip().lower())
        latencies.append((sum(samples) / len(samples)) if samples else None)
        worst = max(statuses, key=_quality_status_rank, default="unknown")
        bucket_statuses.append(worst)

    numeric = [value for value in latencies if value is not None]
    if not numeric:
        return "[dim](latency unavailable)[/dim]"
    lo = min(numeric)
    hi = max(numeric)
    span = max(1.0, hi - lo)

    segments: List[str] = []
    for index, latency in enumerate(latencies):
        if latency is None:
            segments.append("[dim]·[/dim]")
            continue
        normalized = (latency - lo) / span
        level_index = min(len(levels) - 1, max(0, int(round(normalized * (len(levels) - 1)))))
        glyph = levels[level_index]
        style = _quality_status_style(bucket_statuses[index])
        segments.append(f"[{style}]{glyph}[/{style}]")
    return "".join(segments)


def _resolve_device_hash_interactive(
    state: AppContext,
    provided_hash: Optional[str],
    *,
    action_name: str,
) -> str:
    if provided_hash:
        return provided_hash
    if state.json_output:
        message = f"`{action_name}` requires a device hash in --json mode."
        _print_json({"ok": False, "detail": message})
        raise typer.Exit(code=2)
    response = state.api.get("/api/developer/devices/", params={"page_size": 250})
    if not response.ok:
        message = _friendly_response_message("Unable to list devices", response.data, response.text)
        _show_error(state.console, message)
        raise typer.Exit(code=1)
    devices = _extract_devices(response.data or [])
    if not devices:
        _show_error(state.console, "No devices available for this account.")
        raise typer.Exit(code=2)

    devices = _sort_devices_for_display(devices)
    table = Table(title=f"Select a device for {action_name}")
    table.add_column("#", style="cyan")
    table.add_column("Serial")
    table.add_column("Name")
    table.add_column("Active")
    table.add_column("Online")
    for index, device in enumerate(devices, start=1):
        table.add_row(
            str(index),
            _device_hash(device),
            _device_name(device),
            "yes" if _device_is_active(device) else "no",
            "yes" if _device_is_online(device) else "no",
        )
    state.console.print(table)
    state.console.print("Tip: pass a device hash directly to skip this prompt.")
    choice = Prompt.ask("Choose a device number", default="1")
    try:
        idx = int(choice)
    except ValueError:
        _show_error(state.console, "Please enter a valid number.")
        raise typer.Exit(code=2)
    if idx < 1 or idx > len(devices):
        _show_error(state.console, f"Please choose a number between 1 and {len(devices)}.")
        raise typer.Exit(code=2)
    return _device_hash(devices[idx - 1])


def _extract_timeline_rows(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, dict):
        rows = payload.get("results")
        if isinstance(rows, list):
            return [item for item in rows if isinstance(item, dict)]
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    return []


def _timeline_deleted(row: Dict[str, Any]) -> bool:
    return bool(row.get("is_invalid") or row.get("is_deleted"))


def _timeline_event_id(row: Dict[str, Any]) -> Optional[str]:
    raw = row.get("id")
    return str(raw) if isinstance(raw, (str, int)) else None


def _timeline_entry_not_found_message(event_id: str) -> str:
    return (
        f"History entry `{event_id}` was not found in the latest device timeline window. "
        "Use `devices history list --limit 500 --include-deleted` to inspect more rows."
    )


DEVICE_TIMELINE_ALLOWED_TYPES = {
    "general",
    "lifecycle",
    "service",
    "logistics",
    "warranty",
    "rma",
    "shipping",
    "diagnostics",
    "customer",
}
DEVICE_TIMELINE_OPERATOR_RESERVED_TYPES = {"lifecycle"}
DEVICE_TIMELINE_OPERATOR_ALLOWED_TYPES = tuple(
    sorted(DEVICE_TIMELINE_ALLOWED_TYPES - DEVICE_TIMELINE_OPERATOR_RESERVED_TYPES)
)


def _normalize_timeline_type(raw_value: Optional[str]) -> str:
    candidate = str(raw_value or "").strip().lower()
    if candidate in DEVICE_TIMELINE_ALLOWED_TYPES:
        return candidate
    return "general"


def _normalize_timeline_type_filters(raw_value: Optional[str]) -> List[str]:
    pieces = [part.strip().lower() for part in str(raw_value or "").split(",")]
    cleaned = [piece for piece in pieces if piece in DEVICE_TIMELINE_ALLOWED_TYPES]
    return list(dict.fromkeys(cleaned))


def _set_api_recipient(config: Config, base_url: str) -> bool:
    from .api_recipient import recipient_identity
    selected = base_url.rstrip("/")
    try:
        selected_identity = recipient_identity(selected)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="--base-url") from None
    try:
        current_identity = recipient_identity(config.base_url)
    except ValueError:
        current_identity = None
    if selected_identity != current_identity:
        config.clear_tokens()
        config.clear_api_key()
    config.base_url = selected
    return selected_identity != current_identity


@app.callback()
def main(
    ctx: typer.Context,
    version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show CLI version and exit",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output JSON instead of tables"),
    debug: bool = typer.Option(False, "--debug", help="Enable diagnostic progress output"),
    config_path: Optional[Path] = typer.Option(None, "--config", help="Path to config file"),
    base_url: Optional[str] = typer.Option(None, "--base-url", help="Override API base URL"),
) -> None:
    _ = version
    path = config_path or default_config_path()
    config = Config.load(path)
    if config.ensure_install_id():
        with suppress(OSError):
            config.save(path)
    changed_recipient = bool(base_url and _set_api_recipient(config, base_url))
    console = Console(theme=THEME)

    # Requests to an explicitly overridden recipient start anonymous. Keep the
    # loaded config for compare-and-save if the user explicitly signs in there.
    api_config = Config(base_url=config.base_url, install_id=config.install_id) if changed_recipient else config
    api_client = ApiClient(api_config)
    ctx.obj = AppContext(
        config=config,
        config_path=path,
        console=console,
        json_output=json_output,
        debug=debug,
        api=api_client,
    )
    if (
        not _EMBEDDED_SHELL_DISPATCH
        and ctx.invoked_subcommand is None
        and not json_output
        and len(sys.argv) == 1
        and sys.stdin.isatty()
        and sys.stdout.isatty()
    ):
        _run_embedded_shell(ctx.obj)
        raise typer.Exit(code=0)


mcp_app = typer.Typer(help="Use Dataplicity MCP with your signed-in account", no_args_is_help=True)
app.add_typer(mcp_app, name="mcp")


def _mcp_client(ctx: typer.Context) -> ApiClient:
    api = _ctx(ctx).api
    if api.config.auth_method != "jwt" or not api.config.access_token:
        typer.echo("Sign in with dataplicity auth login or dataplicity auth sso before using MCP.", err=True)
        raise typer.Exit(code=2)
    return api


@mcp_app.command("serve")
def mcp_serve(
    ctx: typer.Context,
    allow_writes: bool = typer.Option(False, "--allow-writes", help="Allow tools that change state or open remote access"),
) -> None:
    """Serve MCP over stdin and stdout. Read-only by default."""
    mcp.serve(_mcp_client(ctx), allow_writes=allow_writes)


def _mcp_result(ctx: typer.Context, method: str, params: dict, allow_writes: bool = False) -> None:
    message = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    reply = mcp.exchange(_mcp_client(ctx), message, allow_writes=allow_writes)
    if "error" in reply:
        typer.echo(json.dumps(reply["error"]), err=True)
        raise typer.Exit(code=1)
    result = reply["result"]
    typer.echo(json.dumps(result, indent=2))
    if result.get("isError"):
        raise typer.Exit(code=1)


@mcp_app.command("tools")
def mcp_tools(ctx: typer.Context, cursor: Optional[str] = typer.Option(None, "--cursor")) -> None:
    """Print the live catalogue and argument schemas as JSON."""
    _mcp_result(ctx, "tools/list", {"cursor": cursor} if cursor else {})


@mcp_app.command("call")
def mcp_call(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Tool name from dataplicity mcp tools"),
    arguments: str = typer.Option("{}", "--arguments", help="Tool arguments as a JSON object"),
    allow_writes: bool = typer.Option(False, "--allow-writes", help="Allow this call to change state or open remote access"),
) -> None:
    """Run one tool by name and print its MCP result as JSON."""
    try:
        params = mcp.parse_object(arguments)
    except (ValueError, RecursionError):
        raise typer.BadParameter("Supply a JSON object.", param_hint="--arguments") from None
    _mcp_result(ctx, "tools/call", {"name": name, "arguments": params}, allow_writes)


@app.command("setup")
def setup(ctx: typer.Context) -> None:
    """Run a guided first-time setup flow.

    Examples:
      dataplicity setup
      dataplicity --config ./cli.json setup
    """
    state = _ctx(ctx)
    if state.config.auth_method == "jwt" and state.config.access_token:
        if not _jwt_session_still_valid(state):
            state.config.clear_tokens()
            state.config.save(state.config_path)
        else:
            if state.json_output:
                _print_json({"ok": True, "detail": "Already logged in", "auth_method": "jwt"})
            else:
                state.console.print("[green]Already logged in.[/green] You can run `dataplicity devices list`.")
            return
    if state.config.auth_method == "api_key" and state.config.api_key:
        if state.json_output:
            _print_json({"ok": True, "detail": "API key already configured", "auth_method": "api_key"})
        else:
            state.console.print("[green]API key already configured.[/green] You can run `dataplicity devices list`.")
        return

    if state.json_output:
        _print_json(
            {
                "ok": False,
                "detail": "Interactive setup is unavailable in --json mode. Use `auth login`, `auth sso`, or `auth api-key`.",
            }
        )
        raise typer.Exit(code=2)

    state.console.print("[bold]Welcome to Dataplicity CLI setup[/bold]")
    state.console.print(f"API host: [blue]{state.config.base_url}[/blue]")
    default_method = "sso" if state.config.preferred_login_method == "sso" else "email-password"
    method = Prompt.ask(
        "How would you like to authenticate?",
        choices=["email-password", "sso", "api-key"],
        default=default_method,
    )
    if method == "api-key":
        _remember_login_preference(state, email=state.config.last_email, method="api-key")
        auth_api_key_set(ctx)
    elif method == "sso":
        email = _resolve_email_for_auth(state, provided_email=None)
        auth_sso(ctx, email=email, open_browser=True)
    else:
        email = _resolve_email_for_auth(state, provided_email=None)
        password = typer.prompt("Password", hide_input=True)
        auth_login(ctx, email=email, password=password, mfa_code=None, mfa_type=None)
    state.console.print("[green]Setup complete.[/green] Try `dataplicity devices list` next.")


@app.command("whoami")
def whoami(ctx: typer.Context) -> None:
    """Show current CLI identity and fleet summary.

    Examples:
      dataplicity whoami
      dataplicity --json whoami
    """
    state = _ctx(ctx)
    _require_auth(state)
    devices_response = state.api.get("/api/developer/devices/", params={"page_size": 250})
    if not devices_response.ok:
        message = _friendly_response_message("Unable to load CLI status.", devices_response.data, devices_response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    profile_payload = _load_user_profile_payload(state)
    profile_ports = _extract_port_forwarding_ports(profile_payload) if profile_payload else None
    profile_all_ports = bool(profile_ports and -1 in profile_ports)
    display_ports = sorted(port for port in (profile_ports or []) if port != -1)
    devices = _extract_devices(devices_response.data or [])
    org = _infer_primary_org_from_devices(devices)
    payload = {
        "base_url": state.config.base_url,
        "auth_method": state.config.auth_method,
        "organisation": org,
        "devices_total": len(devices),
        "port_forwarding_ports": [-1] if profile_all_ports else display_ports,
    }
    if state.json_output:
        _print_json(payload)
        return
    table = Table(title="Dataplicity CLI status")
    table.add_column("Key")
    table.add_column("Value")
    table.add_row("API host", state.config.base_url)
    table.add_row("Auth", str(state.config.auth_method or "none"))
    if org:
        table.add_row("Organisation", str(org.get("name") or "(unnamed)"))
        table.add_row("Organisation hash", str(org.get("hash_id") or org.get("hash") or ""))
    table.add_row("Devices", f"{len(devices)} total")
    if profile_ports is not None:
        if profile_all_ports:
            table.add_row("Port forwarding ports", "all")
        elif display_ports:
            table.add_row("Port forwarding ports", ", ".join(str(port) for port in display_ports))
        else:
            table.add_row("Port forwarding ports", "(none)")
    state.console.print(table)


@app.command("netcheck", help="Shortcut for doctor. Check CLI connectivity and authentication.")
@app.command("doctor")
def doctor(ctx: typer.Context) -> None:
    """Run connectivity and auth diagnostics.

    Examples:
      dataplicity doctor
      dataplicity --json doctor
    """
    state = _ctx(ctx)
    checks: List[Dict[str, Any]] = []
    checks.append({"name": "base_url_configured", "ok": bool(state.config.base_url), "detail": state.config.base_url})

    gateway_probe = state.api.get("/developers/schema/")
    gateway_reachable = gateway_probe.status_code in {200, 401, 403, 404}
    checks.append(
        {
            "name": "gateway_reachable",
            "ok": gateway_reachable,
            "detail": (
                f"status={gateway_probe.status_code}"
                if gateway_probe.status_code
                else (gateway_probe.text or "request failed")
            ),
        }
    )

    auth_configured = _is_configured_for_auth(state.config)
    checks.append(
        {
            "name": "auth_configured",
            "ok": auth_configured,
            "detail": state.config.auth_method or "none",
        }
    )

    identity = identity_headers(state.config.install_id)
    checks.append(
        {
            "name": "client_identity",
            "ok": True,
            "detail": (
                f"{identity['X-Client-App']} {identity['X-Client-Version']} "
                f"{identity['X-Client-Platform']}"
            ),
        }
    )

    if auth_configured:
        org_probe = state.api.get("/api/developer/devices/", params={"page_size": 1})
        checks.append(
            {
                "name": "auth_valid",
                "ok": org_probe.ok,
                "detail": _friendly_response_message(
                    f"status={org_probe.status_code}",
                    org_probe.data,
                    org_probe.text,
                ),
            }
        )
        if org_probe.ok:
            devices_probe = org_probe
            checks.append(
                {
                    "name": "devices_endpoint",
                    "ok": devices_probe.ok,
                    "detail": _friendly_response_message(
                        f"status={devices_probe.status_code}",
                        devices_probe.data,
                        devices_probe.text,
                    ),
                }
            )

    overall_ok = all(check.get("ok") for check in checks)
    if state.json_output:
        _print_json({"ok": overall_ok, "checks": checks})
        if not overall_ok:
            raise typer.Exit(code=1)
        return

    table = Table(title="Dataplicity CLI doctor")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Detail")
    for check in checks:
        status_text = "PASS" if check.get("ok") else "FAIL"
        style = "green" if check.get("ok") else "red"
        table.add_row(str(check.get("name") or ""), f"[{style}]{status_text}[/{style}]", str(check.get("detail") or ""))
    state.console.print(table)
    if overall_ok:
        state.console.print("[green]Everything looks good.[/green]")
    else:
        state.console.print("[yellow]Some checks failed.[/yellow] Run `dataplicity setup` or `dataplicity auth status`.")
        raise typer.Exit(code=1)


@config_app.command("set")
def config_set(
    ctx: typer.Context,
    base_url: Optional[str] = typer.Option(None, "--base-url", help="Dataplicity API base URL"),
) -> None:
    """Update CLI configuration values.

    Examples:
      dataplicity config set --base-url https://gateway.dataplicity.com
    """
    state = _ctx(ctx)
    if base_url:
        _set_api_recipient(state.config, base_url)
    state.config.save(state.config_path)
    if state.json_output:
        _print_json({"ok": True, "base_url": state.config.base_url})
    else:
        state.console.print(f"[green]Saved:[/green] base_url={state.config.base_url}")


@config_app.command("show")
def config_show(ctx: typer.Context) -> None:
    """Show the active CLI configuration.

    Examples:
      dataplicity config show
      dataplicity --json config show
    """
    state = _ctx(ctx)
    payload = {
        "base_url": state.config.base_url,
        "auth_method": state.config.auth_method,
        "has_access_token": bool(state.config.access_token),
        "has_refresh_token": bool(state.config.refresh_token),
        "has_api_key": bool(state.config.api_key),
    }
    if state.json_output:
        _print_json(payload)
        return
    table = Table(title="Dataplicity CLI config")
    table.add_column("Key")
    table.add_column("Value")
    for key, value in payload.items():
        table.add_row(key, str(value))
    state.console.print(table)


def _attempt_sso_login(
    ctx: typer.Context,
    email: str,
    *,
    open_browser: bool = True,
    timeout: int = 180,
) -> bool:
    """Authenticate with a PKCE-bound browser code; keep manual handoffs proof-only."""
    state = _ctx(ctx)
    timeout_seconds = _coerce_timeout_seconds(timeout)
    listener = _start_cli_callback_listener()
    try:
        response = _bootstrap_cli_login(state, email, listener=listener)
        if not response.ok:
            _fail_login(state, "Unable to start SSO. Restart sign-in.")
        if not isinstance(response.data, dict) or response.data.get("status") != "sso_redirect":
            return False
        if listener is None or listener.login is None:
            _fail_login(state, "Unable to start a private browser callback listener.")
        redirect_url = _browser_login_url_from_bootstrap(response.data)
        if redirect_url is None:
            _fail_login(state, "SSO redirect URL missing or invalid.")
        completed = False
        if open_browser:
            webbrowser.open(redirect_url)
            if not state.json_output:
                state.console.print("Waiting for browser sign-in to complete...")
            completed = _attempt_sso_auto_complete(state, listener, timeout_seconds=timeout_seconds)
        if not completed:
            if state.json_output:
                _print_json({"ok": False, "detail": "Browser sign-in did not complete. Restart sign-in, or use interactive SSO without --json for a manual code handoff."})
                raise typer.Exit(code=2)
            state.console.print("Open this sign-in URL in your browser:")
            state.console.print(f"[blue]{redirect_url}[/blue]")
            raw = typer.prompt("Final callback URL or code/state query", hide_input=True)
            payload = listener.login.parse_artifact(raw)
            if payload is None or not _exchange_native_callback(state, listener, payload):
                _fail_login(state, "The sign-in code was not accepted. Restart sign-in.")
        state.config.last_email = email
        state.config.preferred_login_method = "sso"
        state.config.save(state.config_path)
        if state.json_output:
            _print_json({"ok": True, "detail": "SSO login complete"})
        else:
            state.console.print("[green]SSO login complete.[/green]")
        return True
    finally:
        if listener is not None:
            listener.stop()


@auth_app.command("login")
def auth_login(
    ctx: typer.Context,
    email: Optional[str] = typer.Option(None, "--email", help="Account email"),
    password: Optional[str] = typer.Option(None, "--password", help="Account password"),
    mfa_code: Optional[str] = typer.Option(None, "--mfa-code"),
    mfa_type: Optional[str] = typer.Option(None, "--mfa-type"),
    timeout: int = typer.Option(180, "--timeout", help="Seconds to wait for automatic browser callback"),
) -> None:
    """Sign in with email and password.

    Examples:
      dataplicity auth login --email you@example.com
      dataplicity auth login --email you@example.com --mfa-code 123456
    """
    state = _ctx(ctx)
    email = _resolve_email_for_auth(state, provided_email=email)
    if password is None:
        if state.json_output:
            _print_json({"ok": False, "detail": "Password is required in --json mode. Pass `--password`."})
            raise typer.Exit(code=2)
        password = typer.prompt("Password", hide_input=True)
    primary_api = ApiClient(Config(base_url=state.config.base_url, install_id=state.config.install_id))
    bootstrap = primary_api.post("/api/auth/bootstrap/", json_data={"email": email})
    if bootstrap.ok and isinstance(bootstrap.data, dict) and bootstrap.data.get("status") == "sso_redirect":
        if state.json_output:
            message = "SSO is required for this account. Use `dataplicity auth sso --email ...`."
            _print_json({"ok": False, "detail": message})
            raise typer.Exit(code=3)
        state.console.print("[yellow]SSO is required for this account.[/yellow] Redirecting to SSO login...")
        auth_sso(ctx, email=email, open_browser=True)
        return

    requested_mfa_type = (mfa_type or "").strip().upper()
    if requested_mfa_type == "WEBAUTHN":
        if state.json_output:
            extra = {"error_code": "unsupported_mfa_type"}
            browser_login_url = _browser_login_url_from_bootstrap(bootstrap.data)
            if browser_login_url:
                extra["browser_login_url"] = browser_login_url
            _fail_login(
                state,
                _webauthn_unsupported_message(),
                extra=extra,
            )
        if _attempt_password_browser_login(state, email, timeout=timeout):
            return
        _fail_login(state, _webauthn_unsupported_message(), extra={"error_code": "unsupported_mfa_type"})

    payload = _password_login_payload(email, password, mfa_code=mfa_code, mfa_type=mfa_type)
    response = primary_api.post("/api/token/", json_data=payload)
    if not response.ok and _extract_error_code(response.data) == "mfa_required":
        mfa = _extract_mfa_payload(response.data)
        available = _mfa_available_types(mfa)
        chosen = _cli_mfa_type(payload.get("mfa_type") or mfa_type, available)
        has_totp = "TOTP" in available
        extra: Dict[str, Any] = {
            "error_code": "mfa_required",
            "mfa_type": chosen,
            "mfa_available_types": available,
        }
        browser_login_url = _browser_login_url_from_bootstrap(bootstrap.data)
        if browser_login_url:
            extra["browser_login_url"] = browser_login_url
        if payload.get("mfa_code") and payload.get("mfa_type"):
            message = _friendly_response_message(
                _second_factor_login_hint(has_totp=has_totp, browser_login_url=browser_login_url),
                response.data,
                response.text,
            )
            _fail_login(state, message, extra=extra)
        if state.json_output:
            _fail_login(
                state,
                _second_factor_login_hint(has_totp=has_totp, browser_login_url=browser_login_url),
                extra=extra,
                code=3,
            )
        if _attempt_password_browser_login(state, email, timeout=timeout):
            return
        if has_totp:
            mfa_code = typer.prompt("Authenticator app code")
            payload = _password_login_payload(email, password, mfa_code=mfa_code, mfa_type="TOTP")
            response = primary_api.post("/api/token/", json_data=payload)
        else:
            _fail_login(state, _webauthn_unsupported_message(), extra=extra)

    if not response.ok:
        message = _friendly_response_message(
            "Login failed. Check your credentials and try again.",
            response.data,
            response.text,
        )
        login_extra: Optional[Dict[str, Any]] = None
        error_code = _extract_error_code(response.data)
        if error_code:
            login_extra = {"error_code": error_code}
        _fail_login(state, message, extra=login_extra)

    access = None
    refresh = None
    if isinstance(response.data, dict):
        access = response.data.get("access")
        refresh = response.data.get("refresh")
    if not access:
        _fail_login(state, "Login succeeded but no access token was returned.")

    state.config.install_user_tokens(access, refresh)
    state.config.last_email = email
    state.config.preferred_login_method = "email-password"
    state.config.save(state.config_path)
    state.api = ApiClient(state.config)
    if state.json_output:
        _print_json({"ok": True, "detail": "Logged in"})
    else:
        state.console.print("[green]Logged in.[/green]")


@auth_app.command("sso")
def auth_sso(
    ctx: typer.Context,
    email: Optional[str] = typer.Option(None, "--email", help="Account email"),
    open_browser: bool = typer.Option(True, "--open-browser/--no-open-browser", help="Open SSO login in the browser"),
    timeout: int = typer.Option(180, "--timeout", help="Seconds to wait for automatic browser callback"),
) -> None:
    """Start SSO login flow for your email.

    Examples:
      dataplicity auth sso --email you@example.com
      dataplicity auth sso --email you@example.com --no-open-browser
      dataplicity auth sso --email you@example.com --timeout 300
    """
    state = _ctx(ctx)
    email = _resolve_email_for_auth(state, provided_email=email)
    if _attempt_sso_login(ctx, email, open_browser=open_browser, timeout=timeout):
        return
    message = "SSO is not enabled for this account."
    if state.json_output:
        _print_json({"ok": False, "detail": message})
    else:
        _show_error(state.console, message)
    raise typer.Exit(code=2)


@auth_app.command("api-key")
def auth_api_key_set(ctx: typer.Context) -> None:
    """Store an organisation API key for CLI use.

    Examples:
      dataplicity auth api-key
    """
    state = _ctx(ctx)
    api_key = typer.prompt("API key", hide_input=True)
    state.config.install_api_key(api_key.strip())
    state.config.preferred_login_method = "api-key"
    state.config.save(state.config_path)
    state.api = ApiClient(state.config)
    if state.json_output:
        _print_json({"ok": True, "detail": "API key saved"})
    else:
        state.console.print("[green]API key saved.[/green]")


@auth_app.command("logout")
def auth_logout(
    ctx: typer.Context,
    everywhere: bool = typer.Option(
        False, "--everywhere", help="Revoke every Core user sign-in on this account."
    ),
) -> None:
    """Clear saved credentials and revoke this Core user sign-in.

    Other apps/devices remain signed in unless --everywhere is supplied.
    Organisation API keys are removed locally without revoking the key.

    Examples:
      dataplicity auth logout
      dataplicity auth logout --everywhere
    """
    state = _ctx(ctx)
    from .account_logout import revoke_account
    proof = state.config.detach_for_logout(state.config.capture_owner())
    result = revoke_account(proof, everywhere=everywhere)
    if state.json_output:
        detail = 'Logged out' if not everywhere else (
            'Logged out everywhere' if result == 'revoked' else 'Logged out locally'
        )
        _print_json({"ok": not everywhere or result == 'revoked', "detail": detail,
            "scope": "account" if everywhere else "sign_in", "server_session_revocation": result})
    elif result == 'failed':
        scope = 'Account-wide sign-out' if everywhere else 'Server sign-out'
        state.console.print(f'Saved credentials cleared. {scope} could not be confirmed.')
    elif everywhere and result == 'unavailable':
        state.console.print('Saved credentials cleared. Sign out everywhere requires a Core user sign-in.')
    elif everywhere:
        state.console.print("[green]Logged out everywhere.[/green]")
    else:
        state.console.print("[green]Logged out.[/green]")
    if everywhere and result != 'revoked':
        raise typer.Exit(1)


@auth_app.command("status")
def auth_status(ctx: typer.Context) -> None:
    """Show saved auth state (without secrets).

    Examples:
      dataplicity auth status
      dataplicity --json auth status
    """
    state = _ctx(ctx)
    payload = {
        "auth_method": state.config.auth_method,
        "has_access_token": bool(state.config.access_token),
        "has_refresh_token": bool(state.config.refresh_token),
        "has_api_key": bool(state.config.api_key),
    }
    if state.json_output:
        _print_json(payload)
        return
    table = Table(title="Auth status")
    table.add_column("Key")
    table.add_column("Value")
    for key, value in payload.items():
        table.add_row(key, str(value))
    state.console.print(table)


def _extract_orgs(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("results", "organisations", "organizations"):
            items = payload.get(key)
            if isinstance(items, list):
                return [item for item in items if isinstance(item, dict)]
    return []


def _infer_primary_org_from_devices(devices: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not devices:
        return None
    first = devices[0]
    org_hash = str(first.get("organisation_hash") or first.get("organisation") or "").strip()
    org_name = ""
    for tag in first.get("property_tags") or []:
        if not isinstance(tag, str):
            continue
        if tag.startswith("organisation:"):
            org_name = tag.split(":", 1)[1].strip()
            if org_name:
                break
    if not org_name:
        org_name = str(first.get("organisation_name") or first.get("org_name") or "").strip()
    if not org_hash and not org_name:
        return None
    return {"hash_id": org_hash, "name": org_name}


def _extract_org_summary_from_profile(profile: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not isinstance(profile, dict):
        return None
    org = profile.get("organisation")
    if not isinstance(org, dict):
        return None
    org_hash = str(org.get("hash_id") or org.get("id") or "").strip()
    name = str(org.get("name") or "").strip()
    slug = str(org.get("slug") or "").strip()
    admin_email = str(org.get("org_admin_email") or "").strip()
    if not any([org_hash, name, slug, admin_email]):
        return None
    return {
        "hash_id": org_hash,
        "name": name,
        "slug": slug,
        "org_admin_email": admin_email,
        "current_user_email": str(profile.get("email") or "").strip(),
        "current_user_role": str(profile.get("role_label") or profile.get("role") or "").strip(),
    }


def _org_matches_selector(org: Dict[str, Any], selector: str) -> bool:
    target = selector.strip().lower()
    if not target:
        return True
    candidates = [
        str(org.get("hash_id") or "").strip().lower(),
        str(org.get("name") or "").strip().lower(),
        str(org.get("slug") or "").strip().lower(),
    ]
    return target in {candidate for candidate in candidates if candidate}


def _resolve_primary_org_hash(state: AppContext) -> str:
    _require_auth(state)
    devices_response = state.api.get("/api/developer/devices/", params={"page_size": 1})
    if devices_response.ok:
        devices = _extract_devices(devices_response.data or [])
        org = _infer_primary_org_from_devices(devices)
        if org:
            org_hash = str(org.get("hash_id") or "").strip()
            if org_hash:
                return org_hash
    message = _friendly_response_message(
        "Unable to determine organisation hash from accessible devices.",
        devices_response.data,
        devices_response.text,
    )
    if state.json_output:
        _print_json({"ok": False, "detail": message})
    else:
        _show_error(state.console, message)
    raise typer.Exit(code=1)


@orgs_app.command("show")
def orgs_show(
    ctx: typer.Context,
    organisation: Optional[str] = typer.Argument(None, help="Optional org hash/name/slug selector"),
) -> None:
    """Show your primary organisation details.

    Examples:
      dataplicity org show
      dataplicity org show <org-hash-or-slug>
      dataplicity --json org show
    """
    state = _ctx(ctx)
    _require_auth(state)
    profile_payload = _load_user_profile_payload(state)
    org_from_profile = _extract_org_summary_from_profile(profile_payload)
    inferred_note = False
    org_details: Optional[Dict[str, Any]] = None

    if org_from_profile:
        org_details = org_from_profile
    else:
        devices_response = state.api.get("/api/developer/devices/", params={"page_size": 1})
        if devices_response.ok:
            devices = _extract_devices(devices_response.data or [])
            inferred = _infer_primary_org_from_devices(devices)
            if inferred:
                org_details = inferred
                inferred_note = True

    if not org_details:
        message = "Unable to fetch organisation details from current account context."
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)

    if organisation and (not _org_matches_selector(org_details, organisation)):
        message = (
            f"Requested organisation `{organisation}` not found in this account context. "
            f"Current org is `{org_details.get('name') or org_details.get('hash_id')}`."
        )
        if state.json_output:
            _print_json({"ok": False, "detail": message, "organisation": org_details})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=2)

    payload = {
        "hash_id": str(org_details.get("hash_id") or ""),
        "name": str(org_details.get("name") or ""),
        "slug": str(org_details.get("slug") or ""),
        "org_admin_email": str(org_details.get("org_admin_email") or ""),
        "current_user_email": str(org_details.get("current_user_email") or ""),
        "current_user_role": str(org_details.get("current_user_role") or ""),
        "inferred_from_devices": inferred_note,
    }
    if state.json_output:
        _print_json(payload)
        return

    table = Table(title="Organisation")
    table.add_column("Key")
    table.add_column("Value")
    table.add_row("Hash", payload["hash_id"])
    table.add_row("Name", payload["name"])
    if payload["slug"]:
        table.add_row("Slug", payload["slug"])
    if payload["org_admin_email"]:
        table.add_row("Org admin", payload["org_admin_email"])
    if payload["current_user_email"]:
        table.add_row("Current user", payload["current_user_email"])
    if payload["current_user_role"]:
        table.add_row("Current role", payload["current_user_role"])
    state.console.print(table)
    if inferred_note:
        state.console.print("[yellow]Note:[/yellow] Organisation details inferred from device metadata.")


@devices_app.command("list")
def devices_list(
    ctx: typer.Context,
    search: Optional[str] = typer.Option(None, "--search", help="Search term"),
    page_size: int = typer.Option(250, "--page-size", help="Page size"),
    online_only: bool = typer.Option(False, "--online-only", help="Show only online devices"),
) -> None:
    """List devices in your fleet.

    Examples:
      dataplicity devices list
      dataplicity devices list --online-only
      dataplicity devices list --search edge
    """
    state = _ctx(ctx)
    _require_auth(state)
    params: Dict[str, Any] = {"page_size": page_size}
    if search:
        params["search"] = search
    response = state.api.get("/api/developer/devices/", params=params)
    if not response.ok:
        message = _friendly_response_message("Unable to list devices.", response.data, response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)

    payload = response.data or []
    if state.json_output:
        if online_only:
            if isinstance(payload, dict):
                payload = dict(payload)
                for key in ("devices", "limited_devices", "results"):
                    if isinstance(payload.get(key), list):
                        payload[key] = [row for row in payload[key] if isinstance(row, dict) and _device_is_online(row)]
            else:
                payload = [row for row in _extract_devices(payload) if isinstance(row, dict) and _device_is_online(row)]
        _print_json(payload)
        return

    devices = _extract_devices(payload)

    if online_only:
        devices = [device for device in devices if _device_is_online(device)]
    devices = _sort_devices_for_display(devices)
    online_count = sum(1 for device in devices if _device_is_online(device))
    active_count = sum(1 for device in devices if _device_is_active(device))

    table = Table(title="Devices")
    table.add_column("Serial", style="cyan")
    table.add_column("Name", style="bold")
    table.add_column("Active")
    table.add_column("Status")
    table.add_column("Class")
    for device in devices:
        status = str(device.get("status") or "").strip()
        if not status:
            status = "online" if _device_is_online(device) else "offline"
        if not _device_is_active(device):
            status = f"{status} (limited)"
        device_class = (
            str((device.get("device_class") or {}).get("name") or "").strip()
            if isinstance(device.get("device_class"), dict)
            else ""
        )
        table.add_row(
            _device_hash(device),
            _device_name(device),
            "yes" if _device_is_active(device) else "no",
            Text(status, style=status_style(status) if _device_is_active(device) else "yellow"),
            device_class,
        )
    state.console.print(table)
    state.console.print(f"Showing {len(devices)} devices ({active_count} active, {online_count} online).")


@devices_app.command("ls")
def devices_ls(
    ctx: typer.Context,
    search: Optional[str] = typer.Option(None, "--search", help="Search term"),
    page_size: int = typer.Option(250, "--page-size", help="Page size"),
    online_only: bool = typer.Option(False, "--online-only", help="Show only online devices"),
) -> None:
    """Alias for `devices list`.

    Examples:
      dataplicity devices ls
      dataplicity devices ls --online-only
    """
    devices_list(ctx, search=search, page_size=page_size, online_only=online_only)


@devices_app.command("show")
def devices_show(ctx: typer.Context, device_hash: Optional[str] = typer.Argument(None)) -> None:
    """Show detailed metadata for a single device.

    Examples:
      dataplicity devices show
      dataplicity devices show <device-hash>
    """
    state = _ctx(ctx)
    _require_auth(state)
    resolved_hash = _resolve_device_hash_interactive(state, device_hash, action_name="show")
    response = state.api.get(f"/api/developer/devices/{resolved_hash}/")
    if not response.ok:
        message = _friendly_response_message("Unable to fetch device.", response.data, response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    if state.json_output:
        _print_json(response.data)
        return
    table = Table(title=f"Device {resolved_hash}")
    table.add_column("Key")
    table.add_column("Value")
    if isinstance(response.data, dict):
        for key, value in _sanitize_payload(response.data).items():
            table.add_row(str(key), json.dumps(value))
    state.console.print(table)


@devices_history_app.command("list")
def devices_history_list(
    ctx: typer.Context,
    device_hash: Optional[str] = typer.Argument(None),
    limit: int = typer.Option(120, "--limit", help="Maximum number of history entries (1-500)"),
    source: Optional[str] = typer.Option(None, "--source", help="Filter by source: operator or system"),
    timeline_type: Optional[str] = typer.Option(
        None,
        "--type",
        help="Filter by timeline type (comma-separated values allowed)",
    ),
    search: Optional[str] = typer.Option(None, "--search", help="Search in message/event type"),
    include_deleted: bool = typer.Option(False, "--include-deleted", help="Include soft-deleted operator comments"),
) -> None:
    """List history entries for a device.

    Examples:
      dataplicity devices history list
      dataplicity devices history list <device-hash> --source operator --type logistics
      dataplicity devices history list --search reboot --include-deleted
    """
    state = _ctx(ctx)
    _require_auth(state)
    resolved_hash = _resolve_device_hash_interactive(state, device_hash, action_name="history list")
    params: Dict[str, Any] = {"limit": max(1, min(limit, 500))}
    if source:
        source_value = source.strip().lower()
        if source_value not in {"operator", "system"}:
            message = "`--source` must be either `operator` or `system`."
            if state.json_output:
                _print_json({"ok": False, "detail": message})
            else:
                _show_error(state.console, message)
            raise typer.Exit(code=2)
        params["source"] = source_value
    if timeline_type:
        filters = _normalize_timeline_type_filters(timeline_type)
        if filters:
            params["types"] = ",".join(filters)
    if search:
        params["q"] = search
    if include_deleted:
        params["include_deleted"] = "1"

    endpoint = f"/api/developer/devices/{resolved_hash}/timeline/"
    _debug_api_request(state, method="GET", path=endpoint, params=params)
    response = state.api.get(endpoint, params=params)
    if not response.ok:
        message = _friendly_response_message("Unable to load device history.", response.data, response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)

    payload = response.data or {}
    rows = _extract_timeline_rows(payload)
    if not include_deleted:
        rows = [row for row in rows if not _timeline_deleted(row)]
    if state.json_output:
        result = {**payload, "results": rows, "count": len(rows)} if isinstance(payload, dict) else rows
        _print_json(result)
        return

    table = Table(title=f"Device history: {resolved_hash}")
    table.add_column("ID", style="cyan")
    table.add_column("Timestamp")
    table.add_column("Source")
    table.add_column("Type")
    table.add_column("Author")
    table.add_column("Message", overflow="fold")

    for row in rows:
        event_id = _timeline_event_id(row)
        timestamp = str(row.get("timestamp") or "")
        entry_source = str(row.get("source") or "")
        entry_type = str(row.get("type") or "")
        author = str(row.get("author_display") or row.get("author_username") or "")
        message = str(row.get("message") or "")
        deleted = _timeline_deleted(row)
        table.add_row(
            str(event_id or ""),
            timestamp,
            entry_source,
            entry_type,
            author,
            message,
            style="dim" if deleted else "",
        )

    state.console.print(table)
    state.console.print(f"Showing {len(rows)} history entries.")


@devices_history_app.command("show")
def devices_history_show(
    ctx: typer.Context,
    device_hash: Optional[str] = typer.Argument(None),
    event_id: str = typer.Option(..., "--event-id", "-e", help="Timeline event ID"),
    include_deleted: bool = typer.Option(True, "--include-deleted/--exclude-deleted", help="Include deleted comments"),
) -> None:
    """Show one history entry for a device.

    Examples:
      dataplicity devices history show --event-id 12345
      dataplicity devices history show <device-hash> --event-id 12345
    """
    state = _ctx(ctx)
    _require_auth(state)
    resolved_hash = _resolve_device_hash_interactive(state, device_hash, action_name="history show")
    params: Dict[str, Any] = {"limit": 500}
    if include_deleted:
        params["include_deleted"] = "1"
    endpoint = f"/api/developer/devices/{resolved_hash}/timeline/"
    _debug_api_request(state, method="GET", path=endpoint, params=params)
    response = state.api.get(endpoint, params=params)
    if not response.ok:
        message = _friendly_response_message("Unable to load device history.", response.data, response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)

    rows = _extract_timeline_rows(response.data or {})
    row = next((item for item in rows if _timeline_event_id(item) == event_id and (include_deleted or not _timeline_deleted(item))), None)
    if not row:
        message = _timeline_entry_not_found_message(event_id)
        if state.json_output:
            _print_json({"ok": False, "detail": message, "event_id": event_id})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=2)

    if state.json_output:
        _print_json(row)
        return

    table = Table(title=f"Device history entry {event_id}")
    table.add_column("Key")
    table.add_column("Value")
    preferred_keys = [
        "id",
        "timestamp",
        "source",
        "type",
        "event_type",
        "author_display",
        "author_username",
        "is_deleted",
        "message",
    ]
    seen: Set[str] = set()
    for key in preferred_keys:
        if key not in row:
            continue
        table.add_row(key, json.dumps(_sanitize_payload(row.get(key))))
        seen.add(key)
    for key in sorted(row.keys()):
        if key in seen:
            continue
        table.add_row(str(key), json.dumps(_sanitize_payload(row.get(key))))
    state.console.print(table)


@devices_history_app.command("comment")
def devices_history_comment(
    ctx: typer.Context,
    device_hash: Optional[str] = typer.Argument(None),
    message: Optional[str] = typer.Option(None, "--message", "-m", help="Comment text"),
    timeline_type: str = typer.Option("general", "--type", help="Comment type/category"),
) -> None:
    """Add a comment to device history.

    Examples:
      dataplicity devices history comment --message "Replaced PSU" --type service
      dataplicity devices history comment <device-hash> --message "Moved to rack B"
    """
    state = _ctx(ctx)
    _require_auth(state)
    resolved_hash = _resolve_device_hash_interactive(state, device_hash, action_name="history comment")
    comment = (message or "").strip()
    if not comment:
        if state.json_output:
            _print_json({"ok": False, "detail": "`--message` is required in --json mode."})
            raise typer.Exit(code=2)
        comment = Prompt.ask("Comment")
        comment = comment.strip()
        if not comment:
            _show_error(state.console, "Comment cannot be empty.")
            raise typer.Exit(code=2)

    payload = {"message": comment}
    normalized_type = _normalize_timeline_type(timeline_type)
    if normalized_type in DEVICE_TIMELINE_OPERATOR_RESERVED_TYPES:
        allowed_types = ", ".join(DEVICE_TIMELINE_OPERATOR_ALLOWED_TYPES)
        message = (
            f"`--type {normalized_type}` is reserved for automatic system entries. "
            f"Allowed manual comment types: {allowed_types}."
        )
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=2)
    payload["type"] = normalized_type
    endpoint = f"/api/developer/devices/{resolved_hash}/timeline/"
    _debug_api_request(state, method="POST", path=endpoint, json_data=payload)
    response = state.api.post(endpoint, json_data=payload)
    if not response.ok:
        message = _friendly_response_message("Unable to add device history comment.", response.data, response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)

    row = response.data if isinstance(response.data, dict) else {"detail": "Comment created."}
    if state.json_output:
        _print_json(row)
        return

    table = Table(title=f"Comment added to {resolved_hash}")
    table.add_column("Key")
    table.add_column("Value")
    for key in ["id", "timestamp", "type", "author_display", "author_username", "message"]:
        if key in row:
            table.add_row(key, json.dumps(_sanitize_payload(row.get(key))))
    state.console.print(table)


@devices_history_app.command("delete")
def devices_history_delete(
    ctx: typer.Context,
    device_hash: Optional[str] = typer.Argument(None),
    event_id: str = typer.Option(..., "--event-id", "-e", help="Timeline event ID"),
) -> None:
    """Mark a history comment as deleted (soft delete).

    Examples:
      dataplicity devices history delete --event-id 12345
      dataplicity devices history delete <device-hash> --event-id 12345
    """
    state = _ctx(ctx)
    _require_auth(state)
    resolved_hash = _resolve_device_hash_interactive(state, device_hash, action_name="history delete")
    endpoint = f"/api/developer/devices/{resolved_hash}/timeline/{_resource_id(event_id)}/"
    _debug_api_request(state, method="PATCH", path=endpoint)
    response = state.api.request(
        "PATCH",
        endpoint,
    )
    if not response.ok:
        message = _friendly_response_message("Unable to mark history entry as deleted.", response.data, response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message, "event_id": event_id})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)

    row = dict(response.data) if isinstance(response.data, dict) else {"id": event_id, "is_deleted": True}
    if "is_invalid" in row:
        row["is_deleted"] = _timeline_deleted(row)
    if state.json_output:
        _print_json(row)
        return

    table = Table(title=f"History entry {event_id} marked deleted")
    table.add_column("Key")
    table.add_column("Value")
    for key in ["id", "timestamp", "type", "author_display", "author_username", "is_deleted", "message"]:
        if key in row:
            table.add_row(key, json.dumps(_sanitize_payload(row.get(key))))
    state.console.print(table)
    state.console.print("[dim]Deleted entries are retained in history and can be shown with --include-deleted.[/dim]")


@devices_history_app.command("mark-deleted")
def devices_history_mark_deleted(
    ctx: typer.Context,
    device_hash: Optional[str] = typer.Argument(None),
    event_id: str = typer.Option(..., "--event-id", "-e", help="Timeline event ID"),
) -> None:
    """Alias for `devices history delete`."""
    devices_history_delete(ctx, device_hash=device_hash, event_id=event_id)


@devices_history_app.command("add-comment")
def devices_history_add_comment(
    ctx: typer.Context,
    device_hash: Optional[str] = typer.Argument(None),
    message: Optional[str] = typer.Option(None, "--message", "-m", help="Comment text"),
    timeline_type: str = typer.Option("general", "--type", help="Comment type/category"),
) -> None:
    """Alias for `devices history comment`."""
    devices_history_comment(ctx, device_hash=device_hash, message=message, timeline_type=timeline_type)


@devices_app.command("wormhole-status")
def devices_wormhole_status(ctx: typer.Context, device_hash: Optional[str] = typer.Argument(None)) -> None:
    """Show wormhole status and recent usage for a device.

    Examples:
      dataplicity devices wormhole-status
      dataplicity devices wormhole-status <device-hash>
    """
    state = _ctx(ctx)
    _require_auth(state)
    resolved_hash = _resolve_device_hash_interactive(state, device_hash, action_name="wormhole status")
    response = state.api.get(f"/api/developer/devices/{_resource_id(resolved_hash)}/wormhole/status/")
    payload = response.data
    if not response.ok or not isinstance(payload, dict):
        message = _friendly_response_message("Unable to fetch wormhole status.", response.data, response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    if state.json_output:
        _print_json(payload)
        return

    table = Table(title=f"Wormhole status: {resolved_hash}")
    table.add_column("Key")
    table.add_column("Value")
    table.add_row("enabled", str(bool(payload.get("wormhole_enabled"))))
    table.add_row("disabled_by_admin", str(bool(payload.get("wormhole_disabled_by_admin"))))
    table.add_row("slug", str(payload.get("slug") or ""))
    table.add_row("probe_status", str(payload.get("probe_status") or ""))
    table.add_row("last_access", str(payload.get("last_access") or ""))
    table.add_row("request_count", str(payload["request_count"]) if payload.get("request_count") is not None else "unknown")
    table.add_row("error_count", str(payload["error_count"]) if payload.get("error_count") is not None else "unknown")
    state.console.print(table)

    top_paths = payload.get("top_paths")
    if isinstance(top_paths, list) and top_paths:
        paths_table = Table(title="Top wormhole paths")
        paths_table.add_column("Path")
        paths_table.add_column("Count")
        for item in top_paths:
            if isinstance(item, dict):
                paths_table.add_row(str(item.get("path") or ""), str(item.get("count") or 0))
        state.console.print(paths_table)


@devices_app.command("connection-quality")
def devices_connection_quality(ctx: typer.Context, device_hash: Optional[str] = typer.Argument(None)) -> None:
    """Show 24h connection-quality diagnostics for a device.

    Examples:
      dataplicity devices connection-quality
      dataplicity devices connection-quality <device-hash>
    """
    state = _ctx(ctx)
    _require_auth(state)
    resolved_hash = _resolve_device_hash_interactive(state, device_hash, action_name="connection quality")
    warning: Optional[str] = None
    status_response = state.api.get(f"/api/developer/devices/{resolved_hash}/remote-access-status/")
    payload: Dict[str, Any] = {}
    if status_response.ok and isinstance(status_response.data, dict):
        payload = status_response.data
    else:
        detail_response = state.api.get(f"/api/developer/devices/{resolved_hash}/")
        host_response = state.api.get(_remote_device_api_path(state, resolved_hash, "host"))
        if detail_response.ok and isinstance(detail_response.data, dict):
            detail = detail_response.data
            payload = {
                "device_hash": resolved_hash,
                "device_status": detail.get("status"),
                "last_heartbeat": detail.get("last_heartbeat"),
                "m2m_identity_cached": None,
                "router_host_lookup": {
                    "ok": host_response.ok,
                    "status_code": host_response.status_code,
                    "detail": _friendly_response_message(
                        "Host lookup unavailable",
                        host_response.data,
                        host_response.text,
                    ),
                },
                "connection_quality_24h": None,
            }
            if status_response.status_code in {404, 405}:
                warning = "Connection quality endpoint is unavailable on this API host."
            elif status_response.status_code >= 400:
                warning = _friendly_response_message(
                    "Unable to fetch connection quality from remote access status endpoint.",
                    status_response.data,
                    status_response.text,
                )
        else:
            detail_response = status_response
    if not payload:
        message = _friendly_response_message("Unable to fetch connection quality.", detail_response.data, detail_response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    quality = payload.get("connection_quality_24h")
    if state.json_output:
        _print_json(
            {
                "device_hash": payload.get("device_hash") or resolved_hash,
                "device_status": payload.get("device_status"),
                "connection_quality_24h": quality,
                "warning": warning or None,
            }
        )
        return

    table = Table(title=f"Connection quality: {resolved_hash}")
    table.add_column("Key")
    table.add_column("Value")
    table.add_row("device_status", str(payload.get("device_status") or ""))
    table.add_row("m2m_identity_cached", str(bool(payload.get("m2m_identity_cached"))))
    host_lookup = payload.get("router_host_lookup") if isinstance(payload.get("router_host_lookup"), dict) else {}
    table.add_row("router_host_lookup_ok", str(bool(host_lookup.get("ok"))))
    table.add_row("router_host_lookup_status", str(host_lookup.get("status_code") or ""))
    table.add_row("router_host_lookup_detail", str(host_lookup.get("detail") or ""))
    if warning:
        table.add_row("warning", warning)
    if isinstance(quality, dict):
        points = _connection_quality_points(quality)
        for key in sorted(quality.keys()):
            value = quality.get(key)
            if isinstance(value, (dict, list)):
                continue
            table.add_row(f"connection_quality_24h.{key}", str(value))
        table.add_row("connection_quality_24h.points", str(len(points)))
    else:
        points = []
        table.add_row("connection_quality_24h", "Not available for this organisation or device.")
    state.console.print(table)
    if points:
        state.console.print("24h status   " + _render_quality_status_bar(points, width=72))
        state.console.print("24h latency  " + _render_latency_sparkline(points, width=72))


@devices_app.command("reboot")
def devices_reboot(ctx: typer.Context, device_hash: Optional[str] = typer.Argument(None)) -> None:
    """Reboot a device.

    Examples:
      dataplicity devices reboot
      dataplicity devices reboot <device-hash>
    """
    state = _ctx(ctx)
    _require_auth(state)
    device = _resolve_device_hash_interactive(state, device_hash, action_name="reboot")
    response = state.api.post(f"/api/developer/devices/{_resource_id(device)}/execute_command/",
                              json_data={"command": "restart"})
    _write_api_response(state, response)


@devices_app.command("provisioning-key")
def devices_provisioning_key(
    ctx: typer.Context,
    output: Optional[Path] = typer.Option(
        None, "--output", help="Write provisioning details to a file"
    ),
) -> None:
    """Fetch provisioning details for developer onboarding.

    Examples:
      dataplicity devices provisioning-key --output ./provisioning.json
    """
    state = _ctx(ctx)
    _require_auth(state)
    response = state.api.get("/api/developer/devices/provisioning-key/")
    if not response.ok:
        message = _friendly_response_message("Unable to fetch provisioning details.", response.data, response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(response.data or {}, indent=2), encoding="utf-8")
        if state.json_output:
            _print_json({"ok": True, "detail": f"Written to {output}"})
        else:
            state.console.print(f"[green]Written to {output}[/green]")
        return
    message = "Provisioning details retrieved. Use --output to write them to a file."
    if state.json_output:
        _print_json({"ok": True, "detail": message})
    else:
        state.console.print(message)


def _remote_device_api_path(state: AppContext, device_hash: str, resource: str) -> str:
    """Organisation keys and logged-in users use distinct remote-access planes."""
    prefix = 'developer' if state.config.auth_method == 'api_key' else 'remote'
    return f"/api/{prefix}/devices/{device_hash}/{resource}/"


async def _resolve_m2m_url(
    state: AppContext,
    device_hash: str,
    *,
    request_timeout: Optional[int] = None,
) -> str:
    path = _remote_device_api_path(state, device_hash, "host")
    if request_timeout is None:
        response = state.api.get(path)
    else:
        response = state.api.request("GET", path, timeout=max(1, request_timeout))
    if not response.ok or not isinstance(response.data, dict):
        if response.status_code == 0 and request_timeout is not None:
            raise RuntimeError(
                f"Timed out after {request_timeout}s while resolving remote host."
            )
        detail = _friendly_response_message("Remote Access host lookup failed.", response.data, response.text)
        if detail.strip().lower() == "unknown device":
            detail = "Device is offline or unavailable for Remote Access."
        raise RuntimeError(detail)
    m2m_url = response.data.get("m2m_url")
    if not m2m_url:
        raise RuntimeError("Remote Access host missing m2m_url")
    ws_base = m2m_url.replace("https://", "wss://").replace("http://", "ws://")
    joiner = "&" if "?" in ws_base else "?"
    return f"{ws_base}{joiner}device={device_hash}"


def _open_remote_access_port(state: AppContext, device_hash: str, payload: Dict[str, Any]) -> Any:
    return state.api.post(
        _remote_device_api_path(state, device_hash, "ports"),
        json_data=payload,
    )


async def _wait_for_remote_channel(m2m: M2MClient, response: Any, *, timeout: float = 20.0) -> int:
    data = response.data
    expected_port = data.get("port") if isinstance(data, dict) else None
    return await m2m.wait_for_channel_open(expected_port, timeout=timeout)


def _resolve_local_port(preferred: Optional[int]) -> int:
    if preferred is not None:
        return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _ssh_host_key_options(strict_host_key_checking: bool) -> List[str]:
    if strict_host_key_checking:
        return []
    return ["-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={os.devnull}"]


@devices_app.command("terminal")
def devices_terminal(ctx: typer.Context, device_hash: Optional[str] = typer.Argument(None)) -> None:
    """Open an interactive terminal session to a device.

    Examples:
      dataplicity devices terminal
      dataplicity devices terminal <device-hash>
    """
    state = _ctx(ctx)
    _require_auth(state)
    resolved_hash = _resolve_device_hash_interactive(state, device_hash, action_name="terminal")

    async def runner() -> None:
        from .remote_access import run_terminal_session

        async with _jwt_keepalive(state):
            ws_url = await _resolve_m2m_url(state, resolved_hash)
            m2m = _m2m_client(state, ws_url)
            await m2m.connect()
            identity = await m2m.wait_for_identity()
            response = _open_remote_access_port(
                state,
                resolved_hash,
                {"m2m_identity": identity, "service": "terminal"},
            )
            if not response.ok:
                raise RuntimeError(response.text or "Unable to open terminal")
            channel_port = await _wait_for_remote_channel(m2m, response)
            await run_terminal_session(m2m, channel_port)
            await m2m.close()

    try:
        asyncio.run(runner())
    except Exception as exc:
        message = str(exc) or "Terminal session failed"
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)


@devices_app.command("port-forward")
def devices_port_forward(
    ctx: typer.Context,
    device_hash: Optional[str] = typer.Argument(None),
    remote_port: int = typer.Option(..., "--remote-port", help="Remote device port"),
    local_port: int = typer.Option(..., "--local-port", help="Local listen port"),
) -> None:
    """Forward a local port to a remote device port with live metrics.

    Examples:
      dataplicity devices port-forward --remote-port 22 --local-port 2022
      dataplicity devices port-forward <device-hash> --remote-port 80 --local-port 8080
    """
    state = _ctx(ctx)
    _require_auth(state)
    resolved_hash = _resolve_device_hash_interactive(state, device_hash, action_name="port-forward")
    capabilities = _discover_port_forward_capabilities(state, resolved_hash)
    allowed_ports = capabilities.get("allowed_ports") or []
    all_ports_allowed = bool(capabilities.get("all_ports_allowed"))
    plan_label = capabilities.get("plan_label")
    if (not all_ports_allowed) and allowed_ports and remote_port not in allowed_ports:
        message = (
            f"Remote port {remote_port} is not allowed for this account plan."
            f" Allowed ports: {', '.join(str(port) for port in allowed_ports[:32])}"
        )
        if len(allowed_ports) > 32:
            message += f", ... ({len(allowed_ports)} total)"
        if state.json_output:
            _print_json(
                {
                    "ok": False,
                    "detail": message,
                    "plan": plan_label,
                    "allowed_ports": allowed_ports,
                }
            )
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=2)

    async def runner() -> Dict[str, Any]:
        from .remote_access import run_port_forward

        async with _jwt_keepalive(state):
            dashboard = _PortForwardDashboard(
                device_hash=resolved_hash,
                local_port=local_port,
                remote_port=remote_port,
                plan_label=plan_label,
                allowed_ports=allowed_ports,
                all_ports_allowed=all_ports_allowed,
            )
            ws_url = await _resolve_m2m_url(state, resolved_hash)
            m2m = _m2m_client(state, ws_url)
            await m2m.connect()
            try:
                identity = await m2m.wait_for_identity()
                open_channel_lock = asyncio.Lock()

                async def open_redirect_channel() -> int:
                    async with open_channel_lock:
                        response = await asyncio.to_thread(
                            _open_remote_access_port,
                            state,
                            resolved_hash,
                            {
                                "m2m_identity": identity,
                                "service": "redirect-port",
                                "port": remote_port,
                            },
                        )
                        if not response.ok:
                            detail = _friendly_response_message("Unable to open port redirect", response.data, response.text)
                            raise RuntimeError(detail)
                        return await _wait_for_remote_channel(m2m, response)

                channel_port = await open_redirect_channel()
                forward_task = asyncio.create_task(
                    run_port_forward(
                        m2m,
                        channel_port,
                        local_port,
                        channel_factory=open_redirect_channel,
                        event_callback=dashboard.apply_event,
                    )
                )
                if not state.json_output:
                    with Live(dashboard.render(), console=state.console, refresh_per_second=4, transient=False) as live:
                        while not forward_task.done():
                            await asyncio.sleep(0.5)
                            dashboard.tick()
                            live.update(dashboard.render())
                        dashboard.tick()
                        live.update(dashboard.render())
                await forward_task
                return {
                    "ok": True,
                    "device_hash": resolved_hash,
                    "remote_port": remote_port,
                    "local_port": local_port,
                    "plan": plan_label,
                    "allowed_ports": allowed_ports,
                    "all_ports_allowed": all_ports_allowed,
                    "bytes_up": dashboard.up_total_bytes,
                    "bytes_down": dashboard.down_total_bytes,
                    "connections": dashboard.total_connections,
                    "rejected_connections": dashboard.rejected_connections,
                    "protocols": dashboard.protocols_seen,
                }
            finally:
                await m2m.close()

    try:
        result = asyncio.run(runner())
    except KeyboardInterrupt:
        if state.json_output:
            _print_json({"ok": True, "detail": "Port forward stopped by user"})
        else:
            state.console.print("[yellow]Port forward stopped (Ctrl-C).[/yellow]")
        raise typer.Exit(code=0)
    except Exception as exc:
        message = str(exc) or "Port forward failed"
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    if state.json_output:
        _print_json(result)


def _vps_workspace(ctx, organisation, *, lookup=False, ssh=False):
    from .vps import Workspace, VPSError, response_data
    state = _ctx(ctx)
    if not _is_configured_for_auth(state.config) and sys.stdin.isatty() and not state.json_output:
        email = _resolve_email_for_auth(state, provided_email=None)
        if not _attempt_sso_login(ctx, email):
            auth_login(ctx, email=email, password=None, mfa_code=None, mfa_type=None, timeout=180)
    _require_auth(state)
    if state.config.auth_method != "jwt":
        raise VPSError("VPS requires a user login. Use dataplicity auth login or dataplicity auth sso.")
    if organisation is not None:
        return Workspace(state.api, organisation)
    owner = state.config.capture_owner()
    hint = state.config.vps_org_hint(owner, time.time(), ssh=ssh) if lookup else None
    if hint and re.fullmatch(r"[a-fA-F0-9]{64}", hint):
        return Workspace(state.api, hint)
    profile_response = state.api.get("/api/users/me/")
    if profile_response.status_code == 404:
        profile_response = state.api.get("/profile/")
    profile = _extract_org_summary_from_profile(response_data(profile_response, "Organisation lookup")) or {}
    workspace = Workspace(state.api, profile.get("hash_id", ""))
    if lookup:
        with suppress(OSError):
            state.config.remember_vps_org(owner, workspace.org, time.time())
    return workspace


def _vps_lookup(ctx, org, target, *, history=False):
    state = _ctx(ctx)
    interactive = (not state.json_output and state.console.is_terminal and not state.console.is_dumb_terminal
                   and _is_configured_for_auth(state.config))
    message = "Loading VPS history…" if history else "Checking private SSH access…"
    with state.console.status(message) if interactive else nullcontext():
        workspace = _vps_workspace(ctx, org, lookup=True)
        data = workspace.read(target=target)
        return workspace, data, _vps_find(data, target, archived=history)


def _vps_error(state, exc):
    from .vps import VPSError
    detail = str(exc) if isinstance(exc, VPSError) else "Invalid or incomplete VPS response."
    if state.json_output:
        _print_json({"ok": False, "detail": detail})
    else:
        typer.echo(f"Error: {detail}", err=True)
    raise typer.Exit(1)


def _vps_label(catalogue, build):
    net = next(n for n in catalogue["networks"] if n["id"] == build["network_id"])
    image = next((i for i in catalogue.get("images", []) if i["id"] == build["image"]), {})
    os_name = " ".join(filter(None, [image.get("name"), image.get("version")])) or build["image"]
    size = next((v for v in catalogue["sizes"] if v["id"] == build["instance_class"]
                 and build["network_id"] in v["network_ids"] and build["image"] in v["image_ids"]
                 and build["template"] in v["template_ids"]), {})
    specs = build["instance_class"]
    if all(size.get(k) for k in ("vcpus", "memory_mib", "disk_gib")):
        specs = (f"{size['vcpus']} vCPU, {size['memory_mib'] / 1024:g} GiB RAM, "
                 f"{size['disk_gib']} GiB disk")
    return f"{net['region_name']} · {net['name']} · {os_name} · {specs}"


def _vps_operation_label(status):
    return {
        "dispatching": "Sending to host", "queued": "Waiting for host", "accepted": "Accepted", "claimed": "Picked up by host",
        "running": "In progress", "applied": "Completed", "succeeded": "Completed",
        "outcome-unknown": "Awaiting confirmation", "outcome_unknown": "Awaiting confirmation",
        "failed": "Failed", "expired": "Expired", "cancelled": "Cancelled",
    }.get(status, "Unknown" if status else "-")


def _vps_find(data, target, *, archived=False, runners=False):
    from .vps import VPSError
    matches = [r for r in data["servers"]
               if (not r.get("kind") or (runners and r["kind"] == "runner")) and not r.get("operator")
               and (archived or r["state"] != "decommissioned") and target in (r["name"], r["id"])]
    if len(matches) != 1:
        raise VPSError("Select one VPS by name or UUID. Run dataplicity --json vps list.")
    return matches[0]


def _vps_lens_retry(row):
    return (row.get("state") == "failed" and row.get("operation_error") == "guest_lens_failed"
            and row.get("observed_power") == "running" and row.get("observed_revision") == 0
            and "boot" in row.get("actions", []))


def _vps_state(row):
    if row["state"] != "decommissioned" and row.get("observed_power") in ("running", "stopped"):
        return row["observed_power"].capitalize()
    if row["state"] == "failed" and row.get("observed_revision") == 0 and row.get("operation_state") in (
            "queued", "claimed", "running", "accepted", "outcome-unknown", "outcome_unknown"):
        return "Setup pending"
    return row["state"].capitalize()


def _vps_reason(row):
    return {"guest_lens_failed": "Lens setup failed", "preflight_failed": "Host checks failed",
            "vm_operation_failed": "Server operation failed", "resize_failure": "Resize failed",
            "reboot_timeout": "Restart timed out"}.get(row.get("operation_error"))


@vps_app.command("retry-setup", rich_help_panel="Manage servers")
def vps_retry_setup(ctx: typer.Context, target: str, org: Optional[str] = vps_commands.ORG,
                    dry_run: bool = vps_commands.DRY, wait: bool = vps_commands.WAIT,
                    timeout: int = vps_commands.TIMEOUT) -> None:
    """Retry Lens setup on the original running guest after a failed build."""
    from .vps import VPSError
    state = _ctx(ctx)
    try:
        workspace = _vps_workspace(ctx, org)
        row, _ = vps_commands.server(workspace, target, targeted=True, wait=wait and not dry_run)
        if not _vps_lens_retry(row):
            raise VPSError("This server is not eligible for a Lens setup retry. Check its history.")
        server = UUID(row["id"])
        revision = row["desired_revision"]
        key = f"retry-lens-{server}-{revision}"
        if dry_run:
            vps_commands.output(ctx, workspace.preview("boot", {"expected_revision": revision}, key, str(server)))
            return
        result = workspace._request("POST", workspace.path + f"servers/{server}/start/",
            json_data={"expected_revision": revision},
            headers={"Idempotency-Key": key})
        if wait:
            vps_commands.wait_for(ctx, workspace, result, timeout)
            return
        if state.json_output:
            _print_json(result)
        else:
            typer.echo(f"Retry requested for the existing guest. Check dataplicity vps history {row['name']}.")
    except (VPSError, ValueError, TypeError, KeyError) as exc:
        _vps_error(state, exc)


@vps_app.command("history", rich_help_panel="Inspect servers")
def vps_history(
    ctx: typer.Context, target: str, org: Optional[str] = vps_commands.ORG,
    all_events: bool = typer.Option(False, "--all", help="Require full history support."),
    limit: Optional[int] = typer.Option(None, "--limit", min=1, help="Maximum matching operations."),
    after: Optional[UUID] = typer.Option(None, "--after", help="Continue after this operation UUID."),
    since: Optional[str] = typer.Option(None, "--since", help="Inclusive UTC date or zoned ISO timestamp."),
    until: Optional[str] = typer.Option(None, "--until", help="Exclusive UTC date or zoned ISO timestamp."),
    action: Optional[str] = typer.Option(None, "--action", help="Command name or operation action."),
    status: Optional[str] = typer.Option(None, "--status", help="Exact state or completed for applied and succeeded."),
) -> None:
    """Show operation history for a VPS name or UUID, newest first."""
    from .vps import VPSError
    state = _ctx(ctx)
    try:
        cursor = None
        explicit = paged = any((all_events, limit, after, since, until, action, status))
        if paged:
            workspace = _vps_workspace(ctx, org)
        else:
            workspace, _, row = _vps_lookup(ctx, org, target, history=True)
            events = row.get("recent_operations", [])[:10]
            paged = row.get("more_history", False)
            target = row["id"]
        if paged:
            page, events, cursor = vps_commands.history(workspace, target, after=after, since=since,
                until=until, action=action, status=status, limit=limit)
            if explicit:
                row = page
        if state.json_output:
            result = {"id": row["id"], "name": row["name"], "recent_operations": events}
            if paged:
                result["next"] = cursor
            _print_json(result)
            return
        typer.echo(f"{row['name']} — {_vps_state(row)}")
        if row.get("observed_power") == "running" and not row.get("network_attached"):
            typer.echo("Waiting for the host to confirm setup and the private address.")
        if _vps_lens_retry(row):
            typer.echo(f"The guest is running. Retry setup with dataplicity vps retry-setup {row['name']}")
        if not events:
            typer.echo("No recent operations to show.")
            return
        actions = {"create": "Create server", "boot": "Start server", "shutdown": "Shut down",
                   "reboot": "Restart", "hard_reset": "Force restart", "refresh_ip": "Refresh IP",
                   "decommission": "Retire server", "backup": "Back up", "restore": "Restore backup",
                   "resize": "Resize", "replace_ssh_key": "Replace SSH key"}
        table = Table("Requested (local time)", "Action", "Status")
        wide = state.console.width >= 108 and any("operation_id" in event for event in events)
        if wide:
            table.add_column("Operation ID")
        for index, event in enumerate(events):
            when = dt.datetime.fromisoformat(event["created_at"].replace("Z", "+00:00")).astimezone()
            action = actions.get(event["action"], event["action"].replace("_", " ").capitalize())
            # Older servers only allow a boot following a failed create to resume Lens.
            previous = events[index + 1] if index + 1 < len(events) else {}
            after_failure = not paged and previous.get("action") == "create" and previous.get("state") == "failed"
            if event["action"] == "boot" and (event.get("setup_retry") or after_failure or
                    (row["state"] == "failed" and row.get("observed_revision") == 0)):
                action = "Retry Lens setup"
            status = _vps_operation_label(event["state"])
            if event["state"] == "failed":
                reason = event.get("error_code") or (row.get("operation_error") if index == 0 else None)
                status = _vps_reason({"operation_error": reason}) or status
            table.add_row(when.strftime("%d %b %Y %H:%M:%S"), Text(action), Text(status),
                          *([Text(event.get("operation_id", "-"))] if wide else []))
        state.console.print(table)
        if cursor:
            typer.echo(f"Continue with --after {cursor}")
    except (VPSError, ValueError, TypeError, KeyError) as exc:
        _vps_error(state, exc)


@vps_app.command("list", rich_help_panel="Inspect servers")
def vps_list(ctx: typer.Context, org: Optional[str] = vps_commands.ORG,
             page: bool = typer.Option(False, "--page", help="Return one page with its continuation cursor."),
             after: Optional[UUID] = typer.Option(None, "--after", help="Read one page after this cursor."),
             name: Optional[str] = typer.Option(None, "--name", help="Filter by part of the server name."),
             server_state: Optional[str] = typer.Option(None, "--state", help="Filter by exact server state.")) -> None:
    """List private servers and their observed build status."""
    from .vps import VPSError
    state = _ctx(ctx)
    try:
        page = page or after is not None
        data = _vps_workspace(ctx, org).read(inventory=True, after=after, single_page=page)
        servers = [s for s in data["servers"] if not s.get("kind") and not s.get("operator")
                   and (not name or name.casefold() in s["name"].casefold())
                   and (not server_state or server_state == s["state"])]
        if state.json_output:
            _print_json({"servers": servers, **({"next": data.get("server_next")} if page else {})})
            return
        columns = {"name": "Name", "state": "State", "address": "Private IP"}
        if state.console.width >= 94:
            columns["instance_class"] = "Size"
        columns["operation_state"] = "Last operation"
        if state.console.width >= 145:
            columns["id"] = "ID"
        table = Table(*columns.values())
        for server in servers:
            display = dict(server, state=_vps_state(server), operation_state=_vps_operation_label(server.get("operation_state")))
            if server.get("operation_state") == "failed" and _vps_reason(server):
                display["operation_state"] = _vps_reason(server)
            table.add_row(*(Text(str(display.get(k) or "-")) for k in columns))
        state.console.print(table)
        if page and data.get("server_next"):
            typer.echo(f"Continue with --after {data['server_next']}")
    except (VPSError, ValueError, TypeError, KeyError) as exc:
        _vps_error(state, exc)


@vps_app.command("options", rich_help_panel="Inspect servers")
def vps_options(ctx: typer.Context, org: Optional[str] = typer.Option(None, "--org")) -> None:
    """Show available combinations of region, network, image, size and template."""
    from .vps import VPSError, builds
    state = _ctx(ctx)
    try:
        cat = _vps_workspace(ctx, org).read()["catalogue"]
        options = list(builds(cat))
        if state.json_output:
            _print_json({"create": cat["capabilities"]["create"], "options": options, "networks": cat["networks"]})
        elif not cat["capabilities"]["create"] or not options:
            typer.echo("No available VPS builds. Check your organisation, network and host capacity.")
        else:
            for opt in options:
                typer.echo(_vps_label(cat, opt))
    except (VPSError, ValueError, TypeError, KeyError) as exc:
        _vps_error(state, exc)


@vps_app.command("create", rich_help_panel="Manage servers")
def vps_create(
    ctx: typer.Context, name: str,
    public_key: Optional[List[Path]] = typer.Option(None, "--public-key", help="Repeat for up to ten Ed25519 keys."),
    transient: bool = typer.Option(False, "--transient", help="Disposable server without backups or resize."),
    org: Optional[str] = typer.Option(None, "--org"),
    network: Optional[str] = typer.Option(None, "--network", help="Ready network name or UUID"),
    size: Optional[str] = typer.Option(None, "--size"),
    image: Optional[str] = typer.Option(None, "--image"),
    template: Optional[str] = typer.Option(None, "--template"),
    request_id: Optional[str] = typer.Option(None, "--idempotency-key"),
    dry_run: bool = vps_commands.DRY,
    wait: bool = typer.Option(True, "--wait/--no-wait"),
    timeout: int = typer.Option(300, "--timeout", min=1),
) -> None:
    """Build a private server and wait for a confirmed running guest."""
    from .vps import VPSError, builds, public_key as read_key, check_build
    state = _ctx(ctx)
    try:
        paths = public_key or [Path("~/.ssh/id_ed25519.pub")]
        keys = [read_key(path) for path in paths]
        if len(keys) > 10 or len(keys) != len(set(keys)):
            raise VPSError("Supply one to ten distinct Ed25519 public keys.")
        workspace = _vps_workspace(ctx, org)
        cat = workspace.read()["catalogue"]
        if cat["capabilities"]["create"] is not True or cat["capabilities"]["paste_ssh_key"] is not True:
            raise VPSError("VPS creation is unavailable. Check your access grant and host capacity.")
        ids = {n["id"] for n in cat["networks"] if network in (None, n["id"], n["name"])}
        options = [o for o in builds(cat, transient=transient) if o["network_id"] in ids and size in (None, o["instance_class"])
                   and image in (None, o["image"]) and template in (None, o["template"])]
        if not options:
            raise VPSError("No available build matches. Run dataplicity vps options.")
        if len(options) > 1:
            if state.json_output or not sys.stdin.isatty():
                raise VPSError("Multiple builds match. Select --network, --size, --image or --template.")
            for i, item in enumerate(options, 1):
                typer.echo(f"{i}. {_vps_label(cat, item)}")
            selected = typer.prompt("Build", type=int)
            if not 1 <= selected <= len(options):
                raise VPSError("Invalid build choice.")
            options = [options[selected - 1]]
        request_id = request_id or secrets.token_hex(16)
        if not state.json_output and not dry_run:
            typer.echo(f"Creating {name} in {_vps_label(cat, options[0])}", err=True)
        if transient:
            options[0]["transient"] = True
        result = workspace.create(options[0], name, keys, request_id, dry_run=dry_run)
        if dry_run:
            vps_commands.output(ctx, result)
            return
        operation, ident = result["operation_id"], result["id"]
        result.update(idempotency_key=request_id, ready=False)
        if not state.json_output:
            typer.echo(f"Build request accepted for {name}.", err=True)
        if wait:
            last_status = None
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                current = workspace.read(target=ident, timeout=max(1, min(20, int(end - time.monotonic()))))
                row = next((s for s in current["servers"] if s["id"] == ident), None)
                if row and not state.json_output and row.get("operation_state") != last_status:
                    last_status = row["operation_state"]
                    typer.echo(f"{name} — {_vps_operation_label(last_status)}", err=True)
                if row and row.get("operation_id") == operation and _vps_reason(row):
                    raise VPSError(f"{_vps_reason(row)}. Check dataplicity vps history {name}.")
                if row and check_build(row, operation):
                    result.update(ready=True, server=row)
                    break
                time.sleep(min(3, max(0, end - time.monotonic())))
            if not result["ready"]:
                vps_commands.output(ctx, dict(result, ok=False, timed_out=True,
                    detail=f"Still waiting for {name}. Check dataplicity vps history {name} before retrying."))
                raise typer.Exit(3)
        if state.json_output:
            _print_json(result)
        elif result["ready"]:
            typer.echo(f"{name} is running at {row['address']}.")
            if row.get("private_ssh") and current["catalogue"]["capabilities"].get("private_ssh_url"):
                identity = " -i " + shlex.quote(str(paths[0].expanduser().with_suffix(""))) if paths[0].suffix == ".pub" and paths[0].name != "id_ed25519.pub" else ""
                typer.echo(f"Connect with dataplicity ssh {name}{identity}")
            else:
                typer.echo("Private SSH is not enabled for this workspace.")
        else:
            typer.echo(f"Build pending. Operation {operation}. Check dataplicity vps list.")
    except (VPSError, ValueError, TypeError, KeyError) as exc:
        _vps_error(state, exc)


async def _vps_native_ssh(client, port, args):
    """Give exactly one local OpenSSH process the admitted stream."""
    from .remote_access import bridge_tcp_channel
    connected = asyncio.get_running_loop().create_future()

    def accept(reader, writer):
        if connected.done():
            writer.close()
            return
        connected.set_result((reader, writer))
        listener.close()

    listener = await asyncio.start_server(accept, "127.0.0.1", 0, start_serving=False)
    async with listener:
        local = listener.sockets[0].getsockname()[1]
        await listener.start_serving()
        proc = await asyncio.create_subprocess_exec("ssh", "-p", str(local), *args)
        done = asyncio.create_task(proc.wait())
        tasks = [done, connected]
        try:
            await asyncio.wait(tasks, timeout=10, return_when=asyncio.FIRST_COMPLETED)
            if done.done():
                return done.result()
            if not connected.done():
                raise TimeoutError()
            reader, writer = connected.result()
            bridge = asyncio.create_task(bridge_tcp_channel(client, port, reader, writer))
            tasks.append(bridge)
            await asyncio.wait((done, bridge), return_when=asyncio.FIRST_COMPLETED)
            writer.close()
            return await asyncio.wait_for(asyncio.shield(done), 3)
        finally:
            if connected.done() and not connected.cancelled():
                connected.result()[1].close()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            if proc.returncode is None:
                with suppress(ProcessLookupError):
                    proc.kill()
                await proc.wait()


async def _vps_session(workspace, server, url, args, timeout, *, target=None, console=False):
    from .tunnel_transport import TunnelM2MClient
    from .tunnels import websocket_url
    from .vps import SSHAdmissionBusy, VPSError

    label = "Recovery console" if console else "SSH"
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    client = None
    session = None
    # Serialize API calls even on cancellation. The worker thread can outlive its task.
    pending_renewal = None
    request_lock = threading.Lock()

    async def call(mode, **fields):
        def send():
            with request_lock:
                if console:
                    fields["console"] = True
                return workspace.channel(server, mode, **fields)
        return await asyncio.to_thread(send)

    async def open_channel():
        nonlocal client, session, server, args
        challenges = set()
        while True:
            client = TunnelM2MClient(websocket_url(url), identity_headers(workspace.api.config.install_id))
            client.frame_bytes = 16384
            # Only the default SSH endpoint is fixed before authentication.
            # Its handshake needs the installation header, never the JWT.
            # Finish any refresh before the first authenticated call. A busy
            # retry reuses the refreshed token with a new challenge.
            refresh = None
            if target and not challenges:
                refresh = asyncio.create_task(asyncio.to_thread(
                    workspace.api.ensure_fresh_access_token, skew_seconds=240))
            try:
                await client.connect()
                identity, challenge = await client.wait_for_binding()
                if refresh is not None:
                    await refresh
            finally:
                if refresh is not None:
                    await asyncio.gather(refresh, return_exceptions=True)
            if challenge in challenges:
                raise VPSError(f"{label} setup did not receive a fresh relay challenge.")
            challenges.add(challenge)
            await client.send_packet("keep_alive")
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise asyncio.TimeoutError()
            try:
                grant = await call("open", setup_timeout=min(45, remaining),
                                   identity=identity, challenge=challenge,
                                   **({"target": target} if target else {}))
                break
            except SSHAdmissionBusy:
                # Only a confirmed rejection before binding allows a fresh
                # handshake. Never replay a proof or retry an uncertain open.
                if len(challenges) >= 3 or deadline - loop.time() < 3:
                    raise
                await client.close()
                client = None
                await asyncio.sleep(1)
        if target:
            from uuid import UUID
            row = grant.get("server")
            if (grant.get("organisation") != workspace.org or not isinstance(row, dict)
                    or target not in (row.get("name"), row.get("id"))
                    or not isinstance(row.get("id"), str) or str(UUID(row["id"])) != row["id"]):
                raise VPSError("Unexpected VPS target or organisation. Check --org.")
            server = row["id"]
            session = grant["session"]
            args = args(row)
            if grant.get("port"):
                return grant
        else:
            session = grant["session"]
        while True:
            if target and not client.channel_announced.is_set():
                # This single-use relay announces a channel as soon as the
                # publisher binds. Use that only as a wake-up. Only Gateway
                # can tell us the admitted port for this exact session.
                wait = max(0, min(5, (deadline - loop.time()) / 2))
                with suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(client.channel_announced.wait(), wait)
            else:
                await asyncio.sleep(0 if target else 1)
            grant = await call("renew", session=session)
            if grant["session"] != session:
                raise VPSError(f"{label} access changed. Reconnect to authorise a new session.")
            if grant.get("port"):
                return grant
            if target and client.channel_announced.is_set():
                # The router notification can beat publication of the port.
                await asyncio.sleep(1)

    async def renew(grant):
        nonlocal pending_renewal
        while True:
            await asyncio.sleep(min(10, grant["lease_seconds"] / 3))
            pending_renewal = asyncio.create_task(call("renew", session=session))
            current = await asyncio.shield(pending_renewal)
            pending_renewal = None
            if (current.get("port") != grant["port"] or current["session"] != session
                    or type(current.get("lease_seconds")) not in (int, float) or not 0 < current["lease_seconds"] <= 45):
                raise VPSError(f"{label} access changed. Reconnect to authorise a new session.")
            grant = current

    try:
        grant = await asyncio.wait_for(open_channel(), timeout)
        if (grant["session"] != session or type(grant["port"]) is not int or grant["port"] <= 0
                or type(grant.get("lease_seconds")) not in (int, float) or not 0 < grant["lease_seconds"] <= 45):
            raise VPSError(f"Invalid VPS {label} session.")
        lease = asyncio.create_task(renew(grant))
        if console:
            from .remote_access import run_terminal_session
            stream = asyncio.create_task(run_terminal_session(client, grant["port"], escape_key=b"\x1d"))
        else:
            stream = asyncio.create_task(_vps_native_ssh(client, grant["port"], args))
        try:
            await asyncio.wait((lease, stream), return_when=asyncio.FIRST_COMPLETED)
            if lease.done():
                lease.result()
            result = stream.result()
            # OpenSSH has exited and its TCP bridge has stopped. Keep the
            # authenticated relay alive until an already-issued renewal has
            # its response. Closing it earlier invalidates that Router call.
            if pending_renewal is not None:
                lease.cancel()
                await asyncio.gather(pending_renewal, return_exceptions=True)
            return result
        finally:
            for task in (lease, stream):
                task.cancel()
            await asyncio.gather(lease, stream, return_exceptions=True)
            if pending_renewal is not None:
                # On interruption close the transport immediately as before.
                pending_renewal.cancel()
                await asyncio.gather(pending_renewal, return_exceptions=True)
    finally:
        if client is not None:
            await client.close()
        if session:
            with suppress(Exception):
                await call("close", session=session)


def _vps_matching_identity(row):
    import base64
    import hashlib
    from .vps import public_key, VPSError

    known = row.get("managed_ssh_key_fingerprints")
    if isinstance(known, list) and known:
        path = Path.home() / ".ssh" / "id_ed25519_dataplicity"
        with suppress(VPSError, OSError):
            blob = base64.b64decode(public_key(path.with_suffix(".pub")).split()[1])
            fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
            if fingerprint in known and path.is_file():
                return path
    return None


def _vps_ssh(ctx, target, org, user, identity_file, strict, remote_command, timeout):
    from uuid import UUID
    from .vps import VPSError, running
    from .config import DEFAULT_BASE_URL
    state = _ctx(ctx)

    def ssh_args(row):
        server = str(UUID(row["id"]))
        alias = f"vps-{server}.{workspace.org}.dataplicity"
        args = ["-o", f"HostKeyAlias={alias}", "-o", "CheckHostIP=no", "-o", "ControlPath=none",
                "-o", "StrictHostKeyChecking=" + ("yes" if strict else "ask"),
                "-o", "PreferredAuthentications=publickey", "-o", "ForwardAgent=no"]
        key = identity_file
        if key is None and user in (None, "vmadmin"):
            key = _vps_matching_identity(row)
        if key:
            args.extend(["-i", str(key.expanduser()), "-o", "IdentitiesOnly=yes"])
        args.extend(["-l", user or "vmadmin", "127.0.0.1"])
        if remote_command:
            args.append(remote_command)
        return args

    try:
        if state.config.base_url == DEFAULT_BASE_URL:
            # Only the production gateway has a fixed, trusted global ingress.
            # Custom gateways advertise their own endpoint in the workspace.
            workspace = _vps_workspace(ctx, org, lookup=True, ssh=True)
            url = "wss://m2m.dataplicity.com/m2m/"
            server, args = None, ssh_args
        else:
            workspace, data, row = _vps_lookup(ctx, org, target)
            if not running(row):
                raise VPSError(f"SSH needs a running server with a confirmed private address. Check dataplicity vps history {row['name']}.")
            url = data["catalogue"]["capabilities"].get("private_ssh_url")
            if not row.get("private_ssh"):
                raise VPSError(f"{row['name']} is running. Dataplicity hasn't enabled private SSH for this server "
                               "and sign-in. No SSH key was tried. Ask your administrator to check relay access.")
            if not url:
                raise VPSError(f"{row['name']} is running. The private SSH relay is unavailable. "
                               "No SSH key was tried. Try again shortly.")
            server, args = str(UUID(row["id"])), ssh_args(row)
            # Keep custom gateway refresh ahead of connecting to its endpoint.
            workspace.api.ensure_fresh_access_token(skew_seconds=240)
        options = {"target": target} if server is None else {}
        raise typer.Exit(asyncio.run(_vps_session(workspace, server, url, args, timeout, **options)))
    except VPSError as exc:
        _vps_error(state, exc)
    except (TimeoutError, asyncio.TimeoutError):
        _vps_error(state, VPSError("Private SSH setup timed out. Check the host relay and guest SSH service."))
    except (typer.Exit, KeyboardInterrupt):
        raise
    except Exception:
        _vps_error(state, VPSError("Private SSH failed. Check the relay, sign-in and server state."))


@app.command("ssh", help="Open SSH through Dataplicity. Use a device hash or VPS name, optionally prefixed with USER@.")
@devices_app.command("ssh")
def devices_ssh(
    ctx: typer.Context,
    device_hash: Optional[str] = typer.Argument(None, metavar="[TARGET]", help="Device hash, VPS name or UUID"),
    org: Optional[str] = typer.Option(None, "--org", help="VPS organisation hash"),
    user: Optional[str] = typer.Option(None, "--user", "-u", help="SSH username"),
    remote_port: int = typer.Option(22, "--remote-port", help="Remote device SSH port"),
    local_port: Optional[int] = typer.Option(None, "--local-port", help="Local port to bind (auto if omitted)"),
    identity_file: Optional[Path] = typer.Option(
        None,
        "--identity-file",
        "-i",
        help="Path to SSH private key file (same as ssh -i)",
    ),
    connect_timeout: int = typer.Option(15, "--connect-timeout", min=1, help="Seconds to wait for tunnel setup"),
    strict_host_key_checking: bool = typer.Option(
        False,
        "--strict-host-key-checking/--no-strict-host-key-checking",
        help="Enable strict SSH host key checking",
    ),
    ssh_arg: Optional[List[str]] = typer.Option(None, "--ssh-arg", help="Extra ssh argument (repeatable)"),
    remote_command: Optional[str] = typer.Option(None, "--remote-command", help="Optional command to run over SSH"),
) -> None:
    """Open SSH to a device using an automatic secure tunnel.

    Uses your normal SSH authentication flow:
    - keys from ssh-agent by default
    - optional explicit key via --identity-file / -i

    Examples:
      dataplicity devices ssh <device-hash>
      dataplicity devices ssh --user ubuntu <device-hash>
      dataplicity devices ssh --user root --identity-file ~/.ssh/id_ed25519 <device-hash>
      dataplicity devices ssh --user ubuntu -i ~/.ssh/id_ed25519 <device-hash>
      dataplicity devices ssh --user ubuntu --remote-command "uname -a" <device-hash>
    """
    state = _ctx(ctx)
    shortcut = ctx.parent is not None and ctx.parent.parent is None
    target = (device_hash or "").split("@")[-1]
    is_vps = (shortcut and not state.json_output and (org or state.config.auth_method != "api_key")
              and (re.fullmatch(r"[a-z][a-z0-9-]{0,47}", target) or re.fullmatch(r"[a-f0-9-]{36}", target))
              and (org or state.config.auth_method == "jwt" or sys.stdin.isatty()))
    if not is_vps:
        _require_auth(state)
    if state.json_output:
        _print_json({"ok": False, "detail": "`devices ssh` is interactive and not available in --json mode."})
        raise typer.Exit(code=2)
    if shortcut and device_hash and "@" in device_hash:
        target_user, device_hash = device_hash.split("@", 1)
        if not target_user or not device_hash or "@" in device_hash:
            raise typer.BadParameter("Use USER@HASH with a Linux username and device hash.", param_hint="target")
        if user is not None and user != target_user:
            raise typer.BadParameter("Conflicting SSH usernames. Use one username.", param_hint="--user")
        user = target_user
    if not shutil.which("ssh"):
        _show_error(state.console, "`ssh` executable not found on PATH.")
        raise typer.Exit(code=1)

    if is_vps:
        if remote_port != 22 or local_port is not None or ssh_arg:
            raise typer.BadParameter("VPS SSH supports only port 22, -i, --user and --remote-command.")
        return _vps_ssh(ctx, device_hash, org, user, identity_file, strict_host_key_checking,
                        remote_command, connect_timeout)
    if org:
        raise typer.BadParameter("--org requires a VPS name or UUID.")
    resolved_hash = _resolve_device_hash_interactive(state, device_hash, action_name="ssh")
    resolved_local_port = _resolve_local_port(local_port)

    async def runner() -> None:
        async with _jwt_keepalive(state):
            ws_url = await _resolve_m2m_url(
                state,
                resolved_hash,
                request_timeout=connect_timeout,
            )
            m2m = _m2m_client(state, ws_url)
            await asyncio.wait_for(m2m.connect(), timeout=float(connect_timeout))
            forward_task: Optional[asyncio.Task] = None
            listener_ready = asyncio.Event()

            def on_forward_event(event: Any) -> None:
                if getattr(event, "kind", "") == "listener_started":
                    listener_ready.set()

            try:
                identity = await m2m.wait_for_identity(timeout=float(connect_timeout))
                open_channel_lock = asyncio.Lock()

                async def open_redirect_channel() -> int:
                    async with open_channel_lock:
                        response = await asyncio.to_thread(
                            _open_remote_access_port,
                            state,
                            resolved_hash,
                            {
                                "m2m_identity": identity,
                                "service": "redirect-port",
                                "port": remote_port,
                            },
                        )
                        if not response.ok:
                            raise RuntimeError(
                                _friendly_response_message("Unable to open SSH tunnel.", response.data, response.text)
                            )
                        return await _wait_for_remote_channel(m2m, response, timeout=float(connect_timeout))

                channel_port = await open_redirect_channel()
                from .remote_access import run_port_forward

                forward_task = asyncio.create_task(
                    run_port_forward(
                        m2m,
                        channel_port,
                        resolved_local_port,
                        channel_factory=open_redirect_channel,
                        event_callback=on_forward_event,
                    )
                )
                await asyncio.wait_for(listener_ready.wait(), timeout=float(connect_timeout))

                target = f"{user}@127.0.0.1" if user else "127.0.0.1"
                ssh_cmd: List[str] = ["ssh", "-p", str(resolved_local_port)]
                if identity_file:
                    ssh_cmd.extend(["-i", str(identity_file.expanduser())])
                ssh_cmd.extend(_ssh_host_key_options(strict_host_key_checking))
                ssh_cmd.extend(ssh_arg or [])
                ssh_cmd.append(target)
                if remote_command:
                    ssh_cmd.append(remote_command)

                state.console.print(
                    f"[green]SSH tunnel ready:[/green] {target} via localhost:{resolved_local_port} -> device:{remote_port}"
                )
                proc = await asyncio.create_subprocess_exec(*ssh_cmd)
                exit_code = await proc.wait()
                if exit_code != 0:
                    raise RuntimeError(f"ssh exited with code {exit_code}.")
            finally:
                if forward_task:
                    forward_task.cancel()
                    await asyncio.gather(forward_task, return_exceptions=True)
                await m2m.close()

    try:
        asyncio.run(runner())
    except KeyboardInterrupt:
        state.console.print("[yellow]SSH session closed.[/yellow]")
        raise typer.Exit(code=0)
    except Exception as exc:
        _show_error(state.console, str(exc) or "SSH session failed.")
        raise typer.Exit(code=1)


@devices_app.command("remote-file")
def devices_remote_file(
    ctx: typer.Context,
    device_hash: Optional[str] = typer.Argument(None),
    path: str = typer.Option(..., "--path", help="Remote file path"),
    output: Optional[Path] = typer.Option(None, "--output", help="Write file content to a path"),
    stdout: bool = typer.Option(False, "--stdout", help="Write file content to stdout"),
) -> None:
    """Read a file under the device remote-file root (/home/dataplicity/remote).

    Examples:
      dataplicity devices remote-file --path qa-marker.txt --stdout
      dataplicity devices remote-file <device-hash> --path logs/app.log --output ./app.log
    """
    state = _ctx(ctx)
    _require_auth(state)
    if output and stdout:
        message = "Use either --output or --stdout (not both)."
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    if not output and not stdout:
        message = "Specify --output or --stdout to receive file content."
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
    resolved_hash = _resolve_device_hash_interactive(state, device_hash, action_name="remote-file")

    async def runner() -> int:
        from .remote_access import run_remote_file

        async with _jwt_keepalive(state):
            ws_url = await _resolve_m2m_url(state, resolved_hash)
            m2m = _m2m_client(state, ws_url)
            await m2m.connect()
            identity = await m2m.wait_for_identity()
            response = _open_remote_access_port(
                state,
                resolved_hash,
                {
                    "m2m_identity": identity,
                    "service": "remote-file",
                    "path": path,
                },
            )
            if not response.ok:
                raise RuntimeError(response.text or "Unable to open remote file")
            channel_port = await _wait_for_remote_channel(m2m, response)
            bytes_written = await run_remote_file(
                m2m,
                channel_port,
                str(output) if output else None,
                allow_stdout=stdout,
            )
            await m2m.close()
            return bytes_written

    try:
        bytes_written = asyncio.run(runner())
    except Exception as exc:
        message = str(exc) or "Remote file failed"
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)

    if state.json_output:
        _print_json({"ok": True, "bytes": bytes_written, "output": str(output) if output else None})
    else:
        state.console.print(f"[green]Received {bytes_written} bytes.[/green]")


@devices_app.command("connect")
def devices_connect(ctx: typer.Context, device_hash: Optional[str] = typer.Argument(None)) -> None:
    """Alias for `devices terminal`.

    Examples:
      dataplicity devices connect
      dataplicity devices connect <device-hash>
    """
    devices_terminal(ctx, device_hash=device_hash)


async def _run_device_command(
    state: AppContext,
    resolved_hash: str,
    command: str,
    timeout_seconds: Optional[float],
    connect_timeout: int,
) -> str:
    from .remote_access import run_single_command

    async with _jwt_keepalive(state):
        verbose = state.debug and (not state.json_output)
        if verbose:
            state.console.print(f"[blue]Connecting to {resolved_hash}...[/blue]")
        ws_url = await _resolve_m2m_url(
            state,
            resolved_hash,
            request_timeout=connect_timeout,
        )
        m2m = _m2m_client(state, ws_url)
        try:
            await asyncio.wait_for(m2m.connect(), timeout=float(connect_timeout))
        except asyncio.TimeoutError as exc:
            raise RuntimeError(
                f"Timed out after {connect_timeout}s while opening remote transport."
            ) from exc
        try:
            if verbose:
                state.console.print("[blue]Authorising remote session...[/blue]")
            identity = await m2m.wait_for_identity(timeout=float(connect_timeout))
            response = _open_remote_access_port(
                state,
                resolved_hash,
                {"m2m_identity": identity, "service": "terminal"},
            )
            if not response.ok:
                raise RuntimeError(response.text or "Unable to open terminal")
            channel_port = await _wait_for_remote_channel(m2m, response, timeout=float(connect_timeout))
            if verbose:
                if timeout_seconds is None:
                    state.console.print("[blue]Running command (no timeout)...[/blue]")
                else:
                    state.console.print(f"[blue]Running command (timeout {int(timeout_seconds)}s)...[/blue]")
            output_bytes = await run_single_command(
                m2m,
                channel_port,
                command,
                timeout_seconds=timeout_seconds,
                first_response_timeout_seconds=float(min(connect_timeout, 8)),
                idle_timeout_seconds=min(timeout_seconds if timeout_seconds is not None else float(connect_timeout), 8.0),
            )
            return output_bytes.decode("utf-8", "replace")
        finally:
            await m2m.close()


@devices_app.command("run")
def devices_run(
    ctx: typer.Context,
    device_hash: Optional[str] = typer.Argument(
        None,
        help="Device hash (optional in interactive mode; required with --json).",
    ),
    command: str = typer.Option(..., "--command", "-c", help="Single shell command to run"),
    timeout: int = typer.Option(30, "--timeout", min=1, help="Seconds before command times out"),
    connect_timeout: int = typer.Option(
        15,
        "--connect-timeout",
        min=1,
        help="Seconds to wait for remote session setup before failing",
    ),
    no_timeout: bool = typer.Option(
        False,
        "--no-timeout",
        help="Disable timeout and wait until command completes",
    ),
) -> None:
    """Run a single command on a selected device and print output.

    Examples:
      dataplicity devices run --command "uname -a"
      dataplicity devices run <device-hash> --command "systemctl status dataplicity"
      dataplicity devices run <device-hash> --command "tail -f /var/log/syslog" --no-timeout
    """
    state = _ctx(ctx)
    _require_auth(state)
    resolved_hash = _resolve_device_hash_interactive(state, device_hash, action_name="run command")
    timeout_seconds: Optional[float] = None if no_timeout else float(timeout)

    try:
        output = asyncio.run(
            _run_device_command(state, resolved_hash, command, timeout_seconds, connect_timeout)
        )
    except Exception as exc:
        message = str(exc) or "Remote command failed"
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)

    if state.json_output:
        _print_json(
            {
                "ok": True,
                "device_hash": resolved_hash,
                "command": command,
                "timeout": None if no_timeout else timeout,
                "output": output,
            }
        )
    else:
        sys.stdout.write(output)
        if output and not output.endswith("\n"):
            sys.stdout.write("\n")


@app.command("ping")
def top_level_ping(
    ctx: typer.Context,
    device_hash: str = typer.Argument(..., help="Device hash from dataplicity status"),
    timeout: int = typer.Option(8, "--timeout", min=1, help="Seconds to wait for the device reply after setup"),
    connect_timeout: int = typer.Option(15, "--connect-timeout", min=1, help="Seconds allowed per connection wait"),
) -> None:
    """Check if a device replies over its Dataplicity agent terminal.

    Requires remote terminal permission. Reports elapsed time including session setup.
    """
    from .remote_access import CommandTimeoutError

    state = _ctx(ctx)
    _require_auth(state)
    token = secrets.token_hex(12)
    reply = f"dp-ping-{token}"
    # A terminal may echo the command. Only the reply contains the complete token.
    command = f"printf '%s%s\\n' 'dp-ping-' '{token}'"
    started = time.monotonic()
    try:
        output = asyncio.run(
            _run_device_command(state, device_hash, command, float(timeout), connect_timeout)
        )
        if reply not in output.splitlines():
            raise RuntimeError("The device terminal did not return the probe reply.")
    except Exception as exc:
        if isinstance(exc, CommandTimeoutError):
            message = f"The device terminal did not reply within {timeout}s."
        else:
            message = str(exc) or "Device probe failed."
        if state.json_output:
            _print_json({"ok": False, "device_hash": device_hash, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1) from None

    elapsed_ms = round((time.monotonic() - started) * 1000)
    if state.json_output:
        _print_json({"ok": True, "device_hash": device_hash, "elapsed_ms": elapsed_ms})
    else:
        typer.echo(f"Reply from {device_hash} via Dataplicity agent in {elapsed_ms} ms (including setup).")


@app.command("status", help="Shortcut for devices list. Show your fleet and device status.")
@app.command("ls")
def top_level_ls(
    ctx: typer.Context,
    search: Optional[str] = typer.Option(None, "--search", help="Search term"),
    page_size: int = typer.Option(250, "--page-size", help="Page size"),
    online_only: bool = typer.Option(False, "--online-only", help="Show only online devices"),
) -> None:
    """Shortcut for `devices list`.

    Examples:
      dataplicity ls
      dataplicity ls --online-only
    """
    devices_list(ctx, search=search, page_size=page_size, online_only=online_only)


@app.command("connect")
def top_level_connect(ctx: typer.Context, device_hash: Optional[str] = typer.Argument(None)) -> None:
    """Shortcut for `devices terminal`.

    Examples:
      dataplicity connect
      dataplicity connect <device-hash>
    """
    devices_terminal(ctx, device_hash=device_hash)


def _write_api_response(state: AppContext, response: ApiResponse) -> None:
    value = response.data
    if value is None:
        value = {"ok": response.ok} if state.json_output else response.text
    _print_json(value)
    if not response.ok:
        raise typer.Exit(code=1)


def _parse_kv_pairs(items: Optional[List[str]]) -> Dict[str, Any]:
    payload: Dict[str, Any] = {}
    for item in items or []:
        if "=" not in item:
            continue
        key, value = item.split("=", 1)
        payload[key] = value
    return payload


def _parse_json_payload_or_exit(state: AppContext, data: str) -> Dict[str, Any]:
    try:
        payload = json.loads(data)
    except json.JSONDecodeError:
        message = "Invalid JSON payload."
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    if not isinstance(payload, dict):
        message = "JSON payload must be an object."
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    return payload


def _extract_objects(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("results", "items", "data"):
            items = payload.get(key)
            if isinstance(items, list):
                return [item for item in items if isinstance(item, dict)]
    return []


def _resource_key(item: Dict[str, Any]) -> str:
    for key in ("job_id", "hash_id", "id", "uuid", "slug", "name"):
        value = item.get(key)
        if value is not None:
            text = str(value).strip()
            if text:
                return text
    return ""


def _resource_name(item: Dict[str, Any]) -> str:
    for key in ("name", "title", "label", "endpoint", "url"):
        value = item.get(key)
        if value is not None:
            text = str(value).strip()
            if text:
                return text
    return ""


def _resource_status(item: Dict[str, Any]) -> str:
    for key in ("status", "state", "health", "severity", "last_status"):
        value = item.get(key)
        if value is not None:
            text = str(value).strip()
            if text:
                return text
    metadata = item.get("metadata")
    if isinstance(metadata, dict):
        for key in ("last_status", "status", "state", "health", "severity"):
            value = metadata.get(key)
            if value is not None:
                text = str(value).strip()
                if text:
                    return text
    return ""


def _render_resource_table(state: AppContext, title: str, payload: Any) -> None:
    rows = _extract_objects(payload)
    table = Table(title=title)
    table.add_column("ID", style="cyan")
    table.add_column("Name")
    table.add_column("Status")
    if not rows:
        state.console.print(table)
        state.console.print("No results.")
        return
    for row in rows:
        table.add_row(_resource_key(row), _resource_name(row), Text(_resource_status(row), style=status_style(_resource_status(row))))
    state.console.print(table)
    state.console.print(f"Showing {len(rows)} results.")


def _resource_id(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.:-]+", value) or value in {".", ".."}:
        raise typer.BadParameter("Expected a resource identifier.")
    return value


def _list_resource(
    state: AppContext,
    *,
    endpoint: str,
    title: str,
    limit: int,
    search: Optional[str] = None,
    status: Optional[str] = None,
    unresolved_only: bool = False,
    params: Optional[Dict[str, Any]] = None,
) -> None:
    _require_auth(state)
    response = state.api.get(endpoint, params=params)
    if not response.ok:
        message = _friendly_response_message(f"Unable to list {title.lower()}.", response.data, response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    rows = _extract_objects(response.data)
    if search:
        rows = [row for row in rows if search.casefold() in json.dumps(row).casefold()]
    if status:
        rows = [row for row in rows if _resource_status(row).casefold() == status.casefold()]
    if unresolved_only:
        rows = [row for row in rows if row.get("last_error")]
    rows = rows[:limit]
    if state.json_output:
        _print_json(rows)
        return
    _render_resource_table(state, title, rows)


def _show_resource(
    state: AppContext,
    *,
    endpoint: str,
    resource_id: str,
    not_found_label: str,
) -> None:
    _require_auth(state)
    request_endpoint = f"{endpoint}{_resource_id(resource_id)}/"
    response = state.api.get(request_endpoint)
    if not response.ok:
        message = _friendly_response_message(f"Unable to fetch {not_found_label}.", response.data, response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    if state.json_output:
        _print_json(response.data or {})
        return
    table = Table(title=f"{not_found_label.title()} {resource_id}")
    table.add_column("Key")
    table.add_column("Value")
    if isinstance(response.data, dict):
        for key, value in _sanitize_payload(response.data).items():
            table.add_row(str(key), json.dumps(value))
    state.console.print(table)


def _create_resource(
    state: AppContext,
    *,
    endpoint: str,
    data: str,
    label: str,
) -> None:
    _require_auth(state)
    payload = _parse_json_payload_or_exit(state, data)
    response = state.api.post(endpoint, json_data=payload)
    if not response.ok:
        message = _friendly_response_message(f"Unable to create {label}.", response.data, response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    if state.json_output:
        _print_json(response.data or {"ok": True})
    else:
        state.console.print(f"[green]{label.title()} created.[/green]")


def _delete_resource(
    state: AppContext,
    *,
    endpoint: str,
    resource_id: str,
    label: str,
) -> None:
    _require_auth(state)
    request_endpoint = f"{endpoint}{_resource_id(resource_id)}/"
    response = state.api.request("DELETE", request_endpoint)
    if not response.ok:
        message = _friendly_response_message(f"Unable to delete {label}.", response.data, response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    if state.json_output:
        _print_json(response.data if response.data is not None else {"ok": True})
    else:
        state.console.print(f"[green]{label.title()} deleted.[/green]")


@endpoint_monitors_app.command("list")
def endpoint_monitors_list(
    ctx: typer.Context,
    page_size: int = typer.Option(100, "--page-size", help="Page size"),
    search: Optional[str] = typer.Option(None, "--search", help="Search term"),
) -> None:
    """List endpoint monitors.

    Examples:
      dataplicity endpoint-monitors list
      dataplicity endpoint-monitors list --search production
    """
    _list_resource(_ctx(ctx), endpoint="/api/developer/endpoint-monitors/", title="Endpoint monitors",
                   limit=page_size, search=search)


@endpoint_monitors_app.command("ls")
def endpoint_monitors_ls(
    ctx: typer.Context,
    page_size: int = typer.Option(100, "--page-size", help="Page size"),
    search: Optional[str] = typer.Option(None, "--search", help="Search term"),
) -> None:
    """Alias for `endpoint-monitors list`."""
    endpoint_monitors_list(ctx, page_size=page_size, search=search)


@endpoint_monitors_app.command("show")
def endpoint_monitors_show(ctx: typer.Context, monitor_id: str = typer.Argument(...)) -> None:
    """Show an endpoint monitor.

    Examples:
      dataplicity endpoint-monitors show <monitor-id>
    """
    _show_resource(_ctx(ctx), endpoint="/api/developer/endpoint-monitors/", resource_id=monitor_id,
                   not_found_label="endpoint monitor")


@endpoint_monitors_app.command("get")
def endpoint_monitors_get(ctx: typer.Context, monitor_id: str = typer.Argument(...)) -> None:
    """Alias for `endpoint-monitors show`."""
    endpoint_monitors_show(ctx, monitor_id=monitor_id)


@endpoint_monitors_app.command("create")
def endpoint_monitors_create(
    ctx: typer.Context,
    data: str = typer.Option(..., "--data", help="JSON payload"),
) -> None:
    """Create an endpoint monitor.

    Examples:
      dataplicity endpoint-monitors create --data '{"name":"api-check","url":"https://example.com/health"}'
    """
    _create_resource(_ctx(ctx), endpoint="/api/developer/endpoint-monitors/", data=data, label="endpoint monitor")


@endpoint_monitors_app.command("delete")
def endpoint_monitors_delete(ctx: typer.Context, monitor_id: str = typer.Argument(...)) -> None:
    """Delete an endpoint monitor.

    Examples:
      dataplicity endpoint-monitors delete <monitor-id>
    """
    _delete_resource(_ctx(ctx), endpoint="/api/developer/endpoint-monitors/", resource_id=monitor_id,
                     label="endpoint monitor")


@user_impact_app.command("list")
def user_impact_list(
    ctx: typer.Context,
    page_size: int = typer.Option(100, "--page-size", help="Page size"),
    unresolved_only: bool = typer.Option(False, "--unresolved-only", help="Show unresolved impact items"),
) -> None:
    """List user impact items.

    Examples:
      dataplicity user-impact list
      dataplicity user-impact list --unresolved-only
    """
    _list_resource(_ctx(ctx), endpoint="/api/developer/user-impact/", title="User impact",
                   limit=page_size, unresolved_only=unresolved_only)


@user_impact_app.command("ls")
def user_impact_ls(
    ctx: typer.Context,
    page_size: int = typer.Option(100, "--page-size", help="Page size"),
    unresolved_only: bool = typer.Option(False, "--unresolved-only", help="Show unresolved impact items"),
) -> None:
    """Alias for `user-impact list`."""
    user_impact_list(ctx, page_size=page_size, unresolved_only=unresolved_only)


@user_impact_app.command("show")
def user_impact_show(ctx: typer.Context, impact_id: str = typer.Argument(...)) -> None:
    """Show a user impact item.

    Examples:
      dataplicity user-impact show <impact-id>
    """
    _show_resource(_ctx(ctx), endpoint="/api/developer/user-impact/", resource_id=impact_id,
                   not_found_label="user impact item")


@user_impact_app.command("get")
def user_impact_get(ctx: typer.Context, impact_id: str = typer.Argument(...)) -> None:
    """Alias for `user-impact show`."""
    user_impact_show(ctx, impact_id=impact_id)


@heartbeat_monitors_app.command("list")
def heartbeat_monitors_list(
    ctx: typer.Context,
    page_size: int = typer.Option(100, "--page-size", help="Page size"),
    search: Optional[str] = typer.Option(None, "--search", help="Search term"),
) -> None:
    """List heartbeat monitors.

    Examples:
      dataplicity heartbeat-monitors list
      dataplicity heartbeat-monitors list --search cron
    """
    _list_resource(_ctx(ctx), endpoint="/api/developer/heartbeat-monitors/", title="Heartbeat monitors",
                   limit=page_size, search=search)


@heartbeat_monitors_app.command("ls")
def heartbeat_monitors_ls(
    ctx: typer.Context,
    page_size: int = typer.Option(100, "--page-size", help="Page size"),
    search: Optional[str] = typer.Option(None, "--search", help="Search term"),
) -> None:
    """Alias for `heartbeat-monitors list`."""
    heartbeat_monitors_list(ctx, page_size=page_size, search=search)


@heartbeat_monitors_app.command("show")
def heartbeat_monitors_show(ctx: typer.Context, monitor_id: str = typer.Argument(...)) -> None:
    """Show a heartbeat monitor.

    Examples:
      dataplicity heartbeat-monitors show <monitor-id>
    """
    _show_resource(_ctx(ctx), endpoint="/api/developer/heartbeat-monitors/", resource_id=monitor_id,
                   not_found_label="heartbeat monitor")


@heartbeat_monitors_app.command("get")
def heartbeat_monitors_get(ctx: typer.Context, monitor_id: str = typer.Argument(...)) -> None:
    """Alias for `heartbeat-monitors show`."""
    heartbeat_monitors_show(ctx, monitor_id=monitor_id)


@heartbeat_monitors_app.command("create")
def heartbeat_monitors_create(
    ctx: typer.Context,
    data: str = typer.Option(..., "--data", help="JSON payload"),
) -> None:
    """Create a heartbeat monitor.

    Examples:
      dataplicity heartbeat-monitors create --data '{"name":"daily-job","interval_seconds":86400}'
    """
    _create_resource(_ctx(ctx), endpoint="/api/developer/heartbeat-monitors/", data=data, label="heartbeat monitor")


@heartbeat_monitors_app.command("delete")
def heartbeat_monitors_delete(ctx: typer.Context, monitor_id: str = typer.Argument(...)) -> None:
    """Delete a heartbeat monitor.

    Examples:
      dataplicity heartbeat-monitors delete <monitor-id>
    """
    _delete_resource(_ctx(ctx), endpoint="/api/developer/heartbeat-monitors/", resource_id=monitor_id,
                     label="heartbeat monitor")


@fleet_jobs_app.command("list")
def fleet_jobs_list(
    ctx: typer.Context,
    page_size: int = typer.Option(100, "--page-size", help="Page size"),
    status: Optional[str] = typer.Option(None, "--status", help="Filter by status"),
) -> None:
    """List fleet jobs.

    Examples:
      dataplicity fleet-jobs list
      dataplicity fleet-jobs list --status running
    """
    _list_resource(_ctx(ctx), endpoint="/api/developer/fleet-jobs/", title="Fleet jobs",
                   limit=page_size, status=status, params={"limit": page_size})


@fleet_jobs_app.command("ls")
def fleet_jobs_ls(
    ctx: typer.Context,
    page_size: int = typer.Option(100, "--page-size", help="Page size"),
    status: Optional[str] = typer.Option(None, "--status", help="Filter by status"),
) -> None:
    """Alias for `fleet-jobs list`."""
    fleet_jobs_list(ctx, page_size=page_size, status=status)


@fleet_jobs_app.command("show")
def fleet_jobs_show(ctx: typer.Context, job_id: str = typer.Argument(...)) -> None:
    """Show a fleet job.

    Examples:
      dataplicity fleet-jobs show <job-id>
    """
    _show_resource(_ctx(ctx), endpoint="/api/developer/fleet-jobs/", resource_id=job_id,
                   not_found_label="fleet job")


@fleet_jobs_app.command("get")
def fleet_jobs_get(ctx: typer.Context, job_id: str = typer.Argument(...)) -> None:
    """Alias for `fleet-jobs show`."""
    fleet_jobs_show(ctx, job_id=job_id)


@fleet_jobs_app.command("run")
def fleet_jobs_run(
    ctx: typer.Context,
    data: str = typer.Option(..., "--data", help="JSON payload"),
) -> None:
    """Create and start a fleet job.

    Examples:
      dataplicity fleet-jobs run --data '{"prompt":"System information","device_hashes":["abc123"],"command":"uname -a"}'
    """
    _create_resource(_ctx(ctx), endpoint="/api/developer/fleet-jobs/", data=data, label="fleet job")


@fleet_jobs_app.command("create")
def fleet_jobs_create(
    ctx: typer.Context,
    data: str = typer.Option(..., "--data", help="JSON payload"),
) -> None:
    """Alias for `fleet-jobs run`."""
    fleet_jobs_run(ctx, data=data)


@fleet_jobs_app.command("cancel")
def fleet_jobs_cancel(ctx: typer.Context, job_id: str = typer.Argument(...)) -> None:
    """Cancel a fleet job.

    Examples:
      dataplicity fleet-jobs cancel <job-id>
    """
    state = _ctx(ctx)
    _require_auth(state)
    response = state.api.post(f"/api/developer/fleet-jobs/{_resource_id(job_id)}/cancel/")
    _write_api_response(state, response)


@fleet_jobs_app.command("delete")
def fleet_jobs_delete(ctx: typer.Context, job_id: str = typer.Argument(...)) -> None:
    """Alias for `fleet-jobs cancel`."""
    fleet_jobs_cancel(ctx, job_id=job_id)


def _org_logs_params_from_developer_params(params: Dict[str, Any]) -> Dict[str, Any]:
    mapped: Dict[str, Any] = {}
    if "page_size" in params:
        mapped["limit"] = params["page_size"]
    if "device" in params:
        mapped["device_hash"] = params["device"]
    if "path" in params and "search" not in params:
        mapped["search"] = params["path"]
    if "search" in params:
        mapped["search"] = params["search"]
    if "level" in params:
        mapped["level"] = params["level"]
    if "since" in params:
        mapped["after"] = params["since"]
    if "until" in params:
        mapped["before"] = params["until"]
    return mapped


def _request_raw_logs_list(state: AppContext, params: Dict[str, Any]) -> Tuple[ApiResponse, List[str]]:
    attempted: List[str] = []
    response = state.api.get("/api/developer/logging/", params=params)
    attempted.append("/api/developer/logging/")
    if response.ok or response.status_code != 404:
        return response, attempted

    try:
        org_hash = _resolve_primary_org_hash(state)
    except typer.Exit:
        return response, attempted

    org_endpoint = f"/api/organisations/{org_hash}/logs/"
    org_response = state.api.get(org_endpoint, params=_org_logs_params_from_developer_params(params))
    attempted.append(org_endpoint)
    return org_response, attempted


def _request_raw_log_detail(state: AppContext, log_id: str) -> Tuple[ApiResponse, List[str]]:
    attempted: List[str] = []
    detail_endpoint = f"/api/developer/logging/{log_id}/"
    response = state.api.get(detail_endpoint)
    attempted.append(detail_endpoint)
    if response.ok or response.status_code != 404:
        return response, attempted

    try:
        org_hash = _resolve_primary_org_hash(state)
    except typer.Exit:
        return response, attempted
    org_endpoint = f"/api/organisations/{org_hash}/logs/"
    list_response = state.api.get(org_endpoint, params={"limit": 4000})
    attempted.append(org_endpoint)
    if not list_response.ok:
        return list_response, attempted
    rows = _extract_objects(list_response.data)
    row = next((item for item in rows if str(item.get("id") or "") == log_id), None)
    if row is None:
        return ApiResponse(False, 404, None, "Not found"), attempted
    return ApiResponse(True, 200, row, ""), attempted


@logging_app.command("list")
def logging_list(
    ctx: typer.Context,
    page_size: int = typer.Option(200, "--page-size", help="Number of records to request (max 1000)"),
    device_hash: Optional[str] = typer.Option(None, "--device", help="Filter by device hash"),
    level: Optional[str] = typer.Option(None, "--level", help="Filter by log level"),
    path: Optional[str] = typer.Option(None, "--path", help="Filter by web-style path scope (for example /devices/<hash>)"),
    search: Optional[str] = typer.Option(None, "--search", help="Free-text search term"),
    since: str = typer.Option("1h", "--since", help="Start of time window (relative like 15m, 2h, 1d, or ISO timestamp)"),
    until: Optional[str] = typer.Option(None, "--until", help="End of time window (relative or ISO timestamp)"),
    all_scopes: bool = typer.Option(
        False,
        "--all-scopes",
        help="Compatibility flag retained for older scripts (no-op).",
    ),
) -> None:
    """List raw log lines.

    Examples:
      dataplicity logging list
      dataplicity logging list --path /devices/<device-hash> --level error --since 24h
      dataplicity logging list --search timeout --since 30m
    """
    state = _ctx(ctx)
    max_page_size = LOGGING_MAX_OUTPUT_ITEMS
    if page_size < 1 or page_size > max_page_size:
        message = f"--page-size must be between 1 and {max_page_size}."
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=2)
    broad_default = not any([device_hash, level, path, search])
    if broad_default:
        # For no-filter usage, return a safe default slice rather than failing.
        page_size = min(page_size, 150)
        if not state.json_output:
            state.console.print("[yellow]No filters provided.[/yellow] Showing most recent 150 log lines.")
    now = dt.datetime.now(dt.timezone.utc)
    try:
        since_iso = _parse_log_time_expr(since, now=now)
        until_iso = _parse_log_time_expr(until, now=now) if until else None
    except ValueError as exc:
        if state.json_output:
            _print_json({"ok": False, "detail": str(exc)})
        else:
            _show_error(state.console, str(exc))
        raise typer.Exit(code=2)
    if until_iso and until_iso < since_iso:
        message = "--until must be greater than or equal to --since."
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=2)
    _require_auth(state)
    params: Dict[str, Any] = {"page_size": page_size, "since": since_iso}
    if until_iso:
        params["until"] = until_iso
    if device_hash:
        params["device"] = device_hash
    if level:
        params["level"] = level
    if path:
        params["path"] = path
    if search:
        params["search"] = search
    response, attempted_endpoints = _request_raw_logs_list(state, params)
    if not response.ok:
        if response.status_code == 404:
            message = (
                "Raw logs API is not enabled on this gateway yet. "
                f"Tried: {', '.join(attempted_endpoints)}"
            )
            if state.json_output:
                _print_json({"ok": False, "detail": message})
            else:
                _show_error(state.console, message)
            raise typer.Exit(code=1)
        message = _friendly_response_message("Unable to list logging.", response.data, response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)

    safe_payload, was_truncated, dropped_items = _truncate_logging_payload(response.data or [])
    if state.json_output:
        _print_json(safe_payload)
        return
    _render_log_events_table(state, safe_payload)
    if was_truncated:
        state.console.print(
            f"[yellow]Output truncated:[/yellow] showing first {LOGGING_MAX_OUTPUT_ITEMS} records "
            f"(dropped {dropped_items}). Narrow with --device/--path/--search or reduce the time window."
        )


@logging_app.command("ls")
def logging_ls(
    ctx: typer.Context,
    page_size: int = typer.Option(200, "--page-size", help="Number of records to request (max 200)"),
    device_hash: Optional[str] = typer.Option(None, "--device", help="Filter by device hash"),
    level: Optional[str] = typer.Option(None, "--level", help="Filter by log level"),
    path: Optional[str] = typer.Option(None, "--path", help="Filter by web-style path scope (for example /devices/<hash>)"),
    search: Optional[str] = typer.Option(None, "--search", help="Free-text search term"),
    since: str = typer.Option("1h", "--since", help="Start of time window (relative like 15m, 2h, 1d, or ISO timestamp)"),
    until: Optional[str] = typer.Option(None, "--until", help="End of time window (relative or ISO timestamp)"),
    all_scopes: bool = typer.Option(False, "--all-scopes", help="Compatibility flag retained for older scripts (no-op)."),
) -> None:
    """Alias for `logging list`."""
    logging_list(
        ctx,
        page_size=page_size,
        device_hash=device_hash,
        level=level,
        path=path,
        search=search,
        since=since,
        until=until,
        all_scopes=all_scopes,
    )


def _parse_log_time_expr(value: Optional[str], *, now: dt.datetime) -> str:
    if not value:
        raise ValueError("Empty time value.")
    raw = value.strip()
    if not raw:
        raise ValueError("Empty time value.")
    relative_match = re.fullmatch(r"(?i)(\d+)\s*([smhdw])", raw)
    parsed: Optional[dt.datetime]
    if relative_match:
        quantity = int(relative_match.group(1))
        unit = relative_match.group(2).lower()
        multiplier = {
            "s": 1,
            "m": 60,
            "h": 60 * 60,
            "d": 60 * 60 * 24,
            "w": 60 * 60 * 24 * 7,
        }[unit]
        parsed = now - dt.timedelta(seconds=quantity * multiplier)
    else:
        text = raw.replace("Z", "+00:00")
        try:
            parsed = dt.datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(
                "Invalid time value. Use relative values like 15m/2h/1d or an ISO timestamp."
            ) from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        else:
            parsed = parsed.astimezone(dt.timezone.utc)
    return parsed.isoformat().replace("+00:00", "Z")


def _truncate_log_value(value: Any, *, max_chars: int) -> Any:
    if isinstance(value, str):
        if len(value) <= max_chars:
            return value
        return f"{value[:max_chars]}... [truncated {len(value) - max_chars} chars]"
    if isinstance(value, list):
        return [_truncate_log_value(item, max_chars=max_chars) for item in value]
    if isinstance(value, dict):
        return {key: _truncate_log_value(item, max_chars=max_chars) for key, item in value.items()}
    return value


def _truncate_logging_payload(payload: Any) -> Tuple[Any, bool, int]:
    items: Optional[List[Any]] = None
    container: Optional[Dict[str, Any]] = None
    key_name = ""

    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        container = dict(payload)
        for key in ("results", "items", "data"):
            candidate = container.get(key)
            if isinstance(candidate, list):
                key_name = key
                items = candidate
                break

    if items is None:
        return _truncate_log_value(payload, max_chars=LOGGING_MAX_FIELD_CHARS), False, 0

    total_items = len(items)
    kept_items = items[:LOGGING_MAX_OUTPUT_ITEMS]
    truncated = total_items > LOGGING_MAX_OUTPUT_ITEMS
    dropped = total_items - len(kept_items)
    kept_items = [_truncate_log_value(item, max_chars=LOGGING_MAX_FIELD_CHARS) for item in kept_items]

    if container is None:
        return kept_items, truncated, dropped

    container[key_name] = kept_items
    if truncated:
        container["__cli_truncated__"] = {
            "reason": "result set too large",
            "max_items": LOGGING_MAX_OUTPUT_ITEMS,
            "dropped_items": dropped,
        }
    return container, truncated, dropped


def _format_log_ts(ts_value: Any) -> str:
    try:
        ts_ms = int(ts_value)
    except Exception:
        return ""
    ts = dt.datetime.fromtimestamp(ts_ms / 1000.0, tz=dt.timezone.utc)
    return ts.isoformat().replace("+00:00", "Z")


def _extract_log_device(row: Dict[str, Any]) -> str:
    explicit = str(row.get("device_hash") or row.get("device") or "").strip()
    if explicit:
        return explicit
    message = str(row.get("message") or "")
    for pattern in (r"\bdevice=([^\s,]+)", r"\bdevice_hash=([^\s,]+)"):
        match = re.search(pattern, message)
        if match:
            return str(match.group(1)).strip()
    return ""


def _render_log_events_table(state: AppContext, payload: Any) -> None:
    rows = _extract_objects(payload)
    table = Table(title="Log events")
    table.add_column("Time", style="cyan")
    table.add_column("Level")
    table.add_column("Source")
    table.add_column("Device")
    table.add_column("Message", overflow="fold")
    for row in rows:
        app_name = str(row.get("app") or "").strip()
        source_name = str(row.get("source") or "").strip()
        source_value = source_name or app_name
        if app_name and source_name and app_name != source_name:
            source_value = f"{app_name}/{source_name}"
        table.add_row(
            _format_log_ts(row.get("ts")),
            str(row.get("level") or ""),
            source_value,
            _extract_log_device(row),
            str(row.get("message") or ""),
        )
    state.console.print(table)
    state.console.print(f"Showing {len(rows)} results.")


@logging_app.command("path-map")
def logging_path_map(ctx: typer.Context) -> None:
    """Show recommended path filters for scoped log queries.

    Examples:
      dataplicity logging path-map
    """
    state = _ctx(ctx)
    payload = {
        "scopes": [
            {
                "name": "device",
                "flag": "--device <device-hash>",
                "path_hint": "--path /devices/<device-hash>",
                "example": "dataplicity logging list --device <device-hash> --since 4h",
            },
            {
                "name": "fleet job",
                "flag": "--search <fleet-job-id>",
                "path_hint": "--path /fleet-jobs/<job-id>",
                "example": "dataplicity logging list --path /fleet-jobs/<job-id> --since 2h",
            },
            {
                "name": "endpoint monitor",
                "flag": "--search <monitor-id>",
                "path_hint": "--path /endpoint-monitors/<monitor-id>",
                "example": "dataplicity logging list --path /endpoint-monitors/<monitor-id> --since 24h",
            },
            {
                "name": "heartbeat monitor",
                "flag": "--search <monitor-id>",
                "path_hint": "--path /heartbeat-monitors/<monitor-id>",
                "example": "dataplicity logging list --path /heartbeat-monitors/<monitor-id> --since 24h",
            },
        ]
    }
    if state.json_output:
        _print_json(payload)
        return
    table = Table(title="Logging path map")
    table.add_column("Scope", style="cyan")
    table.add_column("Primary filter")
    table.add_column("Web-style path filter")
    table.add_column("Example")
    for scope in payload["scopes"]:
        table.add_row(
            str(scope["name"]),
            str(scope["flag"]),
            str(scope["path_hint"]),
            str(scope["example"]),
        )
    state.console.print(table)


@logging_app.command("show")
def logging_show(ctx: typer.Context, log_id: str = typer.Argument(...)) -> None:
    """Show a single log event.

    Examples:
      dataplicity logging show <log-id>
    """
    state = _ctx(ctx)
    _require_auth(state)
    response, attempted_endpoints = _request_raw_log_detail(state, log_id)
    if not response.ok:
        if response.status_code == 404:
            message = (
                "Raw log detail API is not enabled on this gateway yet. "
                f"Tried: {', '.join(attempted_endpoints)}"
            )
            if state.json_output:
                _print_json({"ok": False, "detail": message})
            else:
                _show_error(state.console, message)
            raise typer.Exit(code=1)
        message = _friendly_response_message("Unable to fetch log event.", response.data, response.text)
        if state.json_output:
            _print_json({"ok": False, "detail": message})
        else:
            _show_error(state.console, message)
        raise typer.Exit(code=1)
    if state.json_output:
        _print_json(response.data if response.data is not None else {})
        return
    table = Table(title=f"Log event {log_id}")
    table.add_column("Key")
    table.add_column("Value")
    payload = response.data if isinstance(response.data, dict) else {"value": response.data}
    for key, value in payload.items():
        table.add_row(str(key), json.dumps(_sanitize_payload(value)))
    state.console.print(table)


@logging_app.command("get")
def logging_get(ctx: typer.Context, log_id: str = typer.Argument(...)) -> None:
    """Alias for `logging show`."""
    logging_show(ctx, log_id=log_id)


@api_app.command("get")
def api_get(
    ctx: typer.Context,
    path: str = typer.Argument(...),
    params: Optional[List[str]] = typer.Option(None, "--param"),
) -> None:
    """Issue a raw authenticated GET request.

    Examples:
      dataplicity api get /api/developer/devices/
      dataplicity api get /api/developer/devices/ --param page_size=10
    """
    state = _ctx(ctx)
    _require_auth(state)
    response = state.api.get(path, params=_parse_kv_pairs(params))
    _write_api_response(state, response)


@api_app.command("post")
def api_post(
    ctx: typer.Context,
    path: str = typer.Argument(...),
    data: Optional[str] = typer.Option(None, "--data", help="JSON payload"),
) -> None:
    """Issue a raw authenticated POST request.

    Examples:
      dataplicity api post /api/developer/devices/<hash>/execute_command/ --data '{"command":"restart"}'
    """
    state = _ctx(ctx)
    _require_auth(state)
    json_data = None
    if data:
        try:
            json_data = json.loads(data)
        except json.JSONDecodeError:
            message = "Invalid JSON payload."
            if state.json_output:
                _print_json({"ok": False, "detail": message})
            else:
                _show_error(state.console, message)
            raise typer.Exit(code=1)
    response = state.api.post(path, json_data=json_data)
    _write_api_response(state, response)


@api_app.command("request")
def api_request(
    ctx: typer.Context,
    path: str = typer.Argument(...),
    method: str = typer.Option("GET", "--method", help="HTTP method"),
    params: Optional[List[str]] = typer.Option(None, "--param"),
    data: Optional[str] = typer.Option(None, "--data", help="JSON payload"),
) -> None:
    """Issue an arbitrary authenticated API request.

    Examples:
      dataplicity api request /api/developer/devices/ --method GET --param page_size=5
      dataplicity api request /api/developer/devices/<hash>/ --method PATCH --data '{"name":"edge-01"}'
    """
    state = _ctx(ctx)
    _require_auth(state)
    json_data = None
    if data:
        try:
            json_data = json.loads(data)
        except json.JSONDecodeError:
            message = "Invalid JSON payload."
            if state.json_output:
                _print_json({"ok": False, "detail": message})
            else:
                _show_error(state.console, message)
            raise typer.Exit(code=1)
    response = state.api.request(
        method,
        path,
        params=_parse_kv_pairs(params),
        json_data=json_data,
    )
    _write_api_response(state, response)
