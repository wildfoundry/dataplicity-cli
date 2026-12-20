"""Customer VPS commands. Only Gateway decides which operations are authorised."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import re
import secrets
import sys
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic, sleep, time as now
from typing import Optional
from uuid import UUID, uuid4

import typer

from .api import ApiClient
from .config import Config, DEFAULT_BASE_URL
from .vps import VPSError, VPSRateLimit, public_key, response_data

app = typer.Typer(
    help="Manage private servers and hosted services with your user login. Start with dataplicity vps list.",
    epilog="Use dataplicity --json vps COMMAND for scripts. Add --org HASH to choose an organisation.",
    no_args_is_help=True,
)
ORG = typer.Option(None, "--org", help="Organisation hash. Defaults to the signed-in organisation.")
YES = typer.Option(False, "--yes", "-y", help="Confirm this change without prompting.")
KEY = typer.Option(None, "--idempotency-key", help="Reuse only for an identical request.")
FILE = typer.Option(..., "--file", "-f", help="JSON request file or - for standard input.")


BROWSER = typer.Option(False, "--browser", help="Verify in the dashboard, including security keys.")
DRY = typer.Option(False, "--dry-run", help="Preview the request without applying it.")
WAIT = typer.Option(False, "--wait", help="Wait for this operation to finish.")
TIMEOUT = typer.Option(300, "--timeout", min=1, help="Maximum seconds to wait.")


@contextmanager
def workspace(ctx, org):
    from . import cli
    try:
        yield cli._vps_workspace(ctx, org)
    except (VPSError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
        cli._vps_error(cli._ctx(ctx), exc)


def confirm(ctx, ws, description, yes):
    from . import cli
    if not yes and (cli._ctx(ctx).json_output or not sys.stdin.isatty()
                    or not typer.confirm(f"{description} in organisation {ws.org}?", default=False)):
        raise VPSError("Change cancelled. Use --yes to confirm.")


def output(ctx, data):
    from . import cli
    # Keep structured results usable in pipes, including literal log messages.
    if cli._ctx(ctx).json_output:
        cli._print_json(data)
    elif "missing" in data and "capabilities" in data and "role" in data:
        typer.echo(f"{data['role']} in {data['organisation']}")
        typer.echo("Granted: " + (", ".join(data["capabilities"]) or "none"))
        if "server" not in data:
            for action, missing in sorted(data["missing"].items()):
                typer.echo(f"  {action:<25} requires {', '.join(missing)}")
            return
        typer.echo(f"{data['server']} · {data['state']}")
        typer.echo("Available actions: " + (", ".join(data["actions"]) or "none"))
        for name, reason in data["unavailable"].items():
            typer.echo(f"  {name:<20} {reason}")
        typer.echo("Private SSH: " + ("yes" if data["private_ssh"] else "no"))
        typer.echo("Recovery console: " + ("yes" if data["console"] else "no"))
    elif "operation_id" in data and set(data) <= {
        "operation_id", "id", "duplicate", "idempotency_key", "state", "ok", "detail", "timed_out", "operation"
    }:
        typer.echo(f"Operation {data['operation_id']} · {data.get('state') or 'submitted'}")
        if data.get("id"):
            typer.echo(f"Server {data['id']}")
        if data.get("idempotency_key"):
            typer.echo(f"Idempotency key {data['idempotency_key']}")
        if data.get("detail"):
            typer.echo(data["detail"], err=True)
        if data.get("operation", {}).get("error_code"):
            typer.echo(data["operation"]["error_code"], err=True)
    else:
        cli._ctx(ctx).console.print_json(data=cli._sanitize_payload(data), ensure_ascii=True)


def server(ws, target, *, full=False, archived=False, runners=False, targeted=False, wait=False, browser=False):
    from . import cli
    data = ws.read(target=target) if targeted else ws.read(inventory=not full)
    if browser and data["catalogue"]["capabilities"].get("credential_browser_review") is not True:
        raise VPSError("This Gateway does not support --browser. No verification started.")
    if wait and data["catalogue"]["capabilities"].get("operation_lookup") is not True:
        raise VPSError("This Gateway does not support --wait. No change submitted.")
    row = cli._vps_find(data, target, archived=archived, runners=runners)
    return row, f"servers/{UUID(row['id'])}/"


@app.command("show", rich_help_panel="Inspect servers")
def show(ctx: typer.Context, target: str, org: Optional[str] = ORG):
    """Show a server, permitted actions, resize choices, backups and recovery policy."""
    with workspace(ctx, org) as ws:
        row, _ = server(ws, target, full=True, archived=True)
        from . import cli
        if cli._ctx(ctx).json_output:
            output(ctx, row)
            return
        typer.echo(f"{row['name']} · {cli._vps_state(row)} · {row['id']}")
        for field, label in (("address", "Private IP"), ("instance_class", "Size"), ("image", "Image"),
                             ("region_id", "Region"), ("operation_id", "Latest operation"),
                             ("operation_state", "Operation status"), ("backup_status", "Backup status")):
            if row.get(field):
                typer.echo(f"{label:<20} {row[field]}")
        typer.echo(f"Revision             {row.get('observed_revision', '-')} of {row.get('desired_revision', '-')}")
        for field, label in (("actions", "Allowed actions"), ("resize_classes", "Resize options"),
                             ("managed_ssh_key_fingerprints", "Managed SSH keys")):
            if row.get(field):
                typer.echo(f"{label:<20} " + ", ".join(row[field]))
        typer.echo(f"Restore points       {len(row.get('backups', []))}")
        if row.get("credential_recovery_policy"):
            policy = row["credential_recovery_policy"]
            for name in ("reset_console_password", "replace_admin_ssh_key"):
                typer.echo(f"{name.replace('_', ' ').capitalize()} consent: " + ("yes" if policy.get(name) else "no"))
        typer.echo("Use --json before vps for the complete server record.")


@app.command("workspace", rich_help_panel="Inspect servers")
def inventory(ctx: typer.Context, org: Optional[str] = ORG):
    """Show workspace inventory including placement, capabilities and networks."""
    with workspace(ctx, org) as ws:
        output(ctx, ws.read())


@app.command("backups", rich_help_panel="Backups and recovery")
def backups(ctx: typer.Context, target: str, org: Optional[str] = ORG):
    """List visible restore points and backup status, including retired guests."""
    with workspace(ctx, org) as ws:
        row, _ = server(ws, target, archived=True)
        output(ctx, {field: row[field] for field in ("id", "name", "backup_status", "backups", "system_backups")
                     if field in row})


@app.command("usage", rich_help_panel="Inspect servers")
def usage(ctx: typer.Context, target: str, org: Optional[str] = ORG):
    """Query seven days of hourly guest usage."""
    with workspace(ctx, org) as ws:
        _, path = server(ws, target, targeted=True)
        output(ctx, ws._request("GET", ws.path + path + "usage/"))


@app.command("logs", rich_help_panel="Inspect servers")
def logs(ctx: typer.Context, target: str, source: bool = typer.Option(False, "--source"),
         org: Optional[str] = ORG):
    """Show recent guest logs, or only the linked Lens source."""
    with workspace(ctx, org) as ws:
        _, path = server(ws, target, targeted=True)
        output(ctx, ws._request("GET", ws.path + path + "logs/", params={"view": "source"} if source else None))


@app.command("install-logs", rich_help_panel="Manage servers")
def install_logs(ctx: typer.Context, target: str, org: Optional[str] = ORG, yes: bool = YES,
                 dry_run: bool = DRY, wait: bool = WAIT, timeout: int = TIMEOUT):
    """Request guest logging installation. Requires guest management access."""
    with workspace(ctx, org) as ws:
        row, path = server(ws, target, targeted=True, wait=wait and not dry_run)
        if dry_run:
            output(ctx, ws.preview("guest.install", {"expected_revision": row["desired_revision"]},
                                          str(uuid4()), row["id"]))
            return
        confirm(ctx, ws, f"Install logging on {row['name']} ({row['id']})", yes)
        if wait:
            receipt = ws.write(path + "logs/install/?receipt=1", {})
            if not receipt.get("operation_id"):
                raise VPSError("An installation is in progress without a receipt for this sign-in. Check vps logs.")
            wait_for(ctx, ws, {"id": row["id"], "operation_id": receipt["operation_id"]}, timeout)
            return
        output(ctx, ws.write(path + "logs/install/", {}))


def action(ctx, target, org, command, yes, key, dry_run, wait, timeout, **fields):
    with workspace(ctx, org) as ws:
        # Target reads omit resize options, restore points, runners and Lens
        # repair admission. All other lifecycle operations can use one guest.
        targeted = command not in ("resize", "restore", "decommission", "repair-guest-lens")
        row, path = server(ws, target, targeted=targeted, full=command == "resize", archived=command == "restore",
                           runners=command == "decommission", wait=wait and not dry_run)
        permission = "boot" if command == "start" else command.replace("-", "_")
        actions = row.get("actions")
        if not isinstance(actions, list) or permission not in actions:
            raise VPSError(f"{command} is unavailable for this server or sign-in. Check dataplicity vps show.")
        revision = row["desired_revision"]
        if type(revision) is not int or revision < 1:
            raise VPSError("Missing current server revision.")
        description = f"{command} {row['name']} ({row['id']})"
        if command == "resize":
            if fields["instance_class"] not in row["resize_classes"]:
                raise VPSError("Size unavailable. Check resize_classes in dataplicity vps show.")
            description += " to " + fields["instance_class"]
        elif command == "restore":
            if not any(point["id"] == fields["backup_id"] for point in row["backups"]):
                raise VPSError("Select a restore point from dataplicity vps backups.")
            if not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", fields["name"]):
                raise VPSError("Choose a lowercase server name of up to 48 characters.")
            description += f" from {fields['backup_id']} as {fields['name']}"
        elif command == "decommission":
            fields["disk_disposition"] = "retain"
        body = dict(fields, expected_revision=revision)
        key = key or str(uuid4())
        if dry_run:
            output(ctx, ws.preview(permission, body, key, row["id"]))
            return
        confirm(ctx, ws, description, yes)
        receipt = ws.write(path + command + "/", body, key=key)
        if wait:
            wait_for(ctx, ws, receipt, timeout)
            return
        output(ctx, receipt)


def lifecycle(command, help_text):
    panel = "Backups and recovery" if command in ("backup", "release-sandbox") else "Manage servers"
    @app.command(command, help=help_text, rich_help_panel=panel)
    def change(ctx: typer.Context, target: str, org: Optional[str] = ORG,
               key: Optional[str] = KEY, yes: bool = YES, dry_run: bool = DRY,
               wait: bool = WAIT, timeout: int = TIMEOUT):
        action(ctx, target, org, command, yes, key, dry_run, wait, timeout)


LIFECYCLE = {
    "start": "Start a stopped server.",
    "shutdown": "Request a graceful shutdown.",
    "reboot": "Reboot the guest.",
    "hard-reset": "Force a reset. Unsaved work may be lost.",
    "refresh-ip": "Request a fresh address observation.",
    "decommission": "Retire a server or runner with the required retained disk disposition.",
    "backup": "Request a backup. Check history for completion.",
    "release-sandbox": "Release a restored guest from network isolation.",
    "repair-guest-lens": "Repair the existing guest Lens installation.",
}
for _name, _help in LIFECYCLE.items():
    lifecycle(_name, _help)


@app.command("resize", rich_help_panel="Manage servers")
def resize(ctx: typer.Context, target: str, size: str = typer.Option(..., "--size"),
           org: Optional[str] = ORG, key: Optional[str] = KEY, yes: bool = YES,
           dry_run: bool = DRY, wait: bool = WAIT, timeout: int = TIMEOUT):
    """Resize a stopped server to an advertised class."""
    action(ctx, target, org, "resize", yes, key, dry_run, wait, timeout, instance_class=size)


@app.command("restore", rich_help_panel="Backups and recovery")
def restore(ctx: typer.Context, target: str, backup: UUID = typer.Option(..., "--backup"),
            name: str = typer.Option(..., "--name"), org: Optional[str] = ORG,
            key: Optional[str] = KEY, yes: bool = YES,
            dry_run: bool = DRY, wait: bool = WAIT, timeout: int = TIMEOUT):
    """Restore a backup as a new server."""
    action(ctx, target, org, "restore", yes, key, dry_run, wait, timeout, backup_id=str(backup), name=name)


# The keys are CLI verbs, never user-supplied paths. A UUID occupies the only
# variable path component. Query parameters are limited to each read contract.
READS = {
    "fleet-map list": ("fleet-map/", "after"),
    "networks list": ("networks/inventory/", ""),
    "networks ranges": ("networks/inventory/?view=ranges", "after"),
    "firewall show": ("networks/{id}/firewall/", ""),
    "gateways list": ("gateways/", "window"),
    "load-balancers list": ("load-balancers/", ""),
    "monitors list": ("monitors/", "target rule offset discover"),
    "policies servers": ("backup-policies/server/", ""),
    "policies shares": ("backup-policies/nfs/", ""),
    "applications list": ("applications/", "target"),
    "background-services list": ("background-services/", ""),
    "runners list": ("github-runners/", ""),
    "runners show": ("github-runners/{id}/", ""),
    "pools list": ("github-runner-pools/", "github"),
    "pools show": ("github-runner-pools/{id}/", "history"),
    "postgres list": ("postgres/", ""),
    "postgres show": ("postgres/{id}/", "window"),
    "redis list": ("redis/", ""),
    "redis show": ("redis/{id}/", "window"),
    "file-shares list": ("file-shares/", ""),
    "file-shares show": ("file-shares/{id}/", ""),
}

# Method, route, whether Gateway implements Idempotency-Key, accepted document fields.
WRITES = {
    "networks create": ("POST", "networks/", True,
                        "region_id address_space_id expected_address_space_revision environment name cidr"),
    "firewall apply": ("POST", "networks/{id}/firewall/apply/", True, "expected_revision baseline_digest policy"),
    "gateways create": ("POST", "gateways/", True, "region_id"),
    "load-balancers create": ("POST", "load-balancers/", True, "network_id"),
    "load-balancers domain": ("POST", "load-balancers/domains/", True, "appliance_id private_name hostname verify"),
    "load-balancers configure": ("POST", "load-balancers/configure/", True,
                                 "appliance_id service_id expected_service_revision hostname_id expected_hostname_generation "
                                 "listener backend_port certificate_id certificate_sha256 health drain_seconds target_ids enabled"),
    "monitors save": ("POST", "monitors/", False,
                      "id name kind target resource tags threshold minimum percent archive"),
    "policies set-servers": ("POST", "backup-policies/server/", False, "revision default policies"),
    "policies set-shares": ("POST", "backup-policies/nfs/", False, "revision default policies"),
    "policies tag-server": ("POST", "servers/{id}/backup-tags/", False, "revision tags"),
    "policies tag-share": ("POST", "file-shares/{id}/backup-tags/", False, "previous_tags tags"),
    "applications apply": ("POST", "applications/", True, "name generation action desired policy mode release"),
    "pools create": ("POST", "github-runner-pools/", False,
                     "target name runner_size max_runners network_id cache_share_id min_warm placement_targets placement_networks"),
    "pools update": ("PATCH", "github-runner-pools/{id}/", False,
                     "name max_runners min_warm enabled network_id cache_share_id placement_targets placement_networks"),
    "postgres create": ("POST", "postgres/", False, "offer name verifier"),
    "postgres update": ("PATCH", "postgres/{id}/", False, "target_major preferred_start"),
    "redis create": ("POST", "redis/", True, "name network_id availability memory_mib clients tags password_sha256"),
    "redis update": ("PATCH", "redis/{id}/", True, "name previous_name clients revision memory_mib"),
    "file-shares create": ("POST", "file-shares/", True, "name network_id size_gib availability clients tags"),
    "file-shares update": ("PATCH", "file-shares/{id}/", True, "name previous_name clients revision size_gib"),
}


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise VPSError("Duplicate JSON fields are not allowed.")
    return result


def document(file, fields):
    try:
        if file == "-":
            raw = sys.stdin.read(1048577)
        else:
            with Path(file).expanduser().open(encoding="utf-8") as source:
                raw = source.read(1048577)
        body = json.loads(raw, object_pairs_hook=unique_fields)
        json.dumps(body, allow_nan=False)
    except (ValueError, OSError, RecursionError):
        raise VPSError("Supply a readable JSON object with --file.") from None
    if len(raw.encode("utf-8")) > 1048576 or not isinstance(body, dict) or not body or body.keys() - set(fields.split()):
        raise VPSError("Check the JSON object against the fields in command help (maximum 1 MiB).")
    return body


def register_read(group, verb, route, filters):
    has_id = "{id}" in route
    path, _, fixed = route.partition("?")
    help_text = "Read " + path + (". Filter with --param NAME=VALUE. Allowed names include " + filters if filters else "")

    @group.command(verb, help=help_text)
    def read(ctx: typer.Context, org: Optional[str] = ORG,
             resource: UUID = typer.Argument(...) if has_id else typer.Option(None, hidden=True),
             param: Optional[list[str]] = typer.Option(None, "--param", "-p", hidden=not filters)):
        with workspace(ctx, org) as ws:
            if not has_id and resource is not None:
                raise VPSError("This command does not take a resource UUID.")
            params = dict([fixed.split("=")]) if fixed else {}
            for pair in param or []:
                name, _, value = pair.partition("=")
                if not value or name not in filters.split() or name in params:
                    raise VPSError("Invalid or repeated filter. See command help.")
                params[name] = value
            data = ws._request("GET", ws.path + path.format(id=resource), params=params or None, timeout=45)
            if (data.get("catalogue", {}).get("organisation", ws.org) != ws.org
                    or data.get("organisation", ws.org) != ws.org):
                raise VPSError("Unexpected VPS workspace. Check --org.")
            output(ctx, data)


def redis_acl_pair():
    # Redis ACL requires a hex SHA-256 fingerprint of the exact wire token.
    # Generate 256 random bits here. Never derive one from a human passphrase.
    token = secrets.token_hex(32)
    return token, hashlib.sha256(token.encode("ascii")).hexdigest()


def database_credential(ctx, route, body):
    # Follow the dashboard's password formats. The verifier is the only
    # credential included in a build request. Save the password before sending.
    if route == "redis/" and "password_sha256" not in body:
        require_terminal(ctx)
        credential, body["password_sha256"] = redis_acl_pair()
    elif route == "postgres/" and "verifier" not in body:
        require_terminal(ctx)
        credential = secrets.token_urlsafe(30)
        salt = secrets.token_bytes(16)
        key = hashlib.pbkdf2_hmac("sha256", credential.encode("ascii"), salt, 4096)
        stored = hashlib.sha256(hmac.digest(key, b"Client Key", "sha256")).digest()
        server_key = hmac.digest(key, b"Server Key", "sha256")
        encoded = [base64.b64encode(value).decode("ascii") for value in (salt, stored, server_key)]
        body["verifier"] = "SCRAM-SHA-256$4096:{}${}:{}".format(*encoded)
    else:
        return
    typer.echo(f"Save the generated database password now. It is shown once.\n{credential}", err=True)
    if not typer.confirm("Have you saved the password?", default=False):
        raise VPSError("Database creation cancelled.")


def register_write(group, verb, method, route, keyed, fields):
    has_id = "{id}" in route
    help_text = f"Submit {route} using a JSON object. Accepted fields include {fields}."

    @group.command(verb, help=help_text)
    def write(ctx: typer.Context, file: str = FILE, org: Optional[str] = ORG, yes: bool = YES,
              resource: UUID = typer.Argument(...) if has_id else typer.Option(None, hidden=True),
              dry_run: bool = DRY, key: Optional[str] = KEY if keyed else typer.Option(None, "--idempotency-key", hidden=True)):
        with workspace(ctx, org) as ws:
            if not has_id and resource is not None:
                raise VPSError("This command does not take a resource UUID.")
            if key is not None and not keyed:
                raise VPSError("This operation does not support idempotency keys.")
            body = document(file, fields)
            path = route.format(id=resource)
            if dry_run:
                output(ctx, dict(dry_run=True, submitted=False, method=method, route=path,
                                        organisation=ws.org, fields=sorted(body), validated=["local_field_names"]))
                return
            confirm(ctx, ws, f"Submit {file} to {path}", yes)
            database_credential(ctx, path, body)
            request_id = (key or str(uuid4())) if keyed else None
            output(ctx, ws.write(path, body, method=method, key=request_id))


GROUP_HELP = {
    "fleet-map": "Map server locations.",
    "networks": "Inspect ranges and create private networks.",
    "firewall": "Read or apply a network firewall policy.",
    "gateways": "Inspect and create regional gateways.",
    "load-balancers": "Manage load balancers, domains and listeners.",
    "monitors": "Inspect, create or archive hosted monitor rules.",
    "policies": "Manage server and file share backup schedules and tags.",
    "applications": "Inspect, scale, deploy or roll back applications.",
    "background-services": "Inspect background service inventory.",
    "runners": "Inspect existing GitHub runners.",
    "pools": "Manage GitHub runner pools and view usage.",
    "postgres": "Manage PostgreSQL builds and upgrades.",
    "redis": "Manage private Redis instances.",
    "file-shares": "Manage NFS shares, clients and capacity.",
}
groups = {}
for _commands, _register in ((READS, register_read), (WRITES, register_write)):
    for _command, _spec in _commands.items():
        _group, _verb = _command.split()
        if _group not in groups:
            groups[_group] = typer.Typer(help=GROUP_HELP[_group], no_args_is_help=True)
            panel = "Networking" if _group in ("networks", "firewall", "gateways", "load-balancers") else "Hosted services"
            if _group in ("fleet-map", "monitors", "policies"):
                panel = "Fleet management"
            app.add_typer(groups[_group], name=_group, rich_help_panel=panel)
        _register(groups[_group], _verb, *_spec)


def require_terminal(ctx):
    from . import cli
    if cli._ctx(ctx).json_output or not (sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty()):
        raise VPSError("Use an interactive terminal without --json or redirection.")


@app.command("console", rich_help_panel="Backups and recovery")
def console(ctx: typer.Context, target: str, org: Optional[str] = ORG):
    """Open the recovery console. Press Ctrl+] to disconnect."""
    from . import cli
    with workspace(ctx, org) as ws:
        require_terminal(ctx)
        data = ws.read(target=target)
        row = cli._vps_find(data, target)
        if row.get("recovery_console") is not True:
            raise VPSError("Recovery console unavailable for this server or sign-in.")
        url = ("wss://m2m.dataplicity.com/m2m/" if ws.api.config.base_url == DEFAULT_BASE_URL
               else data["catalogue"]["capabilities"].get("private_ssh_url"))
        if not url:
            raise VPSError("No secure recovery relay was advertised for this gateway.")
        ws.api.ensure_fresh_access_token(skew_seconds=240)
        typer.echo("Opening recovery console. Press Ctrl+] to disconnect.", err=True)
        try:
            asyncio.run(cli._vps_session(ws, str(UUID(row["id"])), url, None, 90, console=True))
        except VPSError:
            raise
        except Exception:
            raise VPSError("Recovery console disconnected. Check your sign-in and server state.") from None


@app.command("recovery-policy", rich_help_panel="Backups and recovery")
def recovery_policy(ctx: typer.Context, target: str, org: Optional[str] = ORG,
                    reset: Optional[bool] = typer.Option(None, "--allow-reset/--deny-reset"),
                    replace: Optional[bool] = typer.Option(None, "--allow-key/--deny-key"),
                    key: Optional[str] = KEY, yes: bool = YES, dry_run: bool = DRY):
    """Show recovery consent. Owners can change password reset or SSH key replacement independently."""
    with workspace(ctx, org) as ws:
        row, path = server(ws, target)
        policy = row.get("credential_recovery_policy")
        if not policy:
            raise VPSError("Recovery policy unavailable for this server or sign-in.")
        if reset is None and replace is None:
            output(ctx, policy)
            return
        if policy.get("can_manage") is not True:
            raise VPSError("Only the owner can change recovery consent.")
        body = dict(expected_revision=row["desired_revision"], expected_policy_revision=policy["revision"],
                    reset_console_password=policy["reset_console_password"] if reset is None else reset,
                    replace_admin_ssh_key=policy["replace_admin_ssh_key"] if replace is None else replace)
        if dry_run:
            preview_target(ctx, ws, row, "recovery-policy", body)
            return
        confirm(ctx, ws, f"Change recovery consent for {row['name']} ({row['id']})", yes)
        output(ctx, ws.write(path + "credential-recovery-policy/", body, key=key or str(uuid4())))


def check_consent(row, operation):
    policy = row.get("credential_recovery_policy") or {}
    if policy.get("can_request") is not True or policy.get(operation) is not True:
        raise VPSError("Current recovery access and owner consent are required.")


def verify_identity(ws, challenge):
    from . import cli
    # Do not attach an existing bearer to primary verification or replace the
    # saved sign-in with any tokens returned by a non-recovery login.
    client = ApiClient(Config(base_url=ws.api.config.base_url, install_id=ws.api.config.install_id))
    email = ws.api.config.last_email or typer.prompt("Account email")
    body = dict(email=email, password=typer.prompt("Account password", hide_input=True),
                vps_credential_challenge=challenge)
    response = client.post("/api/token/", json_data=body)
    if not response.ok and cli._extract_error_code(response.data) == "mfa_required":
        if "TOTP" not in cli._mfa_available_types(cli._extract_mfa_payload(response.data)):
            raise VPSError("Retry with --browser to verify in the dashboard.")
        body.update(mfa_type="TOTP", mfa_code=typer.prompt("Authenticator code", hide_input=True))
        response = client.post("/api/token/", json_data=body)
    approval = response.data.get("approval") if response.ok and isinstance(response.data, dict) else None
    if not isinstance(approval, str) or not re.fullmatch(challenge + r"\.[A-Za-z0-9_-]{43}", approval):
        raise VPSError("Account verification failed or expired.")
    return approval


def preview_target(ctx, ws, row, action, body=None):
    output(ctx, dict(action=action, organisation=ws.org, server=row["id"], dry_run=True,
                     submitted=False, validated=["visible_target", "local_fields"], request=body or {}))


def browser_approval(url, challenge):
    import webbrowser
    if url.startswith("/"):
        typer.echo(f"Open this path on your trusted dashboard using the same account: {url}", err=True)
    else:
        typer.echo(f"Open {url} and review this request with the same account.", err=True)
        with suppress(webbrowser.Error, OSError):
            webbrowser.open(url)
    typer.echo(f"Paste this request code into the dashboard: {challenge}", err=True)
    proof = typer.prompt("Approval code from dashboard", hide_input=True)
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", proof):
        raise VPSError("Invalid approval code.")
    return challenge + "." + proof


def recover(ctx, org, target, operation, browser, dry_run, wait, timeout, fingerprint=None, key_file=None):
    with workspace(ctx, org) as ws:
        if not dry_run:
            require_terminal(ctx)
        row, path = server(ws, target, wait=wait and not dry_run, browser=browser and not dry_run)
        check_consent(row, operation)
        body = {"expected_revision": row["desired_revision"]}
        if key_file is not None:
            if fingerprint not in row.get("managed_ssh_key_fingerprints", []):
                raise VPSError("Select a managed fingerprint from dataplicity vps show.")
            body.update(expected_key_fingerprint=fingerprint, ssh_public_key=public_key(key_file))
        if dry_run:
            preview_target(ctx, ws, row, operation, body)
            return
        if browser:
            # Only auto-open the built-in dashboard. A custom Gateway cannot
            # choose the origin where the user completes account verification.
            origin = "https://www.dataplicity.com" if ws.api.config.base_url.rstrip("/") == DEFAULT_BASE_URL else ""
            url = f"{origin}/organisations/{ws.org}/servers?server={UUID(row['id'])}&cliRecovery=1"
        confirm(ctx, ws, f"{operation.replace('_', ' ')} on {row['name']} ({row['id']})", False)
        ws.api.ensure_fresh_access_token(skew_seconds=360)
        key = ("cli-browser-" if browser else "") + str(uuid4())
        endpoint = ws.path + path + "credential-recovery-challenge/"
        result = response_data(ws.api.request("POST", endpoint, headers={"Idempotency-Key": key},
                               json_data={"action": operation, "request": body}, allow_refresh=False))
        challenge = result["challenge"]
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge):
            raise VPSError("Invalid recovery challenge.")
        accepted = False
        try:
            expiry = datetime.fromisoformat(result["expires_at"].replace("Z", "+00:00")).timestamp()
            if result["method"] != "core_password" or expiry <= now():
                raise VPSError("Recovery verification unavailable or expired.")
            approval = browser_approval(url, challenge) if browser else verify_identity(ws, challenge)
            headers = {"Idempotency-Key": key, "X-VPS-Recovery-Token": approval}
            url = ws.path + path + operation.replace("_", "-") + "/"
            while now() < expiry:
                response = ws.api.request("POST", url, json_data=body, headers=headers, allow_refresh=False)
                if (response.status_code == 503 and isinstance(response.data, dict) and
                        response.data.get("detail") == "The enrolled account manager has not confirmed this request."):
                    sleep(2)
                    continue
                receipt = response_data(response)
                accepted = True
                result = {"id": row["id"], "operation_id": str(UUID(receipt["operation_id"]))}
                if wait:
                    wait_for(ctx, ws, result, timeout)
                    return
                output(ctx, result)
                return
            raise VPSError("Recovery verification expired. Check server history.")
        finally:
            if not accepted:
                with suppress(Exception):
                    ws.api.request("POST", endpoint + "cancel/", json_data={"challenge": challenge}, allow_refresh=False)


@app.command("reset-console-password", rich_help_panel="Backups and recovery")
def reset_password(ctx: typer.Context, target: str, org: Optional[str] = ORG, browser: bool = BROWSER,
                   dry_run: bool = DRY, wait: bool = WAIT, timeout: int = TIMEOUT):
    """Request a new console password after fresh account verification."""
    recover(ctx, org, target, "reset_console_password", browser, dry_run, wait, timeout)


@app.command("replace-admin-ssh-key", rich_help_panel="Backups and recovery")
def replace_key(ctx: typer.Context, target: str, fingerprint: str = typer.Option(..., "--fingerprint"),
                key_file: Path = typer.Option(..., "--public-key"), org: Optional[str] = ORG,
                browser: bool = BROWSER, dry_run: bool = DRY, wait: bool = WAIT, timeout: int = TIMEOUT):
    """Replace one managed key after fresh account verification."""
    recover(ctx, org, target, "replace_admin_ssh_key", browser, dry_run, wait, timeout, fingerprint, key_file)


@app.command("reveal-console-password", rich_help_panel="Backups and recovery")
def reveal(ctx: typer.Context, target: str, operation: UUID, org: Optional[str] = ORG):
    """Reveal the password once in the original recovery session."""
    with workspace(ctx, org) as ws:
        require_terminal(ctx)
        row, path = server(ws, target)
        check_consent(row, "reset_console_password")
        confirm(ctx, ws, f"Display the one-time password for {row['name']} on this terminal", False)
        response = ws.api.request("POST", ws.path + path + f"reset-console-password/{operation}/reveal/",
                                  json_data={}, allow_refresh=False)
        password = response_data(response)["password"]
        if not isinstance(password, str) or not password or not password.isprintable():
            raise VPSError("No usable password returned.")
        typer.echo(password)


def timestamp(value):
    try:
        instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if instant.tzinfo is None and len(value) != 10:
            raise ValueError()
        return instant if instant.tzinfo else instant.replace(tzinfo=timezone.utc)
    except ValueError:
        raise VPSError("Use YYYY-MM-DD (UTC) or a timestamp with timezone.") from None


def history(ws, target, *, after, since, until, action, status, limit):
    start, end = timestamp(since) if since else None, timestamp(until) if until else None
    if start and end and start >= end:
        raise VPSError("--since must be earlier than --until.")
    action_codes = {"start": "boot", "reset-console-password": "console_pw_reset",
                    "replace-admin-ssh-key": "replace_ssh_key"}
    statuses = ("applied", "succeeded") if status == "completed" else ((status or "").replace("-", "_"),)
    events, seen, first = [], set(), None
    while True:
        page = ws.history_page(target=target, **({"after": str(after)} if after else {}))
        if target not in (page["name"], page["id"]) or (first and page["id"] != first["id"]):
            raise VPSError("The server changed during history lookup.")
        first = first or page
        target = page["id"]
        for index, event in enumerate(page["recent_operations"]):
            when = timestamp(event["created_at"])
            if start and when < start:
                return first, events, None
            if end and when >= end:
                continue
            if action and event["action"] != action_codes.get(action, action.replace("-", "_")):
                continue
            if status and event["state"].replace("-", "_") not in statuses:
                continue
            events.append(event)
            if len(events) == limit:
                more = index + 1 < len(page["recent_operations"]) or page["next"]
                return first, events, event["operation_id"] if more else None
        if not page["next"]:
            return first, events, None
        cursor = str(UUID(page["next"]))
        if cursor in seen or cursor == str(after):
            raise VPSError("The Gateway repeated a history page.")
        seen.add(cursor)
        after = cursor


def wait_for(ctx, ws, receipt, timeout):
    from . import cli
    operation = str(UUID(receipt["operation_id"]))
    deadline = monotonic() + timeout
    last = None
    while True:
        remaining = deadline - monotonic()
        if remaining <= 0:
            output(ctx, dict(receipt, ok=False, state=last, timed_out=True,
                             detail=f"Still pending. Resume with dataplicity vps wait {operation}"))
            raise typer.Exit(3)
        try:
            result = ws.history_page(operation=operation, timeout=min(20, remaining))
            event, = result["recent_operations"]
            if event["operation_id"] != operation or result["id"] != receipt.get("id", result["id"]):
                raise VPSError("Unexpected VPS operation or server.")
            status = event["state"]
        except VPSRateLimit as exc:
            sleep(max(0, min(exc.seconds, deadline - monotonic())))
            continue
        except (VPSError, ValueError, KeyError, TypeError) as exc:
            output(ctx, dict(receipt, ok=False, detail=str(exc) if isinstance(exc, VPSError)
                             else "Invalid VPS operation response."))
            raise typer.Exit(1)
        if status in ("applied", "succeeded", "failed", "cancelled", "expired"):
            ok = status in ("applied", "succeeded")
            output(ctx, dict(receipt, ok=ok, id=result["id"], state=status, operation=event))
            if not ok:
                raise typer.Exit(1)
            return
        if status != last and not cli._ctx(ctx).json_output:
            typer.echo(f"{operation} — {cli._vps_operation_label(status)}", err=True)
        last = status
        sleep(max(0, min(3, deadline - monotonic())))


@app.command("wait", rich_help_panel="Inspect servers")
def resume_wait(ctx: typer.Context, operation: UUID, org: Optional[str] = ORG, timeout: int = TIMEOUT):
    """Wait for a submitted operation by UUID. Exit 3 if it is still pending."""
    with workspace(ctx, org) as ws:
        wait_for(ctx, ws, {"operation_id": str(operation)}, timeout)


@app.command("permissions", rich_help_panel="Inspect servers")
def permissions(ctx: typer.Context, target: Optional[str] = typer.Argument(None), org: Optional[str] = ORG):
    """Explain organisation grants and, optionally, actions on a specific server."""
    from . import cli
    with workspace(ctx, org) as ws:
        data = ws.read(permissions=True)
        grant = data.get("permissions")
        if not grant:
            raise VPSError("This Gateway does not report VPS permissions.")
        result = dict(grant, organisation=ws.org, features=data["catalogue"]["capabilities"])
        if target:
            row = cli._vps_find(data, target, archived=True, runners=True)
            result.update(server=row["id"], state=row["state"], actions=row["actions"],
                          recovery=row.get("credential_recovery_policy"),
                          private_ssh=row.get("private_ssh") is True, console=row.get("recovery_console") is True)
            reasons = {}
            for name in (*LIFECYCLE, "resize", "restore"):
                code = "boot" if name == "start" else name.replace("-", "_")
                if code in row["actions"]:
                    continue
                missing = grant["missing"].get("guest.install" if code == "repair_guest_lens" else code)
                if missing:
                    reason = "Requires " + ", ".join(missing)
                elif row.get("transient") and name in ("backup", "resize", "restore"):
                    reason = "Unavailable on transient guests"
                elif name == "restore" and not row.get("backups"):
                    reason = "No visible restore points"
                elif name == "resize" and row["state"] != "stopped":
                    reason = "Stop the server before resizing"
                elif row["desired_revision"] != row["observed_revision"]:
                    reason = "Guest has not confirmed the requested revision"
                else:
                    reason = "Not offered for the current guest state or host configuration"
                reasons[name] = reason
            result["unavailable"] = reasons
        output(ctx, result)
