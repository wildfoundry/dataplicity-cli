"""Internal VPS workspace. Placement and permissions always come from Gateway."""
from __future__ import annotations

import base64
import re
import time
from pathlib import Path
from uuid import UUID


class VPSError(RuntimeError):
    pass


class VPSRateLimit(VPSError):
    def __init__(self, seconds):
        self.seconds = seconds
        super().__init__(f"VPS rate limit reached. Try again in {seconds} seconds.")


class SSHAdmissionBusy(VPSError):
    """Gateway rejected setup before issuing a session or binding the relay."""


_WORKSPACE_BUSY = "The VPS workspace is busy. Try again."
_IDENTITY_BUSY = "Account identity state is busy. Retry this operation."


def public_key(path: Path) -> str:
    try:
        with path.expanduser().open("rb") as source:
            raw = source.read(4097).strip()
    except OSError:
        raise VPSError(f"Could not read {path}. Supply an Ed25519 .pub file with --public-key.") from None
    fields = raw.split(maxsplit=2)
    if (len(raw) <= 4096 and len(fields) >= 2 and fields[0] == b"ssh-ed25519"
            and b"\n" not in raw and b"\r" not in raw and b"PRIVATE KEY" not in raw
            and re.fullmatch(rb"[A-Za-z0-9+/]{68}", fields[1])
            and base64.b64decode(fields[1]).startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20")):
        return "ssh-ed25519 " + fields[1].decode("ascii")
    raise VPSError("Supply one Ed25519 public key (.pub). Never submit a private key.")


def builds(catalogue, *, transient=False):
    networks = {n["id"]: n for n in catalogue["networks"] if n["status"] == "ready"}
    templates = {t["id"] for t in catalogue["templates"] if t["kind"] == "server"}
    for size in catalogue["sizes"]:
        if transient and size.get("transient_supported") is not True:
            continue
        if size["available"] is not True or "runner_registration" in size:
            continue
        # The API returns one exact placement tuple per catalogue row.
        network_id, = size["network_ids"]
        template, = size["template_ids"]
        image, = size["image_ids"]
        net = networks.get(network_id)
        if not net or net["region_id"] != size["region_id"] or template not in templates:
            continue
        yield dict(network_id=network_id, region_id=net["region_id"], environment=net["environment"],
                   expected_network_revision=net["revision"], template=template, image=image,
                   instance_class=size["id"], catalogue_digest=catalogue["digest"])


def response_data(response, operation="VPS request"):
    if not response.ok or not isinstance(response.data, dict):
        if response.status_code == 429 and response.retry_after:
            raise VPSRateLimit(response.retry_after)
        if response.status_code == 0:
            # Never print arbitrary exception text, headers or response bodies.
            if response.text == "The saved account changed. Start this command again.":
                raise VPSError(response.text)
            if response.text == "The API request timed out.":
                raise VPSError(f"{operation} timed out waiting for the Dataplicity API.")
            raise VPSError(f"{operation} failed before the Dataplicity API returned a response.")
        detail = response.data.get("detail") if isinstance(response.data, dict) else None
        raise VPSError(detail if isinstance(detail, str) else {
            401: "Sign in again with dataplicity auth login or dataplicity auth sso.",
            403: "VPS permission denied. Check your organisation and access grant.",
            404: "VPS access is unavailable for this organisation or environment.",
            409: "Availability changed. Refresh with dataplicity vps options.",
        }.get(response.status_code, f"{operation} failed (HTTP {response.status_code})."))
    return response.data


class Workspace:
    def __init__(self, api, org):
        if not re.fullmatch(r"[a-fA-F0-9]{64}", org):
            raise VPSError("Select the organisation with --org HASH.")
        self.api = api
        self.org = org
        self.path = f"/api/vps/organisations/{org}/"

    def _request(self, method, path, **kwargs):
        # Gateway rolls back a busy workspace transaction before returning this
        # conflict. Keep the original placement digest, body and idempotency key.
        # Never retry a stale catalogue, transport error or ambiguous result.
        renewal = method == "POST" and path.endswith("/recovery/") and kwargs["json_data"]["mode"] == "renew"
        params = kwargs.get("params") or {}
        targeted = renewal or (method == "GET" and bool({"target", "operation"}.intersection(params)))
        deadline = time.monotonic() + kwargs.get("timeout", 20)
        for delay in (0, 0.4, 1, 2):
            if delay and targeted:
                remaining = deadline - time.monotonic() - delay
                if remaining < 1:
                    break
                kwargs["timeout"] = remaining
            if delay:
                time.sleep(delay)
            response = self.api.request(method, path, **kwargs)
            # Allow a single rate-window pause per read. Operation waits own
            # their deadline and interactive connection setup must stay fast.
            if (response.status_code == 429 and method == "GET" and response.retry_after
                    and (not targeted or (params.get("view") == "history" and "operation" not in params))):
                time.sleep(response.retry_after)
                response = self.api.request(method, path, **kwargs)
                break
            detail = response.data.get("detail") if isinstance(response.data, dict) else None
            workspace_busy = response.status_code == 409 and detail == _WORKSPACE_BUSY
            read_busy = ((renewal or method == "GET") and response.status_code == 503
                         and detail == _IDENTITY_BUSY)
            if not (workspace_busy or read_busy):
                break
        label = "SSH" if (kwargs.get("json_data") or {}).get("transport") == "ssh" else "Recovery console"
        return response_data(response, f"{label} renewal" if renewal else
                             "VPS lookup" if method == "GET" else "VPS request")

    def read(self, timeout=45, *, inventory=False, target=None, permissions=False, after=None, single_page=False):
        params = {"view": "servers"} if inventory or target is not None else {}
        if target is not None:
            params["target"] = target
        if permissions:
            params["permissions"] = "1"
        if after:
            params["after"] = str(after)
        seen = {str(after)}
        result = None
        while True:
            data = self._request("GET", self.path + "workspace/", timeout=timeout, params=dict(params) or None)
            if data["catalogue"]["organisation"] != self.org or not isinstance(data["servers"], list):
                raise VPSError("Unexpected VPS workspace. Check --org.")
            if "server_next" not in data and ("after" in params or single_page or
                    (target is None and len(data["servers"]) >= 100)):
                raise VPSError("This Gateway does not support server paging.")
            if result is None:
                result = data
            else:
                result["servers"].extend(data["servers"])
                result["server_next"] = data["server_next"]
            cursor = data.get("server_next")
            if single_page or not cursor or target is not None:
                return result
            cursor = str(UUID(cursor))
            if cursor in seen:
                raise VPSError("The Gateway repeated a server page. Refresh the inventory.")
            seen.add(cursor)
            params["after"] = cursor

    def history_page(self, *, timeout=45, **filters):
        result = self._request("GET", self.path + "workspace/", timeout=timeout,
                               params={"view": "history", **filters})
        if (result.get("organisation") != self.org or not isinstance(result.get("recent_operations"), list)
                or "next" not in result):
            raise VPSError("Operation lookup unavailable. Check the organisation and Gateway version.")
        return result

    def preview(self, action, body, key, server=None):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", key):
            raise VPSError("Invalid idempotency key.")
        result = response_data(self.api.request("POST", self.path + "preview/",
            json_data=dict(action=action, server=server, body=body), headers={"Idempotency-Key": key}))
        checks = ["grant", "request_fields"] + (["target_revision"] if server else [])
        if result.get("action") != action or result.get("validated") != checks:
            raise VPSError("Gateway could not validate this preview.")
        return dict(dry_run=True, organisation=self.org, server=server, action=action, request=body,
                    validated=result["validated"], submitted=False)

    def write(self, route, body, *, method="POST", key=None):
        headers = {}
        if key is not None:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", key):
                raise VPSError("Invalid idempotency key.")
            headers["Idempotency-Key"] = key
        # A number of settings endpoints do not implement idempotency. Never
        # replay these writes on a conflict or an ambiguous transport failure.
        response = self.api.request(method, self.path + route, json_data=body, headers=headers)
        if response.ok and response.status_code == 204:
            return {"ok": True}
        result = response_data(response)
        return dict(result, idempotency_key=key) if key else result

    def create(self, selection, name, keys, request_id, *, dry_run=False):
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", name):
            raise VPSError("Use up to 48 lowercase letters, digits or dashes, starting with a letter.")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", request_id):
            raise VPSError("Invalid idempotency key.")
        # Creation authority ends with the initiating access token. Give the
        # host time to claim the build even after a long catalogue request.
        body = dict(selection, name=name, ssh_public_keys=[keys] if isinstance(keys, str) else keys)
        if dry_run:
            return self.preview("create", body, request_id)
        self.api.ensure_fresh_access_token(skew_seconds=180)
        return self._request("POST", self.path + "servers/", json_data=body, headers={"Idempotency-Key": request_id})

    def channel(self, server, mode, *, setup_timeout=25, console=False, **fields):
        if not console:
            fields["transport"] = "ssh"
        path = self.path + ("ssh/" if server is None and mode == "open" else f"servers/{UUID(server)}/recovery/")
        if mode == "renew":
            # A renewal may retry a known rollback within its existing budget.
            # Never repeat an open or close, or extend a denied lease.
            # Renew every 10s on a 45s lease. Leave room for a slow
            # controller and retain margin before the relay must close.
            return self._request("POST", path, timeout=25,
                json_data=dict(mode=mode, **fields))
        response = self.api.request("POST", path, timeout=setup_timeout if mode == "open" else 8,
            json_data=dict(mode=mode, **fields))
        if mode == "open" and isinstance(response.data, dict):
            detail = response.data.get("detail")
            if (response.status_code, detail) in ((409, _WORKSPACE_BUSY), (503, _IDENTITY_BUSY)):
                raise SSHAdmissionBusy(detail)
        label = "Recovery console" if console else "SSH"
        return response_data(response, f"{label} setup" if mode == "open" else f"{label} close")


def running(row):
    return (row.get("state") == "running" and row.get("network_attached") is True
            and bool(row.get("address")) and row.get("observed_revision") == row["desired_revision"])


def check_build(row, operation):
    if row.get("operation_id") != operation:
        raise VPSError("The VPS operation changed. Check dataplicity vps list.")
    status = row.get("operation_state")
    if status in ("failed", "cancelled", "expired") or row["state"] in ("unavailable", "failed"):
        raise VPSError(f"Build {operation} failed ({row.get('operation_error') or status}).")
    return status in ("applied", "succeeded") and running(row)
