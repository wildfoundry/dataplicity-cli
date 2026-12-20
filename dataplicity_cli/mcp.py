"""Stateless MCP transport over the CLI's existing authenticated Gateway client."""

import json
import sys

from .api import ApiClient

MAX_REQUEST_BYTES = 65536


def _error(identifier, code, message):
    return {"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": message}}


def _invalid_number(value):
    raise ValueError("Invalid JSON number")


def parse_object(raw):
    value = json.loads(raw, parse_constant=_invalid_number)
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    json.dumps(value, allow_nan=False)
    return value


def exchange(api: ApiClient, message: dict, *, allow_writes: bool):
    """Only this process chooses the destination, credentials and write mode."""
    identifier = message.get("id")
    if (message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str)
            or type(identifier) not in (int, str)):
        return _error(None, -32600, "Invalid request")
    envelope = {"request": message, "allow_writes": allow_writes}
    if len(json.dumps(envelope, allow_nan=False)) > MAX_REQUEST_BYTES:
        return _error(identifier, -32600, "Request exceeds 64 KiB")
    response = api.request("POST", "/api/mcp/", json_data=envelope, timeout=60)
    data = response.data
    if (response.ok and isinstance(data, dict) and data.get("jsonrpc") == "2.0"
            and type(data.get("id")) is type(identifier) and data["id"] == identifier
            and ("result" in data) != ("error" in data)
            and isinstance(data.get("result", data.get("error")), dict)):
        return data
    if response.status_code == 404:
        reason = "This Gateway does not support signed-in MCP."
    elif response.status_code in (401, 403):
        reason = "Access denied. Check your permissions or sign in again and restart the connector."
    else:
        reason = "No valid Gateway reply. Check your connection and saved account. Verify any changes before retrying."
    return _error(identifier, -32000, reason)


def serve(api: ApiClient, *, allow_writes: bool):
    """Read one JSON-RPC object per UTF-8 line. Only replies go to stdout."""
    stream = sys.stdin.buffer
    while True:
        line = stream.readline(MAX_REQUEST_BYTES + 1)
        if not line:
            break
        if len(line) > MAX_REQUEST_BYTES:
            while line and not line.endswith(b"\n"):
                line = stream.readline(MAX_REQUEST_BYTES + 1)
            reply = _error(None, -32600, "Request exceeds 64 KiB")
        else:
            try:
                message = parse_object(line.decode("utf-8"))
                # Stateless exchanges have no subscriptions or server requests.
                if "id" not in message and isinstance(message.get("method"), str):
                    continue
                reply = exchange(api, message, allow_writes=allow_writes)
            except (ValueError, RecursionError):
                reply = _error(None, -32700, "Invalid JSON object")
        print(json.dumps(reply, separators=(",", ":")), flush=True)
