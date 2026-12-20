# Dataplicity MCP

Use the CLI to connect a local MCP client with your Dataplicity account. The
connector uses the same saved sign-in, token refresh, role and device access as
other CLI commands. Your MCP client needs support for stdio servers.

## Sign in

In a terminal, run `dataplicity auth login` and complete any MFA challenge.
If your organisation uses SSO, run the following command and finish signing in
through your browser.

```sh
dataplicity auth sso --email you@example.com
```

Check that your Gateway supports signed-in MCP and inspect its current tools.

```sh
dataplicity mcp tools
dataplicity mcp call get_fleet_overview
dataplicity mcp call list_devices --arguments '{"online":false,"limit":10}'
```

The CLI prints the server's JSON result. Use `mcp tools --cursor VALUE` if a
catalogue response includes `nextCursor`. A failed tool call exits with a
nonzero status. If the connection drops during a change, check the target
before retrying.

## Connect your MCP client

Add the following entry to your client's MCP configuration. Use the full path
to the CLI executable if your desktop client cannot find it.

```json
{
  "mcpServers": {
    "dataplicity": {
      "command": "dataplicity",
      "args": ["mcp", "serve"]
    }
  }
}
```

Restart the client and ask it to summarise the fleet and identify offline
devices. For an alert, try the `fleet_health_review` prompt or use
`diagnose_device` with the device hash from `list_devices`.

The connector uses the saved CLI account at startup. Restart it after changing
accounts. If you sign in with a separate configuration, put
`"--config", "/path/to/config.json"` before `"mcp"` in the argument list.
Keep tokens and passwords out of the client configuration and chat.

## Control changes

The connector starts read-only. Only enable writes for a trusted client.
Adding `"--allow-writes"` after `"serve"` lets that client request changes
including opening remote access, pausing monitors and cancelling jobs.
Your account permissions still apply. Configure the client to request approval
for each change and confirm the target before proceeding.

For one change from the terminal, use `dataplicity mcp call TOOL --arguments JSON
--allow-writes`. The option only applies to that invocation.

For unattended automation, connect directly to the hosted Streamable HTTP
endpoint at `https://mcp.dataplicity.com/mcp` with a scoped organisation key.
Start with `mcp:read`. The interactive CLI connector requires a user sign-in.
