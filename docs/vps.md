# Managing private servers

Run `dataplicity auth login` or `dataplicity auth sso` with the account you use for Servers.
Every command uses that user's Gateway session. Organisation API keys cannot
perform VPS operations. Append `--org HASH` to select an organisation explicitly.
The Gateway checks the sign-in, organisation, grant, feature availability and
resource permissions on each request.

## Start with one server

```sh
dataplicity vps list
dataplicity --json vps show web-01
dataplicity vps history web-01
dataplicity vps usage web-01
dataplicity vps logs web-01
dataplicity vps logs web-01 --source
dataplicity ssh web-01
```

Use a name or UUID. If names overlap, use the UUID. `show` reports permitted
actions, current and desired revisions, available sizes, restore points and
recovery consent when visible. `workspace` includes build and network information.
Use `dataplicity vps permissions` to see the current role and grants. Add a server
name for available actions and reasons why others are unavailable. Access can
change after inspection. Each operation still goes through normal admission.

## Search a large fleet

```sh
dataplicity vps list --name web --state running
dataplicity --json vps list --page
dataplicity --json vps list --after "$CURSOR"
dataplicity vps history web-01 --since 2026-01-01 --until 2026-02-01 --status failed
dataplicity --json vps history web-01 --action reboot --limit 20
dataplicity --json vps history web-01 --action reboot --limit 20 --after "$CURSOR"
```

Inventory follows all pages automatically. Use `--page` or `--after` for one page
at a time. Keep the same filters and use the JSON `next` cursor until it is null,
even when a page has no matches. Each inventory page contains up to 100 records
before filtering. Name matching ignores case. State matching is exact.
If the Gateway rate-limits inventory or paged history, the CLI can pause once
per page for the requested delay of up to 60 seconds. Operation waits count
this delay against the timeout. Rate limits never trigger a write retry.
`fleet-map list` supports separate paging through location markers.

History is newest first. The CLI filters the server's pages locally. Dates use
UTC midnight or a timestamp with an explicit timezone. The start is inclusive
and the end exclusive. The status `completed` matches both `succeeded` and
`applied`. `--limit` counts matching events. Use `--all` to require
paged history with operation IDs. Older gateways can return up to ten recent
events for plain `history`. They cannot serve filtered or paged history.

For a new server, check `vps options` and use `vps create NAME`. Supply
`--network`, `--size`, `--image` or `--template` to select one build. Creation waits
for readiness unless you supply `--no-wait`.

## Change a server

The following commands take a server name or UUID after the command.
The CLI reads the latest state, checks the advertised action and sends the
current revision. Review the organisation and target at the prompt. Use
`--yes` for the changes below when running non-interactively or with `--json`.

| Command | Effect |
| --- | --- |
| `start`, `shutdown`, `reboot` | Change the guest power state. |
| `hard-reset` | Force a reset, which can lose unsaved work. |
| `refresh-ip` | Request an updated private address observation. |
| `backup` | Request a backup where available. |
| `resize` | Supply `--size CLASS` from the stopped guest's `resize_classes`. |
| `restore` | Supply `--backup UUID --name NEW_NAME` to build a separate guest. |
| `release-sandbox` | Release a restored guest from isolation. Check it before connecting it to the network. |
| `decommission` | Retire an eligible guest or runner with the retained disk disposition. |
| `install-logs`, `repair-guest-lens` | Request guest logging setup or repair an existing installation. Additional permissions apply. |

Use `vps retry-setup NAME` for the specific failed Lens setup described in
`history`. This existing retry command acts immediately on an eligible guest.

```sh
dataplicity vps backup web-01
dataplicity vps history web-01
dataplicity vps backups web-01
dataplicity vps restore web-01 --backup "$BACKUP_ID" --name web-recovery
dataplicity vps show web-recovery
```

## Preview and track a change

```sh
dataplicity vps shutdown web-01 --dry-run
dataplicity --json vps shutdown web-01 --yes --wait --timeout 120
dataplicity --json vps wait "$OPERATION_ID" --timeout 600
```

A dry run never submits the change. For creation and server lifecycle actions
the CLI checks the current catalogue or permitted actions. The Gateway checks
the grant, request fields and, for an existing server, the target revision.
This does not reserve capacity or guarantee success. Logging setup previews
also check access to logs and installation. Recovery previews check the
visible policy and local fields without starting verification.
File-based previews check JSON and top-level field names locally. They do not
validate resource permissions, nested settings or capacity. Read `validated`
in the JSON output for the actual checks performed.

A receipt reports submission. Add `--wait` to follow that exact operation for
lifecycle actions, setup retries, logging installation and credential changes.
Use `vps wait UUID` to resume without submitting a second request. Creation
waits for guest readiness by default. A resumed wait checks the operation
result only. Use `show` to verify the current address and observed state.
Use the same `--org` throughout. A gateway without operation lookup rejects
the optional wait before the CLI submits the change.

| Exit | Meaning |
| --- | --- |
| 0 | The requested command completed. Without a wait, this can mean accepted. |
| 1 | The request was denied, failed, or its result could not be verified. |
| 2 | Invalid command syntax or arguments. |
| 3 | The wait expired. Check the operation before retrying. |

After a timeout, inspect the resource before
trying again. For commands with `--idempotency-key`, set a unique key before
submitting if you need to correlate a retry. Reuse it only for the identical
target, revision and request. Refresh the inventory after a revision conflict.

## Recovery

`vps console NAME` opens the live recovery console when allowed. Press Ctrl+]
to leave. A custom Gateway must advertise a secure relay. Loss of the session
or denial of a renewal closes the connection.

```sh
dataplicity vps recovery-policy web-01
dataplicity vps recovery-policy web-01 --deny-reset --allow-key
dataplicity vps replace-admin-ssh-key web-01 --fingerprint "$OLD_FINGERPRINT" --public-key ~/.ssh/id_ed25519.pub
```

Only the owner can change consent. Use `--allow-reset` or `--deny-reset` for
console passwords and `--allow-key` or `--deny-key` for key replacement. Omitted
settings keep their current value. A recovery request also requires a current
recovery grant, an eligible guest and fresh account verification. Use a managed
fingerprint from `show`. The CLI prompts for your account password and an
authenticator code when required. Some sign-in methods cannot perform fresh
password verification.

For a security key, add `--browser` to either recovery command, for example
`dataplicity vps reset-console-password web-01 --browser`. Sign in to the
official dashboard with the same account. With a custom Gateway, open the
displayed path on your own trusted dashboard. Paste the terminal request code,
check the action, server UUID and any key fingerprints, then complete account
verification. Paste the short-lived approval code into the original terminal.
Never share either code. Only the original session can submit the change.
Browser verification requires a matching dashboard and Gateway release.

Run `vps reset-console-password NAME` and save the operation UUID. After the
host confirms the change, run `vps reveal-console-password NAME OPERATION_UUID`
in the same sign-in. The password can be displayed once. Use a private,
unrecorded terminal. Console access, fresh verification and password reveal
require a terminal and reject JSON mode and redirection.

## Networks and hosted services

Run `dataplicity vps GROUP COMMAND --help` for each command's options and
accepted fields. `show`, `update`, `firewall apply` and the two tag commands
take a resource UUID. Use `-p NAME=VALUE` for the listed read filters.
For writes use `--file PATH` or pipe a JSON object with `--file - --yes`.
The Gateway validates the selected offer, policy, revisions and access.

| Group | Commands and filters |
| --- | --- |
| `fleet-map` | `list` accepts `after` from the previous page's `next`. |
| `networks` | `list`, `ranges` with optional `after`, `create` |
| `firewall` | `show`, `apply` |
| `gateways` | `list` with optional `window`, `create` |
| `load-balancers` | `list`, `create`, `domain`, `configure` |
| `monitors` | `list` accepts `target`, `rule`, `offset` and `discover=1`. Use `save` to create or archive. |
| `policies` | `servers`, `shares`, `set-servers`, `set-shares`, `tag-server`, `tag-share` |
| `applications` | `list` with optional `target`, `apply` |
| `background-services` | `list` |
| `runners` | `list`, `show`. Create new capacity through pools. |
| `pools` | `list` accepts `github=check`. `show` accepts `history=usage`. Use `create` or `update` for changes. |
| `postgres`, `redis`, `file-shares` | `list`, `show`, `create`, `update`. Database details accept `window=30m`, `window=24h` or `window=7d`. |

### Review a firewall change

```sh
dataplicity --json vps firewall show "$NETWORK_ID" |
  jq '{expected_revision: .revision, baseline_digest, policy}' > firewall.json
# Edit and review the policy before applying it.
dataplicity vps firewall apply "$NETWORK_ID" --file firewall.json
```

For network creation select a region, address space, current address-space
revision, environment and private subnet from `networks list`. To create a
gateway supply `region_id`. To create a load balancer supply `network_id`.
For a domain include `appliance_id` with either `private_name` or both
`hostname` and `verify`. Configure listeners with the current hostname
generation, service revision and target UUIDs.

### Change schedules and monitor rules

```sh
dataplicity --json vps policies servers |
  jq '{revision, default, policies}' > schedules.json
# Review the complete replacement set, including fallback and tag rules.
dataplicity vps policies set-servers --file schedules.json
```

For server tags send `revision` from the matching policy resource plus `tags`.
For share tags send `previous_tags` and `tags`. For a monitor supply a new
UUID as `id`, a `name`, a hosted `kind` and optionally a server UUID as
`target`. Archive with the existing `id` and `"archive": true`.

### Manage applications and services

```sh
dataplicity vps applications list -p target=web
dataplicity vps applications apply --file scale.json
```

For example, if the current generation is 7, `scale.json` could contain

```json
{"name":"web","generation":7,"action":"scale","desired":3}
```

For `deploy` and `rollback` supply the release ID as `release` in place of
`desired`. For `policy` supply `mode` and `policy`. For runner pools use
`target`, `network_id` and the `runner_size` ID from an available site along
with `name` and `max_runners`. An update can pause the pool with `{"enabled":false}`.

PostgreSQL creation takes `name` and an available `offer` UUID. For Redis use
`name`, `network_id`, `availability` set to `single`, `memory_mib` and a `clients`
array of server UUIDs. In a private interactive terminal, the CLI generates
and shows a password once before submission. Save it when prompted. Only
the verifier is sent. For automation supply the PostgreSQL SCRAM-SHA-256
`verifier` with 4096 iterations and a 16-byte salt, or the Redis
`password_sha256` as lowercase hex. Protect these files. Never put a plaintext
password in a request document.

A PostgreSQL upgrade takes `target_major` and a future timestamp with timezone
in `preferred_start`. File share creation uses `size_gib`, `tags` and
`clients` entries with `server_id` and `access` of `ro` or `rw`, alongside
the name, network ID and single availability. To grow Redis or NFS, send
the new capacity and current `revision`. To rename, send `previous_name`
and `name`. Include `clients` and `revision` together to update client access.
