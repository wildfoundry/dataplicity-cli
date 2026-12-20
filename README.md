# Dataplicity CLI

A command line interface for Dataplicity (OEM/developer workflows).

## Install

### macOS (no Python required)

Download the latest `.pkg` from [GitHub Releases](https://github.com/wildfoundry/dataplicity-cli/releases) and install it. It installs `dataplicity` into `/usr/local/bin`.

```
dataplicity --help
```

### macOS (Homebrew, recommended for devs)

```
brew tap wildfoundry/tap
brew trust --formula wildfoundry/tap/dataplicity-cli
brew install wildfoundry/tap/dataplicity-cli
dataplicity --help
```

### Windows (no Python required)

Install the signed x64 MSI from WinGet in PowerShell or Windows Terminal:

```powershell
winget install --id Wildfoundry.DataplicityCLI --exact
dataplicity --help
```

WinGet handles future upgrades and uninstall:

```powershell
winget upgrade --id Wildfoundry.DataplicityCLI --exact
winget uninstall --id Wildfoundry.DataplicityCLI --exact
```

The installer is machine-wide and may request administrator approval. If
WinGet is unavailable, download the latest signed `.msi` from
[GitHub Releases](https://github.com/wildfoundry/dataplicity-cli/releases).
Both install paths add `dataplicity.exe` to `PATH`; open a new terminal after
installation.

### Linux (no Python required)

Download the `.deb`, `.rpm`, or `.tar.gz` matching your CPU from
[GitHub Releases](https://github.com/wildfoundry/dataplicity-cli/releases).
Debian/Ubuntu use the `.deb`; Fedora, RHEL, and openSUSE use the `.rpm`. Other
distributions can unpack the tarball. Checksums are published next to each
artifact as `SHA256SUMS-linux-x86_64.txt` or `SHA256SUMS-linux-aarch64.txt`.

```sh
# Debian / Ubuntu
sudo apt install ./dataplicity-cli_<version>_amd64.deb

# Fedora / RHEL / openSUSE
sudo dnf install ./dataplicity-cli-<version>-1.x86_64.rpm

# Other Linux
tar -xzf dataplicity-cli-<version>-linux-x86_64.tar.gz
sudo install -m 0755 dataplicity-cli-<version>-linux-x86_64/dataplicity /usr/local/bin/dataplicity

dataplicity --help
```

Use the `arm64` / `aarch64` artifacts on ARM workstations. The packages install
`dataplicity` into `/usr/bin`. See [`docs/linux-release.md`](docs/linux-release.md)
for the supported distro and glibc range.

### Python (developer install)

If you do have Python available and prefer `pipx`:

```
pipx install dataplicity-cli
```

### macOS installer signing in CI

The Release workflow signs the direct-download package with MachineForest Ltd’s
Developer ID Installer identity and checks the trusted signature and publisher
before generating checksums. Configure `MAC_INSTALLER_P12_BASE64` (the encrypted
PKCS#12 identity encoded as base64) and `MAC_INSTALLER_P12_PASSWORD` in the
protected `release-signing` environment. A qualification-only run performs the
same check. A failed signing or verification step blocks publication.

## Quick start

Guided setup (recommended):

```
dataplicity setup
```

Quick health check:

```
dataplicity doctor
```

Set the API base URL if you are not using the default:

```
dataplicity config set --base-url https://gateway.dataplicity.com
```

Use HTTPS for remote API servers; HTTP is supported for loopback development.
Changing the saved server clears its previous authentication. A one-command
`--base-url` override uses no credentials saved for a different server; sign in
to the selected server before using protected commands. An override alone does
not overwrite the original configuration file.

Commands retain the sign-in they started with. If another process signs in or
out while a command is waiting, the older command stops using that session and
asks you to start again. Configuration updates use a private atomic file and a
short process lock; a delayed renewal cannot overwrite a newer sign-in. A lost
renewal response can be retried with the saved recovery identifier.

`dataplicity auth logout` clears saved credentials before contacting the server.
For a Core user login it revokes only that sign-in and its rotated credentials;
other apps/devices remain signed in. Use `dataplicity auth logout --everywhere`
to explicitly revoke all sign-ins on the account. That action exits unsuccessfully
if server revocation is unavailable or cannot be confirmed, even though local
credentials have been cleared. Neither action renews credentials to sign out. A delayed
reply cannot overwrite a replacement login. The CLI reports if server sign-out
could not be confirmed. Organisation API keys are only removed locally.
Server revocation requires the matching backend session-authority release;
an already-consumed refresh is accepted only as revocation proof.

Login with email/password:

```
dataplicity auth login --email you@example.com
dataplicity auth login --email you@example.com --mfa-code 123456
```

If the account uses MFA, pass `--mfa-code` for an authenticator app, or complete
security-key / MFA sign-in in the browser when the CLI opens a loopback login URL.

SSO login:

```
dataplicity auth sso --email you@example.com
```

On remote terminals, use `--no-open-browser` to open the printed sign-in link
on your workstation, then paste the final code/state callback when prompted.
The CLI keeps its PKCE verifier locally and exchanges the code at the configured
HTTPS identity origin. Browser callbacks contain no access or refresh tokens.
This login flow requires the coordinated native-code backend/frontend release.

Use an organisation API key:

```
dataplicity auth api-key
```

Show organisation:

```
dataplicity org show
```

List developer devices:

```
dataplicity devices list
```

Short alias:

```
dataplicity devices ls
```

Top-level shortcut:

```
dataplicity ls
```

Open a terminal:

```
dataplicity devices terminal <device-hash>
```

Run one command and capture output:

```
dataplicity devices run <device-hash> --command "uname -a"
```

Long-running command with no timeout:

```
dataplicity devices run <device-hash> --command "tail -f /var/log/syslog" --no-timeout
```

If you omit `<device-hash>`, the CLI now shows an interactive picker.

Top-level shortcut:

```
dataplicity connect
```

Forward device port 22 to local port 2022:

```
dataplicity devices port-forward <device-hash> --remote-port 22 --local-port 2022
```

Read a file relative to the device remote-file root, normally `/home/dataplicity/remote`:

```
dataplicity devices remote-file <device-hash> --path logs/app.log --output ./app.log
```

Output JSON for scripting:

```
dataplicity --json org show
```

List endpoint monitors:

```
dataplicity endpoint-monitors list
```

Inspect user impact:

```
dataplicity user-impact list --unresolved-only
```

Run a fleet job:

```
dataplicity fleet-jobs run --data '{"prompt":"System information","device_hashes":["abc123"],"command":"uname -a"}'
```

Query logs:

```
dataplicity logging list --device <device-hash> --level error --since 4h
```

Discover web-style path filters for logs:

```
dataplicity logging path-map
```

Search logs across your org:

```
dataplicity logging list --search timeout --since 30m
```

Log output is client-truncated for safety (defaults to 150 recent lines when unfiltered, max 1000 records per request, long fields abbreviated).

Show your current session and fleet summary:

```
dataplicity whoami
```

Install shell completion:

```
dataplicity --install-completion
```

## Private VPS access (internal preview)

Sign in with your usual Dataplicity account. For an SSO organisation, run
`dataplicity auth sso`. The available builds depend on your organisation,
permissions and capacity.

```sh
dataplicity vps options
dataplicity vps create web-01 --public-key ~/.ssh/id_ed25519.pub
dataplicity vps list
dataplicity vps history web-01
dataplicity ssh web-01
```

See the [VPS command guide](docs/vps.md) for server actions, backups, recovery,
networking, monitoring, hosted applications, databases, shares and runner pools.
Use `dataplicity vps permissions web-01` to check current access. Preview
a lifecycle command with `--dry-run` or track it with `--wait`. A wait timeout
returns exit code 3. Resume with `dataplicity vps wait OPERATION_UUID` on
gateways that support operation lookup.

Repeat `--public-key` for up to ten distinct Ed25519 public keys. Use
`--transient` for a disposable guest without backups or resize on a supported
placement. If several builds match, choose
one at the prompt. The CLI waits for the server to report a running state.
If the wait times out, check `dataplicity vps list` before submitting another build.

History and SSH request one server at a time. The CLI remembers the signed-in
organisation identifier for five minutes for history and up to a day for
production SSH within that login. The service checks access on every request.
The CLI never caches a server address, SSH grant or session for reuse. Pass `--org HASH` to select the organisation explicitly.

History shows operations in local time, newest first. Use `--all` to require
complete paging support, or narrow the results with `--since`, `--until`,
`--action`, `--status` and `--limit`. Older gateways show the latest ten events. A host
can pick up a request before the server is ready. If the CLI shows “Awaiting
confirmation”, check history again before submitting another request. Use
`dataplicity --json vps history web-01` for the original timestamps and statuses.

If the guest is running but Lens setup failed, history shows when you can run
`dataplicity vps retry-setup web-01`. This resumes setup on the existing guest.
The private address becomes available once the host confirms setup.

On a server enabled for private SSH, Dataplicity authorises the private connection
and your local OpenSSH client authenticates to the guest as `vmadmin`. No Connector
or public SSH port is required. Verify the guest host key on first connection.
For the default account, the CLI selects `~/.ssh/id_ed25519_dataplicity` when
the adjacent public key matches a managed fingerprint on the VPS.
Use `dataplicity ssh user@web-01 -i ~/.ssh/my_key` for a different account or
identity. You can also use the server UUID. Sessions expire after at most 15
minutes. Run the same command to reconnect.

## Shortcuts for Tailscale users

| Familiar command | Dataplicity shortcut |
| --- | --- |
| `tailscale status` | `dataplicity status` lists managed devices. Use `dataplicity --json status` for scripts. |
| `tailscale netcheck` | `dataplicity netcheck` checks the CLI's gateway connectivity and authentication. |
| `tailscale ping gateway` | `dataplicity ping HASH` waits for a reply from the device's agent terminal. The elapsed time includes opening the session. |
| `tailscale ssh user@gateway` | `dataplicity ssh USER@HASH` opens a tunnel to the device's SSH server and uses the Linux account's normal SSH authentication. |

Use the device hash (the **Serial** column in `dataplicity status`) in place of `HASH`. The ping needs terminal permission and checks the agent path. Use `dataplicity connect HASH` for an interactive agent terminal. The SSH shortcut also accepts `dataplicity ssh HASH --user USER` and all `devices ssh` options.

## Notes

- Secrets are never printed to stdout.
- `--json` outputs raw response data where available.
- The CLI is designed for OEM/developer access, not end users.

## Maintainers

- Releases publish a macOS tarball (`dataplicity-cli-<version>-macos-universal2.tar.gz`) for Homebrew consumption.
- The `Update Homebrew tap` workflow opens a PR in your tap repo after each published release.
- Configure a repository secret named `HOMEBREW_TAP_TOKEN` (PAT with repo write access to your tap repository) to enable that automation.
- Configure repository variables to target your tap:
  - `HOMEBREW_TAP_REPOSITORY` (example: `your-org/homebrew-tap`)
  - `HOMEBREW_FORMULA_NAME` (default: `dataplicity-cli`)
- You can also override tap settings per manual run using workflow inputs `tap_repository` and `formula_name`.
- The `Update WinGet package` workflow publishes new `.msi` releases to WinGet using `Wildfoundry.DataplicityCLI`.
- Configure a repository secret named `WINGET_TOKEN` (classic PAT with `public_repo`) and ensure your account has a fork of `microsoft/winget-pkgs`.
- WinGet automation updates existing manifests; if this package is not yet in WinGet, submit the first manifest for the current release, then subsequent releases are automated.
- Follow [`docs/windows-release.md`](docs/windows-release.md) before tagging a Windows release or submitting its first WinGet manifest.
- Releases publish Linux `.deb`, `.rpm`, and `.tar.gz` artifacts for x86_64 and aarch64, plus `SHA256SUMS-linux-*.txt`.
- Follow [`docs/linux-release.md`](docs/linux-release.md) before tagging a Linux release.
