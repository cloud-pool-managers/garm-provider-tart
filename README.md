# garm-provider-tart

A [GARM](https://github.com/cloudbase/garm) external provider that runs
**ephemeral macOS GitHub Actions runners as [Tart](https://tart.run) VMs** on
one dedicated Apple-silicon Mac, driven over SSH from the GARM host.

- One cloned VM per runner, deleted when GARM deletes the instance.
- Runner registration is JIT/ephemeral, from the parameters GARM hands the
  provider (metadata URL, callback URL, instance token, runner download).
- At most **2 concurrent macOS VMs per Mac** (Apple's macOS licence). The cap
  is enforced in code, across provider processes (a file lock); a third
  `CreateInstance` is refused with a `NoCapacityError`.
- SSH host key is **pinned** (`StrictHostKeyChecking=yes`, a dedicated
  `known_hosts`, never `accept-new`); the SSH user is a dedicated unprivileged
  account.
- Every bootstrap field coming from GARM is treated as untrusted: allow-list
  validation, no shell metacharacters ever reach a command line, secrets travel
  on stdin only. Every wait is a configurable timeout.
- Speaks GARM external-provider interface `v0.1.0` and `v0.1.1`, built on
  [`garm-provider-common`](https://github.com/cloudbase/garm-provider-common).

## How it works

```
garm-ci  --ssh (pinned key)-->  Mac:  tart clone / set / run --no-graphics
                                       tart ip --wait / tart exec / stop / delete
```

`CreateInstance`: validate and render the guest script, take the lock, check
the cap, `tart clone <image> <vm>`, `tart set` (cpu/memory/disk), `tart run
--no-graphics` as a launchd job (`launchctl submit`, so it outlives the ssh
session; its output goes to `<log_dir>/<vm>.log`, removed on delete), wait for an IP (`ip_timeout`), wait for the Tart
guest agent (`agent_timeout`), then `tart exec -i <vm> /bin/bash -s` with the
rendered script **on stdin** (`bootstrap_timeout`). Tart has no cloud-init, so
this replaces user-data. The script downloads and checksum-checks the runner,
fetches the JIT credentials from GARM's metadata service with the instance
token (the token is never in a process argument list inside the guest either),
starts `run.sh` detached, and reports status back to GARM's callback URL. Any
failure after the clone starts (a failed clone included) deletes the VM, its
launchd job and its log again; errors about IP/agent timeouts carry the tail of
the `tart run` log.

The instance reported to GARM has `Name` = the GARM instance name (GARM matches
on it) and `ProviderID` = the VM name. A duplicate create exits 31
(`ErrDuplicateEntity`) and leaves the existing VM alone. `StopInstance` is
idempotent.

**Reaper.** The create lock is held through clone and start, so an owned VM that
is not running while the lock is held is stale (a killed create, a GARM restart)
and is deleted at the next `CreateInstance`; if it cannot be deleted it still
counts towards the 2-VM cap. The lock is held during a clone: a first clone that
pulls the image makes other creates wait up to `lock_timeout`, so pre-pull with
`tart pull`.

**`exec_timeout_seconds`.** GARM kills the provider with SIGKILL at its
`exec_timeout_seconds`; that must exceed the provider's worst case, the
`Budget()` (lock + clone + ip + agent + bootstrap + 20 command timeouts + 8 per
VM reaped under the lock; the 20 cover list, set, mkdir, leftover-job removal,
the job wrapper install (tee, then mv), submit, the wait until the VM is seen running (2), the
overshoot of the ip and agent polls, the log tail of the failing wait, and 8 for
the cleanup of a failed create, which is a full delete; 69 min with the
defaults). Set it above that, e.g. `exec_timeout_seconds = 4500` in the GARM
provider block.

**Guest user.** The bootstrap script refuses to run if the guest agent runs as
another user than `guest_user`.

VM name: `<vm_prefix><8 hex chars of SHA-256(controller id)>-<first 8 chars of
pool id>-<GARM instance name>`. `ListInstances` filters by pool through that
name; `RemoveAllInstances`, every lookup, and the create-time reaper only ever
touch VMs of THIS GARM controller: two controllers sharing a Mac (even with the
same `vm_prefix`) do not see each other's VMs. `RemoveAllInstances` deletes
every VM of the controller, regardless of pool. (The 2-VM licence cap is per
Mac, so sharing a Mac is still not recommended.)

**Name length.** A Tart VM name is at most 63 characters, so the GARM instance
name may be at most `63 - len(vm_prefix) - 18` characters: 40 with the default
`garm-` prefix, 29 with the longest allowed prefix (16 characters). A longer name
is refused by `CreateInstance` with a bad-request error. GARM's default names
(`garm-` plus a random suffix) are far below that, but set a short `vm_prefix`
if your pools use long runner name prefixes.

**Job wrapper.** Each VM runs under a launchd job whose command is a small
fixed script (`<log_dir>/wrapper-<sha8>.sh`, named after the first 8 hex of the
SHA-256 of its content, written once through a temporary file and `mv`, never
rewritten in place under a running job) that runs
`tart run` and then removes the job's own label. Without it, launchd relaunches
a `launchctl submit` job that ran 10 s or more even after a clean exit, so a VM
stopped with `tart stop` would boot again.

## Upgrading from v0.1.0

v0.1.0 → v0.2.0: drain the pool (or `tart delete` its VMs) before upgrading;
v0.1.0-named VMs are not recognised. v0.1.0 named VMs
`<vm_prefix><pool8>-<name>`, without the controller hash. This version owns
only VMs named exactly `<vm_prefix><8 hex of this controller>-<pool8>-<name>`:
lookups, the create-time reaper, the 2-VM cap's reaping, `ListInstances` and
`RemoveAllInstances` touch nothing else, so an operator's own VM that shares
the prefix (say `garm-sonoma14-base`) is never deleted. A leftover v0.1.0 VM
must be deleted by hand with `tart delete`.

## Mac host preparation

1. Install Tart: `brew install cirruslabs/cli/tart` (the provider calls it by
   absolute path, `tart_path`, default `/opt/homebrew/bin/tart`, because Homebrew's
   directory is not on the non-login SSH `PATH`).
2. Create a dedicated unprivileged (standard) user, e.g. `tartrunner`, with
   automatic GUI login so that its `gui/<uid>` launchd domain exists (the
   provider uses `launchctl submit` there), and enable *Remote Login* for it. Pull the base image once as that user, so
   that clones are local and fast:
   `tart pull ghcr.io/cirruslabs/macos-sequoia-base:latest`.
   The Cirrus base images carry the Tart guest agent (needed for `tart exec`)
   and an `admin` user (`guest_user`).
3. Generate a key pair for the provider on the GARM host (see below) and put the
   public key in `~tartrunner/.ssh/authorized_keys`. Restrict it:
   `restrict ssh-ed25519 AAAA… garm-provider-tart` (the provider needs no
   forwarding or tty).
4. Note the Mac's host key fingerprint, to be compared out of band:
   `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`.

Sizing: a 10-core / 64 GiB Mac fits two VMs at the default 4 vCPU / 16 GiB each
(`default_cpu`, `default_memory_mb`, overridable per pool).

## Install on the GARM host (garm-ci)

```sh
go install github.com/cloud-pool-managers/garm-provider-tart@latest   # or a release build
install -m 0755 "$(go env GOPATH)/bin/garm-provider-tart" /opt/garm/providers.d/garm-provider-tart

install -d -m 0750 -o garm /etc/garm/tart
ssh-keygen -t ed25519 -N '' -C garm-provider-tart -f /etc/garm/tart/id_ed25519
chown garm /etc/garm/tart/id_ed25519*
```

### Pinned host key

Never use `ssh-keyscan` output without checking it against the fingerprint you
noted on the Mac. Then write `known_hosts` yourself:

```sh
ssh-keyscan -p 2222 -t ed25519 127.0.0.1 > /etc/garm/tart/known_hosts   # [127.0.0.1]:2222 ssh-ed25519 AAAA…
ssh-keygen -lf /etc/garm/tart/known_hosts     # must print the fingerprint noted on the Mac
```

### Reaching a Mac on a private network: reverse tunnel

If the GARM host cannot route to the Mac (for instance garm-ci in a cloud and
the Mac on a private LAN), have the **Mac** open the connection. A launchd
agent on the Mac keeps `ssh -N -R 127.0.0.1:2222:127.0.0.1:22 tarttun@garm-ci`
up; on garm-ci restrict that account with
`restrict,port-forwarding,permitlisten="127.0.0.1:2222" ssh-ed25519 …`. The
provider then connects to `127.0.0.1:2222` and still verifies the **Mac's**
pinned host key (known_hosts entry `[127.0.0.1]:2222 ssh-ed25519 …`), so the
tunnel account cannot impersonate the Mac. For a directly reachable Mac, use its
address and port 22; for a bastion set `proxy_jump`.

### Provider config: `/etc/garm/tart/provider.toml`

```toml
host = "127.0.0.1"
port = 2222
user = "tartrunner"
key_file = "/etc/garm/tart/id_ed25519"
known_hosts_file = "/etc/garm/tart/known_hosts"
base_image = "ghcr.io/cirruslabs/macos-sequoia-base:latest"

# optional (defaults shown)
# proxy_jump = "jump@bastion.example.org"
# ssh_path = "ssh"
# tart_path = "/opt/homebrew/bin/tart"
# allowed_images = []            # extra images a pool may request
# vm_prefix = "garm-"
# max_vms = 2                    # 1..2; Apple's licence allows 2 macOS VMs per Mac
# guest_user = "admin"
# default_cpu = 4
# default_memory_mb = 16384
# default_disk_gb = 0            # 0 = keep the image's size
# max_cpu = 8
# max_memory_mb = 16384
# max_disk_gb = 200
# lock_file = "/var/lib/garm/garm-provider-tart.lock"  # must be writable by the GARM user;
#                                 # the default sits next to this config file
# log_dir = "/Users/tartrunner/.garm-provider-tart/logs"  # on the Mac: one <vm>.log per VM

# every wait is configurable (Go durations, 0 < d <= 24h)
# command_timeout   = "60s"      # one ssh/tart command
# clone_timeout     = "10m"      # tart clone (pulls the image if absent)
# ip_timeout        = "5m"       # VM must get an IP
# agent_timeout     = "5m"       # guest agent must answer
# bootstrap_timeout = "10m"      # runner download + configuration
# lock_timeout      = "3m"       # wait for another create to finish
# poll_interval     = "2s"
```

Unknown keys are refused. If `max_vms` is above 2 the provider refuses to start.

### Register the provider in GARM

In `/etc/garm/config.toml`:

```toml
[[provider]]
  name = "tart"
  description = "macOS runners on Tart"
  provider_type = "external"
  disable_jit_config = false
  [provider.external]
    provider_executable = "/opt/garm/providers.d/garm-provider-tart"
    config_file = "/etc/garm/tart/provider.toml"
    interface_version = "v0.1.1"
    exec_timeout_seconds = 4500   # above the provider's Budget() of 69 min
```

Restart GARM. `GetConfigJSONSchema` / `GetExtraSpecsJSONSchema` document the
config and the pool extra specs.

## Create a pool

```sh
garm-cli pool add \
  --repo <repo-id> \
  --provider-name tart \
  --image ghcr.io/cirruslabs/macos-sequoia-base:latest \
  --flavor default \
  --os-type darwin --os-arch arm64 \
  --tags macos,tart \
  --min-idle-runners 0 --max-runners 2 \
  --extra-specs '{"cpu":4,"memory_mb":16384,"disk_gb":80}' \
  --enabled
```

`--image` must be the `base_image` or listed in `allowed_images`; `--flavor`
is a free label. Extra specs are strict (unknown keys are refused) and bounded
by `max_cpu` / `max_memory_mb` / `max_disk_gb`. `--max-runners` above 2 only
queues: the provider refuses the third concurrent VM.

### Runner-group caveat for public repositories

GitHub's default runner group does not serve **public** repositories for
self-hosted runners unless the group explicitly allows them (organisation
runner groups: *Allow public repositories*). Ephemeral runners on a Mac that
executes workflow code are also a security risk for public repositories:
anyone who can open a pull request can run code on the VM. Use a dedicated runner
group restricted to the repositories you trust, and do not enable fork pull
request workflows on it without approval.

## Security model

- The ssh argv is fixed and pinned (`-F /dev/null`, `BatchMode`,
  `StrictHostKeyChecking=yes`, the provider's own `known_hosts`, key only, no
  agent, no forwarding, no multiplexing).
- The remote command line is composed only of words matching `[A-Za-z0-9._/:@=+,-]`;
  anything else is refused before ssh is started.
- Names, URLs, labels, tokens, checksums, file names and the CA bundle are
  validated against allow-lists (CA bundles are parsed as PEM and re-encoded).
  `runner_install_template` / `pre_install_scripts` overrides are not honoured.
- The instance token and runner credentials reach the guest on stdin only and
  are written with mode 0600; no `set -x` tracing.
- Parsers (provider config, extra specs, validators, script rendering) are
  fuzzed; the corpus is committed under `testdata/fuzz`. CI runs `govulncheck`.

## Operating with Taskfile

`Taskfile.yml` turns the Mac bring-up into documented tasks (`task --list`);
nothing is done by hand over ssh. Tasks only invoke programs; everything that
renders, validates or merges is in `cmd/macctl` (tested). Site values live in
`~/.config/garm-ci/mac.env` (`MAC_HOST`, `MAC_ADMIN`, `MAC_ADMIN_KEY`,
`MAC_KNOWN_HOSTS`, `MAC_USER`, `MAC_ALLOW_FROM`; see the header of the Taskfile)
and `garm.env` (`GARM_SSH`, `GARM_KNOWN_HOSTS`, `BUILD_DIR`), never in the repo.

Every ssh the tasks run uses `-F /dev/null` and an empty global known_hosts, so
a stray `~/.ssh/config` cannot change a host key check or an identity. The
price: `MAC_HOST` and `GARM_SSH` must be literal `user@host` / host names that
resolve without an ssh_config alias, reachable with the explicit key and pin
the tasks pass (an alias that only exists in `~/.ssh/config` is not seen).

| Step | Task |
|------|------|
| inspect, read only | `garm:mac:check`, `garm:mac:image:resolve` |
| 0 once, by the runner account itself | `garm:mac:user:authorize-print` prints the line to add to its `authorized_keys` (an admin cannot write another account's home without sudo) |
| 1 tunnel LaunchAgent to the runner account | `garm:mac:tunnel:move` (each account's UID is read on the Mac by that account's own shell; both accounts need a console session), then, once `garm:mac:tunnel:verify` passes, `garm:mac:tunnel:purge-admin-copy` deletes the admin account's copy of the tunnel key (it refuses unless the runner account holds its copy and its agent is loaded). The runner account keeps the same key, so a leaked key is only fully answered by rotating it |
| 2 authorize the provider key (`from="127.0.0.1,::1",restrict`) | `garm:mac:provider-key:fetch`, `garm:mac:provider-key:authorize` |
| 3 pin the Mac host key as `[127.0.0.1]:2222` | `garm:mac:hostkey:pin` |
| 4 Homebrew and tart | `garm:mac:brew:upgrade` |
| 5 pull the base image **by digest** | `garm:mac:image:pull` (default `IMAGE`: latest macOS with Xcode from Cirrus Labs; the digest is resolved from the registry at pull time) |
| 6 install the provider on the GARM host | `garm:mac:provider:install` (does not edit `config.toml`, does not restart GARM) |
| runner groups | `garm:mac:rungroup:plan` (dry run), `garm:mac:rungroup:ensure` (writes an org setting; uses `ghrunnergroup`) |
| 7 pool | `garm:mac:pool:add` |

The tart image store is per account, so the image is pulled as the runner
account, the one the provider connects as.

## Development

```sh
go test -race ./...
go test ./provider -run '^$' -fuzz '^FuzzRenderBootstrap$' -fuzztime 30s
go test ./cmd/macctl -run '^$' -fuzz '^FuzzAuthLine$' -fuzztime 30s   # also FuzzHostLine, FuzzRenderPlist, FuzzAgentState, FuzzParseBearerChallenge, FuzzResolveDigest
```

`macctl resolve` works with any registry that uses Docker token authentication
(`WWW-Authenticate: Bearer realm=...`): ghcr.io, Quay, and others. It does not
translate Docker Hub short names (`docker.io` is not the API host).

Tests drive the provider through an exec seam (`host.Runner`) that fakes `ssh`
and `tart`: every command, the 2-VM cap, a VM that never gets an IP,
idempotent delete of an unknown instance, and the secrets-not-in-argv property.

## Not covered without a live Mac

The real `tart` flags and JSON shapes, `tart exec -i` stdin behaviour, guest
agent timing, the runner starting detached after `tart exec` returns, the
`launchctl submit` job surviving the ssh session and working in the `gui/<uid>`
domain (verify on the real Mac), the non-JIT registration token still travelling
on the provider's argv in the (non-default) non-JIT mode, stderr scrubbing
beyond truncation, a disk-space pre-check, real SSH
host-key pinning and the reverse tunnel, and the end-to-end flow inside GARM.

## Licence

BSD-3-Clause, see `LICENSE`.
