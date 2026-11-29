# Browser end-to-end tests

The Playwright suite (`playwright.config.js`, specs in this directory) starts
one disposable backend and runs the specs against it. The backend is the Go
server built with the tag `e2e` (see [Go backend](#go-backend)). The specs do
not depend on how the backend is started; `WEBSSH_E2E_SERVER_COMMAND`
replaces it.

```sh
npm run test:e2e                      # every spec against the Go test backend
node tests/e2e/run-go-suite.js        # the specs of go-suite.json, with their exclusions
npx playwright test --trace off       # without traces
```

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `WEBSSH_E2E_SERVER_COMMAND` | the Go test backend (`playwright.config.js`) | Shell command that starts the backend. Runs in the repository root. |
| `WEBSSH_E2E_PORT` | `4173` | Loopback port. Exported to the server command in every case. |
| `WEBSSH_E2E_SEED` | `tests/e2e/seed.json` | Fixture data the backend applies before it listens. |
| `WEBSSH_E2E_SERVER_TIMEOUT_MS` | `120000` | How long Playwright waits for `GET /login` to answer. |
| `WEBSSH_E2E_FAST_HASHING` | unset | `1` uses cheap password hashing for the seeded accounts (CI). |
| `WEBSSH_E2E_OUTPUT_DIR`, `WEBSSH_E2E_TIMING_FILE` | new directory under `.test-run.tmp/playwright/` (`test-results` in CI) / `e2e-timing-full.json` | Playwright artifacts and the timing report. |
| `WEBSSH_E2E_JSON_REPORT` | unset | Also write the Playwright JSON report to this file; `run-go-suite.js` sets it per shard. |
| `WEBSSH_E2E_REVIEW_SCREENSHOTS` | unset | `0` leaves out review screenshots that are never compared; `run-go-suite.js` sets it unless `--screenshots`. |

There is no base URL variable. Specs and `helpers.js` build
`http://127.0.0.1:<port>` and the WebAuthn origin `http://localhost:<port>`
themselves, so a backend must listen on loopback at `WEBSSH_E2E_PORT` and
answer for both host names.

## Backend contract

A backend started by `WEBSSH_E2E_SERVER_COMMAND` must:

1. Start with an empty, private data directory and separate scratch
   directories for backups and transfers. Nothing from a previous run may be
   reused.
2. Read the seed file and apply it completely before it accepts requests. A
   seed it cannot apply in full (unknown version, hook or entry) is a startup
   error, not a partial start.
3. Listen on `127.0.0.1:$WEBSSH_E2E_PORT` over plain HTTP and serve
   `GET /login` once it is ready.
4. Exit when Playwright stops it.

Seeding and test hooks are for this harness only. A production build must
not contain them, so another backend keeps them in a separate test build or
binary.

## Go backend

The Go server applies the seed in a separate test build (build tag `e2e`,
package `internal/e2eseed`); the release binary contains neither the
`e2e` command nor the hooks.

```sh
scripts/stage-webassets.sh
go build -tags e2e -o .test-run.tmp/webssh-e2e \
  -ldflags "-X github.com/bifrost0x/webssh/internal/buildinfo.version=3.4.0 -X github.com/bifrost0x/webssh/internal/buildinfo.revision=$(git rev-parse HEAD)" \
  ./cmd/webssh
WEBSSH_E2E_SERVER_COMMAND='.test-run.tmp/webssh-e2e e2e' node tests/e2e/run-go-suite.js --with passkeys,e2e_hooks
```

Setting `WEBSSH_E2E_SERVER_COMMAND` this way reuses one build across runs.
Without the version in `-ldflags` the binary reports `dev`, and the
account menu spec, which expects a release version, fails.
`run-go-suite.js` runs the specs the Go server has to pass
(`go-suite.json`). Every left-out test names its reason and either the
capability of the build it needs (`--with`) or the decision that drops
what it checks (`"decision": "ADR 0005"`, such as long polling).
`--spec a.spec.js,b.spec.js` runs only those files of the plan (a file the
plan leaves out is an error). A run stopped by SIGINT or SIGTERM, for
example by `timeout`, stops Playwright and its backend, so the port is free
afterwards. `--workers N` runs the specs in parallel; specs marked `serial` change the
stored settings of a seed account (`e2e_admin`) that other specs read and
run afterwards on one worker. A new spec is added to `go-suite.json`.
A spec marked `"go_only": "<reason>"` checks behaviour that 3.3 did not
have (`overview-host-order`, `record-unique-names`).

### Shorter runs: shards and the smoke tier

On one worker the full Go suite takes well over an hour. Three ways to get
the same verdict faster, or a quick signal while working:

```sh
export WEBSSH_E2E_SERVER_COMMAND='.test-run.tmp/webssh-e2e e2e' WEBSSH_E2E_FAST_HASHING=1
# while developing: one journey per core area, about 5 minutes
node tests/e2e/run-go-suite.js --with passkeys,e2e_hooks --tier smoke
# ... plus the specs of the areas a branch changed
node tests/e2e/run-go-suite.js --with passkeys,e2e_hooks --changed origin/go...HEAD
# before a merge: the full suite on 4 isolated shards
node tests/e2e/run-go-suite.js --with passkeys,e2e_hooks --shards 4
# CI: one job per shard; the jobs 1/8 to 8/8 together are the full suite
node tests/e2e/run-go-suite.js --with passkeys,e2e_hooks --shard 3/8
```

`--shards N` splits the specs into N groups of about the same measured
duration and runs them in parallel. Each shard is its own Playwright run
with its own backend: a fresh data directory with the seed applied, port
`WEBSSH_E2E_PORT + index` (from 4173 by default), its own `TMPDIR` and its
own output directory. Specs that change installation-wide settings
therefore only affect the other specs of their shard, which run one after
another on one worker as before (`--workers` still applies within a
shard). `--shard i/N` computes the same split and runs only shard i, on
`WEBSSH_E2E_PORT`; the split depends only on the selection and
`go-suite-timing.json`, so every job of a CI matrix gets a disjoint part. The unit is the spec file, so the longest spec
(`session-workspace.spec.js`) sets the lower bound of a shard; beyond
about eight shards the run gets no shorter. Every shard needs a browser
and a backend; on a machine with fewer than two cores per shard the
specs with timing budgets (`terminal-load`, `workspace-performance`) get
less reliable.

Each run writes `summary.txt` and `summary.json` into its output
directory and prints the summary: passed, failed, flaky and skipped
tests, the duration of each shard, and every failed test with its
location, first error line and the shard log
(`shard-<n>/output.log`, only with more than one shard). A shard that
left no report counts as broken, so a backend that did not start never
looks like a pass. Ctrl-C or `timeout` stops all shards and frees their
ports; the scratch directories are removed afterwards.

`--tier smoke` runs the curated list in `go-suite-tiers.json` (sign-in
and step-up, saved hosts and connecting, terminal, files, Overview and
workspace, admin settings, the migration notice); every entry names why
it is there. `--changed <git range>` adds the specs of every area whose
paths the range touched (`areas` in the same file; a changed spec selects
itself) and prints the changed paths no area claims. Neither replaces
the full suite before a merge. A path pattern uses `*` within one path
segment and `**` across segments; `tests/js/go-suite-shards.test.js`
fails when a pattern no longer matches a file.

The durations come from `go-suite-timing.json`. Refresh it from the
output directory of a full run, preferably a quiet one:

```sh
node scripts/refresh-go-suite-timing.js .test-run.tmp/playwright/run-XXXXXX
```

A spec without a measurement is weighted with the median.
Screenshots that only serve a visual review and are never compared
(`reviewScreenshot` in `helpers.js`) are left out of these runs;
`--screenshots` keeps them. Playwright still captures a screenshot of
every failure.

`go run -tags e2e ./cmd/webssh e2e` works as well but compiles on every
start. The Go applier is strict: unknown members, a hook listed twice,
references to another account's key or route and seed variables that move the data directory (`DATA_DIR`, `BACKUP_TEMP_DIR`,
`TRANSFER_TEMP_DIR`) or set `WEBSSH_E2E_*` stop the start.

## Seed file

`seed.json` describes the fixture data by meaning, not by storage format.
Each backend maps it onto its own data model; `internal/e2eseed` is the Go
implementation.

| Key | Meaning |
|---|---|
| `version` | Seed format version, currently `1`. |
| `environment` | Documented configuration variables for the backend. `{port}` stands for the port and `{data_dir}/name` for a file in the data directory. |
| `unset_environment` | Variables removed so that the related policies stay changeable at runtime (automation, registration). |
| `data_files` | Files written into the data directory before startup (plain file names only). |
| `admin_settings` | Admin policies applied before accounts are created: automation and registration enabled, raised username login limits. |
| `accounts` | Local accounts. `ref` is the name other entries use to point at the account. `mfa_enabled` marks the account as enrolled. `migrated` marks the account as taken over from 3.3 by the first-start migration: the Go server records the pending upgrade notice for it. |
| `account_settings` | Per-account settings stored for every account (intro tour already seen). |
| `external_identities` | GitHub and OIDC identities linked to an account. |
| `security_features` | Enabled TOTP and passkey features, attributed to an account. |
| `mfa_placeholders` | TOTP and passkey records that show an account as enrolled. They cannot authenticate. |
| `ssh_keys` | Keys generated fresh for every run (`generate: ed25519`). The seed holds no key material. |
| `jump_hosts`, `socks_proxies` | Saved routes. Without stored passwords. |
| `commands`, `command_sets` | User commands and command sets with fixed ids that profiles refer to. |
| `profiles` | Saved hosts per account, in display order. |
| `test_hooks` | Test-only behaviour the specs rely on, see below. |

References: `key`, `jump_host` and `socks_proxy` name the `ref` of an entry
in the same seed; the backend replaces them with the id it assigned.
`key_id`, `jump_host_id`, `socks_proxy_id`, `command_id` and
`command_set_id` are literal ids. Some deliberately point at nothing
(`missing-key`, `missing-jump-host`, `missing-socks-proxy`,
`missing-command`, `missing-command-set`) to exercise dangling references.
Profile ids are given explicitly; they equal the name in lower case with
spaces replaced by hyphens.

The configuration in `environment` exists to make the loopback fixture work:
`DEBUG` and `SESSION_COOKIE_SECURE=False` allow plain HTTP on loopback,
which production defaults correctly refuse. The raised rate limits let many
independent cases sign in to the same accounts. The SSH key list limit is
per user and minute; every sign-in and every visit of the file workspace
lists the keys, so a run of consecutive cases as `e2e_admin` (the theme
matrix visits the files view seven times per case) must stay below it, or
the workspace never reports its keys as loaded. All secrets in the seed are
fixed test values that are only valid for this harness.

## Test hooks

| Hook | Behaviour the specs expect |
|---|---|
| `automation_ssh_peer` | A loopback SSH server that accepts only a key seeded for the listed accounts, plus the profile `Automation fixture` in group `Automation lab` with a trusted host key. Command `wait` runs until cancelled, `fail` exits with 2, everything prints `fixture command completed`. |
| `outbound_ssh_guard` | Every outbound SSH connection fails with the given `error` text instead of reaching the network. |
| `socket_output_load` | Realtime event `e2e_output_load`: 20 synthetic terminal streams of 240 frames at 20 Hz each, then `e2e_output_load_done` with `counts`, `peak`, `elapsed_ms`, `aborted`. |
| `socket_workspace_restore` | Realtime event `e2e_workspace_restore` `{count}` (0–12): replaces the caller's fixture sessions with connected, restorable ones and returns their `session_ids`. |
| `socket_herdr_sessions` | Realtime events `e2e_herdr_sessions` `{profile_ids}` and `e2e_herdr_exec_count`: Herdr sessions for saved profiles with a recorded snapshot, and the number of commands executed on them. |

All hooks reject unauthenticated callers and only touch the caller's own
fixture state.

## Acceptance and lab specs

`tests/e2e/acceptance/` holds acceptance journeys that do not use the
shared server or the seed: every spec file starts its own backend on a
data directory it prepared, so first start, `create-admin` and the
takeover of an existing `DATA_DIR` run as on a real installation. The
main configuration ignores the directory. The suite has its own
variables; `WEBSSH_E2E_SERVER_COMMAND` always means the seeded backend of
the main suite and is ignored here. Without them the specs build and run
the release binary of this checkout.

```sh
tests/lab/up.sh                                            # the journeys connect to the lab
go build -o .test-run.tmp/webssh ./cmd/webssh
WEBSSH_E2E_ACCEPTANCE_SERVER_COMMAND='.test-run.tmp/webssh serve' \
WEBSSH_E2E_ACCEPTANCE_ADMIN_COMMAND='.test-run.tmp/webssh' \
npx playwright test -c tests/e2e/acceptance/playwright.config.js
```

| Variable | Default | Purpose |
|---|---|---|
| `WEBSSH_E2E_ACCEPTANCE_SERVER_COMMAND` | the release build of this checkout | Starts the server under test on an existing `DATA_DIR`, for example `.test-run.tmp/webssh serve`. |
| `WEBSSH_E2E_ACCEPTANCE_ADMIN_COMMAND` | the same build | Prefix for `create-admin --username <name> --password-file <file>`, for example `.test-run.tmp/webssh`. Required with the server command. |
| `WEBSSH_E2E_ACCEPTANCE_BACKEND` | `go` | `python` runs the specs against the 3.3.1 Python release instead (`python-release.js`). |
| `PYTHON`, `WEBSSH_PYTHON_ROOT` | – | For the `migration` journey and `WEBSSH_E2E_ACCEPTANCE_BACKEND=python`: a worktree of the 3.3.1 release and an interpreter with its dependencies, as in [Difference tests against 3.3](../../docs/wiki/Development-and-Testing.md#difference-tests-against-33). |
| `WEBSSH_LAB_INVENTORY` | `tests/lab/runtime/lab.json` | Inventory of the running lab. Without it the journeys fail instead of passing without a connection. |

Both commands run in the repository root with `DATA_DIR`, `HOST=127.0.0.1`,
`PORT` (also `WEBSSH_E2E_PORT`) and documented settings for the loopback
fixture (`backend.js`: plain-HTTP cookies, lab targets on 127.0.0.1,
passkeys on `http://localhost:<port>`, raised sign-in limits). The server
must serve `GET /login` and stop on SIGINT. `SECRET_KEY` is not passed;
as in the image, the server reads or creates `DATA_DIR/secret_key`.

| Spec | Journey |
|---|---|
| `fresh-start` | `create-admin`, sign-in, TOTP activated and enrolled, sign-in with TOTP, saved host on `ssh-modern` with host-key prompt and shell round trip, reload resumes the session, close, second connection without prompt, key upload (step-up), key connection through `ssh-bastion` to `ssh-inner` |
| `hosts` | saved host created, edited and deleted, each surviving a reload, without any connection |
| `passkey` | passkey registered with a virtual authenticator, then sign-in with it |
| `areas` | every navigation area, asset manager, workspace tool and Settings section opens without page errors, unhandled rejections, 5xx, a realtime event the server has no type for or a loading indicator older than 5 s |
| `migration` | the 3.3 release writes a `DATA_DIR` through its interface (`python-data-dir.js`: TOTP, key, two hosts, accepted host key); the server under test starts on a copy; old password and TOTP sign in, hosts and key are there, the host key is trusted, the one-time upgrade notice appears at the first sign-in, the migration report and the legacy listing are unchanged |

`tests/e2e/lab/` holds journeys that need the same disposable backend and
more of the lab (LDAP, Samba, tmux, a TLS proxy). They use the helpers
and variables of `tests/e2e/acceptance/` and their own configuration,
`-c tests/e2e/lab/playwright.config.js`.

| Spec | Journey |
|---|---|
| `ldap` | LDAP from a secret volume against `ldap1`: wrong directory password refused, sign-in with auto-provisioning, the administrator unlinks the identity with a new local password (step-up), local sign-in, a new link, local password refused and directory sign-in again |
| `tmux` | a saved host on `ssh-modern` with tmux and a startup command opens a tmux session; the server restarts; the page lists the persistent session, the user reattaches with the password, the shell state is that of before and the startup command ran once; closing the tab ends it |
| `saved-password` | saved passwords over HTTPS: a TLS proxy with a certificate made per run by `openssl` (`https-proxy.js`, trusted through `TRUSTED_PROXIES=1`) in front of the backend; "Save passwords" switched on, a saved host on `ssh-modern` with a new saved password connects without a typed password, as does Quick Connect with that saved password; a target changed after the page authorized it is refused with the interface's message; over plain HTTP the form says that saved passwords need HTTPS and a `ssh_connect` carrying the saved password and its token is refused without a session |
| `saved-password-order` | reusing an existing saved password for a new destination asks for the account confirmation before anything is saved; cancelling keeps the form and stores nothing, confirming stores the record with its assignment |
| `smb` | SMB shares of the lab's Samba in the file workspace: wrong password, an encrypted share with write access, a folder created and removed, the read-only share and a saved definition without its password |
| `transfer` | against the lab's Samba: an upload streamed over HTTP, its conflict and replacement, download of a file and of a folder as ZIP, a host-to-host copy and a cancelled copy |

`smb` and `transfer` need the e2e build (`go build -tags e2e`), which
points SMB connections at the lab's published port (`WEBSSH_E2E_SMB_PORT`,
`cmd/webssh/e2e.go`); the spec headers show the command.

`node tests/e2e/acceptance/python-data-dir.js <empty dir>` writes the same
fixture for other checks and prints the synthetic account details as JSON.
