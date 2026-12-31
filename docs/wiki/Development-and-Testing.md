# Development and Testing

WebSSH is one Go program (`cmd/webssh`, packages in `internal/`). The
frontend is vanilla JavaScript and CSS with locally vendored dependencies,
embedded into the binary. Python is used only for the repository tools in
`scripts/` and their tests in `tests/`. The last Python release, 3.3.1, stays
available as the tag `v3.3.1` and receives no further updates.

## Go server

The Go version is the `go` line in `go.mod`. Build and run as described in
[Installation from Source](Installation-from-Source); the program lives in
`cmd/webssh`, the packages in `internal/`. Every build and test needs the web
assets staged first, or the `devfs` build tag:

```bash
scripts/stage-webassets.sh
GO_PACKAGES='./cmd/... ./internal/...'
gofmt -l cmd internal
go vet $GO_PACKAGES
go fix -diff $GO_PACKAGES
staticcheck $GO_PACKAGES
gosec -quiet $GO_PACKAGES
govulncheck $GO_PACKAGES
go mod tidy -diff && go mod verify
go test -race -count=1 -timeout 30m $GO_PACKAGES
```

Gates run on `./cmd/... ./internal/...` rather than `./...`, because
`node_modules` can contain Go files. `go test ./internal/architecture` checks
the [package map](https://github.com/bifrost0x/webssh/blob/main/docs/development/architecture.md),
the import rules, the size limit of production files and that
`THIRD-PARTY-NOTICES` covers every linked module. `.github/workflows/go.yml`
runs the same gates in CI. Its tests run in parallel shards defined in
`scripts/go_test_shards.py`, with the race detector. The key derivation
packages (bcrypt, PBKDF2, scrypt and their hashes) are compiled without its
instrumentation: they share no memory between goroutines, and instrumented
they take most of the test time. Argon2 stays instrumented because it starts
goroutines. `internal/migrate/legacy` and `cmd/webssh` are split by test, and
their SIGKILL crash tests and the memory test run without the race detector.
The realtime load test (`TestLoad`, 500 sessions) is built only without the
race detector and runs alone as the shard `realtime-load`, a step of the job
`checks`; locally,
`go test -count=1 -run '^TestLoad$' ./internal/realtime`. The exhaustive IDNA
comparisons with the Python digests skip themselves under the race detector
and run without it in the shard `packages`. The e2e build runs the tests that
only it contains. `python3 scripts/go_test_shards.py run <shard>` runs one
shard locally; `python3 scripts/go_test_shards.py check` lists every test of
the split packages with its shard and fails if one is in no shard, or if a
package that is not split has a test that is built only without the race
detector. `go.yml`
runs only as `go-gates` of `tests.yml`, once per pull request, push to `main`
or version tag, next to the slowest shard (`go-slow-tests`); `go-cache.yml` saves the Go build caches of the gates and of the
browser jobs for pushes to `main`. The account runs about 20 jobs at once, and
the browser groups decide when a run ends: add a short check to a job that is
shorter than a browser group instead of giving it its own job, and let jobs
that are shorter start after `lint`.

- Lab tests (`-tags lab`) run against the containers of the test lab
  (`tests/lab/up.sh`); `go test -tags lab -run Lab ./cmd/... ./internal/...`.
  `acceptance.yml` runs them with the acceptance and lab browser specs, the
  Warpgate tests and the Herdr suites as the job `acceptance` of `tests.yml`,
  for every pull request with code and before every publication.
  `acceptance-windows.yml` runs the tests against the Windows VM weekly and for
  pull requests that change SFTP, SMB, that VM or the release notes; it takes
  about 16 minutes and is not a required check.
- The end-to-end build (`-tags e2e`) adds the seeded test backend of the
  browser suite; see [JavaScript and E2E tests](#javascript-and-e2e-tests).
- Browser suite against Go (details and the build in
  [tests/e2e/README.md](https://github.com/bifrost0x/webssh/blob/main/tests/e2e/README.md)),
  with `WEBSSH_E2E_GO_BINARY` pointing at the e2e build:
  - while developing, `npm run test:e2e:smoke` (the smoke tier of
    `tests/e2e/tiers.json`);
  - before a merge, the full suite on isolated lanes,
    `node scripts/run-e2e-ci-parallel.js --group=1/1 --lanes=4`
    (more lanes on machines with more cores; every lane runs its own
    backend and browser);
  - CI runs the same runner in eight groups, `--group=1/8` to `--group=8/8`.
- `go run -tags devfs ./cmd/webssh serve` serves `static/` directly while
  working on the frontend.

## Development setup

```bash
scripts/stage-webassets.sh
go build -o .test-run.tmp/webssh ./cmd/webssh
export DEBUG=True
export DATA_DIR="$PWD/dev-data"
.test-run.tmp/webssh serve
```

With frontend work, `go run -tags devfs ./cmd/webssh serve` instead picks up
changes below `static/` after a page reload.

`DEBUG=True` selects development defaults, as in
[Installation from Source](Installation-from-Source): a temporary
`SECRET_KEY` when none is configured, cookies without the `Secure` flag for
`http://127.0.0.1:5000`, and open registration. Never use it for a reachable
instance. Do not reuse production `DATA_DIR`, credentials, or secrets for
development and tests.

## Difference tests against 3.3

Difference tests compare Go with answers of the 3.3 release that are
recorded under `testdata/` (`internal/oracletest`). The 3.3 release is
frozen, so the recordings are final; the tests need no Python and run in
every `go test`.

The migration tests start Go on data directories that 3.3.1 wrote, checked
in under `tests/golden/fixture/`. Those under `tests/golden/fixture/lab/`
point at the [test lab](https://github.com/bifrost0x/webssh/blob/main/tests/lab/README.md):
`WEBSSH_LAB_JSON="$PWD/tests/lab/runtime/lab.json" go test -tags lab -run TestLabMigrated ./cmd/webssh`
migrates one and connects over the migrated records. These tests fail, not
skip, when the lab is missing.

## Repository tool tests

`scripts/*.py` (CI, release and repository checks) and their tests in
`tests/` use Python 3 and its standard library only, so nothing has to be
installed:

```bash
python3 -m unittest discover -s tests -t .
ruff check .
```

`ruff.toml` holds the selected rules. CI runs the ruff release that is pinned
by checksum in `.github/workflows/tests.yml`, and runs the tests on the newest
Python and on the Python of the runner.

### Herdr lab

The Go server runs the Herdr browser spec and the Go Herdr lab tests
against a disposable Herdr host, with a password and host keys made for
the run, and removes it afterwards:

```bash
go build -o .test-run.tmp/webssh ./cmd/webssh
tests/integration/herdr/run-go-lab.sh                 # Go lab tests, build tag herdr
WEBSSH_E2E_ACCEPTANCE_SERVER_COMMAND='.test-run.tmp/webssh serve' \
WEBSSH_E2E_ACCEPTANCE_ADMIN_COMMAND='.test-run.tmp/webssh' \
tests/integration/herdr/run-go-browser.sh             # browser spec
```

The spec reads the Herdr state of the lab with the system `ssh` client
(`tests/integration/herdr-lab-probe.js`, OpenSSH 8.4 or later).

## Frontend dependencies

Pinned browser libraries are declared in `package.json` and copied into the repository through the vendor workflow. Current contracts include xterm.js, fit/search addons, highlight.js, and Material Icons.

```bash
npm ci
npm run vendor
npm run vendor:check
```

`scripts/vendor.js` also holds the patches to xterm.js, which bound the work and memory that remote output can cause: control string length, repeat counts, unused links and combining marks per cell. One more patch corrects reverse video under a minimum contrast (Paper theme). The script applies them on every copy and stops when the upstream code no longer matches; `npm run vendor:check` compares the committed file with the patched result.

Do not add runtime CDN scripts, fonts, or styles. The application must remain offline-capable and satisfy CSP and vendor-integrity tests. Run `scripts/stage-webassets.sh` again before a build so the binary embeds the new files.

## JavaScript and E2E tests

```bash
npm run lint:js
npm run test:js
npm run test:e2e
npm run test:e2e:smoke
```

Playwright starts the seeded Go test backend (build tag `e2e`) for every run;
[tests/e2e/README.md](https://github.com/bifrost0x/webssh/blob/main/tests/e2e/README.md)
describes the backend contract, the seed and the variables.
CI uses eight runner groups with four
isolated WebSSH servers per group. Each server keeps one worker and receives one of
32 disjoint partitions, assigned by recorded duration:

```bash
node scripts/run-e2e-ci-parallel.js --group=1/8 --lanes=4
# Repeat groups 2/8 through 8/8 for the complete CI browser gate.
# Individual partitions can still be reproduced directly:
npm run test:e2e:ci -- --shard=1/32
```

The runner discovers the current suite before partitioning it. Every discovered
test belongs to exactly one shard; new tests receive a fallback weight. Test
identity is based on file and full title, so moving source lines does not change
assignment. Groups interleave the 32 partitions so the heaviest terminal-load
cases run on different runners. Shared account and session fixtures require one
worker per server; increasing workers without isolating that state can invalidate
results. The group
runner gives each server a separate port, data directory, temporary namespace
and artifact directory. It waits for every partition and fails if any child fails;
interrupts terminate only its owned process trees. Fixture password hashing is
reduced only in the explicit isolated test process; application hashing is unchanged.
The parallel launcher supports Linux and Windows. On other platforms, use the
individual sequential partition command above.
Firefox and WebKit font regressions run in parallel on separate ports in one
mandatory job; both process results must succeed. The same job checks the
directory sync in Chromium against a real tmux.
The two 20-terminal transport-load cases reserve their runner before its other
cases start. Their partitions are calculated from the current discovery and
weights. Only those cases run exclusively; all four lanes then run their remaining
cases in parallel, with separate output and timing files for each phase. All
remaining cases still run even when one fails.
Font tests use Ubuntu hosted runners with the locked Playwright browsers. Both
browser runtimes must pass their installation and launch checks.

The aggregate check `all-tests` requires every partition and both font browsers.
Chromium installs the headless shell used by these tests and must pass a real launch probe; missing
system libraries trigger dependency installation and a second mandatory probe.
Firefox and WebKit also probe their installed runtime before requesting system
packages. On GitHub-hosted runners, the recognized default APT mirror list
prefers its existing official HTTPS archive and retains Azure as a fallback.
Unknown mirror lists are left unchanged. Pull requests build scan images with the native Docker builder on AMD64 and
ARM64 runners, avoiding a separate Buildx daemon and remote cache export.
Base images are pulled and OS package refresh inputs remain unique per run.
The SPDX SBOM, both Trivy scans and their required aggregate remain mandatory.
Other events retain the existing Buildx cache path.

CI uploads `test-results/e2e-timing-*.json` from each shard, including failed runs.
Download reports from a representative successful run into `test-results/` and
refresh the checked-in duration baseline with:

```bash
npm run test:e2e:timings:refresh
# Or pass the downloaded report paths explicitly:
npm run test:e2e:timings:refresh -- path/to/shard-1.json path/to/shard-2.json
```

Include both phase reports for split shards and every other shard report. The
import rejects missing or duplicate phases and overlapping test identities.
Review the baseline diff alongside the suite change. Do not mix reports from
different revisions when refreshing it. Timing weights affect scheduling only;
they do not decide which tests run.

Success screenshots and animation frames are opt-in:

```bash
npm run test:captures
```

This sets `WEBSSH_CAPTURE_ASSETS=1` for the capture suites. Their functional,
accessibility and geometry assertions also run in normal CI. Failure screenshots
and traces remain available without the flag. Captures used by the README or
product site update their declared files below `assets/`; additional QA captures
are written to the ignored `.test-run.tmp/captures/` directory.

To refresh only the README stills and tour frames, use the focused capture suite:

```bash
WEBSSH_CAPTURE_ASSETS=1 npx playwright test tests/e2e/product-captures.spec.js --forbid-only
# Optional authoring dependency; not needed by WebSSH or normal tests.
python -m pip install Pillow
python scripts/build-product-gifs.py
```

The encoder builds the two looping product GIFs (`file-editing.gif`,
`command-sets.gif`) and the moving theme tour `webssh-themes.webp` from those captures. It needs ffmpeg with libwebp.
The demo video `assets/webssh-juno.mp4`, its poster
`site/assets/webssh-juno-poster.jpg` and its captions
`site/assets/webssh-juno.en.vtt` are produced separately. Review every
still and animation before publishing: use synthetic `.example` hosts, keep
credentials and personal data out of frame, and retain the capture assertions.

Playwright assumptions must be updated when a default frontend state changes.
Test both the new default and the user's explicit override.

## Container and runtime gates

`tests/image/check.sh` builds the `release` and `debug` targets of the
`Dockerfile` and checks them (`BUILD=0` checks existing `webssh:local` and
`webssh:local-debug` images, `TRIVY=1` adds the Trivy scan). The image security
jobs run it for AMD64 and ARM64 on every pull request, and the publish workflow
on the images it publishes. Relevant release validation includes:

- container build and startup without a shell, under the restrictions of
  `docker-compose.hardened.yml`;
- runtime identities: the default user, a custom UID and the shipped Unraid
  template;
- the Unraid template's ports, paths and variables against
  `docker-compose.yml` (`tests/test_unraid_template.py`);
- the Compose files, the 3.3 health checks and command forms;
- `/health` and `/ready` behavior;
- offline backup and restore, graceful shutdown;
- AMD64 and ARM64 images;
- SPDX SBOM and provenance;
- Trivy results for fixable High/Critical findings;
- CodeQL for the languages in the repository and for Actions.

The container memory test (`-tags container`,
`cmd/webssh/migration_container_linux_test.go`) runs the first migration of
a large data set in the debug image under memory
limits from 256 MiB to 2 GiB. `acceptance.yml` runs it. The container user must map to the caller,
as with a rootless daemon; with a rootful one, run the test as root, as the
workflow does. The data directory lies below `TMPDIR` and must be on a disk: files
on a tmpfs count against the memory limit of the container. Run it with:

```bash
docker build --target debug -t webssh:local-debug .
mkdir -p .test-run.tmp/container
TMPDIR="$PWD/.test-run.tmp/container" WEBSSH_CONTAINER_IMAGE=webssh:local-debug go test -tags container -run TestContainerMigrationMemory -timeout 30m ./cmd/webssh
```

A new or changed setting, port or volume in `docker-compose.yml` must reach
`unraid/webssh.xml` in the same change; the template test fails otherwise.

Always associate CI evidence with the exact commit under review. A green run from an older SHA is not evidence for a newer change.

## Immutable image publication

Main pushes and version tags call the complete `Tests` workflow once, with the
exact source SHA. `Tests` has no separate main-push trigger. PRs still test their
own merge revision, and manual exact-SHA runs remain available, including the
Dependabot vendor refresh workflow. Every required job must finish successfully;
missing, skipped, cancelled, or failed jobs prevent publication.

At the same time, independent native AMD64 and ARM64 jobs build digest-only
candidates on `ubuntu-24.04` and `ubuntu-24.04-arm`. They retain package refreshes,
SBOM and provenance, verify source and platform identity, scan the exact runtime
digests for fixable High/Critical findings, and run compatible plus opt-in
hardened startup, backup/restore and shutdown checks. PR image scans also use
native runners. Superseded PR scans are cancelled; release runs remain separate.

Each platform uploads its candidate identity only after its scan and runtime
checks pass. The handoff is bound to repository, source SHA and workflow run.
Retrying failed jobs can reuse a successful platform from an earlier attempt of
the same run; a successfully rebuilt platform replaces its own handoff. Different
runs, revisions, future attempts and mismatched registry evidence are rejected.

The publication job waits for both platform jobs and the full test gate. It
rechecks the immutable candidates and assembles their complete manifest
descriptors, including attestations, under a run-specific `candidate-*` tag.
Only the validated combined index is copied to the existing branch/version tags
(`main`, or the version and major.minor series). Each of them must resolve to
that original index digest. `latest` is written last, as an index of its own with
the same image and attestation descriptors: the package page names `latest` in
its pull command only when the version carries no other tag. Promotion never
rebuilds the image.
Before the first tag is written, the job attests the build provenance of the
release, the `latest` and the debug index digest with `actions/attest-build-provenance`; only
this job holds `id-token: write` and `attestations: write`. The attestations are
stored with GitHub, not pushed to the registry, and
`gh attestation verify oci://ghcr.io/bifrost0x/webssh:<tag> -R bifrost0x/webssh`
checks them.

Successful platform handoffs are retained for 14 days. Per-platform scan evidence
and the successful `image-release.json` are retained for 90 days; the release
record contains the tested revision, index digests, platform digests and verified
tags. A retry after handoff expiration needs fresh platform builds.

Registry tag writes are not transactional: a registry/network failure can leave
some tags updated, so a failed promotion requires checking all tags against the
candidate digest, and `latest` against `latest_digest`, before retrying. Publisher jobs are serialized, with up to 100
pending jobs queued. Queue arrival follows validation completion, so a main push
also rechecks the current remote main SHA immediately before promotion.
Superseded main candidates fail without updating release tags; version-tag
releases remain eligible independently of the current main SHA.

PRs also exercise the promotion helper against a disposable loopback-only local
registry, using tiny synthetic platform images with attestation payloads:

```bash
python scripts/check_release_promotion.py
```

This requires Docker and Buildx. It verifies native candidate assembly,
whole-index preservation at each destination tag, and rejection of a different
source SHA. It creates a uniquely named registry container and removes only that
container and its anonymous volume after verifying its ownership label. This
contract does not replace the real candidate scans or application runtime checks.

### Test selection and required checks

The protected PR checks are `all-tests` and `security-scan / image-security`.
They always report a result. The first requires the complete test job set,
including the slow Go tests, the Go gates (`go-gates`, which calls
`.github/workflows/go.yml`) and the lab suites (`acceptance`, which calls
`.github/workflows/acceptance.yml`); a failed job of a called workflow fails
`all-tests`; the second requires both native image scans. Missing, failed or cancelled jobs block their aggregate. Successful older
runs cannot satisfy a newer revision.

| Change or trigger | Tests | Container scans and publication |
|---|---|---|
| Code, tests, dependencies, workflow or mixed PR | Go gates (build, vet, staticcheck, race tests, security scanners, network namespace and SSH protocol checks); repository tool tests; JavaScript, vendor and lint checks; all 32 browser partitions; Firefox/WebKit fonts; the lab, Warpgate and Herdr suites; image and release contracts | Native AMD64 and ARM64 scans; no publication |
| Documentation-only PR | Exact-revision classification, documentation contracts, the `lint` job and both required aggregates | Both image scans deliberately skipped; no publication |
| Main push or version tag | Complete reusable Tests workflow once | Native candidates build alongside tests; publish only after all gates pass |
| Manual exact-SHA test run | Full tests, regardless of changed paths | No publication from the Tests workflow |
| Scheduled or manual Container Security run | Independent image validation | Both native architecture scans; no publication |

`scripts/ci_change_scope.py` owns the documentation allowlist: `README.md`,
Markdown files below `docs/`, and documentation media below `docs/media/`.
Runtime assets under `static/`, tests, scripts, workflows, locks and unknown
paths always select the full path. The classifier checks the exact checkout,
compares the PR base to the tested merge revision, and includes deleted paths
and both sides of renames. It reads the complete Git diff, without an API file
limit. Missing history, an empty diff or uncertain Docker exclusions select
full validation. Workflow summaries record the decision and its reason.

The existing documentation contracts run in the initial test job through
`python -m unittest discover -s tests -p test_documentation_surface.py -v`.
The checks cover Wiki links, page coverage, README structure, documentation
media, LDAP and Command Set instructions, the Go toolchain reference and
production Compose commands without installing any dependencies. Keep every
test that reads README or allowed documentation paths in this module,
including contracts that compare documentation with runtime or workflow files.

The same initial job runs `python scripts/check_repository_hygiene.py` against
the complete tracked tree. It rejects local editor and tool configuration,
internal review notes, transient development output and unreferenced files below
`assets/`, including files force-added despite ignore rules. Run it locally before opening or updating a pull request.

Only a successful `docs` classification permits the named expensive jobs to
be skipped. An unexpected result, a missing job or a missing scope fails the
aggregate. Workflow-level path filters are intentionally avoided so required
checks cannot remain pending merely because documentation changed.

The `lint` job runs ruff, ESLint, the vendor check, the Python repository tests
(`unittest`) and the JavaScript unit tests (including the sign-in
translation check) for every change scope. The unit tests include the contracts
of the workflows and of the Dependabot configuration
(`tests/js/workflow-*.test.js`), which read the parsed YAML instead of comparing
text. It also lints the workflows with
actionlint and audits them with zizmor, both at a pinned version; a deliberate
exception is an inline `# zizmor: ignore[...]` comment with its reason. It starts
without waiting for the classification, and `all-tests` requires its success
in both scopes. Every job that runs steps declares a `timeout-minutes` limit above its
usual duration, so a stalled runner fails instead of blocking the gate.

Dependabot tracks the npm packages, the Go modules, the Docker bases and the
actions. The tools that the workflows pin themselves (gitleaks, zizmor, ruff,
actionlint, staticcheck, gosec, govulncheck, Syft and Trivy) are covered by the
weekly `Check Pinned Tool Versions` workflow. It compares every pin with the
latest upstream release and fails when one is behind; it only reads. An update
changes all pins of the tool together with its checksum or image digest.

Main and tag pushes always run the full release pipeline, including docs merges.
Every published image therefore belongs to its fully tested source revision.
This also preserves the current-main promotion guard when a documentation merge
arrives during an earlier code release. Pages, Wiki publication and CodeQL retain
their own triggers and do not use the PR documentation shortcut.

`scripts/prepare_pages.py` also builds the wiki pages listed in `WIKI_PAGES` as
pages of getwebssh.com, because GitHub keeps wikis out of search engines. Edit
only the source in `docs/wiki/`. The build supports the Markdown these pages use
and stops at anything else; `tests/test_documentation_surface.py` checks this in
documentation-only pull requests too.

When adding a new test job, add it to `all-tests.needs` and the corresponding
required set in `scripts/check_release_gates.py`. Keep selection conditions in
sync and test both full and documentation modes. Do not solve a failing aggregate
by accepting arbitrary skipped jobs or by removing a required check.

## Storage and concurrency rules

When changing persistence:

- go through `internal/store`: one SQLite database, changes in transactions,
  versioned and additive schema migrations;
- seal secrets with `internal/keyring`, bound to their record;
- preserve unreadable data for diagnosis rather than overwriting it;
- never write the 3.3 data in `DATA_DIR`; only `internal/migrate/legacy` reads it.

When changing SSH/SFTP or transfers:

- preserve user ownership checks;
- dial only through `internal/ssh/client` and its network policy;
- keep timeouts, cancellation, and quota admission;
- ensure quick connections outlive queued/active transfer references;
- test graceful shutdown and disconnect races with `-race`.

## Contributions

Keep changes focused and match the surrounding module's style and error contracts. Propose a feature with the feature request issue template; open questions and ideas that are not yet a concrete proposal fit GitHub Discussions. Security vulnerabilities must follow the private process in `SECURITY.md`, not a public issue.

Before submitting a change, run the checks that cover what it touches and say in the pull request which gate you could not run.

## Real tmux checks for folder synchronization

Run `node tests/integration/tmux_sync.cjs` after installing the project Node dependencies and Playwright Chromium. On Linux it uses Python 3 and tmux; on Windows it uses Ubuntu under WSL. The test creates its own tmux server and synthetic shell configuration, checks actual xterm/controller behavior, and removes only those test resources. It verifies continuation blocking, repeated folder changes, Unicode/quoted paths, checkbox recovery, prompt/exit-status preservation, configuration hashes, pane identity and detach/reattach.

## OpenLDAP test lab

The repository's test lab (`tests/lab/up.sh`, see
[tests/lab/README.md](https://github.com/bifrost0x/webssh/blob/main/tests/lab/README.md))
runs OpenLDAP with StartTLS, LDAPS, a referral and slow and unresponsive
endpoints, using secrets generated for each run:

```bash
tests/lab/up.sh
WEBSSH_LAB_JSON=$PWD/tests/lab/runtime/lab.json go test -tags lab -run Lab ./internal/auth/ldap
tests/lab/down.sh
```

It is a test fixture, not production infrastructure, and does not
replace AD-specific testing of `objectGUID`, disabled-account filters,
certificate enrollment or domain-controller policy.
