# Contributing to WebSSH

Bug reports, feature ideas, documentation fixes and code are welcome.

## Links

- [Report a bug](https://github.com/bifrost0x/webssh/issues/new?template=bug_report.md)
- [Propose a feature](https://github.com/bifrost0x/webssh/issues/new?template=feature_request.md)
- [Ask a question or discuss an idea](https://github.com/bifrost0x/webssh/discussions)
- [Security issues](SECURITY.md): report vulnerabilities privately, not as public issues
- [Roadmap](ROADMAP.md) and [planning workflow](docs/project-planning.md)

## Getting started

### Prerequisites

- Go at the version named by the `go` line in `go.mod`
- Node.js for the JavaScript and browser tests
- Python 3 for the repository tool tests in `tests/` and `scripts/` (not needed to build or run WebSSH)
- Docker (optional, for the image and the test lab)

### Local setup

Follow [Development and Testing](docs/wiki/Development-and-Testing.md) for the
build, an isolated test data directory, Node tooling and the required checks.
Browser assets are already vendored; `scripts/stage-webassets.sh` copies them
into the binary before `go build ./cmd/webssh`.

### Project structure

| Path | Purpose |
|---|---|
| `cmd/webssh` | The program: wiring and subcommands (`webssh help`) |
| `internal/` | One package per capability: HTTP API and pages (`internal/httpapi/pages/*.gohtml`), realtime transport, SSH/SFTP/SMB, storage, migration |
| `static/` | Vanilla JavaScript, CSS and vendored browser assets, embedded into the binary |
| `tests/` | JavaScript, browser, image and lab tests, repository tool tests, golden data of the 3.3 release |
| `scripts/` | Asset staging, vendor updates, CI and release checks |
| `Dockerfile`, `docker-compose*.yml`, `deploy/` | Container image and Compose files |
| `docs/wiki/` | Versioned user and operator documentation |
| `site/` | Public project website |

## Bug reports

Search the existing issues and try the latest release first. A report needs
the expected and the actual behaviour, the steps to reproduce, the WebSSH
version, the browser and how WebSSH runs (image tag, Compose, Unraid, or the
release binary with systemd), plus relevant log lines with secrets removed:
`docker compose logs webssh` for the container, `journalctl -u webssh` for the
systemd service.

## Feature ideas

Open a [feature request](https://github.com/bifrost0x/webssh/issues/new?template=feature_request.md)
with the use case. An implementation idea is optional. Ideas that are not yet
a concrete proposal can start in
[Discussions](https://github.com/bifrost0x/webssh/discussions).

## Pull requests

Check open issues and pull requests first, and open an issue before larger
changes so the approach can be agreed on. Small pull requests are reviewed
faster.

For substantial work, state the user problem, expected outcome and acceptance criteria
in the linked issue/proposal. Include the reason for the chosen approach, validation,
compatibility/security impact and remaining rollout checks in the PR. A new or changed
setting, port or volume in `docker-compose.yml` also updates the Unraid template
`unraid/webssh.xml` in the same PR; `tests/test_unraid_template.py` enforces this. The
Portainer template `portainer-template.json` deploys `portainer-compose.yml`, a copy of
the Compose file whose only difference is the host port
(`tests/test_portainer_template.py`). Merging
does not itself publish a release; see the [planning and release workflow](docs/project-planning.md).

Fork the repository, branch from `main`, and open the pull request from
your fork.

### Code style

**Go:**
- `gofmt`, `go vet`, `staticcheck` and `gosec` must be clean on `./cmd/... ./internal/...`
- One package per capability, at most 400 lines per production file; `go test ./internal/architecture` checks the [package map](docs/development/architecture.md) and the import rules
- Comments explain non-obvious reasoning; doc comments on exported names

**Python (repository tools only):**
- `scripts/*.py` and the tool tests in `tests/` use the standard library only; run them with `python3 -m unittest discover -s tests -t .`
- Lint with `ruff check .` (rules in `ruff.toml`); CI uses the release pinned in `.github/workflows/tests.yml`

**JavaScript:**
- Plain JavaScript without a framework, by design
- Four spaces of indentation; `const` before `let`, no `var`
- Lint with `npm run lint:js` (rules in `eslint.config.js`)

**Translations:**
- Each language has its own dictionary in `static/js/i18n/<lang>.js`. Add every new key to all of them; the tests reject missing, empty or unused keys.
- The sign-in pages use `static/js/i18n-auth.js`, generated from those dictionaries. Run `npm run i18n:auth` after changing a key they show.

**General:** no trailing whitespace, a newline at the end of every file,
lines under about 100 characters.

### Commit messages

```
Add SFTP directory creation support

- Implement mkdir in internal/files
- Add the files.mkdir realtime event
- Update file manager UI with create folder button

Fixes #42
```

A summary line in the imperative mood of at most 50 characters, a blank
line, then what changed and why, wrapped at 72 characters. Reference issues
where they exist.

### Security

WebSSH handles SSH credentials:

- never log passwords, keys or tokens;
- validate input at the boundary and check ownership before every operation;
- use parameterized SQL only;
- treat every remote and uploaded path as hostile (path traversal, links).

Say in the pull request when a change touches authentication, encryption or
session handling, so it gets a closer review.

### Repository hygiene

Everything committed here is published. Do not commit local development
instructions, tool configuration, private notes, development captures,
temporary test output, workstation paths, credentials, or unreferenced media.
Keep reusable product and operator documentation in the public documentation areas.

Run the same repository guard used by CI before submitting:

```bash
python scripts/check_repository_hygiene.py
```

The guard inspects tracked files directly, so force-adding an ignored file does
not bypass it. Changes that add a forbidden path, an internal-instruction marker,
a workstation-specific tool path, or an unreferenced file under `assets/` fail
the required `dispatch-integrity` check.

On pull requests the same check also rejects coding-assistant attribution in the
PR title, description, branch name and every commit of the PR: tool identities
as author or committer, co-author or session trailers, session links and
"generated by" footers. Check your commits before pushing:

```bash
python scripts/check_repository_hygiene.py --commits origin/main..HEAD
```

The description is checked when the PR is opened or updated with new commits;
editing it alone does not rerun the check.

### Testing

Run the checks listed in [Development and Testing](docs/wiki/Development-and-Testing.md)
and try the change in a browser, including empty input, unusual characters and
large files where they apply. Changes to the image or the Compose files need a
container run:

```bash
docker build -t webssh:test .
docker build --target debug -t webssh:test-debug .   # adds BusyBox for debugging
docker run -p 5000:5000 -e SECRET_KEY=$(openssl rand -hex 32) -e CORS_ORIGINS=http://localhost:5000 webssh:test
```

## Code of conduct

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Questions

Ask in an issue or a discussion, or write to dwight@scranton.de.

## License

By contributing, you agree that your contributions will be licensed under Apache License 2.0. See [LICENSE](LICENSE) for the terms and [Licensing](docs/licensing.md) for historical and third-party notices.
