# Tests outside the Go packages

| Path | What it checks | How it runs |
|---|---|---|
| `tests/test_*.py` | CI scripts, site packager, container and supply-chain policy, licences, documentation | `python3 -m unittest discover -s tests -t .` (CI job `lint`) |
| `tests/js/` | frontend units, source contracts of markup, stylesheets and scripts, and the workflow contracts (`workflow-*.test.js`) | `npm run test:js` |
| `tests/e2e/` | browser suite against the Go server's e2e build | `npx playwright test` (README there) |
| `tests/e2e/acceptance/`, `tests/e2e/lab/` | acceptance journeys against the release build and the test lab | `npx playwright test -c tests/e2e/acceptance/playwright.config.js` (or `-c tests/e2e/lab/playwright.config.js`); weekly in `acceptance.yml` |
| `tests/image/` | the image of the root Dockerfile, the 3.3 and 3.4 Compose files, the upgrade from 3.3, the way back to the previous release | `tests/image/check.sh`, `tests/image/upgrade.sh`, `tests/image/rollback.sh` |
| `tests/lab/` | the shared test lab | `tests/lab/up.sh` (README there) |
| `tests/golden/fixture/` | data directories, backups and recorded answers of the 3.3 release | test data of the Go migration tests, the acceptance spec and the image upgrade, see below |

## Data of the 3.3 release

WebSSH 3.4 has no Python, and the last Python release (3.3.1) is frozen.
What the tests need from it is checked in and never recorded again:

- the answers of 3.3 for the Go differential tests, under each package's
  `testdata/` (`internal/oracletest`);
- the golden data sets `tests/golden/fixture/` (`datadir.tar`, `legacy/`)
  with their manifests;
- data directories that 3.3.1 wrote against the test lab,
  `tests/golden/fixture/lab/`: `datadir-browser.tar`, written through its
  interface, for the browser migration spec and the image upgrade, and
  `datadir-connections.tar`, with jump host, SOCKS5 proxy, saved password
  and schedule, for the lab migration tests. Their saved hosts sign in
  with the pinned lab accounts of `tests/lab/init/fixture-accounts.json`;
  the tests replace the host keys in their `known_hosts` with those of the
  running lab.

| Task | Command |
|---|---|
| lab migration tests | `WEBSSH_LAB_JSON=tests/lab/runtime/lab.json go test -tags lab -run TestLabMigrated ./cmd/webssh` |
| browser migration spec | `npx playwright test -c tests/e2e/acceptance/playwright.config.js tests/e2e/acceptance/migration.spec.js` |
| image upgrade | `IMG=webssh:local tests/image/upgrade.sh` |
| way back to the previous release | `IMG=webssh:local tests/image/rollback.sh` (needs Node and network for the image of the previous release) |

The lab commands fail instead of skipping when the lab is not running.
