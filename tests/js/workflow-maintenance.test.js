'use strict';

// Contracts of the smaller workflows and of the pinned tools they install.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const {
    ROOT, YAML, read, workflowNames, workflow, workflowText, job, step, steps, scripts,
    stepsUsing, inOrder, needs, allSteps,
} = require('./support/workflows.js');

test('the wiki sync runs for main only and pushes with the repository token', () => {
    const text = workflowText('wiki-sync.yml');
    const sync = workflow('wiki-sync.yml');
    assert.deepEqual(Object.keys(sync.on), ['push', 'workflow_dispatch']);
    assert.deepEqual(sync.on.push.branches, ['main']);
    assert.deepEqual(sync.permissions, {});
    assert.equal(sync.concurrency.queue, 'max');
    assert.deepEqual(Object.keys(sync.jobs), ['publish']);
    const publish = job(sync, 'publish');
    assert.equal(publish.if, "github.ref == 'refs/heads/main'");
    assert.deepEqual(publish.permissions, {contents: 'write'});
    assert.equal(stepsUsing(publish, 'actions/checkout')[0].with['persist-credentials'], false);
    assert.equal(stepsUsing(publish, 'actions/setup-python')[0].with['python-version'], '3.11');
    for (const entry of steps(publish)) {
        if (entry.env && entry.env.GH_TOKEN) assert.equal(entry.env.GH_TOKEN, '${{ github.token }}');
    }
    assert.equal(text.includes('secrets.'), false);
    assert.equal(text.includes('${{ runner.temp }}'), false);

    const shell = scripts(publish);
    assert.ok(shell.includes('scripts/wiki_sync.py'));
    assert.ok(shell.includes('"$RUNNER_TEMP/webssh-wiki"'));
    assert.ok(shell.split('git/ref/heads/main').length - 1 >= 3);
    const push = step(publish, 'Publish changed Wiki pages').run;
    assert.match(push, /^git -C "\$RUNNER_TEMP\/webssh-wiki" add --all$/m);
    assert.equal(push.includes('add --all --'), false);
    // Main is checked once more between the commit and the push.
    const commit = push.indexOf(' commit -m ');
    const lastCheck = push.lastIndexOf('git/ref/heads/main');
    const pushed = push.indexOf(' push origin HEAD');
    assert.ok(commit !== -1 && commit < lastCheck && lastCheck < pushed);
});

test('the Pages build is unprivileged and only the deployment may publish', () => {
    const pages = workflow('pages.yml');
    assert.deepEqual(pages.permissions, {contents: 'read'});
    const build = job(pages, 'build');
    assert.deepEqual(build.permissions, {contents: 'read'});
    assert.equal(step(build, 'Prepare Pages artifact').run.trim(), 'python3 scripts/prepare_pages.py');
    // Publishes .well-known/security.txt.
    assert.equal(stepsUsing(build, 'actions/upload-pages-artifact')[0].with['include-hidden-files'], true);
    const deploy = job(pages, 'deploy');
    assert.deepEqual(needs(deploy), ['build']);
    assert.deepEqual(deploy.permissions, {pages: 'write', 'id-token': 'write'});
    assert.equal(JSON.stringify(deploy).includes('prepare_pages'), false);
});

test('the Go workflow starts only when the Tests workflow calls it', () => {
    assert.deepEqual(Object.keys(workflow('go.yml').on), ['workflow_call', 'workflow_dispatch']);
    const callers = workflowNames().flatMap(file => Object.entries(workflow(file).jobs)
        .filter(([, definition]) => definition.uses === './.github/workflows/go.yml')
        .map(([name]) => `${file}:${name}`));
    assert.deepEqual(callers, ['tests.yml:go-gates']);
    const tests = workflow('tests.yml');
    assert.deepEqual(tests.on.pull_request, {branches: ['main']});
    assert.ok(needs(job(tests, 'all-tests')).includes('go-gates'));
});

test('the Go cache workflow only builds, with the environment of the Go workflow', () => {
    const cache = workflow('go-cache.yml');
    const go = workflow('go.yml');
    assert.deepEqual(cache.on, {push: {branches: ['main']}, workflow_dispatch: null});
    for (const definition of Object.values(cache.jobs)) assert.equal(scripts(definition).includes('go test'), false);
    for (const name of ['GO_PACKAGES', 'GOTOOLCHAIN', 'GOFLAGS', 'GOWORK', 'GO_CACHE_PREFIX', 'GO_CACHE_PATHS']) {
        assert.equal(cache.env[name], go.env[name], name);
        assert.ok(go.env[name], name);
    }
    const key = "${{ env.GO_CACHE_PREFIX }}${{ steps.setup-go.outputs.go-version }}-${{ hashFiles('go.sum', 'scripts/go_test_shards.py') }}";
    const e2eKey = "go-e2e-linux-amd64-${{ steps.setup-go.outputs.go-version }}-${{ hashFiles('go.sum') }}";
    const cacheSteps = definition => Object.values(definition.jobs).flatMap(steps)
        .filter(entry => (entry.uses || '').startsWith('actions/cache/'));
    assert.ok(cacheSteps(go).length > 0);
    const own = definition => ({jobs: {only: definition}});
    const tests = workflow('tests.yml');
    const {'go-slow-tests': slow, ...others} = tests.jobs;
    const {browser, ...lab} = workflow('acceptance.yml').jobs;
    assert.equal(cacheSteps({jobs: lab}).length, 2);
    for (const entry of [...cacheSteps(go), ...cacheSteps(own(slow)), ...cacheSteps(own(cache.jobs.save))]) assert.equal(entry.with.key, key);
    for (const entry of cacheSteps({jobs: lab})) assert.equal(entry.with.key, key.replace('${{ env.GO_CACHE_PREFIX }}', go.env.GO_CACHE_PREFIX));
    for (const [name, value] of Object.entries(slow.env)) assert.equal(value, go.env[name], name);
    assert.deepEqual(steps(slow), steps(go.jobs.test));
    // The browser jobs restore what save-e2e builds.
    const e2e = [...cacheSteps({jobs: others}), ...cacheSteps(own(browser)), ...cacheSteps(own(cache.jobs['save-e2e']))];
    assert.equal(e2e.length, 5);
    for (const entry of e2e) {
        assert.equal(entry.with.key, e2eKey);
        assert.equal(entry.with.path.replace('${{ env.GO_CACHE_PATHS }}', cache.env.GO_CACHE_PATHS).trim(), cache.env.GO_CACHE_PATHS.trim());
    }
    const saves = definition => cacheSteps(definition).filter(entry => entry.uses.startsWith('actions/cache/save@')).length;
    assert.equal(saves(cache), 2);
    assert.equal(saves(tests), 0);
    assert.equal(saves(go), 0);
});

test('the SMB fork runs the security scanners of its module', () => {
    const fork = job(workflow('go.yml'), 'security');
    const own = steps(fork).filter(entry => (entry.name || '').startsWith('SMB fork: '));
    assert.equal(own.length, 7);
    for (const entry of own) {
        assert.equal(entry['working-directory'], 'third_party/go-smb2', entry.name);
        assert.equal(entry.if, '${{ !cancelled() }}', entry.name);
    }
    const shell = scripts(fork);
    for (const fragment of [
        'go install "github.com/securego/gosec/v2/cmd/gosec@$GOSEC_VERSION"',
        'go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION"',
        'for target in linux/amd64 linux/arm64; do',
        'GOOS="${target%/*}" GOARCH="${target#*/}" govulncheck ./...',
    ]) assert.ok(shell.includes(fragment), fragment);
    // Only the integer-conversion rule is left out; every other finding
    // needs a reasoned annotation in the fork.
    assert.equal(step(fork, 'SMB fork: gosec').run.trim(), 'gosec -quiet -exclude=G115 ./...');
});

test('scanner fallbacks use the pinned image of the same release', () => {
    const tests = workflow('tests.yml');
    const gitleaks = step(job(tests, 'dispatch-integrity'), 'Install checksum-pinned secret scanner').run;
    const gitleaksVersion = /gitleaks\/releases\/download\/v(\d+\.\d+\.\d+)\//.exec(gitleaks)[1];
    assert.match(gitleaks, /sha256sum --check/);
    assert.match(gitleaks, /docker create ghcr\.io\/gitleaks\/gitleaks@sha256:[0-9a-f]{64}\)/);
    assert.ok(gitleaks.includes(`test "\${version#v}" = "${gitleaksVersion}"`));

    const lint = job(tests, 'lint');
    const zizmor = step(lint, 'Install pinned zizmor').run;
    const zizmorVersion = /zizmor\/releases\/download\/v(\d+\.\d+\.\d+)\//.exec(zizmor)[1];
    assert.match(zizmor, /sha256sum --check/);
    assert.match(zizmor, /docker create ghcr\.io\/zizmorcore\/zizmor@sha256:[0-9a-f]{64}\)/);
    assert.ok(zizmor.includes(`--version)" = "zizmor ${zizmorVersion}"`));
    assert.ok(step(lint, 'Audit workflow security').run.includes('/zizmor" --offline --no-progress .'));

    const ruff = step(lint, 'Install pinned ruff').run;
    const ruffVersion = /ruff\/releases\/download\/(\d+\.\d+\.\d+)\//.exec(ruff)[1];
    assert.match(ruff, /sha256sum --check/);
    assert.match(ruff, /docker create ghcr\.io\/astral-sh\/ruff@sha256:[0-9a-f]{64}\)/);
    assert.ok(ruff.includes(`--version)" = "ruff ${ruffVersion}"`));

    const scan = job(workflow('security.yml'), 'image-security-amd64');
    const sbom = stepsUsing(scan, 'anchore/sbom-action')[0];
    const syftVersion = sbom.with['syft-version'].replace(/^v/, '');
    const syft = step(scan, 'Provide the pinned Syft release from its image');
    assert.match(syft.run, /docker create ghcr\.io\/anchore\/syft@sha256:[0-9a-f]{64}\)/);
    assert.ok(syft.run.includes(`tool="$RUNNER_TOOL_CACHE/syft/${syftVersion}/x64"`));
    assert.ok(syft.run.includes(`print $2}')" = "${syftVersion}"`));
    const names = steps(scan).map(entry => entry.name);
    assert.ok(names.indexOf(syft.name) < names.indexOf(sbom.name));
});

test('security scanners select one explicit engine version', () => {
    const engines = {'aquasecurity/trivy-action': 'version', 'anchore/sbom-action': 'syft-version'};
    for (const [action, key] of Object.entries(engines)) {
        const versions = allSteps().filter(({step: entry}) => (entry.uses || '').startsWith(`${action}@`))
            .map(({file, step: entry}) => {
                assert.match(String(entry.with[key]), /^v?\d+\.\d+\.\d+$/, `${file}: ${action}`);
                return entry.with[key];
            });
        assert.ok(versions.length > 0, action);
        assert.equal(new Set(versions).size, 1, action);
    }
});

test('container update jobs of Dependabot have a manifest for their ecosystem', () => {
    const manifests = {
        docker: ['Dockerfile'],
        'docker-compose': ['compose.yml', 'compose.yaml', 'docker-compose.yml', 'docker-compose.yaml'],
    };
    for (const entry of YAML.parse(read('.github/dependabot.yml')).updates) {
        const candidates = manifests[entry['package-ecosystem']];
        if (!candidates) continue;
        const found = candidates.some(name => fs.existsSync(path.join(ROOT, entry.directory, name)));
        assert.ok(found, `${entry['package-ecosystem']} ${entry.directory}`);
    }
});

test('Dependabot skips the x509roots fallback pseudo module', () => {
    const root = YAML.parse(read('.github/dependabot.yml')).updates
        .find(entry => entry['package-ecosystem'] === 'gomod' && entry.directory === '/');
    assert.ok(root.ignore.some(entry => entry['dependency-name'] === 'golang.org/x/crypto/x509roots/fallback'));
});

test('the pinned tool check only reads and covers every checksum-pinned tool', () => {
    const check = workflow('tool-versions.yml');
    assert.deepEqual(Object.keys(check.on), ['schedule', 'workflow_dispatch']);
    assert.deepEqual(check.permissions, {});
    assert.deepEqual(Object.keys(check.jobs), ['check']);
    const compare = job(check, 'check');
    assert.equal(compare.if, "github.ref == 'refs/heads/main'");
    assert.deepEqual(compare.permissions, {contents: 'read'});
    assert.deepEqual(steps(compare).map(entry => entry.uses ? entry.uses.split('@')[0] : entry.run), [
        'actions/checkout', 'python3 scripts/check_tool_versions.py',
    ]);
    // Every release binary the Tests workflow downloads and every tool
    // version a workflow names is tracked by the check.
    const tracked = read('scripts/check_tool_versions.py');
    const downloaded = [...workflowText('tests.yml').matchAll(/https:\/\/github\.com\/([^/\s]+\/[^/\s]+)\/releases\/download\//g)]
        .map(match => match[1]);
    assert.ok(downloaded.length > 0);
    for (const project of downloaded) assert.ok(tracked.includes(`'${project}': [`), project);
    const named = workflowNames().flatMap(file => [...workflowText(file).matchAll(/^\s+([A-Z]+_VERSION|syft-version): v?\d/gm)]
        .map(match => match[1]));
    assert.ok(named.length > 0);
    for (const name of named) assert.ok(tracked.includes(`${name}: `), name);
});

test('the suites with real counterparts run for every change, the Windows VM where it matters', () => {
    // tests.yml calls the lab suites as a required gate (workflow-tests.test.js).
    const acceptance = workflow('acceptance.yml');
    assert.deepEqual(Object.keys(acceptance.on), ['workflow_call', 'workflow_dispatch']);
    assert.deepEqual(acceptance.permissions, {});
    assert.equal(Object.hasOwn(acceptance, 'concurrency'), false);
    assert.deepEqual(Object.keys(acceptance.jobs), ['browser', 'lab', 'host']);
    const windowsRun = workflow('acceptance-windows.yml');
    assert.deepEqual(Object.keys(windowsRun.on), ['schedule', 'pull_request', 'workflow_dispatch']);
    assert.deepEqual(windowsRun.on.pull_request.paths, [
        'docs/releases/**', 'internal/files/sftp/**', 'internal/files/smb/**', 'third_party/go-smb2/**',
        'tests/lab/windows/**', 'tests/lab/compose.yml', 'tests/lab/up.sh',
        '.github/workflows/acceptance-windows.yml',
    ]);
    assert.deepEqual(windowsRun.permissions, {});
    assert.deepEqual(Object.keys(windowsRun.jobs), ['windows']);
    const windows = job(windowsRun, 'windows');
    assert.equal(windows.if, "github.event_name == 'pull_request' || github.ref == 'refs/heads/main'");
    for (const run of [...Object.values(acceptance.jobs), windows]) assert.deepEqual(run.permissions, {contents: 'read'});
    for (const run of Object.values(acceptance.jobs)) assert.equal(Object.hasOwn(run, 'if'), false);
    const browser = job(acceptance, 'browser');
    inOrder(scripts(browser), [
        'tests/lab/up.sh',
        'tests/e2e/acceptance/playwright.config.js',
        'tests/e2e/lab/playwright.config.js',
        'test "$lab_status" -eq 0',
        'test "$acceptance_status" -eq 0',
        'tests/lab/down.sh',
    ]);
    const lab = job(acceptance, 'lab');
    inOrder(scripts(lab), [
        'scripts/stage-webassets.sh',
        'tests/lab/up.sh',
        'go test -tags lab ',
        'netns-test.sh lab',
        'SMB2_CLIENT_CONFIG',
        'go test -tags warpgate ',
        'tests/integration/herdr/run-go-lab.sh',
        'tests/integration/herdr/run-go-browser.sh',
        'tests/lab/down.sh',
    ]);
    inOrder(scripts(windows), ['tests/lab/up.sh --windows', 'TestLabWriteOperations', './internal/files/smb', 'tests/lab/down.sh']);
    assert.equal(step(windows, 'Run the SFTP and SMB tests against Windows').env.WEBSSH_LAB_WINDOWS_REQUIRED, '1');
    inOrder(scripts(job(acceptance, 'host')), ['TestDiskFull', 'TestContainerMigrationMemory']);
    for (const entry of [browser, lab, windows]) assert.equal(step(entry, 'Stop the test lab').if, 'always()');
    assert.equal(JSON.stringify([acceptance, windowsRun]).includes('continue-on-error'), false);
});
