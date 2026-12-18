'use strict';

// Contracts of the Tests workflow: which gates exist, what they need and
// how the browser jobs are pinned.

const assert = require('node:assert/strict');
const test = require('node:test');
const {
    read, workflow, job, step, scripts, stepsUsing, inOrder, needs,
} = require('./support/workflows.js');

const tests = workflow('tests.yml');
const FULL_ONLY = "needs.dispatch-integrity.outputs.mode == 'full'";
const ALWAYS = '${{ always() }}';

// The gate script is the source of truth for the required jobs.
function gateSet(name) {
    const source = read('scripts/check_release_gates.py');
    const match = new RegExp(`^${name} = frozenset\\(\\{([^}]*)\\}\\)`, 'm').exec(source);
    assert.ok(match, name);
    return [...match[1].matchAll(/'([^']+)'/g)].map(entry => entry[1]);
}

test('the workflow runs standalone, as a release gate and for an exact revision', () => {
    assert.equal(tests.name, 'Tests');
    assert.deepEqual(Object.keys(tests.on).sort(), ['pull_request', 'workflow_call', 'workflow_dispatch']);
    assert.ok(tests.concurrency.group.includes('github.run_id'));
    assert.deepEqual(tests.permissions, {});
    const identity = step(job(tests, 'dispatch-integrity'), 'Verify manually dispatched commit identity');
    assert.equal(identity.env.EXPECTED_SHA, '${{ inputs.expected_sha }}');
    assert.ok(identity.run.includes('[ -n "$EXPECTED_SHA" ]'));
});

test('the aggregate requires every gate and fails closed', () => {
    const gate = job(tests, 'all-tests');
    assert.deepEqual(needs(gate).sort(), gateSet('REQUIRED').sort());
    assert.equal(gate.if, ALWAYS);
    const require_ = step(gate, 'Require every test gate');
    assert.equal(require_.env.GATE_RESULTS, '${{ toJSON(needs) }}');
    assert.ok(require_.run.includes('python scripts/check_release_gates.py'));
    assert.ok(read('scripts/check_release_promotion.py').length > 0);
});

test('documentation changes are selected per job, never by path filters', () => {
    const images = workflow('security.yml');
    for (const [definition, scopeJob] of [[tests, 'dispatch-integrity'], [images, 'change-scope']]) {
        for (const trigger of Object.values(definition.on)) {
            assert.equal(Object.hasOwn(trigger || {}, 'paths'), false);
            assert.equal(Object.hasOwn(trigger || {}, 'paths-ignore'), false);
        }
        const scope = job(definition, scopeJob);
        assert.equal(stepsUsing(scope, 'actions/checkout')[0].with['fetch-depth'], 0);
        assert.equal(step(scope, 'Classify changes').run.trim(), 'python scripts/ci_change_scope.py');
        assert.equal(scope.outputs.mode, '${{ steps.scope.outputs.mode }}');
    }
    assert.equal(step(job(tests, 'dispatch-integrity'), 'Classify changes').env.CI_FORCE_FULL, "${{ inputs.expected_sha != '' }}");
    assert.ok(scripts(job(tests, 'dispatch-integrity'))
        .includes('python -m unittest discover -s tests -p test_documentation_surface.py -v'));

    const always = new Set(gateSet('ALWAYS_RUN'));
    const scoped = gateSet('REQUIRED').filter(name => !always.has(name) && name !== 'dispatch-integrity');
    assert.ok(scoped.length > 0);
    for (const name of scoped) {
        // Only the longest jobs start before lint, so that they get the runners first.
        const first = ['browser-e2e-shards', 'go-slow-tests', 'container-upgrade', 'acceptance'].includes(name);
        assert.deepEqual(needs(job(tests, name)), first ? ['dispatch-integrity'] : ['dispatch-integrity', 'lint'], name);
        assert.equal(job(tests, name).if, FULL_ONLY, name);
    }
    for (const arch of ['amd64', 'arm64']) {
        const scan = job(images, `image-security-${arch}`);
        assert.deepEqual(needs(scan), ['change-scope']);
        assert.equal(scan.if, "needs.change-scope.outputs.mode == 'full'");
    }
    assert.equal(job(images, 'image-security').if, ALWAYS);
});

test('static checks run once, in the lint job, for every change scope', () => {
    const lint = job(tests, 'lint');
    const shards = job(tests, 'browser-e2e-shards');
    for (const command of [
        '/ruff" check --output-format=github .',
        'python -m unittest discover -s tests -t .',
        '/usr/bin/python3 -m unittest discover -s tests -t .',
        'npm run vendor:check',
        'npm run lint:js',
        'npm run test:js',
        'npx playwright test --list -c tests/e2e/acceptance/playwright.config.js',
        'npx playwright test --list -c tests/e2e/lab/playwright.config.js',
        '"$(go env GOPATH)/bin/actionlint"',
        '/zizmor" --offline --no-progress .',
    ]) {
        assert.ok(scripts(lint).includes(command), command);
        assert.equal(scripts(shards).includes(command), false, command);
    }
    assert.equal(Object.hasOwn(lint, 'needs'), false);
    assert.equal(Object.hasOwn(lint, 'if'), false);
});

test('the lint job rejects stale vendored frontend assets before the unit tests', () => {
    assert.equal(JSON.parse(read('package.json')).scripts['vendor:check'], 'node scripts/vendor.js --check');
    const lint = job(tests, 'lint');
    assert.equal(step(lint, 'Install locked Node dependencies').run.trim(), 'npm ci');
    assert.equal(step(lint, 'Check vendored frontend assets').run.trim(), 'npm run vendor:check');
    const names = lint.steps.map(entry => entry.name);
    assert.deepEqual(names.filter(name => [
        'Install locked Node dependencies', 'Check vendored frontend assets', 'Run JavaScript unit tests',
    ].includes(name)), ['Install locked Node dependencies', 'Check vendored frontend assets', 'Run JavaScript unit tests']);
});

test('the browser gate is sharded', () => {
    const shards = job(tests, 'browser-e2e-shards');
    assert.equal(shards.name, 'browser-e2e (${{ matrix.group }}/8)');
    assert.deepEqual(shards.strategy.matrix.group, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert.ok(scripts(shards).includes('node scripts/run-e2e-ci-parallel.js --group=${{ matrix.group }}/8 --lanes=4'));
    assert.ok(scripts(shards).includes('node scripts/install-ci-chromium.js'));
    const browser = read('scripts/install-ci-chromium.js');
    assert.ok(browser.includes("runCli(['install-deps', browserName])"));
    assert.ok(browser.includes('await launchProbe()'));
    // all-tests requires both browser jobs itself.
    const required = gateSet('REQUIRED');
    assert.ok(required.includes('browser-e2e-shards') && required.includes('browser-fonts'));
    assert.ok(read('playwright.config.js').includes('fullyParallel: true'));
});

test('Firefox and WebKit run from the pinned Playwright image on the hosted runner', () => {
    const fonts = job(tests, 'browser-fonts');
    assert.equal(fonts['timeout-minutes'], 35);
    assert.equal(fonts['runs-on'], 'ubuntu-24.04');
    assert.equal(Object.hasOwn(fonts, 'container'), false);
    assert.equal(Object.hasOwn(fonts, 'strategy'), false);
    assert.equal(fonts.env.WEBSSH_E2E_FAST_HASHING, '1');
    assert.equal(Object.hasOwn(fonts.env, 'PLAYWRIGHT_BROWSERS_PATH'), false);
    assert.equal(stepsUsing(fonts, 'actions/setup-python').length, 0);
    assert.equal(stepsUsing(fonts, 'actions/setup-node')[0].with['node-version'], '26');
    assert.equal(stepsUsing(fonts, 'actions/setup-go')[0].with['go-version-file'], 'go.mod');
    assert.equal(step(fonts, 'Install locked Node dependencies').run.trim(), 'npm ci');

    // Image version is locked to package-lock.json; the digest prevents tag drift.
    const version = JSON.parse(read('package-lock.json')).packages['node_modules/playwright'].version;
    assert.equal(version, '1.66.1');
    const server = step(fonts, 'Start pinned Firefox/WebKit browser server').run;
    for (const fragment of [
        '--network host --user pwuser',
        '--mount "type=bind,source=$PWD/node_modules,target=/work/node_modules,readonly"',
        'node /work/node_modules/playwright/cli.js run-server --host 127.0.0.1 --port 4355',
        `node -e 'if (require("playwright/package.json").version !== "${version}") process.exit(1)'`,
        `mcr.microsoft.com/playwright:v${version}-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199`,
        'webssh.ci-run=$GITHUB_RUN_ID',
    ]) assert.ok(server.includes(fragment), fragment);
    assert.equal(scripts(fonts).includes('install-deps'), false);
    assert.equal(server.includes('apt-get'), false);

    const stop = step(fonts, 'Stop pinned browser server');
    assert.equal(stop.if, 'always()');
    assert.ok(stop.run.includes('docker rm --force --volumes "$WEBSSH_FONT_BROWSER_CONTAINER"'));
    assert.ok(stop.run.includes('Refusing to remove container without matching CI ownership label'));
});

test('the directory sync runs once, against a real tmux', () => {
    const sync = step(job(tests, 'browser-fonts'), 'Verify directory sync with real tmux');
    assert.equal(sync.if, '${{ !cancelled() }}');
    assert.ok(sync.run.includes('node tests/integration/tmux_sync.cjs'));
    assert.equal(scripts(job(tests, 'browser-e2e-shards')).includes('tmux'), false);
});

test('both font browsers run in parallel and each result is required', () => {
    const verify = step(job(tests, 'browser-fonts'), 'Verify live terminal font changes');
    assert.equal(verify.env.PW_TEST_CONNECT_WS_ENDPOINT, 'ws://127.0.0.1:4355/');
    const run = verify.run;
    for (const [browser, port] of [['firefox', '4173'], ['webkit', '4174']]) {
        for (const fragment of [
            `WEBSSH_E2E_PORT=${port}`,
            `--browser=${browser}`,
            `--output="test-results/font-${browser}"`,
            `WEBSSH_E2E_TIMING_FILE="test-results/e2e-fonts-${browser}.json"`,
            `${browser}_pid=$!`,
            `wait "$${browser}_pid" || ${browser}_status=$?`,
            `test "$${browser}_status" -eq 0`,
        ]) assert.ok(run.includes(fragment), fragment);
    }
    inOrder(run, ['firefox_pid=$!', 'webkit_pid=$!', 'wait "$firefox_pid"', 'wait "$webkit_pid"', 'test "$firefox_status" -eq 0']);
    const count = fragment => run.split(fragment).length - 1;
    assert.ok(run.includes('--grep='));
    assert.ok(run.includes('font changes preserve|failed font downloads'));
    assert.equal(count('tests/e2e/terminal-appearance.spec.js'), 2);
    assert.equal(count('overview defers terminal fonts|restored terminals load their saved fonts'), 2);
    assert.equal(count('restored terminals load their saved fonts|theme font loads after the icon font'), 2);
});

test('the native service gate runs the release build under the systemd unit', () => {
    const native = job(tests, 'native-service');
    assert.ok(scripts(native).includes('scripts/build-release-binaries.sh "$version"'));
    assert.equal(step(native, 'Run the binary under the systemd unit').run.trim(), 'tests/native/check.sh');
    const script = read('tests/native/check.sh');
    for (const fragment of [
        'systemd/webssh.service /etc/systemd/system/webssh.service',
        'diff -r deploy/systemd',
        'zzz-lxc-service.conf',
        'sandbox_applies',
        'MAX_EXPOSURE=${MAX_EXPOSURE:-',
    ]) assert.ok(script.includes(fragment), fragment);
});

test('the release promotion is exercised even when the native build failed', () => {
    const promotion = step(job(tests, 'native-service'), 'Verify immutable release promotion in an owned registry');
    assert.equal(promotion.if, '${{ !cancelled() }}');
    assert.equal(promotion.run.trim(), 'python3 scripts/check_release_promotion.py');
});

test('reusable Go gates are called from the full scope only', () => {
    const gates = job(tests, 'go-gates');
    assert.equal(gates.uses, './.github/workflows/go.yml');
    assert.deepEqual(gates.permissions, {contents: 'read'});
});
