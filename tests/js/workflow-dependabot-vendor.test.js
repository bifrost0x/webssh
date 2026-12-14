'use strict';

// The Dependabot refresh is the only workflow that writes to a pull request
// branch after reading its content. These contracts keep that path narrow.

const assert = require('node:assert/strict');
const test = require('node:test');
const {
    read, workflow, workflowText, job, step, steps, scripts, stepsUsing, inOrder,
} = require('./support/workflows.js');

const definition = workflow('dependabot-vendor.yml');
const REFRESH_JOBS = [
    ['refresh-vendor', 'npm', 'dependabot/npm_and_yarn/'],
    ['refresh-python-locks', 'pip', 'dependabot/pip/'],
];

test('the refresh runs after the Tests workflow and never on pull_request_target', () => {
    assert.deepEqual(definition.on, {workflow_run: {workflows: ['Tests'], types: ['completed']}});
    const tests = workflow('tests.yml');
    assert.ok(Object.hasOwn(tests.on, 'workflow_dispatch'));
    const expected = Object.values(tests.jobs).flatMap(steps)
        .filter(entry => entry.env && entry.env.EXPECTED_SHA === '${{ inputs.expected_sha }}');
    assert.ok(expected.length > 0);
});

test('write access is granted per job and only to validated Dependabot runs', () => {
    assert.deepEqual(definition.permissions, {});
    assert.deepEqual(Object.keys(definition.jobs), REFRESH_JOBS.map(([name]) => name));
    for (const [name, ecosystem, prefix] of REFRESH_JOBS) {
        const refresh = job(definition, name);
        assert.deepEqual(refresh.permissions, {contents: 'write', 'pull-requests': 'read', actions: 'write'}, name);
        assert.deepEqual(refresh.if.split(' && ').sort(), [
            "github.event.workflow_run.actor.login == 'dependabot[bot]'",
            "github.event.workflow_run.conclusion == 'failure'",
            "github.event.workflow_run.event == 'pull_request'",
            'github.event.workflow_run.head_repository.full_name == github.repository',
            `startsWith(github.event.workflow_run.head_branch, '${prefix}')`,
        ].sort(), name);
        const shell = scripts(refresh);
        assert.equal(shell.split('--ecosystem ').length - 1, 2, name);
        assert.equal(shell.split(`--ecosystem ${ecosystem}`).length - 1, 2, name);
        for (const checkout of stepsUsing(refresh, 'actions/checkout')) {
            assert.equal(checkout.with['persist-credentials'], false, name);
        }
        assert.ok(stepsUsing(refresh, 'actions/checkout').length > 0, name);
    }
    assert.equal(workflowText('dependabot-vendor.yml').includes('secrets.'), false);
});

test('the vendor refresh validates the run, checks out its head and only then generates', () => {
    const refresh = job(definition, 'refresh-vendor');
    assert.deepEqual(steps(refresh).map(entry => entry.name), [
        'Checkout trusted default branch',
        'Set up Node.js',
        'Fetch and validate Dependabot context',
        'Checkout validated Dependabot head',
        'Generate vendor assets from locked dependencies',
        'Commit generated assets to the validated branch',
        'Run tests for the generated commit',
    ]);
    const validate = step(refresh, 'Fetch and validate Dependabot context').run;
    assert.ok(validate.includes('scripts/dependabot_vendor.py validate'));
    assert.ok(validate.includes('--jobs'));

    const generate = step(refresh, 'Generate vendor assets from locked dependencies');
    inOrder(generate.run, [
        'npm ci --ignore-scripts',
        'node scripts/vendor.js\n',
        'node scripts/vendor.js --check',
        'cp scripts/dependabot_vendor.py "$RUNNER_TEMP/dependabot_vendor.py"',
    ]);
    // The generator runs without a token.
    assert.equal(generate.env, undefined);

    const shell = scripts(refresh);
    assert.equal(shell.includes('npm run vendor:check'), false);
    assert.equal(shell.includes('> package.json'), false);
    assert.equal(shell.includes('> package-lock.json'), false);

    const commit = step(refresh, 'Commit generated assets to the validated branch').run;
    inOrder(commit, [
        'python "$RUNNER_TEMP/dependabot_vendor.py" stage',
        '[dependabot skip]',
        'git ls-remote origin',
        'gh auth setup-git',
        'git push origin "HEAD:refs/heads/${HEAD_REF}"',
    ]);
    assert.equal(step(refresh, 'Run tests for the generated commit').run,
        'gh workflow run tests.yml --ref "$HEAD_REF" -f expected_sha="$EXPECTED_SHA"');
});

test('the vendor refresh executes only automation scripts from the default branch', () => {
    const checkout = step(job(definition, 'refresh-vendor'), 'Checkout validated Dependabot head').run;
    inOrder(checkout, [
        'sha256sum scripts/vendor.js scripts/dependabot_vendor.py',
        'git checkout --detach FETCH_HEAD',
        'sha256sum --check "$RUNNER_TEMP/trusted-script-checksums"',
    ]);
    // Every local module that scripts/vendor.js loads is checked as well.
    const snapshot = checkout.slice(checkout.indexOf('sha256sum scripts/vendor.js')).split('\n')[0].split(/\s+/);
    const modules = [...read('scripts/vendor.js').matchAll(/require\('\.\/([a-z0-9-]+)'\)/g)].map(match => match[1]);
    assert.ok(modules.length > 0);
    for (const module of modules) assert.ok(snapshot.includes(`scripts/${module}.js`), module);
});

test('the Python lock refresh runs only trusted generators', () => {
    const refresh = job(definition, 'refresh-python-locks');
    assert.deepEqual(steps(refresh).map(entry => entry.name), [
        'Checkout trusted default branch',
        'Set up Python',
        'Set up uv',
        'Fetch and validate Dependabot context',
        'Checkout validated Dependabot head',
        'Regenerate Python locks with the repository lock script',
        'Commit regenerated locks to the validated branch',
        'Run tests for the regenerated locks',
    ]);
    inOrder(scripts(refresh), [
        'scripts/dependabot_vendor.py validate',
        'sha256sum scripts/lock_requirements.ps1 scripts/dependabot_vendor.py uv.toml',
        'git checkout --detach FETCH_HEAD',
        'sha256sum --check "$RUNNER_TEMP/trusted-script-checksums"',
        'cp scripts/dependabot_vendor.py "$RUNNER_TEMP/dependabot_vendor.py"',
        'python "$RUNNER_TEMP/dependabot_vendor.py" check-python-inputs',
        '-File scripts/lock_requirements.ps1\n',
        '-File scripts/lock_requirements.ps1 -Check',
        'python "$RUNNER_TEMP/dependabot_vendor.py" stage',
        '[dependabot skip]',
        'git ls-remote origin',
        'gh auth setup-git',
        'git push origin "HEAD:refs/heads/${HEAD_REF}"',
        'gh workflow run tests.yml --ref "$HEAD_REF" -f expected_sha="$EXPECTED_SHA"',
    ]);
    assert.equal(step(refresh, 'Set up Python').with['python-version'], '3.15');
    assert.deepEqual(step(refresh, 'Set up uv').with, {'version-file': 'uv.toml', 'enable-cache': false});
    assert.equal(scripts(refresh).includes('-Upgrade'), false);
    assert.equal(scripts(refresh).includes('pip install'), false);

    const generate = step(refresh, 'Regenerate Python locks with the repository lock script');
    assert.equal(generate.env.UV_NO_BUILD, '1');
    assert.equal(Object.hasOwn(generate.env, 'GH_TOKEN'), false);
    assert.equal(JSON.stringify(generate).includes('github.token'), false);
});
