'use strict';

// Contracts that hold for every workflow and for the Dependabot configuration.

const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const {
    ROOT, YAML, read, workflowNames, workflow, allJobs, allSteps, steps,
} = require('./support/workflows.js');

// Reviewed revisions; a new action or version is added here deliberately.
const PINNED_ACTIONS = {
    'actions/checkout': ['3d3c42e5aac5ba805825da76410c181273ba90b1', 'v7'],
    'actions/download-artifact': ['9000827ccba6bdab643e8b6fd33ac0654aef8333', 'v8.0.2'],
    'actions/attest-build-provenance': ['4d101475d8b20a2381f78447822ac1eab6504dd8', 'v4.2.2'],
    'actions/cache/restore': ['55cc8345863c7cc4c66a329aec7e433d2d1c52a9', 'v6.1.0'],
    'actions/cache/save': ['55cc8345863c7cc4c66a329aec7e433d2d1c52a9', 'v6.1.0'],
    'actions/deploy-pages': ['368f82528645a54fb793d4d04e342629a3f51346', 'v5'],
    'actions/setup-go': ['d8cbb8045d7f43706b9177cceb36c1f91a6644d5', 'v7.1.0'],
    'actions/setup-node': ['8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce', 'v7.2.0'],
    'actions/setup-python': ['6d4fd22b20465ccc0f7354476588e8df7c9ca0e0', 'v7.1.0'],
    'actions/upload-artifact': ['cf430e030ddbb5b0abf93d22962f4752f3646cd9', 'v7.0.2'],
    'actions/upload-pages-artifact': ['184611a949513b20f61dfa428290541c8711cfdf', 'v5.0.1'],
    'anchore/sbom-action': ['dfcb83b97731532d72be422cbc51ee64adb6fd56', 'v0.24.4'],
    'aquasecurity/trivy-action': ['ed142fd0673e97e23eac54620cfb913e5ce36c25', 'v0.36.0'],
    'docker/build-push-action': ['c3c9e263c25d99ce0380d002d59b67737d91b0dc', 'v7'],
    'docker/login-action': ['8aa5831fb8d48d8f76594c7ddde61ae58019f550', 'v4.8.0'],
    'docker/metadata-action': ['dc802804100637a589fabce1cb79ff13a1411302', 'v6'],
    'docker/setup-buildx-action': ['f87e5991a6d7451dcb8d9637bfbc97413f497069', 'v4'],
};

test('remote actions use a reviewed revision and keep its version comment', () => {
    // The version lives in a comment, so this one check reads the lines.
    let remote = 0;
    const actions = fs.readdirSync(path.join(ROOT, '.github/actions')).map(name => `.github/actions/${name}/action.yml`);
    for (const file of [...workflowNames().map(name => `.github/workflows/${name}`), ...actions]) {
        read(file).split('\n').forEach((line, index) => {
            const match = /\buses:\s*([^\s#]+)(?:\s+#\s*(\S+))?/.exec(line);
            if (!match || match[1].startsWith('./')) return;
            const where = `${file}:${index + 1}`;
            const separator = match[1].lastIndexOf('@');
            const action = match[1].slice(0, separator);
            const revision = match[1].slice(separator + 1);
            assert.match(revision, /^[0-9a-f]{40}$/, `${where} has mutable action ${match[1]}`);
            assert.ok(Object.hasOwn(PINNED_ACTIONS, action), `${where} uses unreviewed action ${action}`);
            assert.deepEqual([revision, match[2]], PINNED_ACTIONS[action], `${where} has an unreviewed pin/version pair`);
            remote += 1;
        });
    }
    assert.ok(remote > 0);
    // Every parsed reference was seen by the line check.
    const parsed = [...allSteps().map(({step}) => step), ...actions.flatMap(file => YAML.parse(read(file)).runs.steps)]
        .filter(step => step.uses && !step.uses.startsWith('./')).length;
    assert.equal(remote, parsed);
});

test('workflows name an explicit runner release', () => {
    const allowed = new Set(['ubuntu-24.04', 'ubuntu-24.04-arm']);
    let checked = 0;
    for (const {file, name, definition} of allJobs()) {
        if (definition.uses) continue;
        const runner = definition['runs-on'];
        const runners = runner === '${{ matrix.runner }}'
            ? [].concat(definition.strategy.matrix.runner || definition.strategy.matrix.include.map(entry => entry.runner))
            : [runner];
        assert.ok(runners.length > 0, `${file}: ${name}`);
        for (const value of runners) assert.ok(allowed.has(value), `${file}: ${name} runs on ${value}`);
        checked += 1;
    }
    assert.ok(checked > 0);
});

test('every job that runs steps has a timeout', () => {
    for (const {file, name, definition} of allJobs()) {
        if (!definition['runs-on']) continue;
        assert.ok(Number.isInteger(definition['timeout-minutes']), `${file}: ${name}`);
    }
});

test('Node workflows use the current LTS', () => {
    for (const file of ['tests.yml', 'dependabot-vendor.yml']) {
        const versions = Object.values(workflow(file).jobs).flatMap(steps)
            .filter(step => (step.uses || '').startsWith('actions/setup-node@'))
            .map(step => step.with['node-version']);
        assert.ok(versions.length > 0, file);
        assert.deepEqual([...new Set(versions)], ['26'], file);
    }
});

test('images built inside workflows are digest pinned', () => {
    // Dockerfiles written inline in a run step, such as the netns tools.
    const images = allSteps().flatMap(({step}) => [...(step.run || '').matchAll(/FROM ([^\s\\]+)/g)].map(match => match[1]));
    assert.ok(images.length > 0);
    for (const image of images) assert.match(image, /@sha256:[0-9a-f]{64}$/);
});

test('copies of the release base images use the pins of the Dockerfile', () => {
    // Dependabot updates the Dockerfile only; its pull request fails here
    // until the copies in the workflows and test environments follow.
    const pin = /\b(alpine|busybox):\S+?@sha256:[0-9a-f]{64}/g;
    const expected = new Map([...read('Dockerfile').matchAll(pin)].map(match => [match[1], match[0]]));
    assert.deepEqual([...expected.keys()].sort(), ['alpine', 'busybox']);
    const files = execFileSync('git', ['grep', '-lF', '@sha256:', '--', '.github', 'tests', 'internal', ':!*.json'], {cwd: ROOT, encoding: 'utf8'});
    let copies = 0;
    for (const file of files.trim().split('\n')) {
        for (const match of read(file).matchAll(pin)) {
            assert.equal(match[0], expected.get(match[1]), file);
            copies += 1;
        }
    }
    assert.ok(copies > 0);
});

test('no workflow installs Python packages', () => {
    // The repository tools use the standard library; ruff is a pinned binary.
    for (const {file, job: name, step} of allSteps()) {
        assert.doesNotMatch(step.run || '', /\b(?:pip3?|uv|pipx|poetry|conda)\s+(?:install|sync|add|run)\b|\buvx\b/, `${file}: ${name}`);
        assert.equal((step.uses || '').startsWith('astral-sh/setup-uv@'), false, `${file}: ${name}`);
        assert.notEqual((step.with || {}).cache, 'pip', `${file}: ${name}`);
    }
    assert.equal(JSON.parse(read('package.json')).dependencies.playwright, undefined);
});

function dependabotUpdates() {
    return YAML.parse(read('.github/dependabot.yml')).updates;
}

test('Dependabot tracks the pinned Docker bases on the default branch', () => {
    const root = dependabotUpdates().filter(entry => entry['package-ecosystem'] === 'docker' && entry.directory === '/');
    assert.equal(root.length, 1);
    assert.equal(Object.hasOwn(root[0], 'target-branch'), false);
});

test('Dependabot tracks every Go module', () => {
    const modules = [];
    (function walk(directory) {
        for (const entry of fs.readdirSync(directory, {withFileTypes: true})) {
            if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue;
            const full = path.join(directory, entry.name);
            if (entry.isDirectory()) walk(full);
            else if (entry.name === 'go.mod') modules.push('/' + path.relative(ROOT, directory).split(path.sep).join('/'));
        }
    })(ROOT);
    const tracked = dependabotUpdates().filter(entry => entry['package-ecosystem'] === 'gomod').map(entry => entry.directory);
    assert.deepEqual(tracked.sort(), modules.sort());
});

test('Dependabot version updates wait a week', () => {
    const updates = dependabotUpdates();
    assert.equal(updates.length, 6);
    for (const entry of updates) assert.deepEqual(entry.cooldown, {'default-days': 7}, entry['package-ecosystem']);
});
