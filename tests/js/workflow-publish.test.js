'use strict';

// Contracts of the image security scans and the release publication.

const assert = require('node:assert/strict');
const test = require('node:test');
const {
    YAML, read, workflow, workflowText, job, step, steps, scripts, stepsUsing, inOrder, needs, allJobs,
} = require('./support/workflows.js');

const publish = workflow('docker-publish.yml');
const security = workflow('security.yml');
const REFRESH = 'OS_PACKAGE_REFRESH=${{ github.run_id }}-${{ github.run_attempt }}';
const ALWAYS = '${{ always() }}';
const NOT_A_PULL_REQUEST = "github.event_name != 'pull_request'";

function scanJob(arch) {
    return job(security, `image-security-${arch}`);
}

test('the security workflow is read-only and scans both architectures natively', () => {
    assert.ok(Object.hasOwn(security.on, 'workflow_call'));
    assert.ok(Object.hasOwn(security.on, 'schedule'));
    assert.deepEqual(security.permissions, {contents: 'read'});
    for (const definition of Object.values(security.jobs)) {
        for (const access of Object.values(definition.permissions || {})) assert.notEqual(access, 'write');
        assert.equal(stepsUsing(definition, 'docker/setup-qemu-action').length, 0);
        assert.equal(Object.hasOwn(definition, 'continue-on-error'), false);
        for (const entry of steps(definition)) assert.equal(Object.hasOwn(entry, 'continue-on-error'), false);
    }
    assert.equal(scanJob('amd64')['runs-on'], 'ubuntu-24.04');
    assert.equal(scanJob('arm64')['runs-on'], 'ubuntu-24.04-arm');
    assert.equal(step(scanJob('amd64'), 'Build AMD64 scan candidate').with.platforms, 'linux/amd64');
    const arm = step(scanJob('arm64'), 'Build ARM64 scan candidate').with;
    assert.equal(arm.platforms, 'linux/arm64');
    assert.equal(arm.outputs, 'type=docker,dest=/tmp/webssh-arm64.tar');
    assert.equal(arm.tags, 'webssh-security:${{ github.sha }}');
    assert.ok(scripts(scanJob('arm64')).includes('docker load --input /tmp/webssh-arm64.tar'));

    const gate = job(security, 'image-security');
    assert.deepEqual(needs(gate), ['change-scope', 'image-security-amd64', 'image-security-arm64']);
    assert.equal(gate.if, ALWAYS);
    const require_ = step(gate, 'Require planned architecture scans');
    assert.equal(require_.env.GATE_KIND, 'images');
    assert.ok(require_.run.includes('python scripts/check_release_gates.py'));
});

test('the scans fail on fixable findings and keep their evidence', () => {
    const sbom = stepsUsing(scanJob('amd64'), 'anchore/sbom-action');
    assert.equal(sbom.length, 1);
    assert.equal(sbom[0].with.format, 'spdx-json');
    assert.equal(sbom[0].with['output-file'], 'webssh.spdx.json');

    const scans = ['amd64', 'arm64'].flatMap(arch => stepsUsing(scanJob(arch), 'aquasecurity/trivy-action'));
    assert.equal(scans.length, 4);
    for (const scan of scans) {
        assert.equal(scan.if, ALWAYS);
        assert.equal(scan.with['exit-code'], '1');
        assert.equal(scan.with['ignore-unfixed'], true);
        assert.equal(scan.with.severity, 'CRITICAL,HIGH');
        assert.equal(scan.with.trivyignores, '.trivyignore.yaml');
    }
    assert.deepEqual(scans.map(scan => [scan.with['image-ref'] || scan.with.input, scan.with.output]), [
        ['webssh-security:${{ github.sha }}', 'trivy-results-amd64.json'],
        ['webssh-security-debug:${{ github.sha }}', 'trivy-results-amd64-debug.json'],
        ['/tmp/webssh-arm64.tar', 'trivy-results-arm64.json'],
        ['/tmp/webssh-arm64-debug.tar', 'trivy-results-arm64-debug.json'],
    ]);
    for (const arch of ['amd64', 'arm64']) {
        const upload = stepsUsing(scanJob(arch), 'actions/upload-artifact');
        assert.equal(upload.length, 1);
        assert.equal(upload[0].if, ALWAYS);
    }
});

test('security images pass the native runtime acceptance before the scans', () => {
    for (const [arch, machine] of [['amd64', 'x86_64'], ['arm64', 'aarch64']]) {
        const definition = scanJob(arch);
        const names = steps(definition).map(entry => entry.name);
        const debugName = `Build native ${arch.toUpperCase()} debug scan candidate`;
        assert.ok(names.indexOf(debugName) < names.indexOf('Verify native runtime acceptance'));
        const debug = step(definition, debugName);
        assert.equal(Object.hasOwn(debug, 'if'), false);
        assert.ok(debug.run.includes(`--target debug --platform linux/${arch}`));
        // The debug candidates are built with the CLI and the same inputs.
        assert.match(debug.run, /docker buildx build --load --target debug [\s\S]*--build-arg OS_PACKAGE_REFRESH="\$GITHUB_RUN_ID-\$GITHUB_RUN_ATTEMPT"[\s\S]*--tag /);
        const runtime = step(definition, 'Verify native runtime acceptance');
        assert.equal(Object.hasOwn(runtime, 'if'), false);
        for (const fragment of [
            `test "$(uname -m)" = "${machine}"`,
            'docker image inspect --format',
            '"webssh-security-debug:$GITHUB_SHA"; do',
            'BUILD=0 IMG="webssh-security:$GITHUB_SHA" DEBUG_IMG="webssh-security-debug:$GITHUB_SHA" REVISION="$GITHUB_SHA"',
            'tests/image/check.sh',
        ]) assert.ok(runtime.run.includes(fragment), `${arch}: ${fragment}`);
    }
});

test('pull request scans use the native builder without skipping a gate', () => {
    for (const arch of ['amd64', 'arm64']) {
        const definition = scanJob(arch);
        const native = step(definition, `Build native ${arch.toUpperCase()} PR scan candidate`);
        assert.equal(native.if, "github.event_name == 'pull_request'");
        assert.ok(native.run.startsWith(`bash scripts/build_pr_scan_image.sh ${arch}`));
        for (const action of ['docker/setup-buildx-action', 'docker/build-push-action']) {
            const used = stepsUsing(definition, action);
            assert.equal(used.length, 1);
            assert.equal(used[0].if, NOT_A_PULL_REQUEST);
        }
        assert.ok(stepsUsing(definition, 'docker/build-push-action')[0].with['build-args'].split('\n').includes(REFRESH));
        assert.ok(stepsUsing(definition, 'aquasecurity/trivy-action').length > 0);
    }
});

test('published and scanned images refresh their OS packages per CI attempt', () => {
    // A cached package upgrade must not hide newly available security updates.
    for (const [definition, expected] of [[security, 2], [publish, 2]]) {
        const builds = Object.values(definition.jobs).flatMap(entry => stepsUsing(entry, 'docker/build-push-action'));
        assert.equal(builds.length, expected);
        for (const build of builds) assert.ok(build.with['build-args'].split('\n').includes(REFRESH));
    }
});

test('pull requests are scanned and only tested candidates are published', () => {
    const scan = job(publish, 'security-scan');
    assert.equal(scan.uses, './.github/workflows/security.yml');
    assert.equal(scan.if, "github.event_name == 'pull_request'");
    const tests = job(publish, 'release-tests');
    assert.equal(tests.uses, './.github/workflows/tests.yml');
    assert.deepEqual(tests.with, {expected_sha: '${{ github.sha }}'});

    // Candidate work can overlap tests, but no public tag write can bypass either gate.
    const candidate = job(publish, 'build-candidate');
    assert.deepEqual(needs(candidate), []);
    const publisher = job(publish, 'build-and-push');
    assert.deepEqual(needs(publisher), ['release-tests', 'build-candidate']);
    assert.equal(publisher.if, NOT_A_PULL_REQUEST);
    assert.equal(stepsUsing(publisher, 'docker/build-push-action').length, 0);
    assert.equal(workflowText('docker-publish.yml').includes('continue-on-error:'), false);
});

test('each native candidate is built once, verified and handed over by digest', () => {
    const candidate = job(publish, 'build-candidate');
    assert.deepEqual(candidate.strategy.matrix.include, [
        {arch: 'amd64', runner: 'ubuntu-24.04'},
        {arch: 'arm64', runner: 'ubuntu-24.04-arm'},
    ]);
    const build = step(candidate, 'Build immutable native candidate');
    const debug = step(candidate, 'Build immutable native debug candidate');
    assert.equal(build.id, 'build');
    assert.equal(build.with.target, 'release');
    assert.equal(debug.with.target, 'debug');
    for (const entry of [build, debug]) {
        assert.equal(Object.hasOwn(entry.with, 'tags'), false);
        assert.equal(entry.with.platforms, 'linux/${{ matrix.arch }}');
        assert.ok(entry.with.outputs.endsWith('push-by-digest=true,name-canonical=true,push=true'));
        assert.equal(entry.with.sbom, true);
        assert.equal(entry.with.provenance, 'mode=max');
        assert.ok(entry.with['build-args'].split('\n').includes('VCS_REF=${{ github.sha }}'));
    }
    const identity = step(candidate, 'Validate native candidate identity');
    assert.equal(identity.env.IMAGE_DIGEST, '${{ steps.build.outputs.digest }}');
    assert.equal(identity.env.DEBUG_DIGEST, '${{ steps.build-debug.outputs.digest }}');
    assert.ok(identity.run.includes('python scripts/release_image.py inspect-platform'));
    assert.ok(identity.run.includes('--digest "$DEBUG_DIGEST"'));

    const runtime = step(candidate, 'Verify compatible and hardened runtime of exact native candidates');
    assert.equal(runtime.env.REVISION, '${{ github.sha }}');
    assert.ok(runtime.run.includes('BUILD=0 IMG="$RUNTIME_REF" DEBUG_IMG="$DEBUG_REF" tests/image/check.sh'));
    assert.equal(runtime.run.includes('docker buildx build'), false);

    const handoff = step(candidate, 'Upload verified native identity');
    assert.equal(Object.hasOwn(handoff, 'if'), false);
    assert.deepEqual(handoff.with.path.trim().split('\n'), ['image-candidate.json', 'image-candidate-debug.json']);

    const order = steps(candidate).map(entry => entry.name);
    assert.deepEqual(order.filter(name => [
        'Validate native candidate identity', 'Scan exact native candidate', 'Scan exact native debug candidate',
        runtime.name, handoff.name,
    ].includes(name)), [
        'Validate native candidate identity', 'Scan exact native candidate', 'Scan exact native debug candidate',
        runtime.name, handoff.name,
    ]);
    assert.equal(step(candidate, 'Scan exact native candidate').with['image-ref'], '${{ env.RUNTIME_REF }}');
    assert.equal(step(candidate, 'Scan exact native debug candidate').with['image-ref'], '${{ env.DEBUG_REF }}');
});

test('the publication queues releases, attests every index and then promotes', () => {
    const publisher = job(publish, 'build-and-push');
    assert.deepEqual(publisher.permissions, {
        contents: 'read', packages: 'write', 'id-token': 'write', attestations: 'write',
    });
    assert.equal(publisher.concurrency.queue, 'max');
    assert.equal(publisher.concurrency['cancel-in-progress'], false);

    const names = steps(publisher).map(entry => entry.name);
    const promoteAt = names.indexOf('Promote the verified index without rebuilding');
    const attestations = stepsUsing(publisher, 'actions/attest-build-provenance');
    assert.deepEqual(attestations.map(entry => entry.with), ['IMAGE_DIGEST', 'LATEST_DIGEST', 'DEBUG_DIGEST'].map(digest => ({
        'subject-name': '${{ env.IMAGE_REF }}',
        'subject-digest': `\${{ env.${digest} }}`,
        'push-to-registry': false,
        'create-storage-record': false,
    })));
    for (const attestation of attestations) assert.ok(names.indexOf(attestation.name) < promoteAt);

    const assemble = step(publisher, 'Assemble and validate complete candidate indexes');
    assert.ok(assemble.run.includes('python scripts/release_image.py assemble'));
    assert.ok(assemble.run.includes('assemble --variant debug'));
    assert.ok(assemble.run.includes('candidates/arm64/image-candidate-debug.json'));
    assert.ok(names.indexOf(assemble.name) < promoteAt);

    const promote = step(publisher, 'Promote the verified index without rebuilding');
    assert.equal(promote.env.DEBUG_TAGS, '${{ steps.meta-debug.outputs.tags }}');
    for (const fragment of [
        'python scripts/release_image.py promote',
        'if [ "$GITHUB_REF" = "refs/heads/main" ]; then',
        'promotion_args+=(--require-current-main)',
        '--digest "$IMAGE_DIGEST"', '--latest-digest "$LATEST_DIGEST"', '--tags-file release-tags.txt',
        '--digest "$DEBUG_DIGEST"', '--tags-file debug-tags.txt',
    ]) assert.ok(promote.run.includes(fragment), fragment);
    assert.equal(promote.run.split('"${promotion_args[@]}"').length - 1, 2);

    const upload = step(publisher, 'Upload immutable image identity');
    assert.equal(upload.with.name, 'image-release-${{ github.sha }}-${{ github.run_id }}-${{ github.run_attempt }}');
    assert.deepEqual(upload.with.path.trim().split('\n'), ['image-release.json', 'image-release-debug.json']);
});

test('image metadata gets a second attempt that decides', () => {
    const uses = allJobs().flatMap(({definition}) => steps(definition)).map(entry => entry.uses || '');
    assert.equal(uses.filter(name => name === './.github/actions/image-metadata').length, 3);
    assert.equal(uses.some(name => name.startsWith('docker/metadata-action@')), false);
    const action = YAML.parse(read('.github/actions/image-metadata/action.yml'));
    const [first, wait, second] = action.runs.steps;
    assert.equal(action.runs.steps.length, 3);
    assert.equal(first['continue-on-error'], true);
    for (const entry of [wait, second]) {
        assert.equal(entry.if, "steps.first.outcome == 'failure'");
        assert.equal(Object.hasOwn(entry, 'continue-on-error'), false);
    }
    assert.equal(second.uses, first.uses);
    assert.deepEqual(second.with, first.with);
    for (const name of ['tags', 'labels']) {
        assert.equal(action.outputs[name].value,
            `\${{ steps.first.outcome == 'success' && steps.first.outputs.${name} || steps.second.outputs.${name} }}`);
    }
});

test('the debug image follows the release tags without latest', () => {
    const meta = step(job(publish, 'build-and-push'), 'Extract debug metadata (tags)');
    assert.equal(meta.id, 'meta-debug');
    assert.equal(meta.with.flavor.trim(), 'latest=false');
    assert.deepEqual(meta.with.tags.trim().split('\n'), [
        'type=raw,value=debug,enable={{is_default_branch}}',
        'type=semver,pattern={{version}},suffix=-debug',
        'type=semver,pattern={{major}}.{{minor}},suffix=-debug',
    ]);
});

test('release binaries follow the promotion with scoped rights', () => {
    // The build compiles with a read-only token; the job that attests and
    // attaches the archives compiles nothing.
    const build = job(publish, 'release-binaries-build');
    assert.deepEqual(build.permissions, {contents: 'read'});
    assert.deepEqual(needs(build), ['build-and-push']);
    assert.equal(build.if, "github.ref_type == 'tag'");
    assert.ok(scripts(build).includes('"$GITHUB_REF_NAME" != "v$version"'));
    inOrder(scripts(build), [
        'scripts/build-release-binaries.sh "$VERSION"',
        'cmp "$RUNNER_TEMP/SHA256SUMS.first" dist/SHA256SUMS',
    ]);
    const buildNames = steps(build).map(entry => entry.name);
    assert.ok(buildNames.indexOf('Build the release archives twice and compare them') < buildNames.indexOf('Upload the release archives'));
    assert.equal(JSON.stringify(build).includes('GH_TOKEN'), false);
    // The publication downloads the artifact by the name the build job
    // reports, so a rerun of only the publication finds it.
    assert.ok(step(build, 'Name the artifact').run.includes('name=release-binaries-$GITHUB_SHA-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT'));
    assert.equal(build.outputs.artifact, '${{ steps.artifact.outputs.name }}');
    assert.equal(step(build, 'Upload the release archives').with.name, '${{ steps.artifact.outputs.name }}');

    const release = job(publish, 'release-binaries');
    assert.deepEqual(release.permissions, {contents: 'write', 'id-token': 'write', attestations: 'write'});
    assert.deepEqual(needs(release), ['release-binaries-build']);
    assert.equal(release.if, "github.ref_type == 'tag'");
    assert.ok(scripts(release).includes('"$GITHUB_REF_NAME" != "v$version"'));
    assert.equal(scripts(release).includes('build-release-binaries.sh'), false);
    assert.equal(stepsUsing(release, 'actions/setup-go').length, 0);
    assert.deepEqual(steps(release).map(entry => entry.name).slice(2), [
        'Download the release archives',
        'Check the archives against SHA256SUMS',
        'Attest build provenance of the archives',
        'Attach the archives to the release',
    ]);
    assert.equal(step(release, 'Download the release archives').with.name, '${{ needs.release-binaries-build.outputs.artifact }}');
    assert.ok(step(release, 'Check the archives against SHA256SUMS').run.includes('sha256sum --check --strict SHA256SUMS'));
    const attest = step(release, 'Attest build provenance of the archives');
    assert.ok(attest.uses.startsWith('actions/attest-build-provenance@'));
    assert.equal(attest.with['subject-checksums'], 'dist/SHA256SUMS');
    assert.ok(step(release, 'Attach the archives to the release').run.includes('scripts/publish-release-binaries.sh "$GITHUB_REF_NAME" dist'));
});

test('signing and repository write access stay with the two publishing jobs', () => {
    const holders = right => allJobs()
        .filter(({file, definition}) => file === 'docker-publish.yml' && Object.hasOwn(definition.permissions || {}, right))
        .map(({name}) => name);
    assert.deepEqual(holders('id-token'), ['build-and-push', 'release-binaries']);
    assert.deepEqual(holders('attestations'), ['build-and-push', 'release-binaries']);
    const writers = Object.entries(publish.jobs)
        .filter(([, definition]) => (definition.permissions || {}).contents === 'write').map(([name]) => name);
    assert.deepEqual(writers, ['release-binaries']);
    assert.deepEqual(publish.permissions, {});
});
