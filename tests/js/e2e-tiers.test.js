const assert = require('node:assert/strict');
const {test} = require('node:test');
const {EventEmitter} = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const {loadTiers, tierSpecs, validateTiers} = require('../../scripts/e2e-tiers');

test('tiers.json names existing specs with a reason each', () => {
    const tiers = loadTiers();
    assert.ok(tiers.smoke.length > 0);
    for (const spec of tierSpecs('smoke')) assert.ok(fs.existsSync(path.join(__dirname, '../..', spec)), spec);
    assert.throws(() => tierSpecs('nightly'), /Unknown E2E tier/);
});

test('a malformed tier is refused', () => {
    const exists = () => true;
    for (const tiers of [
        {description: 'none'},
        {smoke: []},
        {smoke: [{file: 'a.spec.js'}]},
        {smoke: [{file: 'a.spec.js', reason: ' '}]},
        {smoke: [{file: 'a.js', reason: 'r'}]},
        {smoke: [{file: 'a.spec.js', reason: 'r'}, {file: 'a.spec.js', reason: 'r'}]},
    ]) assert.throws(() => validateTiers(tiers, exists), JSON.stringify(tiers));
    assert.throws(() => validateTiers({smoke: [{file: 'gone.spec.js', reason: 'r'}]}, () => false), /does not exist/);
    assert.deepEqual(validateTiers({description: 'd', smoke: [{file: 'a.spec.js', reason: 'r'}]}, exists), {smoke: ['a.spec.js']});
});

test('the runners take a tier only without resource phases', () => {
    const single = require('../../scripts/run-e2e-ci');
    assert.equal(single.parseArguments(['--shard=1/2', '--tier=smoke']).tier, 'smoke');
    assert.equal(single.parseArguments(['--shard=1/2']).tier, null);
    assert.throws(() => single.parseArguments(['--shard=1/2', '--phase=shared', '--tier=smoke']));
    assert.throws(() => single.parseArguments(['--shard=1/2', '--tier=smoke', '--tier=smoke']));
    const parallel = require('../../scripts/run-e2e-ci-parallel');
    assert.equal(parallel.parseArguments(['--group=1/1', '--lanes=2', '--tier=smoke']).tier, 'smoke');
    assert.equal(parallel.parseArguments(['--group=1/1', '--lanes=2']).tier, undefined);
});

test('a tier run starts its lanes without the exclusive phase and with the tier', async () => {
    const {main, runGroup} = require('../../scripts/run-e2e-ci-parallel');
    let launched;
    assert.equal(await main(['--group=1/1', '--lanes=2', '--tier=smoke'], {
        discover() { throw new Error('a tier run must not classify the full inventory'); },
        runGroup(config, options) { launched = {config, options}; return 0; },
    }), 0);
    assert.equal(launched.config.tier, 'smoke');
    assert.deepEqual(launched.options.exclusiveShards, []);
    await assert.rejects(main(['--group=1/1', '--lanes=2', '--tier=nightly'], {runGroup() { return 0; }}), /Unknown E2E tier/);

    const lanes = [];
    const result = await runGroup({group: 1, groups: 1, lanes: 2, portBase: 24591, tier: 'smoke'}, {
        platform: 'linux', signals: new EventEmitter(),
        spawn(command, args) {
            lanes.push(args.slice(1));
            const child = new EventEmitter();
            setImmediate(() => child.emit('close', 0, null));
            return child;
        },
    });
    assert.equal(result, 0);
    assert.deepEqual(lanes, [['--shard=1/2', '--tier=smoke'], ['--shard=2/2', '--tier=smoke']]);
});
