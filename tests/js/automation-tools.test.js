const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Tools = require('../../static/js/automation-tools.js');

test('results are grouped per step by status, exit code and output', () => {
    const step = (stdout, exit_code = 0, status = 'succeeded') => ({name: 'Version', stdout, stderr: '', exit_code, status});
    const run = {targets: [
        {name: 'a', steps: [step('3.0.13\n')]}, {name: 'b', steps: [step('3.0.13')]},
        {name: 'c', steps: [step('3.0.2\n')]}, {name: 'd', steps: [step('', 1, 'failed')]},
        {name: 'e', steps: []},
    ]};
    const result = Tools.compareRun(run);
    assert.equal(result.hostCount, 5);
    assert.equal(result.steps.length, 1);
    const [first, ...rest] = result.steps[0].groups;
    assert.deepEqual(first.hosts, ['a', 'b']);
    assert.equal(first.output, '3.0.13');
    assert.deepEqual(rest.map(group => group.hosts), [['c'], ['d']]);
    assert.equal(result.steps[0].uniform, false);
    // Legacy runs without captured output still group by status and exit code.
    const legacy = Tools.compareRun({targets: [{name: 'x', steps: [{status: 'succeeded', exit_code: 0}]},
        {name: 'y', steps: [{status: 'succeeded', exit_code: 0}]}]});
    assert.equal(legacy.steps[0].uniform, true);
    assert.equal(legacy.steps[0].groups[0].output, null);
    assert.deepEqual(Tools.compareRun(null), {hostCount: 0, steps: []});
});

test('stderr splits groups and truncated output is never reported as uniform', () => {
    const base = {name: 'Check', status: 'succeeded', exit_code: 0, stdout: 'same'};
    const split = Tools.compareRun({targets: [{name: 'a', steps: [{...base, stderr: ''}]}, {name: 'b', steps: [{...base, stderr: 'warning: disk'}]}]});
    assert.equal(split.steps[0].groups.length, 2);
    assert.equal(split.steps[0].groups[1].errors, 'warning: disk');
    const cut = Tools.compareRun({targets: [{name: 'a', steps: [{...base, stderr: '', output_truncated: true}]}, {name: 'b', steps: [{...base, stderr: ''}]}]});
    assert.equal(cut.steps[0].groups.length, 1);
    assert.equal(cut.steps[0].uniform, false);
});

test('the maintenance template runs exactly the probe the server parses', () => {
    const Templates = require('../../static/js/automation-templates.js');
    const source = fs.readFileSync(path.join(__dirname, '../../internal/hosts/identity_script.go'), 'utf8').replace(/\r\n/g, '\n');
    const marker = 'const maintenanceScript = `';
    const start = source.indexOf(marker) + marker.length;
    assert.ok(start >= marker.length, 'maintenanceScript not found');
    const probe = source.slice(start, source.indexOf('`', start));
    assert.ok(probe.startsWith('LC_ALL=C\n'));
    assert.equal(Templates.MAINTENANCE_COMMAND, probe);
    const template = Templates.create('maintenance');
    assert.equal(template.writes, false);
    assert.equal(template.steps.at(-1).command, probe);
    assert.equal(template.steps.at(-1).sudo, false);
});

test('a section animates only when it becomes visible', () => {
    const {animatePanelEntry} = Tools;
    assert.equal(animatePanelEntry({entering: true, reducedMotion: false}), true);
    // The library is already shown when deleteBook returns to it; replaying
    // the animation there left its search unfocusable in Chromium.
    assert.equal(animatePanelEntry({entering: false, reducedMotion: false}), false);
    assert.equal(animatePanelEntry({entering: true, reducedMotion: true}), false);
    assert.equal(animatePanelEntry({entering: undefined, reducedMotion: false}), false);
    const source = fs.readFileSync(path.join(__dirname, '../../static/js/automation.js'), 'utf8');
    const tab = source.slice(source.indexOf('function tab(name)'), source.indexOf('function iconButton('));
    assert.ok(tab.indexOf('const entering = Boolean(panel?.hidden)') < tab.indexOf('.hidden = key !== name'),
        'tab() must read the visibility of the section before it switches sections');
    assert.match(tab, /animatePanelEntry\(\{entering,/);
});

test('a target group names how many of its hosts have an unsupported route', () => {
    const host = supported => ({supported});
    assert.deepEqual(Tools.groupSupport([host(true), host(true)]), {total: 2, unsupported: 0, label: 'none'});
    assert.deepEqual(Tools.groupSupport([host(true), host(false)]), {total: 2, unsupported: 1, label: 'some'});
    assert.deepEqual(Tools.groupSupport([host(false), host(false)]), {total: 2, unsupported: 2, label: 'all'});
});

test('the target chooser labels a partly unsupported group with its count', () => {
    const controller = fs.readFileSync(path.join(__dirname, '../../static/js/automation.js'), 'utf8');
    assert.match(controller, /tr\('groupUnsupported', \{count: support\.unsupported\}\)/);
});

test('the review names the canary that stop on error runs first', () => {
    const review = (stop, count, targets) => ({runbook: {stop_on_error: stop}, max_parallel_hosts: count, targets: Array(targets).fill({})});
    assert.deepEqual(Tools.hostOrder(review(true, 4, 3)), {key: 'hostsCanary', count: 4});
    assert.deepEqual(Tools.hostOrder(review(false, 4, 3)), {key: 'hostsInParallel', count: 4});
    assert.deepEqual(Tools.hostOrder(review(true, 4, 1)), {key: 'hostsInParallel', count: 4});
    assert.deepEqual(Tools.hostOrder(review(true, 1, 3)), {key: 'hostsOneAtATime', count: 1});
    assert.deepEqual(Tools.hostOrder({}), {key: 'hostsOneAtATime', count: 1});
});

test('a run with a step still on its host cannot be deleted before Stop', () => {
    assert.equal(Tools.canDeleteRun({status: 'succeeded'}), true);
    assert.equal(Tools.canDeleteRun({status: 'running'}), false);
    assert.equal(Tools.canDeleteRun({status: 'unknown', stoppable: true}), false);
    assert.equal(Tools.canDeleteRun({status: 'unknown', stoppable: false}), true);
    // Stopped, but the stop has not reached the host: the server refuses the delete (run_active).
    assert.equal(Tools.canDeleteRun({status: 'unknown', stopping: true}), false);
});

test('a host card explains a refused collection and a restart that left steps out', () => {
    const errors = new Set(['host_key_required', 'key_unavailable', 'preview_changed']);
    assert.deepEqual(Tools.targetNotice({status: 'unknown', collection_attention: 'authentication_failed', steps: []}, errors),
        ['collectionAttention', 'result.authentication_failed']);
    assert.deepEqual(Tools.targetNotice({status: 'unknown', collection_attention: 'key_unavailable', steps: []}, errors),
        ['collectionAttention', 'error.key_unavailable']);
    assert.deepEqual(Tools.targetNotice({status: 'unknown', collection_attention: '<b>x</b>', reason: null, steps: []}, errors), []);
    const recovered = {status: 'unknown', reason: 'run_interrupted', steps: [{status: 'succeeded', recovered: true}, {status: 'skipped'}]};
    assert.deepEqual(Tools.targetNotice(recovered, errors), ['result.restartInterrupted']);
    assert.deepEqual(Tools.targetNotice({...recovered, steps: [{status: 'unknown'}]}, errors), ['result.run_interrupted']);
    // A per-host reason uses the host text, not the review error with its host list.
    assert.deepEqual(Tools.targetNotice({status: 'failed', reason: 'host_key_required', steps: []}, errors), ['result.host_key_required']);
    assert.deepEqual(Tools.targetNotice({status: 'skipped', reason: 'preview_changed', steps: []}, errors), ['error.preview_changed']);
    assert.deepEqual(Tools.targetNotice({status: 'succeeded', reason: null, steps: []}, errors), []);
});

test('every text the automation tools name exists in every language', () => {
    const keys = ['hostsCanary', 'hostsInParallel', 'hostsOneAtATime', 'runOnHostHint', 'runStoppingHint', 'collectionAttention',
        'result.restartInterrupted', 'error.not_running', 'disabledSchedulesHint'];
    for (const language of ['de', 'en', 'es', 'fr', 'vi', 'zh']) {
        const source = fs.readFileSync(path.join('static/js/i18n', language + '.js'), 'utf8');
        for (const key of keys) assert.match(source, new RegExp(`"automation\\.${key.replace('.', '\\.')}":`), `${language}: ${key}`);
    }
});

test('a renamed workflow counts as changed, unset defaults do not', () => {
    const stored = {id: 'a', name: 'Patch', stop_on_error: true, steps: [{name: 'One', command: 'uptime', timeout: 30}]};
    const draft = {id: 'a', name: 'Patch', stop_on_error: true, steps: [{name: 'One', command: 'uptime', timeout: 30, sudo: false}]};
    assert.equal(Tools.sameWorkflow(stored, draft), true);
    assert.equal(Tools.sameWorkflow(stored, {...draft, name: 'Patch hosts'}), false);
    assert.equal(Tools.sameWorkflow(stored, {...draft, stop_on_error: false}), false);
    assert.equal(Tools.sameWorkflow(stored, {...draft, steps: [{...draft.steps[0], sudo: true}]}), false);
});
