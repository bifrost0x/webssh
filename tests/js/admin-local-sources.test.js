const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {LOCALES, localeTable} = require('./i18n-locales.js');

const source = fs.readFileSync(path.join(__dirname, '../../static/js/admin.js'), 'utf8');

function loadLocalSourceMode() {
    const start = source.indexOf('    function localSourceMode(');
    const end = source.indexOf('    async function loadLocalSources(');
    assert.ok(start > 0 && end > start);
    const context = {t: (key, fallback) => `${key}|${fallback}`};
    vm.runInNewContext(`${source.slice(start, end)}\nthis.localSourceMode = localSourceMode;`, context);
    return context.localSourceMode;
}

test('a read-write source on a read-only mount is shown as such', () => {
    const mode = loadLocalSourceMode();
    assert.match(mode({mode: 'read-write', mounted_read_only: true}), /^admin\.localMountedReadOnly\|/);
    assert.match(mode({mode: 'read-write', mounted_read_only: false}), /^admin\.localReadWrite\|/);
    assert.match(mode({mode: 'read-write'}), /^admin\.localReadWrite\|/);
    assert.match(mode({mode: 'read-only', mounted_read_only: true}), /^admin\.localReadOnly\|/);
});

test('the read-only mount hint exists in every language', () => {
    const tables = localeTable();
    for (const locale of LOCALES) {
        assert.ok(tables[locale]['admin.localMountedReadOnly'], locale);
    }
});

// Without a table every text is shown as key|fallback, except the patterns
// that only join the parts.
const JOINERS = new Set(['admin.localStateWithReason', 'admin.localStateWithRemedy']);

function loadLocalSourceState(table = null) {
    const start = source.indexOf('    const LOCAL_SOURCE_STATES = {');
    const end = source.indexOf('    async function loadLocalSources(');
    assert.ok(start > 0 && end > start);
    const t = table
        ? (key, fallback) => table[key] ?? fallback
        : (key, fallback) => (JOINERS.has(key) ? fallback : `${key}|${fallback}`);
    const context = {t};
    vm.runInNewContext(`${source.slice(start, end)}\nthis.localSourceState = localSourceState;`, context);
    return context.localSourceState;
}

test('an unverified source shows its state and the reason', () => {
    const state = loadLocalSourceState();
    assert.equal(state({state: 'unverified', state_reason: 'folder_limit'}),
        'admin.localStateUnverified|Not fully checked: folders cannot be renamed, deleted or have their permissions changed '
        + '(admin.localReasonFolders|the check reached its folder limit). '
        + 'admin.localRemedyUnverified|Share a narrower directory, or make its folders readable for WebSSH.');
    assert.equal(state({state: 'unverified', state_reason: 'time_limit'}),
        'admin.localStateUnverified|Not fully checked: folders cannot be renamed, deleted or have their permissions changed '
        + '(admin.localReasonTime|the check reached its time limit). '
        + 'admin.localRemedyUnverified|Share a narrower directory, or make its folders readable for WebSSH.');
    // A folder name is inserted literally, $& included.
    assert.equal(state({state: 'partly_checked', state_reason: 'unreadable_folders', state_folder: 'mnt/lost+found$&'}),
        'admin.localStatePartial|Partly checked: folders WebSSH cannot read, and the folders above and below them, cannot be renamed, '
        + 'deleted or have their permissions changed (admin.localReasonUnreadFirst|first folder WebSSH cannot read: mnt/lost+found$&). '
        + 'admin.localRemedyPartial|Make the folder readable for WebSSH, or share a narrower directory.');
    assert.equal(state({state: 'unverified', state_reason: 'constructor'}),
        'admin.localStateUnverified|Not fully checked: folders cannot be renamed, deleted or have their permissions changed. '
        + 'admin.localRemedyUnverified|Share a narrower directory, or make its folders readable for WebSSH.');
    assert.match(state({state: 'ready'}), /^admin\.localStateReady\|Ready$/);
    assert.match(state({state: 'something new'}), /^admin\.localStateError\|/);
});

test('the state joins its parts with the punctuation of the language', () => {
    const tables = localeTable();
    const zh = loadLocalSourceState(tables.zh)({state: 'unverified', state_reason: 'time_limit'});
    assert.equal(zh, `${tables.zh['admin.localStateUnverified']}（${tables.zh['admin.localReasonTime']}）。`
        + tables.zh['admin.localRemedyUnverified']);
    assert.doesNotMatch(zh, /[().] /);
    const en = loadLocalSourceState(tables.en)({state: 'partly_checked', state_folder: 'a$&b'});
    assert.equal(en, `${tables.en['admin.localStatePartial']} (first folder WebSSH cannot read: a$&b). `
        + tables.en['admin.localRemedyPartial']);
    for (const locale of LOCALES) {
        assert.match(tables[locale]['admin.localStateWithReason'], /\{state\}.*\{reason\}/, locale);
        assert.match(tables[locale]['admin.localStateWithRemedy'], /\{state\}.*\{remedy\}/, locale);
    }
});

test('the unverified and partly checked states and their reasons exist in every language', () => {
    const tables = localeTable();
    for (const locale of LOCALES) {
        for (const key of ['admin.localStateUnverified', 'admin.localStatePartial', 'admin.localReasonTime',
            'admin.localReasonFolders', 'admin.localReasonUnread', 'admin.localReasonUnreadFirst', 'admin.localReasonInternal',
            'admin.localRemedyUnverified', 'admin.localRemedyPartial']) {
            assert.ok(tables[locale][key], `${locale} ${key}`);
        }
        assert.ok(tables[locale]['admin.localReasonUnreadFirst'].includes('{folder}'), locale);
    }
});
