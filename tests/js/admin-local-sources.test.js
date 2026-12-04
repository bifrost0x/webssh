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

function loadLocalSourceState() {
    const start = source.indexOf('    const LOCAL_SOURCE_STATES = {');
    const end = source.indexOf('    async function loadLocalSources(');
    assert.ok(start > 0 && end > start);
    const context = {t: (key, fallback) => `${key}|${fallback}`};
    vm.runInNewContext(`${source.slice(start, end)}\nthis.localSourceState = localSourceState;`, context);
    return context.localSourceState;
}

test('an unverified source shows its state and the reason', () => {
    const state = loadLocalSourceState();
    assert.equal(state({state: 'unverified', state_note: 'folder limit'}),
        'admin.localStateUnverified|Not fully checked: folders cannot be renamed, deleted or have their permissions changed (folder limit)');
    assert.match(state({state: 'ready'}), /^admin\.localStateReady\|Ready$/);
    assert.match(state({state: 'something new'}), /^admin\.localStateError\|/);
});

test('the unverified state exists in every language', () => {
    const tables = localeTable();
    for (const locale of LOCALES) {
        assert.ok(tables[locale]['admin.localStateUnverified'], locale);
    }
});
