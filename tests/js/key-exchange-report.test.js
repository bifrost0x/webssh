const assert = require('node:assert/strict');
const test = require('node:test');
const {CAUSES, causeText, rows, summary} = require('../../static/js/key-exchange-report.js');

const fallback = (key, text, values) => (values ? text.replace(/\{(\w+)\}/g, (m, name) => (name in values ? String(values[name]) : m)) : text);

test('each cause code has its own text; an unknown code reads as another server', () => {
    for (const code of ['jump_host', 'sntrup_only', 'openssh_old', 'server_config', 'other']) {
        assert.equal(causeText(code, fallback), CAUSES[code]);
    }
    assert.equal(causeText('constructor', fallback), CAUSES.other);
    assert.equal(causeText(undefined, fallback), CAUSES.other);
    assert.match(CAUSES.sntrup_only, /sntrup761x25519-sha512@openssh\.com/);
    const keys = [];
    causeText('server_config', key => { keys.push(key); return 'x'; });
    assert.deepEqual(keys, ['admin.kexCause.server_config']);
});

test('rows count hosts per group and name no user or host', () => {
    const report = {groups: [
        {hosts: 3, key_exchange: 'curve25519-sha256', server_version: 'SSH-2.0-OpenSSH_9.6p1', cause: 'sntrup_only',
            last_checked_on: '2026-12-11', user: 'alice', host: 'web.example'},
        {hosts: 'x', key_exchange: 'diffie-hellman-group14-sha256', server_version: 'SSH-2.0-dropbear', cause: 'other', last_checked_on: '<b>'},
    ]};
    assert.deepEqual(rows(report, fallback), [
        {hosts: '3', keyExchange: 'curve25519-sha256', serverVersion: 'SSH-2.0-OpenSSH_9.6p1',
            cause: CAUSES.sntrup_only, checkedAt: '2026-12-11'},
        {hosts: '0', keyExchange: 'diffie-hellman-group14-sha256', serverVersion: 'SSH-2.0-dropbear',
            cause: CAUSES.other, checkedAt: ''},
    ]);
    assert.deepEqual(rows(null, fallback), []);
    assert.deepEqual(rows({groups: 'x'}, fallback), []);
});

test('the summary counts both kinds and says when the list was cut', () => {
    assert.equal(summary({groups: [{}], classical_hosts: 2, post_quantum_hosts: 5}, fallback),
        'Saved hosts whose last connection used a classical key exchange: 2. With a post-quantum key exchange: 5.');
    assert.match(summary({groups: [{}], classical_hosts: 4, post_quantum_hosts: 0, truncated: true}, fallback), /Only the first 1 groups are listed\.$/);
});
