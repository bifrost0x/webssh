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

test('rows name the user, host and address in report order', () => {
    const report = {hosts: [
        {user: 'alice', name: 'Web', host: 'web.example', port: 2222, key_exchange: 'curve25519-sha256',
            server_version: 'SSH-2.0-OpenSSH_9.6p1', cause: 'sntrup_only', checked_at: '2026-12-11T10:00:00Z'},
        {user: '', user_id: 7, name: '', host: 'router.example', port: 22, key_exchange: 'diffie-hellman-group14-sha256',
            server_version: 'SSH-2.0-dropbear', cause: 'other', checked_at: ''},
    ]};
    assert.deepEqual(rows(report, fallback, iso => `at ${iso}`), [
        {user: 'alice', host: 'Web (web.example:2222)', keyExchange: 'curve25519-sha256', serverVersion: 'SSH-2.0-OpenSSH_9.6p1',
            cause: CAUSES.sntrup_only, checkedAt: 'at 2026-12-11T10:00:00Z'},
        {user: '#7', host: 'router.example:22', keyExchange: 'diffie-hellman-group14-sha256', serverVersion: 'SSH-2.0-dropbear',
            cause: CAUSES.other, checkedAt: ''},
    ]);
    assert.deepEqual(rows(null, fallback, String), []);
    assert.deepEqual(rows({hosts: 'x'}, fallback, String), []);
});

test('the summary counts both kinds and says when the list was cut', () => {
    assert.equal(summary({hosts: [{}, {}], post_quantum_hosts: 5}, fallback),
        '2 saved hosts used a classical key exchange at their last connection, 5 a post-quantum one.');
    assert.match(summary({hosts: [{}], post_quantum_hosts: 0, truncated: true}, fallback), /Only the first 1 classical hosts are listed\.$/);
});
