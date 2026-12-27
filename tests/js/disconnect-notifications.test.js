const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function setup(session, i18n) {
    const source = fs.readFileSync(path.join(__dirname, '../../static/js/app.js'), 'utf8');
    const notices = [], cleaned = [];
    let handler;
    const manager = {
        getSession: () => session,
        closeReasonKey: reason => (reason === 'The share of this host has expired' ? 'serverText.host_share_expired' : null),
        updateSessionStatus(_id, status) { if (session) session.connected = status !== 'disconnected'; },
    };
    vm.runInNewContext(source.slice(source.indexOf("    socket.on('ssh_disconnected'"), source.indexOf("    socket.on('session_timeout_warning'")), {
        socket: {on(_name, fn) {handler = fn;}},
        cancelledSessionIds: new Set(), SessionManager: manager,
        showNotification: (...args) => notices.push(args),
        window: {sftpFileManager: {handleSessionDisconnected: id => cleaned.push(id)}, i18n},
    });
    return {handler, notices, cleaned};
}

test('disconnect acknowledgements do not warn after the user has closed a session', () => {
    const {handler, notices, cleaned} = setup(null);
    handler({session_id: 'closed', reason: 'Connection closed'});
    handler({session_id: 'closed', reason: 'User requested disconnect'});
    assert.equal(notices.length, 0);
    assert.equal(cleaned.length, 2);
});

test('unexpected disconnect warns once while still updating session and file state', () => {
    const session = {connected: true};
    const {handler, notices, cleaned} = setup(session);
    handler({session_id: 'live', reason: 'Connection closed'});
    handler({session_id: 'live', reason: 'Connection closed'});
    assert.equal(notices.length, 1);
    assert.equal(session.connected, false);
    assert.equal(cleaned.length, 2);
});

test('a session not restored after a reconnect is reported in the user language', () => {
    const {localeTable} = require('./i18n-locales.js');
    const de = localeTable().de;
    const {handler, notices} = setup({connected: true}, {t: (key, fallback) => de[key] ?? fallback});
    handler({session_id: 'gone', reason: 'Session not restored after reconnect', reason_code: 'not_restored'});
    assert.deepEqual(notices[0], [de['session.disconnectedWithReason'].replace('{reason}', de['session.notRestored']), 'warning']);
    assert.match(notices[0][0], /^Sitzung getrennt: /);
    const share = setup({connected: true}, {t: (key, fallback) => de[key] ?? fallback});
    share.handler({session_id: 's', reason: 'The share of this host has expired'});
    assert.equal(share.notices[0][0], `Sitzung getrennt: ${de['serverText.host_share_expired']}`);
    // Other reasons are inserted literally.
    const other = setup({connected: true}, {t: (key, fallback) => fallback});
    other.handler({session_id: 'x', reason: 'Closed $& by the server'});
    assert.equal(other.notices[0][0], 'Session disconnected: Closed $& by the server');
});

test('a replaced directory listing raises no error notice, other failures do', () => {
    const source = fs.readFileSync(path.join(__dirname, '../../static/js/app.js'), 'utf8');
    const notices = [];
    let handler;
    vm.runInNewContext(source.slice(source.indexOf("    socket.on('error'"), source.indexOf("    socket.on('notepad_data'")), {
        socket: {on(_name, fn) {handler = fn;}},
        FilePreview: {handleSocketError: () => false}, window: {},
        showNotification: message => notices.push(message),
    });
    handler({operation: 'list_directory', code: 'CANCELLED', error: 'The directory listing was cancelled.'});
    assert.deepEqual(notices, []);
    handler({operation: 'list_directory', code: 'PERMISSION_DENIED', error: 'Denied.'});
    handler({operation: 'save_file', code: 'CANCELLED', error: 'Cancelled.'});
    assert.deepEqual(notices, ['Denied.', 'Cancelled.']);
});
