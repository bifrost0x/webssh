// A terminal session appears in Files under its own name, with its address
// on the second line, and keeps both when the server reports capabilities.
const assert = require('node:assert/strict');
const test = require('node:test');
const { loadEscapeHtml } = require('./support/escape-html');

global.window = { escapeHtml: loadEscapeHtml(), ByteSize: require('../../static/js/byte-size') };
global.document = { getElementById: () => null };
require('../../static/js/file-workspace-state.js');
require('../../static/js/profile-launcher-utils.js');
require('../../static/js/file-directory-requests.js');
require('../../static/js/file-connections.js');
require('../../static/js/sftp-file-manager.js');
const SFTPFileManager = global.window.SFTPFileManager;

const descriptor = (id, capabilities = ['list']) => ({
    source_id: `sftp-session:${id}`, kind: 'sftp', label: 'root@10.0.0.5', endpoint: '10.0.0.5:22',
    protocol: 'SFTP', capabilities,
});
const session = id => ({ id, username: 'root', host: '10.0.0.5', connected: true, file_source: descriptor(id) });

function harness(names) {
    global.SessionManager = { getDisplayLabel: (id, username, host) => names[id] || `${username}@${host}` };
    const listeners = {};
    const manager = Object.create(SFTPFileManager.prototype);
    manager.t = (_key, fallback) => fallback;
    manager.socket = { on(event, listener) { listeners[event] = listener; } };
    manager.updateWorkspaceActions = () => {};
    manager.initializeWorkspaceState();
    manager.availableSessions = [session('a'), session('b')];
    manager.setupSocketListeners();
    return { manager, listeners };
}

test('named sessions on one host are distinguishable', () => {
    const { manager } = harness({ a: 'nas' });
    assert.deepEqual(manager.activeSessionSources().map(source => [source.label, source.endpoint]), [
        ['nas', 'root@10.0.0.5:22'], ['root@10.0.0.5', '10.0.0.5:22'],
    ]);
});

test('an open tab follows a renamed session', () => {
    const names = { a: 'nas' };
    const { manager } = harness(names);
    const tab = manager.workspace.openTab('left', { ...manager.activeSessionSources()[0] });
    const state = manager.syncPaneFromWorkspace('left');
    state.source = { ...tab.source };
    names.a = 'backup';
    manager.refreshSessionSourceNames();
    assert.deepEqual([tab.source.label, state.source.label], ['backup', 'backup']);
});

test('reported capabilities reach the pane and its tab and keep the name', () => {
    const { manager, listeners } = harness({ a: 'nas' });
    const tab = manager.workspace.openTab('left', { ...manager.activeSessionSources()[0] });
    const state = manager.syncPaneFromWorkspace('left');
    Object.assign(state, { source: { ...tab.source }, pendingDirectoryRequestId: 'r1' });
    listeners.file_mutation_capabilities({ source_id: 'sftp-session:a', request_id: 'r1', file_source: descriptor('a', ['list', 'chmod']) });
    assert.equal(manager.sourceCan(state, 'chmod'), true);
    assert.equal(tab.source.capabilities.includes('chmod'), true);
    assert.deepEqual([state.source.label, state.source.endpoint], ['nas', 'root@10.0.0.5:22']);
});
