const assert = require('node:assert/strict');
const test = require('node:test');

const { loadEscapeHtml } = require('./support/escape-html');
const { loadShim, connected } = require('./support/realtime-harness.js');

global.window = { escapeHtml: loadEscapeHtml(), dispatchEvent() {} };
global.document = { getElementById: () => null };
require('../../static/js/file-workspace-state.js');
require('../../static/js/profile-launcher-utils.js');
require('../../static/js/file-directory-requests.js');
require('../../static/js/file-connections.js');
require('../../static/js/sftp-file-manager.js');
const SFTPFileManager = global.window.SFTPFileManager;

function manager(extra = {}) {
    const m = Object.create(SFTPFileManager.prototype);
    m.initializeWorkspaceState();
    const emitted = [];
    Object.assign(m, {
        emitted,
        localSourceList: [], localSources: [], smbSources: [], quickConnections: [],
        socket: { emit(event, payload) { emitted.push([event, payload]); }, on() {} },
        t(_key, fallback) { return fallback; },
        showNotification(message, type) { emitted.push(['notification', type, message]); },
        updatePathInput() {}, updatePaneBadge() {}, renderPane() {}, renderWorkspaceChrome() {},
        openSourceLauncher() {}, updateSessionLists() {},
        ...extra,
    });
    return m;
}

const descriptor = (sourceId, capabilities) => ({
    source_id: sourceId, kind: 'local', label: 'Local: Media', endpoint: '', protocol: 'Local',
    capabilities, ephemeral: false, security: {}, access: {},
});

test('the list keeps only well-formed local sources and the catalog shows them', () => {
    const m = manager();
    m.handleLocalSourcesList({ local_sources: [
        { source_id: 'local:media', name: 'Media', read_only: true },
        { source_id: 'local:drop', name: 'Drop', read_only: false },
        { source_id: 'smb-quick:x', name: 'Not local' },
        { source_id: 'local:../etc', name: 'Bad' },
        { name: 'No id' },
    ] });
    assert.deepEqual(m.localSourceList.map(s => s.sourceId), ['local:media', 'local:drop']);
    const group = m.buildSourceCatalog().find(g => g.id === 'local');
    assert.ok(group, 'local group present');
    assert.deepEqual(group.items.map(i => [i.label, i.protocol, i.accessLabel]), [
        ['Local: Media', 'Local', 'Read-only'],
        ['Local: Drop', 'Local', 'Read and write'],
    ]);
});

test('no local group without shared directories', () => {
    const m = manager();
    m.handleLocalSourcesList({});
    assert.equal(m.buildSourceCatalog().some(g => g.id === 'local'), false);
});

test('choosing a local directory asks the server and opens only its descriptor', async () => {
    const opened = [];
    const m = manager();
    m.displayMode = 'modal';
    m.openWorkspaceSource = async function (pane, source) {
        if (source.localSourceId) return SFTPFileManager.prototype.openWorkspaceSource.call(this, pane, source);
        opened.push([pane, source]);
        return null;
    };
    await m.openWorkspaceSource('right', { localSourceId: 'local:media' });
    const [event, payload] = m.emitted[0];
    assert.equal(event, 'open_local_source');
    assert.equal(payload.source_id, 'local:media');
    // An answer for another request is ignored.
    assert.equal(await m.handleLocalSourceOpened({ request_id: 'other', file_source: descriptor('local:media', ['list']) }), false);
    assert.equal(await m.handleLocalSourceOpened({ request_id: payload.request_id, file_source: descriptor('local:media', ['list', 'read']) }), true);
    assert.equal(opened[0][0], 'right');
    assert.equal(opened[0][1].sourceId, 'local:media');
    assert.equal(m.sourceAccessLabel(opened[0][1]), 'Read-only');
    assert.equal(m.localSources.length, 1);
});

test('a descriptor of another kind is refused', async () => {
    const m = manager();
    m.pendingLocalOpens = new Map([['r1', { pane: 'left' }]]);
    const bad = { ...descriptor('local:media', ['list']), kind: 'sftp' };
    assert.equal(await m.handleLocalSourceOpened({ request_id: 'r1', file_source: bad }), false);
    assert.deepEqual(m.localSources, []);
});

test('an open failure is reported once for its own request', () => {
    const m = manager();
    m.pendingLocalOpens = new Map([['r1', { pane: 'left' }]]);
    assert.equal(m.handleLocalSourceError({ request_id: 'r2' }), false);
    assert.equal(m.handleLocalSourceError({ request_id: 'r1', code: 'SOURCE_UNAVAILABLE' }), true);
    assert.equal(m.emitted.filter(e => e[0] === 'notification').length, 1);
});

test('closing the last tab of a local directory releases it on the server', () => {
    const m = manager();
    const source = m.normalizeSourceDescriptor(descriptor('local:media', ['list', 'read', 'write']));
    m.localSources = [source];
    const tab = m.workspace.openTab('left', source, m.createEmptyPaneState());
    m.syncPaneFromWorkspace('left');
    m.displayMode = 'modal';
    m.closeSourceTab('left', tab.id);
    assert.deepEqual(m.emitted, [['file_source_disconnect', { source_id: 'local:media' }]]);
    assert.deepEqual(m.localSources, []);
});

test('the access label follows the capabilities the server sent', () => {
    const m = manager();
    const ro = m.normalizeSourceDescriptor(descriptor('local:a', ['list', 'read']));
    const rw = m.normalizeSourceDescriptor(descriptor('local:b', ['list', 'read', 'write']));
    assert.equal(m.sourceAccessLabel(ro), 'Read-only');
    assert.equal(m.sourceAccessLabel(rw), 'Read and write');
    assert.equal(m.sourceSecurityLabel(ro), 'On the WebSSH server');
});

test('a local directory that fails keeps the reason of the server', () => {
    const listeners = {};
    const m = manager({ isOpen: true, displayMode: 'modal', handlesSocketError: () => true, socket: { emit() {}, on(event, callback) { listeners[event] = callback; } } });
    m.setupSocketListeners();
    const failed = (sourceId, extra) => {
        const tab = m.workspace.openTab('left', { sourceId, kind: sourceId.split(':')[0], label: 'x', capabilities: ['list'] }, m.createEmptyPaneState());
        listeners.error({ code: 'SOURCE_UNAVAILABLE', operation: 'list_directory', source_id: sourceId, path: '/', ...extra });
        assert.equal(tab.paneState.lost, true);
        return tab.paneState.error;
    };
    assert.equal(failed('local:media', { error: 'The local directory does not respond.' }), 'The local directory does not respond.');
    assert.equal(failed('local:drop', { error: 'raw', reason: 'local_checking' }), 'The local directory is still being checked. Try again in a moment.');
    assert.equal(failed('sftp-quick:a', { error: 'raw' }), 'This connection was closed. Connect again to continue in the same folder.');
});

test('the shim maps the local source events to files.local.*', async () => {
    const window = loadShim();
    const { socket, ws } = await connected(window);
    const lists = [];
    socket.on('local_sources_list', data => lists.push(data));
    socket.emit('list_local_sources');
    ws.reply(ws.lastRequest('files.local.list').id, { local_sources: [{ source_id: 'local:a', name: 'A', read_only: true }] });
    const opened = [];
    const errors = [];
    socket.on('local_source_opened', data => opened.push(data));
    socket.on('local_source_error', data => errors.push(data));
    socket.emit('open_local_source', { source_id: 'local:a', request_id: 'r1', extra: 'dropped' });
    const request = ws.lastRequest('files.local.open');
    assert.deepEqual(request.p, { source_id: 'local:a', request_id: 'r1' });
    ws.reply(request.id, { request_id: 'r1', file_source: descriptor('local:a', ['list']) });
    socket.emit('open_local_source', { source_id: 'local:b', request_id: 'r2' });
    ws.fail(ws.lastRequest('files.local.open').id, { code: 'SOURCE_UNAVAILABLE', error: 'The file source is no longer available.' });
    await new Promise(resolve => setTimeout(resolve, 0));
    assert.deepEqual(JSON.parse(JSON.stringify(lists)), [{ local_sources: [{ source_id: 'local:a', name: 'A', read_only: true }] }]);
    assert.equal(opened[0].request_id, 'r1');
    assert.equal(opened[0].file_source.source_id, 'local:a');
    assert.equal(errors[0].request_id, 'r2');
    assert.equal(errors[0].code, 'SOURCE_UNAVAILABLE');
});
