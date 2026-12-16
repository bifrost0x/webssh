// Deleting many items and dropping folders sends one request at a time and
// reports exactly what the server confirmed.
const assert = require('node:assert/strict');
const test = require('node:test');
const { loadEscapeHtml } = require('./support/escape-html');

global.window = { escapeHtml: loadEscapeHtml(), ByteSize: require('../../static/js/byte-size') };
global.document = { getElementById: () => null };
require('../../static/js/file-workspace-state.js');
require('../../static/js/profile-launcher-utils.js');
require('../../static/js/file-directory-requests.js');
require('../../static/js/file-connections.js');
require('../../static/js/file-entry-text.js');
require('../../static/js/file-batch-operations.js');
require('../../static/js/sftp-file-manager.js');
const SFTPFileManager = global.window.SFTPFileManager;
const batch = global.window.FileBatchOperations;

const SOURCE = 'sftp-session:a';

// A server that answers later and counts how many requests run at once.
function harness(answer = () => ({ success: true })) {
    const h = { sent: [], notes: [], refreshed: [], batches: [], uploads: [], terminal: [], running: 0, peak: 0, listeners: {} };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        panes: {}, transferQueue: [], uploadBatches: new Map(),
        t: (_key, fallback) => fallback,
        socket: {
            on(event, listener) { h.listeners[event] = listener; },
            emit(event, payload, ack) {
                h.sent.push([event, payload.path ?? payload.remote_path, payload.source_id]);
                h.peak = Math.max(h.peak, ++h.running);
                setImmediate(() => {
                    h.running--;
                    const reply = answer(event, payload, h);
                    if (!reply.success && reply.code !== 'unavailable') {
                        const failed = { ...reply, operation: event, source_id: payload.source_id, request_id: payload.request_id, path: payload.path ?? payload.remote_path };
                        h.suppressed = (h.suppressed ?? true) && manager.handlesSocketError(failed);
                        h.listeners.error(failed);
                    } else if (reply.success) {
                        h.listeners[event === 'delete_item' ? 'item_deleted' : 'directory_created']({
                            source_id: payload.source_id, request_id: payload.request_id, path: payload.path ?? payload.remote_path,
                        });
                    }
                    ack(reply);
                });
            },
        },
        updateWorkspaceActions() {},
        processTransferQueue() {},
        refreshSource(id) { h.refreshed.push(id); },
        showNotification(message, type) { h.notes.push([type, message]); },
        startUploadBatch(total, sourceId) { h.batches.push([total, sourceId]); return { id: 'batch' }; },
        recordUploadTerminal(transfer, status) { h.terminal.push([transfer.error, status]); },
        uploadSingleFileToSSH(file, path) { h.uploads.push(`${path}/${file.name}`); },
    });
    manager.setupSocketListeners();
    h.manager = manager;
    return h;
}

const paths = count => Array.from({ length: count }, (_, index) => `/srv/f${index + 1}`);
const file = name => ({ isFile: true, name, file: resolve => resolve({ name, size: 1 }) });
function folder(name, ...children) {
    return { isDirectory: true, name, createReader() {
        let read = false;
        return { readEntries(resolve) { resolve(read ? [] : children); read = true; } };
    } };
}

test('forty deletes run one at a time with one message and one refresh', async () => {
    const h = harness();
    const pending = batch.deletePaths(h.manager, SOURCE, paths(40));
    assert.equal(h.manager.transferExecutionInProgress, true);
    await pending;
    assert.equal(h.peak, 1);
    assert.equal(h.sent.length, 40);
    assert.deepEqual(h.notes, [['success', 'Deleted: 40']]);
    assert.deepEqual(h.refreshed, [SOURCE]);
    assert.equal(h.manager.transferExecutionInProgress, false);
    assert.equal(h.manager.hasOutstandingTransferForSource(SOURCE), false);
    assert.equal(h.manager.pendingOperationRequests.size, 0);
});

test('a single failure in a long delete is counted and the rest goes on', async () => {
    const h = harness((_event, payload) => (payload.path === '/srv/f3'
        ? { success: false, code: 'PERMISSION_DENIED', error: 'Permission denied.' } : { success: true }));
    await batch.deletePaths(h.manager, SOURCE, paths(6));
    assert.equal(h.sent.length, 6);
    assert.deepEqual(h.notes, [['error', 'Not everything was deleted. Deleted: 5 · Failed: 1. Permission denied.']]);
    assert.equal(h.suppressed, true);
});

for (const code of ['unavailable', 'timeout', 'SOURCE_UNAVAILABLE']) {
    test(`a delete that ends with ${code} sends nothing more and never claims the open item`, async () => {
        const h = harness((_event, payload) => (payload.path === '/srv/f3' ? { success: false, code, error: 'Gone.' } : { success: true }));
        const result = await batch.deletePaths(h.manager, SOURCE, paths(6));
        assert.equal(h.sent.length, 3);
        assert.deepEqual([result.deleted, result.failed, result.unconfirmed], [2, 0, 1]);
        assert.equal(h.notes.length, 1);
        assert.equal(h.notes[0][0], 'error');
        assert.match(h.notes[0][1], /Deleted: 2 · Not confirmed: 1 · Not processed: 3\./);
        assert.match(h.notes[0][1], /Refresh the folder/);
    });
}

test('a delete refused by the request limit is sent again', async () => {
    let refusals = 2;
    const h = harness(() => (refusals-- > 0
        ? { success: false, code: 'rate_limited', error: 'Too many requests are in progress.', retry_after_ms: 1 } : { success: true }));
    await batch.deletePaths(h.manager, SOURCE, paths(2));
    assert.deepEqual(h.sent.map(entry => entry[1]), ['/srv/f1', '/srv/f1', '/srv/f1', '/srv/f2']);
    assert.deepEqual(h.notes, [['success', 'Deleted: 2']]);
});

test('deleting keeps the confirmed folder when the pane moves on', async () => {
    const h = harness((_event, _payload, state) => {
        state.manager.panes.left = { path: '/other', source: { sourceId: 'sftp-session:b' }, selected: new Set(), files: [] };
        return { success: true };
    });
    const state = { path: '/srv', source: { sourceId: SOURCE }, selected: new Set([0, 1]), files: [{ name: 'f1' }, { name: 'f2' }] };
    Object.assign(h.manager, { activePane: 'left', panes: { left: state }, sourceCan: () => true });
    global.window.WebSSHConfirm = { ask: async () => true };
    await h.manager.deleteSelected();
    assert.deepEqual(h.sent, [['delete_item', '/srv/f1', SOURCE], ['delete_item', '/srv/f2', SOURCE]]);
});

test('a dropped folder creates its folders one by one, parents first, before any upload', async () => {
    const h = harness();
    const children = Array.from({ length: 30 }, (_, index) => folder(`d${index}`, file('a')));
    await batch.uploadEntries(h.manager, [folder('top', ...children)], { path: '/in', source: { sourceId: SOURCE } });
    assert.equal(h.peak, 1);
    assert.equal(h.sent.length, 31);
    assert.equal(h.sent[0][1], '/in/top');
    assert.deepEqual(h.batches, [[30, SOURCE]]);
    assert.equal(h.uploads.length, 30);
    assert.deepEqual(h.notes, []);
});

test('an existing folder is merged into', async () => {
    const h = harness(event => (event === 'create_directory' ? { success: false, code: 'CONFLICT', error: 'Exists.' } : { success: true }));
    await batch.uploadEntries(h.manager, [folder('top', file('a'))], { path: '/in', source: { sourceId: SOURCE } });
    assert.deepEqual(h.uploads, ['/in/top/a']);
    assert.deepEqual(h.notes, []);
});

test('files of a folder that could not be created count as failed and are not sent', async () => {
    const h = harness((event, payload) => (payload.remote_path.startsWith('/in/bad')
        ? { success: false, code: event === 'create_directory' ? 'PERMISSION_DENIED' : 'NOT_FOUND', error: 'Permission denied.' } : { success: true }));
    await batch.uploadEntries(h.manager, [folder('bad', file('a'), folder('sub', file('b'))), folder('good', file('c'))],
        { path: '/in', source: { sourceId: SOURCE } });
    assert.deepEqual(h.uploads, ['/in/good/c']);
    assert.deepEqual(h.terminal, [['Permission denied.', 'error'], ['Permission denied.', 'error']]);
    assert.deepEqual(h.batches, [[3, SOURCE]]);
    assert.match(h.notes[0][1], /could not be created: 2\..*Permission denied/);
    assert.equal(h.sent.some(entry => entry[1] === '/in/bad/sub'), false);
    assert.equal(h.suppressed, true);
});

test('a connection lost while folders are created uploads nothing', async () => {
    const h = harness((_event, payload) => (payload.remote_path === '/in/top/d1' ? { success: false, code: 'unavailable' } : { success: true }));
    await batch.uploadEntries(h.manager, [folder('top', folder('d1', file('a')), folder('d2', file('b')))], { path: '/in', source: { sourceId: SOURCE } });
    assert.deepEqual([h.uploads, h.batches], [[], []]);
    assert.equal(h.notes.length, 1);
    assert.match(h.notes[0][1], /No files were uploaded\. Folders created: 1 of 3\./);
    assert.equal(h.manager.transferExecutionInProgress, false);
});

test('a drop of empty folders ends with one message and one refresh', async () => {
    const h = harness();
    await batch.uploadEntries(h.manager, [folder('a', folder('b'))], { path: '/in', source: { sourceId: SOURCE } });
    assert.deepEqual(h.notes, [['success', 'Folders created: 2']]);
    assert.deepEqual(h.refreshed, [SOURCE]);
});

test('without a connection the folder is refreshed after the next connect', async () => {
    const h = harness(() => {
        h.manager.socket.connected = false;
        return { success: false, code: 'unavailable' };
    });
    let reconnected;
    h.manager.socket.once = (event, listener) => { assert.equal(event, 'connect'); reconnected = listener; };
    await batch.deletePaths(h.manager, SOURCE, paths(2));
    assert.deepEqual(h.refreshed, []);
    reconnected();
    assert.deepEqual(h.refreshed, [SOURCE]);
});
