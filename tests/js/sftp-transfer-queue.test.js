const assert = require('node:assert/strict');
const test = require('node:test');

const { loadEscapeHtml } = require('./support/escape-html');

global.window = { escapeHtml: loadEscapeHtml(), ByteSize: require('../../static/js/byte-size') };
global.document = { getElementById: () => null };
global.trustedHTML = String;
require('../../static/js/file-workspace-state.js');
require('../../static/js/profile-launcher-utils.js');
require('../../static/js/file-directory-requests.js');
require('../../static/js/file-connections.js');
require('../../static/js/file-entry-text.js');
require('../../static/js/file-batch-operations.js');
require('../../static/js/sftp-file-manager.js');
const SFTPFileManager = global.window.SFTPFileManager;

for (const acknowledged of [false, true]) for (const trigger of ['disconnect', 'timeout']) {
    test(`${trigger} settles server copy with ${acknowledged ? 'received' : 'missing'} acknowledgement`, async context => {
        if (trigger === 'timeout') context.mock.timers.enable({apis: ['setTimeout']});
        const manager = Object.create(SFTPFileManager.prototype);
        manager.initializeWorkspaceState();
        const listeners = {};
        let acknowledgement;
        let writes = 0;
        Object.assign(manager, {
            transferQueue: [], activeTransfers: new Map(), isTransferring: false,
            socket: {
                on(event, callback) { listeners[event] = callback; },
                emit(event, data, ack) {
                    if (event === 'transfer_server_to_server') {
                        writes += 1;
                        acknowledgement = () => ack({success: true, transfer_id: 'copy-fixture',
                            source_id: data.source_id, destination_source_id: data.destination_source_id,
                            request_id: data.request_id});
                        if (acknowledged) acknowledgement();
                    }
                },
            },
            renderTransferQueue() {}, updateWorkspaceActions() {},
            showNotification() {}, refreshBothPanes() {},
            t(_key, fallback) { return fallback; },
        });
        manager.setupSocketListeners();
        const operation = manager.transferSSHtoSSH(
            '/a/file', filePane(manager, 'sftp-session:a'),
            '/b/file', filePane(manager, 'sftp-session:b'),
            {name: 'file', size: 10, is_dir: false},
        );
        await Promise.resolve();
        if (trigger === 'disconnect') listeners.disconnect();
        else context.mock.timers.tick(acknowledged ? 120000 : 15000);
        let resolved = false;
        operation.then(() => { resolved = true; });
        await Promise.resolve();
        await Promise.resolve();
        assert.equal(resolved, true, 'operation must settle after interruption');
        const result = await Promise.race([
            operation,
            new Promise(resolve => setTimeout(() => resolve('still-waiting'), 50)),
        ]);
        assert.notEqual(result, 'still-waiting', 'lost socket must not strand the operation promise');
        assert.notEqual(result, 'complete', 'disconnect does not prove the write completed');
        assert.equal(manager.isTransferring, false);
        acknowledgement();
        await Promise.resolve();
        assert.equal(writes, 1, 'uncertain writes must not retry');
        assert.equal(manager.s2sAcknowledgementWaiters.size, 0);
        assert.equal(manager.s2sTerminalWaiters?.size || 0, 0);
        assert.ok(manager.transferQueue.every(entry => entry.status === 'error'));
    });
}

test('transfer recovery retries only readable downloads and never repeats writes', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const state = {source: {capabilities: ['read']}};
    manager.findPaneStateEntry = () => ({state});
    manager.sourceCan = (_state, capability) => capability === 'read';
    const failed = {id: '1', status: 'error', retryable: true, sourceId: 'sftp-session:1', sourcePath: '/file', type: 'download', filename: 'file'};
    assert.equal(manager.getTransferRecovery(failed), 'download');
    assert.equal(manager.getTransferRecovery({...failed, type: 'upload'}), null);
    assert.equal(manager.getTransferRecovery({...failed, type: 's2s'}), null);
    assert.equal(manager.getTransferRecovery({...failed, retryable: false}), null);
    manager.findPaneStateEntry = () => null;
    assert.equal(manager.getTransferRecovery(failed), null);
    assert.equal(manager.getTransferRecovery({...failed, errorCode: 'SOURCE_UNAVAILABLE'}), 'reconnect');
    manager.displayMode = 'embedded';
    assert.equal(manager.getTransferRecovery({...failed, errorCode: 'SOURCE_UNAVAILABLE'}), null);
});

test('recovery rechecks source readiness and retries a folder only once', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const transfer = {id: 'folder', type: 'download', status: 'error', retryable: true,
        sourceId: 'sftp-session:1', sourcePath: '/folder', filename: 'folder.zip', folderName: 'folder'};
    const calls = [];
    Object.assign(manager, {
        transferQueue: [transfer],
        findPaneStateEntry: () => ({state: {}}), sourceCan: () => true,
        downloadFolderToBrowser: (...args) => calls.push(args), renderTransferQueue() {},
    });
    manager.recoverTransfer('folder');
    manager.recoverTransfer('folder');
    assert.deepEqual(calls, [['sftp-session:1', '/folder', 'folder']]);
    transfer.retryable = true;
    manager.findPaneStateEntry = () => null;
    manager.recoverTransfer('folder');
    assert.equal(calls.length, 1);
});

test('saved source readiness uses the same credentials as the host launcher', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {qcProfiles: [
        {id: 'password', host: 'host', username: 'user', auth_type: 'password'},
        {id: 'missing', host: 'host', username: 'user', auth_type: 'key', key_id: 'absent'},
        {id: 'saved', host: 'host', username: 'user', auth_type: 'key', key_id: 'present'},
    ], qcKeys: [{id: 'present', usable: true}], t: (_key, fallback) => fallback});
    const saved = manager.buildSourceCatalog().find(group => group.id === 'saved').items;
    assert.deepEqual(saved.map(item => [item.status, item.actionLabel]), [
        ['Password needed', 'Connect'], ['Key missing or unavailable', 'Review'], ['Saved', 'Connect'],
    ]);
});

function classList() {
    const values = new Set();
    return {
        add(...names) { names.forEach(name => values.add(name)); },
        remove(...names) { names.forEach(name => values.delete(name)); },
        toggle(name, force) {
            const next = force === undefined ? !values.has(name) : Boolean(force);
            if (next) values.add(name); else values.delete(name);
            return next;
        },
        contains(name) { return values.has(name); },
    };
}

const ALL_FILE_CAPABILITIES = [
    'list', 'read', 'write', 'mkdir', 'rename', 'delete',
    'preview', 'edit', 'recursive', 'remote-transfer',
];

function fileSource(sourceId, overrides = {}) {
    return {
        sourceId,
        kind: 'sftp',
        label: sourceId,
        endpoint: 'example.test:22',
        protocol: 'SFTP',
        capabilities: [...ALL_FILE_CAPABILITIES],
        ephemeral: sourceId.startsWith('sftp-quick:'),
        security: { hostKeyVerified: true },
        access: {},
        ...overrides,
    };
}

function serverFileSource(sourceId, overrides = {}) {
    const normalized = fileSource(sourceId, overrides);
    return {
        source_id: normalized.sourceId,
        kind: normalized.kind,
        label: normalized.label,
        endpoint: normalized.endpoint,
        protocol: normalized.protocol,
        capabilities: normalized.capabilities,
        ephemeral: normalized.ephemeral,
        security: { host_key_verified: normalized.security.hostKeyVerified },
        access: Object.fromEntries(
            Object.entries(normalized.access || {}).map(([key, value]) => [
                key.replace(/[A-Z]/g, letter => `_${letter.toLowerCase()}`),
                value,
            ]),
        ),
    };
}

function filePane(manager, sourceId, overrides = {}) {
    return {
        ...manager.createEmptyPaneState(),
        source: fileSource(sourceId),
        ...overrides,
    };
}

function focusableControl(textContent = '') {
    const attributes = new Map();
    return {
        disabled: false,
        textContent,
        focusOptions: null,
        setAttribute(name, value) { attributes.set(name, String(value)); },
        getAttribute(name) { return attributes.get(name) ?? null; },
        focus(options) {
            this.focusOptions = options;
            global.document.activeElement = this;
        },
    };
}

function paginationList(loadMore = null, initialHtml = 'existing rows') {
    const attributes = new Map();
    let html = initialHtml;
    return {
        currentLoadMore: loadMore,
        renderCount: 0,
        scrollTop: 0,
        focusOptions: null,
        set innerHTML(value) {
            html = value;
            this.renderCount += 1;
            this.scrollTop = 0;
            this.currentLoadMore = (
                String(value).includes('data-move-picker-more')
                || String(value).includes('data-load-more')
            )
                ? focusableControl('Load more')
                : null;
        },
        get innerHTML() { return html; },
        setAttribute(name, value) { attributes.set(name, String(value)); },
        getAttribute(name) { return attributes.get(name) ?? null; },
        querySelector(selector) {
            if (selector === '[data-load-more]'
                || selector === '[data-move-picker-more]') {
                return this.currentLoadMore;
            }
            return null;
        },
        querySelectorAll() { return []; },
        focus(options) {
            this.focusOptions = options;
            global.document.activeElement = this;
        },
    };
}

function movePickerElement(list) {
    const controls = {
        '[data-move-picker-path]': { textContent: '' },
        '[data-move-picker-up]': { disabled: false },
        '[data-move-picker-home]': { disabled: false },
        '[data-move-picker-refresh]': { disabled: false },
        '[data-move-picker-status]': { dataset: {}, textContent: '' },
        '[data-move-picker-list]': list,
        '[data-move-picker-confirm]': { disabled: false },
    };
    return {
        querySelector(selector) { return controls[selector] || null; },
    };
}

test('standalone workspace starts in one pane with independent empty states', () => {
    const manager = Object.create(SFTPFileManager.prototype);

    manager.initializeWorkspaceState();

    assert.equal(manager.workspace.layout, 'single');
    assert.equal(manager.workspace.activePane, 'left');
    assert.notEqual(manager.panes.left, manager.panes.right);
    assert.equal(manager.workspace.getActiveTab('left'), null);
    assert.equal(manager.workspace.getActiveTab('right'), null);
});

test('closing the final tab restores an independent empty pane state', () => {
    for (const pane of ['left', 'right']) {
        const manager = Object.create(SFTPFileManager.prototype);
        manager.initializeWorkspaceState();
        const populatedState = filePane(manager, `sftp-session:${pane}`, {
            path: `/srv/${pane}`,
            files: [{ name: 'stale.txt', is_dir: false }],
        });
        const tab = manager.workspace.openTab(
            pane,
            fileSource(`sftp-session:${pane}`),
            populatedState,
        );
        manager.syncPaneFromWorkspace(pane);
        Object.assign(manager, {
            displayMode: 'modal',
            updatePathInput() {},
            updatePaneBadge() {},
            renderPane() {},
            renderWorkspaceChrome() {},
            openSourceLauncher() {},
        });

        manager.closeSourceTab(pane, tab.id);

        assert.equal(manager.workspace.getActiveTab(pane), null);
        assert.notEqual(manager.panes[pane], populatedState);
        assert.equal(manager.panes[pane].source, null);
        assert.equal(manager.panes[pane].path, '/');
        assert.deepEqual(manager.panes[pane].files, []);
    }
});

test('pane state has one canonical source and no legacy identity fields', () => {
    const manager = Object.create(SFTPFileManager.prototype);

    const state = manager.createEmptyPaneState();

    assert.equal(state.source, null);
    assert.equal(Object.hasOwn(state, 'type'), false);
    assert.equal(Object.hasOwn(state, 'sessionId'), false);
    assert.equal(Object.hasOwn(state, 'connectionId'), false);
});

test('source descriptor normalization is the only snake case boundary', () => {
    const manager = Object.create(SFTPFileManager.prototype);

    const source = manager.normalizeSourceDescriptor({
        source_id: 'sftp-quick:quick-a',
        kind: 'sftp',
        label: 'deploy@stage.example',
        endpoint: 'stage.example:22',
        protocol: 'SFTP',
        capabilities: ['list', 'read'],
        ephemeral: true,
        security: { host_key_verified: true },
    });

    assert.deepEqual(source, {
        sourceId: 'sftp-quick:quick-a',
        kind: 'sftp',
        label: 'deploy@stage.example',
        endpoint: 'stage.example:22',
        protocol: 'SFTP',
        capabilities: ['list', 'read'],
        ephemeral: true,
        security: { hostKeyVerified: true },
        access: {},
    });

    const untrustedSecurity = manager.normalizeSourceDescriptor({
        source_id: 'sftp-quick:quick-b',
        kind: 'sftp',
        label: 'deploy@stage.example',
        endpoint: 'stage.example:22',
        protocol: 'SFTP',
        capabilities: ['list'],
        ephemeral: true,
        security: { host_key_verified: 'false' },
    });
    assert.deepEqual(untrustedSecurity.security, {});
    assert.equal(manager.sourceDescriptorForSession({ id: 'legacy-only' }), null);
});

test('SMB access evidence is normalized, labeled, and enforced only at the root', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.t = (_key, fallback) => fallback;
    const source = manager.normalizeSourceDescriptor({
        source_id: 'smb-quick:readonly',
        kind: 'smb',
        label: 'Docs on nas.example',
        endpoint: 'nas.example/Docs',
        protocol: 'SMB 3.1.1',
        capabilities: ['list', 'read', 'write', 'mkdir'],
        ephemeral: true,
        security: { encrypted: true },
        access: {
            list: 'granted',
            create_file: 'denied',
            create_directory: 'denied',
            delete_children: 'unknown',
            unsupported: 'granted',
        },
    });
    const root = { source, path: '/' };
    const nested = { source, path: '/department' };

    assert.deepEqual(source.access, {
        list: 'granted',
        createFile: 'denied',
        createDirectory: 'denied',
        deleteChildren: 'unknown',
    });
    manager.initializeWorkspaceState();
    const tab = manager.workspace.openTab('left', source);
    assert.deepEqual(tab.source.access, source.access);
    assert.notEqual(tab.source.access, source.access);
    assert.equal(manager.sourceAccessLabel(source), 'Read-only at share root');
    assert.equal(manager.sourceCan(root, 'write'), false);
    assert.equal(manager.sourceCan(root, 'mkdir'), false);
    assert.equal(manager.sourceCan(root, 'read'), true);
    assert.equal(manager.sourceCan(nested, 'write'), true);
});

test('SMB access label distinguishes confirmed write access from unknown evidence', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.t = (_key, fallback) => fallback;
    const base = { kind: 'smb' };

    assert.equal(manager.sourceAccessLabel({
        ...base,
        access: { createFile: 'granted', createDirectory: 'granted' },
    }), 'Write access at share root');
    assert.equal(manager.sourceAccessLabel({
        ...base,
        access: { createFile: 'unknown', createDirectory: 'unknown' },
    }), 'Write access at share root unknown');
    assert.equal(manager.sourceAccessLabel({ kind: 'sftp', access: {} }), '');
});

test('apply-to-all reuses the selected conflict action without opening another dialog', async () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.applyToAll = true;
    manager.conflictAction = 'replace';

    assert.equal(
        await manager.resolveUploadConflict({ filename: 'next.txt' }),
        'replace',
    );
});

test('a drop outside a Files batch asks again despite an earlier apply-to-all choice', async () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.applyToAll = true;
    manager.conflictAction = 'replace';
    manager.t = (_key, fallback) => fallback;
    manager.escapeHtml = value => String(value);
    manager.visibleName = value => value;
    let dialog = null;
    const previous = { document: global.document, window: global.window };
    global.window = {};
    global.document = {
        activeElement: null,
        addEventListener() {},
        removeEventListener() {},
        createElement() {
            dialog = {
                setAttribute() {},
                remove() {},
                querySelector: () => null,
                querySelectorAll: () => [],
            };
            return dialog;
        },
        body: { appendChild() {} },
    };
    try {
        const pending = manager.resolveUploadConflict({ filename: 'drop.txt' }, { batch: false });
        const raced = await Promise.race([pending, Promise.resolve('no dialog')]);
        assert.equal(raced, 'no dialog');
        assert.ok(dialog, 'the dialog opens');
        assert.doesNotMatch(dialog.innerHTML, /data-conflict-apply-all/);
    } finally {
        global.document = previous.document;
        global.window = previous.window;
    }
});

test('terminal drops resolve conflicts outside the Files batch', async () => {
    const BinaryTransferClient = require('../../static/js/binary-transfer-client.js');
    const client = Object.create(BinaryTransferClient.prototype);
    const previous = global.window;
    let seen = null;
    global.window = {
        sftpFileManager: {
            resolveUploadConflict(_details, options) { seen = options; return 'skip'; },
        },
    };
    try {
        assert.equal(await client.resolveDefaultUploadConflict({ filename: 'a' }), 'skip');
        assert.deepEqual(seen, { batch: false });
    } finally {
        global.window = previous;
    }
});

test('conflict dialog source keeps an accessible modal and three explicit actions', () => {
    const fs = require('node:fs');
    const source = fs.readFileSync(
        require.resolve('../../static/js/sftp-file-manager.js'),
        'utf8',
    );

    assert.match(source, /role="dialog"/);
    assert.match(source, /aria-modal="true"/);
    assert.match(source, /data-conflict-action="replace"/);
    assert.match(source, /data-conflict-action="skip"/);
    assert.match(source, /data-conflict-action="cancel"/);
});

test('S2S events must match transfer id source ids and request id', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.transferQueue = [{
        id: 'transfer-a',
        type: 's2s',
        sourceIds: ['sftp-session:source', 'sftp-session:destination'],
        requestId: 'workspace:remote-transfer:1',
    }];
    manager.pendingS2SRequests = new Map([[
        'workspace:remote-transfer:2',
        {
            sourceId: 'sftp-session:source',
            destinationSourceId: 'sftp-session:destination',
        },
    ]]);

    const context = {
        source_id: 'sftp-session:source',
        destination_source_id: 'sftp-session:destination',
    };
    assert.equal(manager.matchesS2SResponse({
        ...context,
        transfer_id: 'transfer-a',
        request_id: 'workspace:remote-transfer:1',
    }), true);
    assert.equal(manager.matchesS2SResponse({
        ...context,
        transfer_id: 'transfer-a',
        request_id: 'workspace:remote-transfer:stale',
    }), false);
    assert.equal(manager.matchesS2SResponse({
        ...context,
        transfer_id: 'early-transfer',
        request_id: 'workspace:remote-transfer:2',
    }), true);
    assert.equal(manager.matchesS2SResponse({
        ...context,
        destination_source_id: 'sftp-session:other',
        transfer_id: 'early-transfer',
        request_id: 'workspace:remote-transfer:2',
    }), false);
});

test('actions depend on server supplied capabilities, not source kind', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const state = manager.createEmptyPaneState();
    state.source = {
        sourceId: 'sftp-session:a',
        kind: 'sftp',
        capabilities: ['list', 'read'],
    };

    assert.equal(manager.sourceCan(state, 'read'), true);
    assert.equal(manager.sourceCan(state, 'write'), false);
    assert.equal(manager.getPaneSourceId(state), 'sftp-session:a');
});

test('transfer queue toggle keeps icon and accessibility state in sync', () => {
    const queueClasses = classList();
    queueClasses.add('collapsed');
    const queue = { classList: queueClasses };
    const toggle = { textContent: 'expand_more' };
    const header = {
        attributes: { 'aria-expanded': 'false' },
        setAttribute(name, value) { this.attributes[name] = value; },
    };
    const originalGetElementById = global.document.getElementById;
    global.document.getElementById = id => ({
        fmQueue: queue,
        fmQueueToggle: toggle,
        fmQueueHeader: header,
    }[id] || null);
    const manager = Object.create(SFTPFileManager.prototype);

    manager.toggleQueue();
    assert.equal(queue.classList.contains('collapsed'), false);
    assert.equal(toggle.textContent, 'expand_less');
    assert.equal(header.attributes['aria-expanded'], 'true');

    manager.toggleQueue();
    assert.equal(queue.classList.contains('collapsed'), true);
    assert.equal(toggle.textContent, 'expand_more');
    assert.equal(header.attributes['aria-expanded'], 'false');
    global.document.getElementById = originalGetElementById;
});

test('an open transfer queue follows appended work but preserves manual history scrolling', () => {
    const previousDocument = global.document;
    const queue = { classList: classList() };
    const list = {
        innerHTML: '',
        scrollHeight: 500,
        scrollTop: 0,
        clientHeight: 100,
    };
    const badge = { textContent: '', style: {} };
    global.document = {
        getElementById(id) {
            return { fmQueue: queue, fmQueueList: list, fmQueueBadge: badge }[id] || null;
        },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        transferQueue: [{
            id: 'first', type: 'upload', filename: 'first.bin', status: 'active', progress: 10,
        }],
        t(_key, fallback) { return fallback; },
        escapeHtml(value) { return String(value); },
    });

    try {
        manager.renderTransferQueue();
        assert.equal(list.scrollTop, 500);

        list.scrollTop = 100;
        manager.transferQueue[0].progress = 20;
        manager.renderTransferQueue();
        assert.equal(list.scrollTop, 100);

        list.scrollHeight = 600;
        manager.transferQueue.push({
            id: 'second', type: 'download', filename: 'second.bin', status: 'pending', progress: 0,
        });
        manager.renderTransferQueue();
        assert.equal(list.scrollTop, 600);
    } finally {
        global.document = previousDocument;
    }
});

test('transfer rows use only known class names and label the cancel button', () => {
    const previousDocument = global.document;
    const list = { innerHTML: '', scrollHeight: 0, scrollTop: 0, clientHeight: 0 };
    global.document = {
        getElementById(id) {
            return {
                fmQueue: { classList: classList() },
                fmQueueList: list,
                fmQueueBadge: { textContent: '', style: {} },
            }[id] || null;
        },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        transferQueue: [
            { id: 'known', type: 'upload', filename: 'a.bin', status: 'active', progress: '40"><b>' },
            { id: 'odd', type: 'x" onclick="y', filename: 'b.bin', status: 'pending x" onfocus="z', progress: 0 },
        ],
        t(key, fallback) { return key === 'fm.cancelTransfer' ? 'Cancel "transfer"' : fallback; },
    });

    try {
        manager.renderTransferQueue();
    } finally {
        global.document = previousDocument;
    }
    const html = list.innerHTML;
    assert.match(html, /class="fm-transfer-item active"/);
    assert.match(html, /class="fm-transfer-icon upload"/);
    assert.match(html, /class="fm-transfer-item "/);
    assert.doesNotMatch(html, /onclick|onfocus|<b>/);
    assert.match(html, /style="width: 0%"/);
    assert.match(
        html,
        /<button type="button" class="fm-transfer-btn cancel"\s+data-transfer-cancel="known"\s+title="Cancel &quot;transfer&quot;" aria-label="Cancel &quot;transfer&quot;"><span class="material-icons" aria-hidden="true">close<\/span><\/button>/,
    );
});

test('embedded pane state cannot overwrite standalone workspace tabs', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const standaloneState = filePane(
        manager,
        'sftp-session:workspace-session',
        { path: '/srv/workspace' },
    );
    const tab = manager.workspace.openTab(
        'left',
        fileSource('sftp-session:workspace-session', { label: 'Workspace' }),
        standaloneState,
    );
    manager.syncPaneFromWorkspace('left');

    manager.enterEmbeddedPaneState();
    manager.panes.left.source = fileSource('sftp-session:embedded-session');
    manager.panes.left.path = '/srv/embedded';
    manager.restoreStandalonePaneState();

    assert.equal(manager.panes.left, tab.paneState);
    assert.equal(manager.getPaneSourceId('left'), 'sftp-session:workspace-session');
    assert.equal(manager.panes.left.path, '/srv/workspace');
});

test('split layout preserves tabs and leaves an empty pane inline', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const tab = manager.workspace.openTab(
        'left', fileSource('sftp-session:left', { label: 'Left' }),
        manager.createEmptyPaneState(),
    );
    manager.syncPaneFromWorkspace('left');
    const launcherTargets = [];
    Object.assign(manager, {
        displayMode: 'modal',
        renderWorkspaceChrome() {},
        setActivePane(pane) { this.workspace.setActivePane(pane); },
        openSourceLauncher(pane) { launcherTargets.push(pane); },
    });

    manager.setWorkspaceLayout('split');

    assert.equal(manager.workspace.layout, 'split');
    assert.equal(manager.workspace.activePane, 'right');
    assert.equal(manager.workspace.getActiveTab('left').id, tab.id);
    assert.deepEqual(launcherTargets, []);
});

test('split activates the empty side and single returns to the populated one', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    manager.workspace.openTab(
        'left', fileSource('sftp-session:left', { label: 'Left' }),
        manager.createEmptyPaneState(),
    );
    manager.syncPaneFromWorkspace('left');
    const previousDocument = global.document;
    const launcher = {
        classList: classList(),
        setAttribute() {},
    };
    const actionLabel = { textContent: '' };
    const paneLabel = { hidden: true, textContent: '' };
    const search = { value: '', focus() {} };
    global.document = {
        activeElement: null,
        querySelectorAll: () => [],
        getElementById(id) {
            return {
                fmSourceLauncher: launcher,
                fmSourceLauncherAction: actionLabel,
                fmSourceLauncherPane: paneLabel,
                fmSourceSearch: search,
            }[id] || null;
        },
    };
    Object.assign(manager, {
        displayMode: 'modal',
        loadWorkspaceProfiles() {},
        renderSourceLauncher() {},
        renderWorkspaceChrome() {},
        t(_key, fallback) { return fallback; },
    });

    try {
        manager.setWorkspaceLayout('split');
        assert.equal(manager.sourceLauncherPane, undefined);
        assert.equal(manager.workspace.activePane, 'right', 'the empty side is chosen next');
        manager.closeSourceLauncher();
        manager.setWorkspaceLayout('single');
        assert.equal(manager.workspace.activePane, 'left');
    } finally {
        global.document = previousDocument;
    }
});

test('split layout moves the active second tab into the empty right side', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const first = manager.workspace.openTab(
        'left', fileSource('sftp-session:first', { label: 'First' }),
        filePane(manager, 'sftp-session:first', { path: '/srv/first' }),
    );
    const second = manager.workspace.openTab(
        'left', fileSource('sftp-session:second', { label: 'Second' }),
        filePane(manager, 'sftp-session:second', { path: '/srv/second' }),
    );
    manager.syncPaneFromWorkspace('left');
    const launcherTargets = [];
    Object.assign(manager, {
        displayMode: 'modal',
        renderWorkspaceChrome() {},
        openSourceLauncher(pane) { launcherTargets.push(pane); },
        updatePathInput() {},
        updatePaneBadge() {},
        renderPane() {},
        setActivePane(pane) {
            this.activePane = pane;
            this.workspace.setActivePane(pane);
        },
    });

    manager.setWorkspaceLayout('split');

    assert.deepEqual(manager.workspace.getTabs('left'), [first]);
    assert.deepEqual(manager.workspace.getTabs('right'), [second]);
    assert.equal(manager.panes.left.path, '/srv/first');
    assert.equal(manager.panes.right.path, '/srv/second');
    assert.deepEqual(launcherTargets, []);
});

test('source catalog preserves SFTP sources without an SMB preview', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        availableSessions: [{
            id: 'session-a', username: 'ops', host: 'edge.example', port: 22, connected: true,
            file_source: serverFileSource('sftp-session:session-a', {
                label: 'ops@edge.example', endpoint: 'edge.example:22',
            }),
        }],
        quickConnections: [{
            connectionId: 'quick-a', username: 'deploy', host: 'stage.example', port: 2222,
            file_source: serverFileSource('sftp-quick:quick-a', {
                label: 'deploy@stage.example', endpoint: 'stage.example:2222',
            }),
        }],
        qcProfiles: [{
            id: 7, name: 'Database', username: 'dba', host: 'db.example', port: 22,
            password: 'not-a-launcher-field',
        }],
        t(_key, fallback) { return fallback; },
    });

    const groups = manager.buildSourceCatalog();
    assert.deepEqual(groups.map(group => group.id), ['active', 'saved', 'quick']);

    assert.deepEqual(groups[0].items[0], {
        ...fileSource('sftp-session:session-a', {
            label: 'ops@edge.example', endpoint: 'edge.example:22',
        }),
        key: 'sftp-session:session-a', status: 'Connected',
        securityLabel: 'SSH host key trusted', profileId: null,
    });
    assert.equal(groups[1].items[0].profileId, 7);
    assert.equal(groups[1].items[0].password, undefined);
    assert.equal(groups[2].items[0].sourceId, 'sftp-quick:quick-a');
    assert.equal(groups.flatMap(group => group.items).some(source => source.kind === 'smb'), false);
});

test('source launcher shows a useful empty state when no connection is open', () => {
    const previousDocument = global.document;
    const container = { innerHTML: '' };
    global.document = {
        getElementById(id) { return id === 'fmSourceGroups' ? container : null; },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        availableSessions: [], quickConnections: [], qcProfiles: [],
        t(_key, fallback) { return fallback; },
        escapeHtml(value) { return String(value); },
    });

    try {
        manager.renderSourceLauncher('');
    } finally {
        global.document = previousDocument;
    }

    assert.match(container.innerHTML, /fm-source-no-sources/);
    assert.match(container.innerHTML, /No sources available/);
    assert.match(container.innerHTML, /create a new SFTP connection below/);
    assert.doesNotMatch(container.innerHTML, /smb:coming-soon|profile:7|browser-local/);
});

test('opening an SFTP source creates a real tab in only the targeted pane', async () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const sourceChanges = [];
    Object.assign(manager, {
        displayMode: 'modal',
        async onSourceChange(pane, key) { sourceChanges.push([pane, key]); },
        renderWorkspaceChrome() {},
        closeSourceLauncher() {},
        setActivePane(pane) { this.activePane = pane; },
    });

    const tab = await manager.openWorkspaceSource(
        'right',
        fileSource('sftp-session:session-a', {
            label: 'Production', endpoint: 'edge.example:22',
        }),
    );

    assert.equal(manager.workspace.getActiveTab('right'), tab);
    assert.equal(manager.workspace.getActiveTab('left'), null);
    assert.equal(manager.panes.right, tab.paneState);
    assert.deepEqual(sourceChanges, [['right', 'sftp-session:session-a']]);
});

test('closing the final tab for a quick connection disconnects and removes that source', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const emitted = [];
    const source = fileSource('sftp-quick:quick-a', {
        label: 'deploy@stage.example',
    });
    const leftTab = manager.workspace.openTab('left', source, manager.createEmptyPaneState());
    const rightTab = manager.workspace.openTab('right', source, manager.createEmptyPaneState());
    manager.syncPaneFromWorkspace('left');
    manager.syncPaneFromWorkspace('right');
    Object.assign(manager, {
        displayMode: 'modal',
        quickConnections: [{ connectionId: 'quick-a', username: 'deploy', host: 'stage.example' }],
        socket: { emit(event, payload) { emitted.push([event, payload]); } },
        updatePathInput() {}, updatePaneBadge() {}, renderPane() {}, renderWorkspaceChrome() {},
        openSourceLauncher() {}, updateSessionLists() {},
    });

    manager.closeSourceTab('left', leftTab.id);
    assert.deepEqual(emitted, []);
    assert.equal(manager.quickConnections.length, 1);

    manager.closeSourceTab('right', rightTab.id);
    assert.deepEqual(emitted, [['quick_disconnect', { connection_id: 'quick-a' }]]);
    assert.deepEqual(manager.quickConnections, []);
});

test('closing the final quick source defers disconnect until its transfer is terminal', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const emitted = [];
    const source = fileSource('sftp-quick:quick-a', {
        label: 'deploy@stage.example',
    });
    const tab = manager.workspace.openTab('left', source, manager.createEmptyPaneState());
    manager.syncPaneFromWorkspace('left');
    Object.assign(manager, {
        displayMode: 'modal',
        quickConnections: [{ connectionId: 'quick-a', username: 'deploy', host: 'stage.example' }],
        transferQueue: [{
            id: 'upload-a', type: 'upload', status: 'pending',
            sourceId: 'sftp-quick:quick-a',
        }],
        activeTransfers: new Map(),
        socket: { emit(event, payload) { emitted.push([event, payload]); } },
        updatePathInput() {}, updatePaneBadge() {}, renderPane() {}, renderWorkspaceChrome() {},
        openSourceLauncher() {}, updateSessionLists() {}, renderTransferQueue() {},
        recordUploadTerminal() {},
    });

    manager.closeSourceTab('left', tab.id);
    assert.deepEqual(emitted, []);
    assert.equal(manager.quickConnections.length, 1);

    manager.finalizeTransferById('upload-a', 'complete');
    assert.deepEqual(emitted, [['quick_disconnect', { connection_id: 'quick-a' }]]);
    assert.deepEqual(manager.quickConnections, []);
});

test('server copy retains a quick connection while its acknowledgement is pending', async () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const emitted = [];
    let acknowledgeTransfer;
    const source = fileSource('sftp-quick:quick-a', {
        label: 'deploy@stage.example',
    });
    const tab = manager.workspace.openTab('left', source, manager.createEmptyPaneState());
    manager.syncPaneFromWorkspace('left');
    Object.assign(manager, {
        displayMode: 'modal',
        quickConnections: [{ connectionId: 'quick-a', username: 'deploy', host: 'stage.example' }],
        transferQueue: [],
        activeTransfers: new Map(),
        socket: { emit(event, payload, acknowledgement) {
            if (event === 'transfer_server_to_server') {
                acknowledgeTransfer = acknowledgement;
                return;
            }
            emitted.push([event, payload]);
        } },
        updatePathInput() {}, updatePaneBadge() {}, renderPane() {}, renderWorkspaceChrome() {},
        openSourceLauncher() {}, updateSessionLists() {}, renderTransferQueue() {},
        showNotification() {},
        t(_key, fallback) { return fallback; },
    });

    const transfer = manager.transferSSHtoSSH(
        '/source/file.bin', filePane(manager, 'sftp-quick:quick-a'),
        '/target/file.bin', filePane(manager, 'sftp-session:target-session'),
        { name: 'file.bin', is_dir: false, size: 10 },
    );
    manager.closeSourceTab('left', tab.id);
    assert.deepEqual(emitted, []);

    acknowledgeTransfer({ success: false });
    await transfer;
    assert.deepEqual(emitted, [['quick_disconnect', { connection_id: 'quick-a' }]]);
});

test('closing a regular SSH source tab never disconnects the terminal session', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const emitted = [];
    const tab = manager.workspace.openTab(
        'left', fileSource('sftp-session:session-a', { label: 'Production' }),
        manager.createEmptyPaneState(),
    );
    manager.syncPaneFromWorkspace('left');
    Object.assign(manager, {
        displayMode: 'modal', quickConnections: [],
        socket: { emit(event, payload) { emitted.push([event, payload]); } },
        updatePathInput() {}, updatePaneBadge() {}, renderPane() {}, renderWorkspaceChrome() {},
        openSourceLauncher() {}, updateSessionLists() {},
    });

    manager.closeSourceTab('left', tab.id);

    assert.deepEqual(emitted, []);
});

test('disabled SMB sources never invoke a connection path', async () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    manager.onSourceChange = () => assert.fail('SMB attempted to connect');

    const result = await manager.openWorkspaceSource('left', {
        key: 'smb:coming-soon', type: 'smb', label: 'SMB share', disabled: true,
    });

    assert.equal(result, null);
    assert.equal(manager.workspace.getActiveTab('left'), null);
});

test('SMB launcher obeys the server feature flag before opening the dialog', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    let opened = 0;
    Object.assign(manager, {
        smbEnabled: false,
        sourceLauncherPane: 'right',
        smbSourceDialog: { open() { opened += 1; return true; } },
        closeSourceLauncher() {},
    });

    assert.equal(manager.openSMBSourceDialog(), false);
    assert.equal(opened, 0);

    manager.smbEnabled = true;
    assert.equal(manager.openSMBSourceDialog(), true);
    assert.equal(opened, 1);
});

test('SMB success opens only the server supplied descriptor in the target pane', async () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const opened = [];
    Object.assign(manager, {
        displayMode: 'modal',
        smbSources: [],
        normalizeSourceDescriptor: SFTPFileManager.prototype.normalizeSourceDescriptor,
        async openWorkspaceSource(pane, source) { opened.push([pane, source]); },
        t(_key, fallback) { return fallback; },
        sourceSecurityLabel: SFTPFileManager.prototype.sourceSecurityLabel,
        showNotification() {},
    });
    const descriptor = serverFileSource('smb-quick:server-issued', {
        kind: 'smb', label: 'Docs on nas.example', endpoint: 'nas.example/Docs',
        protocol: 'SMB 3.1.1', security: { encrypted: true },
    });

    assert.equal(await manager.handleSMBSourceConnected({
        pane: 'right', descriptor,
    }), true);
    assert.equal(manager.smbSources.length, 1);
    assert.equal(opened[0][0], 'right');
    assert.equal(opened[0][1].sourceId, 'smb-quick:server-issued');
    assert.equal(opened[0][1].endpoint, 'nas.example/Docs');
});

test('closing the final SMB tab uses the generic owned-source disconnect', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const emitted = [];
    const source = fileSource('smb-quick:owned', {
        kind: 'smb', ephemeral: true, protocol: 'SMB 3.1.1',
    });
    const tab = manager.workspace.openTab('left', source, manager.createEmptyPaneState());
    manager.syncPaneFromWorkspace('left');
    Object.assign(manager, {
        displayMode: 'modal', quickConnections: [], smbSources: [source],
        socket: { emit(event, payload) { emitted.push([event, payload]); } },
        updatePathInput() {}, updatePaneBadge() {}, renderPane() {}, renderWorkspaceChrome() {},
        openSourceLauncher() {}, updateSessionLists() {},
    });

    manager.closeSourceTab('left', tab.id);

    assert.deepEqual(emitted, [[
        'file_source_disconnect', { source_id: 'smb-quick:owned' },
    ]]);
    assert.deepEqual(manager.smbSources, []);
});

test('a correlated listing updates an inactive source tab without replacing the visible tab', () => {
    const listeners = {};
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const inactiveState = filePane(manager, 'sftp-session:session-a', {
        loading: true,
        pendingDirectoryRequestId: 'left:directory:1', pendingDirectoryPath: '/srv/a',
    });
    const activeState = filePane(manager, 'sftp-session:session-b', {
        path: '/srv/b',
        files: [{ name: 'visible.txt' }],
    });
    manager.workspace.openTab(
        'left', fileSource('sftp-session:session-a', { label: 'A' }),
        inactiveState,
    );
    const activeTab = manager.workspace.openTab(
        'left', fileSource('sftp-session:session-b', { label: 'B' }),
        activeState,
    );
    manager.syncPaneFromWorkspace('left');
    Object.assign(manager, {
        socket: { on(event, callback) { listeners[event] = callback; } },
        isOpen: true,
        displayMode: 'modal',
        updatePathInput() { assert.fail('inactive tab changed the visible path'); },
        renderPane() { assert.fail('inactive tab re-rendered the visible pane'); },
    });
    manager.setupSocketListeners();

    listeners.directory_listing({
        source_id: 'sftp-session:session-a', request_id: 'left:directory:1', path: '/srv/a',
        files: [{ name: 'late.txt' }],
    });

    assert.equal(manager.workspace.getActiveTab('left'), activeTab);
    assert.equal(manager.panes.left, activeState);
    assert.equal(manager.panes.left.files[0].name, 'visible.txt');
    assert.equal(inactiveState.loading, false);
    assert.equal(inactiveState.files[0].name, 'late.txt');
});

test('opaque directory cursors append pages and are echoed unchanged', () => {
    const listeners = {};
    const emitted = [];
    const token = `v1.abcdefghijklmnop.1.${'a'.repeat(32)}`;
    const manager = Object.create(SFTPFileManager.prototype);
    const state = filePane(manager, 'sftp-session:session-a', {
        path: '/srv',
        loading: true,
        pendingDirectoryRequestId: 'left:directory:1',
        pendingDirectoryPath: '/srv',
        pendingDirectoryCursor: 0,
    });
    Object.assign(manager, {
        requestSequence: 1,
        socket: {
            on(event, callback) { listeners[event] = callback; },
            emit(event, payload) { emitted.push({ event, payload }); },
        },
        isOpen: true,
        panes: { left: state, right: manager.createEmptyPaneState() },
        updatePathInput() {},
        renderPane() {},
        setLoadingTimeout() {},
    });
    manager.setupSocketListeners();

    listeners.directory_listing({
        source_id: 'sftp-session:session-a',
        request_id: 'left:directory:1',
        path: '/srv',
        cursor: 0,
        files: [{ name: 'one' }],
        next_cursor: token,
    });
    assert.equal(state.nextDirectoryCursor, token);
    assert.equal(manager.requestNextDirectoryPage('left'), true);
    assert.equal(emitted[0].event, 'list_directory');
    assert.equal(emitted[0].payload.cursor, token);

    listeners.directory_listing({
        source_id: 'sftp-session:session-a',
        request_id: emitted[0].payload.request_id,
        path: '/srv',
        cursor: token,
        files: [{ name: 'two' }],
        next_cursor: null,
    });

    assert.deepEqual(state.files, [{ name: 'one' }, { name: 'two' }]);
    assert.equal(state.nextDirectoryCursor, null);
    assert.equal(state.loadingMore, false);
});

test('starting a new pane listing retires its previous exact cursor first', () => {
    const emitted = [];
    const token = `v1.abcdefghijklmnop.1.${'a'.repeat(32)}`;
    const manager = Object.create(SFTPFileManager.prototype);
    const state = filePane(manager, 'sftp-session:session-a', {
        path: '/old',
        nextDirectoryCursor: token,
    });
    Object.assign(manager, {
        requestSequence: 0,
        socket: { emit(event, payload) { emitted.push({ event, payload }); } },
        panes: { left: state, right: manager.createEmptyPaneState() },
    });

    manager.requestDirectoryForState('left', state, '/new');

    assert.deepEqual(emitted.map(item => item.event), [
        'cancel_directory_listing',
        'list_directory',
    ]);
    assert.equal(emitted[0].payload.source_id, 'sftp-session:session-a');
    assert.equal(emitted[0].payload.cursor, token);
    assert.equal(emitted[1].payload.remote_path, '/new');
    assert.equal(emitted[1].payload.cursor, 0);
});

test('starting a new pane page zero cancels its exact prior request first', () => {
    const emitted = [];
    const manager = Object.create(SFTPFileManager.prototype);
    const state = filePane(manager, 'sftp-session:session-a', {
        path: '/old',
        loading: true,
        pendingDirectoryRequestId: 'left:directory:old',
        pendingDirectoryPath: '/old',
        pendingDirectoryCursor: 0,
    });
    const otherState = filePane(manager, 'sftp-session:session-a', {
        path: '/other',
        loading: true,
        pendingDirectoryRequestId: 'right:directory:untouched',
        pendingDirectoryPath: '/other',
        pendingDirectoryCursor: 0,
    });
    Object.assign(manager, {
        requestSequence: 0,
        socket: { emit(event, payload) { emitted.push({ event, payload }); } },
        panes: { left: state, right: otherState },
    });

    manager.requestDirectoryForState('left', state, '/new');

    assert.deepEqual(emitted.map(item => item.event), [
        'cancel_directory_listing',
        'list_directory',
    ]);
    assert.equal(
        emitted[0].payload.listing_request_id,
        'left:directory:old',
    );
    assert.notEqual(
        emitted[0].payload.request_id,
        emitted[0].payload.listing_request_id,
    );
    assert.equal(emitted[1].payload.remote_path, '/new');
    assert.equal(emitted[1].payload.cursor, 0);
    assert.equal(
        otherState.pendingDirectoryRequestId,
        'right:directory:untouched',
    );
});

test('an unclaimed directory response immediately retires its returned cursor', () => {
    const listeners = {};
    const emitted = [];
    const token = `v1.abcdefghijklmnop.1.${'b'.repeat(32)}`;
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        requestSequence: 0,
        socket: {
            on(event, callback) { listeners[event] = callback; },
            emit(event, payload) { emitted.push({ event, payload }); },
        },
        isOpen: true,
        displayMode: 'embedded',
        panes: {
            left: filePane(manager, 'sftp-session:session-a'),
            right: manager.createEmptyPaneState(),
        },
    });
    manager.setupSocketListeners();

    listeners.directory_listing({
        source_id: 'sftp-session:session-a',
        request_id: 'abandoned:directory:1',
        path: '/abandoned',
        cursor: 0,
        files: [{ name: 'first-page' }],
        next_cursor: token,
    });

    assert.equal(emitted.length, 1);
    assert.equal(emitted[0].event, 'cancel_directory_listing');
    assert.equal(emitted[0].payload.cursor, token);
});

test('closing a source tab retires its paginated directory snapshot', () => {
    const emitted = [];
    const token = `v1.abcdefghijklmnop.1.${'c'.repeat(32)}`;
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const state = filePane(manager, 'sftp-session:session-a', {
        nextDirectoryCursor: token,
    });
    const tab = manager.workspace.openTab(
        'left',
        fileSource('sftp-session:session-a'),
        state,
    );
    manager.syncPaneFromWorkspace('left');
    Object.assign(manager, {
        displayMode: 'modal',
        isOpen: true,
        socket: { emit(event, payload) { emitted.push({ event, payload }); } },
        updatePathInput() {},
        updatePaneBadge() {},
        renderPane() {},
        renderWorkspaceChrome() {},
    });

    manager.closeSourceTab('left', tab.id);

    assert.equal(emitted.length, 1);
    assert.equal(emitted[0].event, 'cancel_directory_listing');
    assert.equal(emitted[0].payload.cursor, token);
});

test('closing a source tab cancels only its pending page-zero request', () => {
    const emitted = [];
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const closingState = filePane(manager, 'sftp-session:session-a', {
        loading: true,
        pendingDirectoryRequestId: 'left:directory:pending',
        pendingDirectoryPath: '/srv/a',
        pendingDirectoryCursor: 0,
    });
    const remainingState = filePane(manager, 'sftp-session:session-a', {
        loading: true,
        pendingDirectoryRequestId: 'left:directory:remaining',
        pendingDirectoryPath: '/srv/b',
        pendingDirectoryCursor: 0,
    });
    const closingTab = manager.workspace.openTab(
        'left',
        closingState.source,
        closingState,
    );
    manager.workspace.openTab(
        'left',
        remainingState.source,
        remainingState,
    );
    manager.workspace.activateTab('left', closingTab.id);
    manager.syncPaneFromWorkspace('left');
    Object.assign(manager, {
        displayMode: 'modal',
        isOpen: true,
        socket: { emit(event, payload) { emitted.push({ event, payload }); } },
        updatePathInput() {},
        updatePaneBadge() {},
        renderPane() {},
        renderWorkspaceChrome() {},
    });

    manager.closeSourceTab('left', closingTab.id);

    assert.equal(emitted.length, 1);
    assert.equal(emitted[0].event, 'cancel_directory_listing');
    assert.equal(
        emitted[0].payload.listing_request_id,
        'left:directory:pending',
    );
    assert.equal(
        remainingState.pendingDirectoryRequestId,
        'left:directory:remaining',
    );
});

test('closing the manager retires snapshots and refreshes them on next use', () => {
    const emitted = [];
    const token = `v1.abcdefghijklmnop.1.${'d'.repeat(32)}`;
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const state = filePane(manager, 'sftp-session:session-a', {
        path: '/srv',
        files: [{ name: 'partial' }],
        nextDirectoryCursor: token,
    });
    manager.workspace.openTab('left', state.source, state);
    manager.syncPaneFromWorkspace('left');
    Object.assign(manager, {
        requestSequence: 0,
        displayMode: 'modal',
        isOpen: true,
        socket: { emit(event, payload) { emitted.push({ event, payload }); } },
        modal: { classList: classList(), setAttribute() {} },
        closeSourceLauncher() {},
        closeContextMenu() {},
        setLoadingTimeout() {},
    });

    manager.close({ restorePrimaryWorkspace: false });

    assert.equal(state.directoryNeedsRefresh, true);
    assert.equal(state.nextDirectoryCursor, null);
    assert.equal(emitted[0].event, 'cancel_directory_listing');
    assert.equal(emitted[0].payload.cursor, token);

    assert.equal(manager.resumeDirectoryListingIfNeeded('left', state), true);
    assert.equal(state.directoryNeedsRefresh, false);
    assert.deepEqual(emitted.slice(1).map(item => item.event), ['list_directory', 'get_home_directory']);
    assert.equal(emitted[1].payload.remote_path, '/srv');
    assert.equal(emitted[1].payload.cursor, 0);
});

test('closing the manager cancels a pending page-zero request before reopen', () => {
    const emitted = [];
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const state = filePane(manager, 'sftp-session:session-a', {
        path: '/srv',
        loading: true,
        pendingDirectoryRequestId: 'left:directory:pending',
        pendingDirectoryPath: '/srv',
        pendingDirectoryCursor: 0,
    });
    manager.workspace.openTab('left', state.source, state);
    manager.syncPaneFromWorkspace('left');
    Object.assign(manager, {
        requestSequence: 0,
        displayMode: 'modal',
        isOpen: true,
        socket: { emit(event, payload) { emitted.push({ event, payload }); } },
        modal: { classList: classList(), setAttribute() {} },
        closeSourceLauncher() {},
        closeContextMenu() {},
        setLoadingTimeout() {},
    });

    manager.close({ restorePrimaryWorkspace: false });

    assert.equal(state.directoryNeedsRefresh, true);
    assert.equal(emitted.length, 1);
    assert.equal(emitted[0].event, 'cancel_directory_listing');
    assert.equal(
        emitted[0].payload.listing_request_id,
        'left:directory:pending',
    );
    assert.equal(manager.resumeDirectoryListingIfNeeded('left', state), true);
    assert.equal(emitted[1].event, 'list_directory');
    assert.equal(emitted[1].payload.cursor, 0);
});

test('pane continuation keeps rows in place and restores load-more focus and scroll', () => {
    const previousDocument = global.document;
    const listeners = {};
    const emitted = [];
    const token = `v1.abcdefghijklmnop.1.${'a'.repeat(32)}`;
    const nextToken = `v1.abcdefghijklmnop.2.${'b'.repeat(32)}`;
    const oldLoadMore = focusableControl('Load more');
    const list = paginationList(oldLoadMore);
    list.scrollTop = 318;
    global.document = {
        activeElement: oldLoadMore,
        getElementById(id) { return id === 'fmLeftList' ? list : null; },
    };

    try {
        const manager = Object.create(SFTPFileManager.prototype);
        const state = filePane(manager, 'sftp-session:session-a', {
            path: '/srv',
            files: [{ name: 'one' }],
            nextDirectoryCursor: token,
        });
        let renders = 0;
        Object.assign(manager, {
            requestSequence: 0,
            socket: {
                on(event, callback) { listeners[event] = callback; },
                emit(event, payload) { emitted.push({ event, payload }); },
            },
            isOpen: true,
            displayMode: 'embedded',
            panes: { left: state, right: manager.createEmptyPaneState() },
            updatePathInput() {},
            renderPane() {
                renders += 1;
                list.innerHTML = '<button data-load-more>Load more</button>';
            },
            setLoadingTimeout() {},
            t(_key, fallback) { return fallback; },
        });
        manager.setupSocketListeners();

        assert.equal(manager.requestNextDirectoryPage('left'), true);
        assert.equal(renders, 0);
        assert.equal(list.innerHTML, 'existing rows');
        assert.deepEqual(state.files, [{ name: 'one' }]);
        assert.equal(oldLoadMore.disabled, true);
        assert.equal(oldLoadMore.getAttribute('aria-busy'), 'true');
        assert.equal(oldLoadMore.textContent, 'Loading...');
        assert.equal(list.getAttribute('aria-busy'), 'true');

        listeners.directory_listing({
            source_id: 'sftp-session:session-a',
            request_id: emitted[0].payload.request_id,
            path: '/srv',
            cursor: token,
            files: [{ name: 'two' }],
            next_cursor: nextToken,
        });

        assert.equal(renders, 1);
        assert.deepEqual(state.files, [{ name: 'one' }, { name: 'two' }]);
        assert.equal(list.scrollTop, 318);
        const replacementLoadMore = list.currentLoadMore;
        assert.notEqual(replacementLoadMore, oldLoadMore);
        assert.deepEqual(replacementLoadMore.focusOptions, { preventScroll: true });
        assert.equal(global.document.activeElement, replacementLoadMore);
    } finally {
        global.document = previousDocument;
    }
});

test('pane final continuation page focuses a deterministic list target', () => {
    const previousDocument = global.document;
    const listeners = {};
    const emitted = [];
    const token = `v1.abcdefghijklmnop.1.${'a'.repeat(32)}`;
    const oldLoadMore = focusableControl('Load more');
    const list = paginationList(oldLoadMore);
    list.scrollTop = 144;
    global.document = {
        activeElement: oldLoadMore,
        getElementById(id) { return id === 'fmLeftList' ? list : null; },
    };

    try {
        const manager = Object.create(SFTPFileManager.prototype);
        const state = filePane(manager, 'sftp-session:session-a', {
            path: '/srv',
            files: [{ name: 'one' }],
            nextDirectoryCursor: token,
        });
        Object.assign(manager, {
            requestSequence: 0,
            socket: {
                on(event, callback) { listeners[event] = callback; },
                emit(event, payload) { emitted.push({ event, payload }); },
            },
            isOpen: true,
            displayMode: 'embedded',
            panes: { left: state, right: manager.createEmptyPaneState() },
            updatePathInput() {},
            renderPane() {
                list.innerHTML = '<div>all rows loaded</div>';
            },
            setLoadingTimeout() {},
            t(_key, fallback) { return fallback; },
        });
        manager.setupSocketListeners();

        manager.requestNextDirectoryPage('left');
        listeners.directory_listing({
            source_id: 'sftp-session:session-a',
            request_id: emitted[0].payload.request_id,
            path: '/srv',
            cursor: token,
            files: [{ name: 'two' }],
            next_cursor: null,
        });

        assert.equal(list.scrollTop, 144);
        assert.equal(list.getAttribute('tabindex'), '-1');
        assert.deepEqual(list.focusOptions, { preventScroll: true });
        assert.equal(global.document.activeElement, list);
    } finally {
        global.document = previousDocument;
    }
});

test('a stale pane timeout cannot finish a newer hidden directory request', () => {
    const previousSetTimeout = global.setTimeout;
    const previousClearTimeout = global.clearTimeout;
    const timers = [];
    const cleared = [];
    global.setTimeout = callback => {
        const timer = { callback };
        timers.push(timer);
        return timer;
    };
    global.clearTimeout = timer => { cleared.push(timer); };

    try {
        const manager = Object.create(SFTPFileManager.prototype);
        const state = filePane(manager, 'sftp-session:session-a', { path: '/srv' });
        const emitted = [];
        let renders = 0;
        let notifications = 0;
        Object.assign(manager, {
            requestSequence: 0,
            socket: {
                emit(event, payload) { emitted.push({ event, payload }); },
            },
            panes: { left: state, right: manager.createEmptyPaneState() },
            renderPane() { renders += 1; },
            showNotification() { notifications += 1; },
            t(_key, fallback) { return fallback; },
        });

        const firstRequestId = manager.requestDirectoryForState('left', state, '/srv');
        assert.equal(manager.setLoadingTimeout('left'), true);
        const firstTimer = timers[0];
        assert.equal(state.loadingTimeout, firstTimer);

        const secondRequestId = manager.requestDirectoryForState('left', state, '/srv');
        assert.notEqual(secondRequestId, firstRequestId);
        assert.equal(state.pendingDirectoryRequestId, secondRequestId);
        assert.deepEqual(cleared, [firstTimer]);
        assert.equal(state.loadingTimeout, null);

        // A callback already queued by the runtime may still run after clearTimeout.
        firstTimer.callback();

        assert.equal(state.loading, true);
        assert.equal(state.pendingDirectoryRequestId, secondRequestId);
        assert.equal(state.pendingDirectoryPath, '/srv');
        assert.equal(state.pendingDirectoryCursor, 0);
        assert.equal(state.error, null);
        assert.equal(renders, 0);
        assert.equal(notifications, 0);
        assert.deepEqual(emitted.map(item => item.event), [
            'list_directory',
            'cancel_directory_listing',
            'list_directory',
        ]);
        assert.equal(emitted[1].payload.listing_request_id, firstRequestId);
    } finally {
        global.setTimeout = previousSetTimeout;
        global.clearTimeout = previousClearTimeout;
    }
});

test('the current pane timeout still terminates only its correlated request', () => {
    const previousSetTimeout = global.setTimeout;
    let callback = null;
    global.setTimeout = handler => {
        callback = handler;
        return { current: true };
    };

    try {
        const manager = Object.create(SFTPFileManager.prototype);
        const state = filePane(manager, 'sftp-session:session-a', { path: '/srv' });
        let renders = 0;
        let notifications = 0;
        Object.assign(manager, {
            requestSequence: 0,
            socket: { emit() {} },
            panes: { left: state, right: manager.createEmptyPaneState() },
            renderPane() { renders += 1; },
            showNotification() { notifications += 1; },
            t(_key, fallback) { return fallback; },
        });

        const requestId = manager.requestDirectoryForState('left', state, '/srv');
        assert.equal(manager.setLoadingTimeout('left'), true);
        assert.equal(typeof callback, 'function');

        callback();

        assert.equal(state.loading, false);
        assert.equal(state.loadingMore, false);
        assert.equal(state.loadingTimeout, null);
        assert.equal(state.pendingDirectoryRequestId, null);
        assert.equal(state.pendingDirectoryPath, null);
        assert.equal(state.pendingDirectoryCursor, 0);
        assert.equal(state.error, 'Connection timeout - could not load directory');
        assert.equal(requestId.startsWith('left:directory:'), true);
        assert.equal(renders, 1);
        assert.equal(notifications, 1);
    } finally {
        global.setTimeout = previousSetTimeout;
    }
});

test('a pane continuation timeout cancels its cursor and restarts page zero once', () => {
    const previousSetTimeout = global.setTimeout;
    const previousClearTimeout = global.clearTimeout;
    const timers = [];
    global.setTimeout = callback => {
        const timer = { callback, cleared: false };
        timers.push(timer);
        return timer;
    };
    global.clearTimeout = timer => { timer.cleared = true; };

    try {
        const token = `v1.abcdefghijklmnop.1.${'e'.repeat(32)}`;
        const emitted = [];
        const manager = Object.create(SFTPFileManager.prototype);
        const state = filePane(manager, 'sftp-session:session-a', {
            path: '/srv',
            files: [{ name: 'first-page' }],
            nextDirectoryCursor: token,
        });
        Object.assign(manager, {
            requestSequence: 0,
            socket: { emit(event, payload) { emitted.push({ event, payload }); } },
            isOpen: true,
            displayMode: 'embedded',
            panes: { left: state, right: manager.createEmptyPaneState() },
            renderPane() {},
            showNotification() {},
            t(_key, fallback) { return fallback; },
        });

        assert.equal(manager.requestNextDirectoryPage('left'), true);
        assert.equal(timers.length, 1);
        timers[0].callback();

        assert.deepEqual(emitted.map(item => item.event), [
            'list_directory',
            'cancel_directory_listing',
            'list_directory',
        ]);
        assert.equal(emitted[1].payload.cursor, token);
        assert.equal(emitted[2].payload.cursor, 0);
        assert.equal(state.loading, true);
        assert.equal(state.loadingMore, false);
        assert.equal(state.nextDirectoryCursor, null);
        assert.equal(state.pendingDirectoryCursor, 0);
        assert.equal(timers.length, 2);
        const recoveryRequestId = state.pendingDirectoryRequestId;

        timers[1].callback();

        assert.equal(state.loading, false);
        assert.equal(state.pendingDirectoryRequestId, null);
        assert.equal(emitted.filter(item => item.event === 'list_directory').length, 2);
        assert.equal(emitted.filter(
            item => item.event === 'cancel_directory_listing',
        ).length, 2);
        assert.equal(
            emitted.at(-1).payload.listing_request_id,
            recoveryRequestId,
        );
    } finally {
        global.setTimeout = previousSetTimeout;
        global.clearTimeout = previousClearTimeout;
    }
});

test('pane synchronous continuation errors include the cursor and stale cursor errors are ignored', () => {
    const previousDocument = global.document;
    global.document = { getElementById: () => null };
global.trustedHTML = String;
    const listeners = {};
    const emitted = [];
    const localErrors = [];
    const token = `v1.abcdefghijklmnop.1.${'a'.repeat(32)}`;
    try {
        const manager = Object.create(SFTPFileManager.prototype);
        const state = filePane(manager, 'sftp-session:session-a', {
            path: '/srv',
            files: [{ name: 'one' }],
            nextDirectoryCursor: token,
        });
        Object.assign(manager, {
            requestSequence: 0,
            socket: {
                on(event, callback) { listeners[event] = callback; },
                emit(event, payload) {
                    emitted.push({ event, payload });
                    if (payload.cursor === token) throw new Error('socket unavailable');
                },
            },
            isOpen: true,
            displayMode: 'embedded',
            panes: { left: state, right: manager.createEmptyPaneState() },
            renderPane() {},
            setLoadingTimeout() {},
            showNotification() {},
            t(_key, fallback) { return fallback; },
        });
        const consumePaneDirectoryError = manager.consumePaneDirectoryError.bind(manager);
        manager.consumePaneDirectoryError = (data, message) => {
            localErrors.push(data);
            return consumePaneDirectoryError(data, message);
        };
        manager.setupSocketListeners();

        assert.doesNotThrow(() => manager.requestNextDirectoryPage('left'));
        assert.equal(localErrors[0].cursor, token);
        const listingRequests = emitted.filter(item => item.event === 'list_directory');
        assert.equal(listingRequests.length, 2);
        assert.equal(listingRequests[0].payload.cursor, token);
        assert.equal(listingRequests[1].payload.cursor, 0);
        assert.equal(emitted.some(item => (
            item.event === 'cancel_directory_listing'
            && item.payload.cursor === token
        )), true);
        const recoveryRequestId = listingRequests[1].payload.request_id;
        assert.equal(state.loading, true);
        assert.equal(state.pendingDirectoryRequestId, recoveryRequestId);

        listeners.error({
            operation: 'list_directory',
            source_id: 'sftp-session:session-a',
            request_id: recoveryRequestId,
            path: '/srv',
            cursor: token,
            error: 'stale continuation error',
        });
        assert.equal(state.loading, true);
        assert.equal(state.pendingDirectoryRequestId, recoveryRequestId);

        listeners.error({
            operation: 'list_directory',
            source_id: 'sftp-session:session-a',
            request_id: recoveryRequestId,
            path: '/srv',
            cursor: 0,
            error: 'current page-zero error',
        });
        assert.equal(state.loading, false);
        assert.equal(state.error, 'current page-zero error');
    } finally {
        global.document = previousDocument;
    }
});

test('synchronous initial pane emit failure reaches the error state without arming a timeout', () => {
    const previousDocument = global.document;
    global.document = { getElementById: () => null };
global.trustedHTML = String;
    try {
        const manager = Object.create(SFTPFileManager.prototype);
        const state = filePane(manager, 'sftp-session:session-a', { path: '/srv' });
        let timeoutCalls = 0;
        Object.assign(manager, {
            requestSequence: 0,
            socket: { emit() { throw new Error('socket unavailable'); } },
            isOpen: true,
            displayMode: 'embedded',
            panes: { left: state, right: manager.createEmptyPaneState() },
            renderPane() {},
            setLoadingTimeout() { timeoutCalls += 1; },
            showNotification() {},
            t(_key, fallback) { return fallback; },
        });

        assert.doesNotThrow(() => manager.navigatePaneTo('left', '/next'));
        assert.equal(timeoutCalls, 0);
        assert.equal(state.loading, false);
        assert.equal(state.pendingDirectoryRequestId, null);
        assert.equal(state.error, 'This file source is no longer available');
    } finally {
        global.document = previousDocument;
    }
});

test('a failed continuation restarts once from page zero', () => {
    const listeners = {};
    const emitted = [];
    const notifications = [];
    const token = `v1.abcdefghijklmnop.1.${'a'.repeat(32)}`;
    const manager = Object.create(SFTPFileManager.prototype);
    const state = filePane(manager, 'sftp-session:session-a', {
        path: '/srv',
        files: [{ name: 'stale-page' }],
        loadingMore: true,
        nextDirectoryCursor: token,
        pendingDirectoryRequestId: 'left:directory-page:2',
        pendingDirectoryPath: '/srv',
        pendingDirectoryCursor: token,
        directoryContinuationView: {
            requestId: 'left:directory-page:2', cursor: token,
            scrollTop: 240, restoreFocus: true,
        },
    });
    let renders = 0;
    let timeouts = 0;
    Object.assign(manager, {
        requestSequence: 2,
        socket: {
            on(event, callback) { listeners[event] = callback; },
            emit(event, payload) { emitted.push({ event, payload }); },
        },
        isOpen: true,
        panes: { left: state, right: manager.createEmptyPaneState() },
        updatePathInput() {},
        renderPane() { renders += 1; },
        setLoadingTimeout() { timeouts += 1; },
        showNotification(message, level) { notifications.push([message, level]); },
    });
    manager.setupSocketListeners();

    listeners.error({
        operation: 'list_directory',
        source_id: 'sftp-session:session-a',
        request_id: 'left:directory-page:2',
        path: '/srv',
        cursor: token,
        error: 'Failed to list directory: listing expired',
    });

    const listingRequest = emitted.find(item => item.event === 'list_directory');
    const cancellations = emitted.filter(
        item => item.event === 'cancel_directory_listing',
    );
    assert.equal(cancellations.length, 1);
    assert.equal(cancellations[0].payload.cursor, token);
    assert.equal(listingRequest.payload.source_id, 'sftp-session:session-a');
    assert.equal(listingRequest.payload.remote_path, '/srv');
    assert.equal(listingRequest.payload.cursor, 0);
    assert.notEqual(listingRequest.payload.request_id, 'left:directory-page:2');
    assert.equal(state.loading, true);
    assert.equal(state.loadingMore, false);
    assert.equal(state.nextDirectoryCursor, null);
    assert.equal(state.pendingDirectoryRequestId, listingRequest.payload.request_id);
    assert.equal(state.pendingDirectoryCursor, 0);
    assert.equal(state.directoryContinuationView, null);
    assert.deepEqual(state.files, [{ name: 'stale-page' }]);
    assert.equal(renders, 1);
    assert.equal(timeouts, 1);
    assert.deepEqual(notifications, [[
        'Failed to list directory: listing expired', 'error',
    ]]);

    listeners.directory_listing({
        source_id: 'sftp-session:session-a',
        request_id: listingRequest.payload.request_id,
        path: '/srv',
        cursor: 0,
        files: [{ name: 'fresh-page' }],
        next_cursor: null,
    });

    assert.deepEqual(state.files, [{ name: 'fresh-page' }]);
    assert.equal(state.loading, false);
    assert.equal(state.nextDirectoryCursor, null);
});

test('a continuation at the member limit keeps the loaded rows and ends the listing', () => {
    const listeners = {};
    const emitted = [];
    const notifications = [];
    const token = `v1.abcdefghijklmnop.1.${'a'.repeat(32)}`;
    const manager = Object.create(SFTPFileManager.prototype);
    const files = [{ name: 'one' }, { name: 'two' }, { name: 'three' }];
    const state = filePane(manager, 'sftp-session:session-a', {
        path: '/srv',
        files,
        selected: new Set([0, 2]),
        focusedIndex: 2,
        lastSelected: 2,
        loadingMore: true,
        nextDirectoryCursor: token,
        pendingDirectoryRequestId: 'left:directory-page:2',
        pendingDirectoryPath: '/srv',
        pendingDirectoryCursor: token,
    });
    const elements = {
        fmLeftCount: { textContent: '' },
        fmLeftSelected: { textContent: '' },
    };
    const footerLoadMore = { hidden: false, disabled: true };
    global.document = {
        getElementById: id => elements[id] || null,
        querySelector: selector => (selector === '[data-footer-load-more="left"]' ? footerLoadMore : null),
    };
    let renders = 0;
    let timeouts = 0;
    Object.assign(manager, {
        requestSequence: 2,
        socket: {
            on(event, callback) { listeners[event] = callback; },
            emit(event, payload) { emitted.push({ event, payload }); },
        },
        isOpen: true,
        panes: { left: state, right: manager.createEmptyPaneState() },
        updatePathInput() {},
        renderPane() { renders += 1; },
        setLoadingTimeout() { timeouts += 1; },
        updateWorkspaceActions() {},
        showNotification(message, level) { notifications.push([message, level]); },
        t(_key, fallback) { return fallback; },
    });
    manager.setupSocketListeners();

    try {
        listeners.error({
            operation: 'list_directory',
            source_id: 'sftp-session:session-a',
            request_id: 'left:directory-page:2',
            path: '/srv',
            cursor: token,
            code: 'LIMIT_EXCEEDED',
            error: 'The directory exceeds the configured member limit.',
        });

        assert.deepEqual(emitted, []);
        assert.equal(state.files, files);
        assert.deepEqual([...state.selected], [0, 2]);
        assert.equal(state.focusedIndex, 2);
        assert.equal(state.loading, false);
        assert.equal(state.loadingMore, false);
        assert.equal(state.error, null);
        assert.equal(state.nextDirectoryCursor, null);
        assert.equal(state.pendingDirectoryRequestId, null);
        assert.equal(state.memberLimitReached, true);
        assert.equal(renders, 1);
        assert.equal(timeouts, 0);
        assert.deepEqual(notifications, [[
            'The directory exceeds the configured member limit.', 'error',
        ]]);
        assert.equal(manager.requestNextDirectoryPage('left'), false);

        manager.updatePaneStatus('left');
        assert.equal(elements.fmLeftCount.textContent, '3 loaded, more available');
        assert.equal(footerLoadMore.hidden, true);

        // A new first page, after a refresh or navigation, clears the limit.
        assert.ok(manager.requestDirectoryForState('left', state, '/srv'));
        const listingRequest = emitted.find(item => item.event === 'list_directory');
        listeners.directory_listing({
            source_id: 'sftp-session:session-a',
            request_id: listingRequest.payload.request_id,
            path: '/srv',
            cursor: 0,
            files: [{ name: 'fresh' }],
            next_cursor: null,
        });
        assert.equal(state.memberLimitReached, false);
        manager.updatePaneStatus('left');
        assert.equal(elements.fmLeftCount.textContent, '1 items');
    } finally {
        global.document = { getElementById: () => null };
global.trustedHTML = String;
    }
});

test('a hidden continuation recovery keeps an exact state-bound timeout', () => {
    const previousSetTimeout = global.setTimeout;
    const previousClearTimeout = global.clearTimeout;
    const timers = [];
    global.setTimeout = callback => {
        const timer = { callback, cleared: false };
        timers.push(timer);
        return timer;
    };
    global.clearTimeout = timer => { timer.cleared = true; };

    try {
        const listeners = {};
        const emitted = [];
        const token = `v1.abcdefghijklmnop.1.${'f'.repeat(32)}`;
        const manager = Object.create(SFTPFileManager.prototype);
        manager.initializeWorkspaceState();
        const hiddenState = filePane(manager, 'sftp-session:hidden', {
            path: '/srv/hidden',
            files: [{ name: 'stale-page' }],
            loadingMore: true,
            nextDirectoryCursor: token,
            pendingDirectoryRequestId: 'left:directory-page:hidden',
            pendingDirectoryPath: '/srv/hidden',
            pendingDirectoryCursor: token,
        });
        const activeState = filePane(manager, 'sftp-session:active', {
            path: '/srv/active',
            files: [{ name: 'visible.txt' }],
        });
        const hiddenTab = manager.workspace.openTab(
            'left',
            hiddenState.source,
            hiddenState,
        );
        manager.workspace.openTab(
            'left',
            activeState.source,
            activeState,
        );
        manager.syncPaneFromWorkspace('left');
        Object.assign(manager, {
            requestSequence: 0,
            socket: {
                on(event, callback) { listeners[event] = callback; },
                emit(event, payload) { emitted.push({ event, payload }); },
            },
            isOpen: true,
            displayMode: 'modal',
            setActivePane() {},
            updatePathInput() {},
            updatePaneBadge() {},
            renderPane() {},
            renderWorkspaceChrome() {},
            showNotification() {},
            t(_key, fallback) { return fallback; },
        });
        manager.setupSocketListeners();

        listeners.error({
            operation: 'list_directory',
            source_id: 'sftp-session:hidden',
            request_id: 'left:directory-page:hidden',
            path: '/srv/hidden',
            cursor: token,
            error: 'Failed to list directory: listing expired',
        });

        const recovery = emitted.find(
            item => item.event === 'list_directory',
        ).payload;
        assert.equal(hiddenState.loading, true);
        assert.equal(hiddenState.loadingMore, false);
        assert.equal(hiddenState.pendingDirectoryRequestId, recovery.request_id);
        assert.equal(timers.length, 1);
        assert.equal(hiddenState.loadingTimeout, timers[0]);
        assert.equal(activeState.loadingTimeout, null);
        assert.equal(manager.panes.left, activeState);

        timers[0].callback();

        assert.equal(hiddenState.loading, false);
        assert.equal(hiddenState.loadingTimeout, null);
        assert.equal(
            hiddenState.error,
            'Connection timeout - could not load directory',
        );
        assert.equal(activeState.files[0].name, 'visible.txt');
        const requestCancellation = emitted.find(item => (
            item.event === 'cancel_directory_listing'
            && item.payload.listing_request_id === recovery.request_id
        ));
        assert.ok(requestCancellation);

        manager.activateSourceTab('left', hiddenTab.id);
        assert.equal(manager.panes.left, hiddenState);
        assert.equal(manager.panes.left.loading, false);
    } finally {
        global.setTimeout = previousSetTimeout;
        global.clearTimeout = previousClearTimeout;
    }
});

test('a failed page-zero recovery is not retried again', () => {
    const listeners = {};
    const emitted = [];
    const token = `v1.abcdefghijklmnop.1.${'a'.repeat(32)}`;
    const manager = Object.create(SFTPFileManager.prototype);
    const state = filePane(manager, 'sftp-session:session-a', {
        path: '/srv',
        loadingMore: true,
        nextDirectoryCursor: token,
        pendingDirectoryRequestId: 'left:directory-page:2',
        pendingDirectoryPath: '/srv',
        pendingDirectoryCursor: token,
    });
    Object.assign(manager, {
        requestSequence: 2,
        socket: {
            on(event, callback) { listeners[event] = callback; },
            emit(event, payload) { emitted.push({ event, payload }); },
        },
        isOpen: true,
        panes: { left: state, right: manager.createEmptyPaneState() },
        renderPane() {},
        setLoadingTimeout() {},
        showNotification() {},
    });
    manager.setupSocketListeners();

    listeners.error({
        operation: 'list_directory',
        source_id: 'sftp-session:session-a',
        request_id: 'left:directory-page:2',
        path: '/srv',
        cursor: token,
        error: 'Failed to list directory: listing expired',
    });
    const recoveryRequest = emitted.find(
        item => item.event === 'list_directory',
    ).payload;

    listeners.error({
        operation: 'list_directory',
        source_id: 'sftp-session:session-a',
        request_id: recoveryRequest.request_id,
        path: '/srv',
        error: 'Failed to list directory: backend unavailable',
    });

    assert.equal(emitted.filter(item => item.event === 'list_directory').length, 1);
    const cancellations = emitted.filter(
        item => item.event === 'cancel_directory_listing',
    );
    assert.equal(cancellations.length, 2);
    assert.equal(cancellations[0].payload.cursor, token);
    assert.equal(
        cancellations[1].payload.listing_request_id,
        recoveryRequest.request_id,
    );
    assert.equal(state.loading, false);
    assert.equal(state.loadingMore, false);
    assert.equal(state.nextDirectoryCursor, null);
    assert.equal(state.pendingDirectoryRequestId, null);
    assert.equal(state.error, 'Failed to list directory: backend unavailable');
});

test('single-pane workspace can activate either side even on a narrow viewport', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const elements = { fmLeftPane: { classList: classList() }, fmRightPane: { classList: classList() } };
    const originalGetElementById = global.document.getElementById;
    global.document.getElementById = id => elements[id] || null;
    Object.assign(manager, {
        displayMode: 'modal',
        isMobile: () => true,
        updateMobilePaneTabs() {},
        renderWorkspaceChrome() {},
    });

    manager.setActivePane('right');

    assert.equal(manager.activePane, 'right');
    assert.equal(manager.workspace.activePane, 'right');
    assert.equal(elements.fmRightPane.classList.contains('active'), true);
    global.document.getElementById = originalGetElementById;
});

test('disconnect marks every matching workspace tab as lost and keeps its folder', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    manager.workspace.openTab(
        'left', fileSource('sftp-session:gone', { label: 'Gone' }),
        filePane(manager, 'sftp-session:gone', { path: '/srv' }),
    );
    const survivor = manager.workspace.openTab(
        'left', fileSource('sftp-session:alive', { label: 'Alive' }),
        filePane(manager, 'sftp-session:alive'),
    );
    manager.workspace.openTab(
        'right', fileSource('sftp-session:gone', { label: 'Gone' }),
        filePane(manager, 'sftp-session:gone', { path: '/srv' }),
    );
    manager.syncPaneFromWorkspace('left');
    manager.syncPaneFromWorkspace('right');
    Object.assign(manager, {
        displayMode: 'modal',
        updateSessionLists() {}, renderWorkspaceChrome() {},
        updatePathInput() {}, updatePaneBadge() {}, renderPane() {},
    });

    manager.handleSessionDisconnected('gone');

    const [gone, alive] = manager.workspace.getTabs('left');
    assert.deepEqual([gone.paneState.lost, gone.paneState.path], [true, '/srv']);
    assert.equal(alive, survivor);
    assert.equal(alive.paneState.lost, false);
    assert.equal(manager.workspace.getActiveTab('left'), survivor);
    assert.equal(manager.panes.right.lost, true);
    assert.equal(manager.sourceCan('right', 'read'), false);
});

test('disconnect marks matching workspace tabs while the file manager is closed', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    manager.workspace.openTab(
        'left', fileSource('sftp-session:gone', { label: 'Gone' }),
        filePane(manager, 'sftp-session:gone', { path: '/srv' }),
    );
    const survivor = manager.workspace.openTab(
        'left', fileSource('sftp-session:alive', { label: 'Alive' }),
        filePane(manager, 'sftp-session:alive'),
    );
    manager.workspace.openTab(
        'right', fileSource('sftp-session:gone', { label: 'Gone' }),
        filePane(manager, 'sftp-session:gone', { path: '/srv' }),
    );
    manager.syncPaneFromWorkspace('left');
    manager.syncPaneFromWorkspace('right');
    Object.assign(manager, {
        displayMode: 'closed',
        isOpen: false,
        updateSessionLists() { throw new Error('closed workspace must not render'); },
        renderWorkspaceChrome() { throw new Error('closed workspace must not render'); },
    });

    manager.handleSessionDisconnected('gone');

    const [gone, alive] = manager.workspace.getTabs('left');
    assert.deepEqual([gone.paneState.lost, gone.paneState.path], [true, '/srv']);
    assert.equal(alive, survivor);
    assert.equal(alive.paneState.lost, false);
    assert.equal(manager.workspace.getActiveTab('left'), survivor);
    assert.equal(manager.panes.right.lost, true);
    assert.equal(manager.sourceCan('right', 'read'), false);
});

test('embedded mode mounts the existing manager body as one remote pane', async () => {
    const modalContent = {
        children: [],
        appendChild(node) { this.children.push(node); node.parentElement = this; },
        insertBefore(node) { this.children.push(node); node.parentElement = this; },
    };
    const mount = {
        children: [],
        replaceChildren(node) { this.children = [node]; node.parentElement = this; },
    };
    const body = { classList: classList(), parentElement: modalContent };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        modalBody: body,
        modalContent,
        actionSheet: {},
        displayMode: 'closed',
        isOpen: false,
        panes: { left: { source: null }, right: { source: null } },
        updateSessionLists() {},
        applyTranslations() {},
        setActivePane(pane) { this.activePane = pane; },
        availableSessions: [],
        onSourceChange(pane, source) { this.sourceChange = { pane, source }; },
    });

    await manager.openEmbedded(mount, 'session-a', {
        id: 'session-a', username: 'ops', host: 'edge.example', port: 22, connected: true,
    });

    assert.equal(manager.displayMode, 'embedded');
    assert.equal(manager.isOpen, true);
    assert.equal(manager.activePane, 'left');
    assert.equal(body.classList.contains('fm-embedded-mode'), true);
    assert.deepEqual(mount.children, [body]);
    assert.deepEqual(manager.sourceChange, { pane: 'left', source: 'sftp-session:session-a' });
});

test('embedded Files recomputes shared toolbar actions after leaving the full manager', () => {
    const previousDocument = global.document;
    const buttons = Object.fromEntries([
        'fmNewFolder', 'fmEmbeddedUpload', 'fmDownload',
        'fmPreview', 'fmRename', 'fmDelete',
    ].map(id => [id, { disabled: true }]));
    global.document = {
        getElementById(id) { return buttons[id] || null; },
        querySelectorAll() { return []; },
        querySelector() { return null; },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    manager.enterEmbeddedPaneState();
    manager.panes.left = filePane(manager, 'sftp-session:workspace', {
        files: [{ name: 'report.txt', is_dir: false }],
        selected: new Set([0]),
    });
    Object.assign(manager, {
        displayMode: 'embedded',
        activePane: 'left',
        t(_key, fallback) { return fallback; },
    });

    try {
        manager.updateWorkspaceActions();
    } finally {
        global.document = previousDocument;
    }

    assert.deepEqual(
        Object.fromEntries(Object.entries(buttons).map(([id, button]) => [id, button.disabled])),
        {
            fmNewFolder: false,
            fmEmbeddedUpload: false,
            fmDownload: false,
            fmPreview: false,
            fmRename: false,
            fmDelete: false,
        },
    );
});

test('closing embedded mode restores the full manager body for modal use', () => {
    let inserted;
    const modalContent = {
        insertBefore(node, before) { inserted = { node, before }; node.parentElement = this; },
    };
    const body = { classList: classList(), parentElement: {} };
    body.classList.add('fm-embedded-mode');
    const actionSheet = {};
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        modalBody: body,
        modalContent,
        actionSheet,
        displayMode: 'embedded',
        isOpen: true,
        closeContextMenu() {},
        resetPane(pane) { this.reset = pane; },
    });

    manager.closeEmbedded();

    assert.deepEqual(inserted, { node: body, before: actionSheet });
    assert.equal(body.classList.contains('fm-embedded-mode'), false);
    assert.equal(manager.displayMode, 'closed');
    assert.equal(manager.isOpen, false);
    assert.equal(manager.reset, 'left');
});

test('embedded context menu keeps single-pane actions and omits transfer', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.displayMode = 'embedded';
    manager.isMobile = () => false;
    manager.t = (_key, fallback) => fallback;

    const actions = manager.getContextMenuItems(
        { name: 'config.yml', is_dir: false },
        { source: fileSource('sftp-session:session-a') },
    ).filter(item => item.action).map(item => item.action);

    assert.deepEqual(actions, [
        'preview', 'download', 'rename', 'newfolder', 'refresh', 'delete',
    ]);
});

test('F5 refreshes the embedded pane without starting a dual-pane transfer', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    let refreshed;
    Object.assign(manager, {
        isOpen: true,
        displayMode: 'embedded',
        activePane: 'left',
        modalBody: {contains: () => true},
        hasOpenDialogs: () => false,
        refreshPane(pane) { refreshed = pane; },
        executeTransfer() { assert.fail('dual-pane transfer started'); },
    });
    let prevented = false;

    manager.handleKeyboardShortcut({
        key: 'F5', ctrlKey: false,
        target: { matches: () => false },
        preventDefault() { prevented = true; },
    });

    assert.equal(refreshed, 'left');
    assert.equal(prevented, true);
});

test('Tab never activates the hidden second pane in embedded mode', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        isOpen: true,
        displayMode: 'embedded',
        activePane: 'left',
        setActivePane() { assert.fail('hidden pane activated'); },
    });

    manager.handleKeyboardShortcut({
        key: 'Tab', ctrlKey: false,
        target: { matches: () => false },
        preventDefault() { assert.fail('normal tab navigation was blocked'); },
    });
});

test('resetPane clears the home directory and pending requests from the previous session', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.panes = {
        left: filePane(manager, 'sftp-session:session-a', {
            homePath: '/home/user-a',
            pendingDirectoryRequestId: 'left:4',
            pendingDirectoryPath: '/srv/a',
            pendingHomeRequestId: 'left:3',
        }),
    };
    Object.assign(manager, {
        updatePathInput() {}, updatePaneBadge() {}, renderPane() {}, capitalize(value) { return value; },
    });

    manager.resetPane('left');

    assert.equal(manager.panes.left.homePath, null);
    assert.equal(manager.panes.left.pendingDirectoryRequestId, null);
    assert.equal(manager.panes.left.pendingDirectoryPath, null);
    assert.equal(manager.panes.left.pendingHomeRequestId, null);
});

test('stale directory and home responses cannot overwrite a newer request', () => {
    const listeners = {};
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket: { on(event, callback) { listeners[event] = callback; } },
        isOpen: true,
        panes: {
            left: filePane(manager, 'sftp-session:session-a', {
                path: '/new',
                files: [{ name: 'new.txt' }],
                pendingDirectoryRequestId: 'left:2',
                pendingDirectoryPath: '/new',
                pendingHomeRequestId: 'left:home:2',
            }),
            right: manager.createEmptyPaneState(),
        },
        updatePathInput() {}, renderPane() {}, navigatePaneTo() { assert.fail('stale home path used'); },
    });
    manager.setupSocketListeners();

    listeners.directory_listing({
        source_id: 'sftp-session:session-a', request_id: 'left:1', path: '/old', files: [{ name: 'old.txt' }],
    });
    listeners.home_directory({
        source_id: 'sftp-session:session-a', request_id: 'left:home:1', path: '/home/old-user',
    });

    assert.equal(manager.panes.left.path, '/new');
    assert.equal(manager.panes.left.files[0].name, 'new.txt');
    assert.equal(manager.panes.left.homePath, null);
});

test('a valid late home response cannot replace a newer manual navigation', () => {
    const listeners = {};
    const manager = Object.create(SFTPFileManager.prototype);
    let navigated = null;
    Object.assign(manager, {
        socket: { on(event, callback) { listeners[event] = callback; } },
        isOpen: true,
        panes: {
            left: filePane(manager, 'sftp-session:session-a', {
                path: '/',
                pendingHomeRequestId: 'left:home:1',
                pendingDirectoryRequestId: 'left:directory:2',
                pendingDirectoryPath: '/srv/manual',
                autoHomeEligible: false,
            }),
            right: manager.createEmptyPaneState(),
        },
        navigatePaneTo(_pane, path) { navigated = path; },
    });
    manager.setupSocketListeners();

    listeners.home_directory({
        source_id: 'sftp-session:session-a', request_id: 'left:home:1', path: '/home/operator',
    });

    assert.equal(manager.panes.left.homePath, '/home/operator');
    assert.equal(navigated, null);
    assert.equal(manager.panes.left.pendingDirectoryPath, '/srv/manual');
});

test('file manager claims only the exact correlated listing error', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        isOpen: true,
        panes: {
            left: filePane(manager, 'sftp-session:session-a', {
                pendingDirectoryRequestId: 'left:directory:9', pendingDirectoryPath: '/srv/current',
            }),
            right: manager.createEmptyPaneState(),
        },
    });

    assert.equal(manager.handlesSocketError({ error: 'generic' }), false);
    assert.equal(manager.handlesSocketError({
        operation: 'list_directory', source_id: 'sftp-session:session-a',
        request_id: 'left:directory:8', path: '/srv/old',
    }), false);
    assert.equal(manager.handlesSocketError({
        operation: 'list_directory', source_id: 'sftp-session:session-a',
        request_id: 'left:directory:9', path: '/srv/current',
    }), true);
});

test('only the correlated list-directory error changes a loading SFTP pane', () => {
    const listeners = {};
    let renders = 0;
    let notifications = 0;
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket: { on(event, callback) { listeners[event] = callback; } },
        isOpen: true,
        panes: {
            left: filePane(manager, 'sftp-session:session-a', {
                loading: true,
                pendingDirectoryRequestId: 'left:7', pendingDirectoryPath: '/srv/current',
            }),
            right: manager.createEmptyPaneState(),
        },
        renderPane() { renders += 1; },
        showNotification() { notifications += 1; },
    });
    manager.setupSocketListeners();

    listeners.error({ error: 'Unrelated profile error' });
    listeners.error({
        error: 'Stale listing failed', operation: 'list_directory', source_id: 'sftp-session:session-a',
        request_id: 'left:6', path: '/srv/old',
    });
    assert.equal(manager.panes.left.loading, true);
    assert.equal(renders, 0);
    assert.equal(notifications, 0);

    listeners.error({
        error: 'Listing failed', operation: 'list_directory', source_id: 'sftp-session:session-a',
        request_id: 'left:7', path: '/srv/current',
    });
    assert.equal(manager.panes.left.loading, false);
    assert.equal(manager.panes.left.error, 'Listing failed');
    assert.equal(renders, 1);
    assert.equal(notifications, 1);
});

test('embedded pane keeps the existing navigation and preview code paths', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const calls = [];
    global.window.FilePreview = {
        open(...args) { calls.push(['preview', ...args]); },
    };
    Object.assign(manager, {
        displayMode: 'embedded',
        panes: {
            left: {
                source: fileSource('sftp-session:session-a'), path: '/srv',
                files: [{ name: 'releases', is_dir: true }, { name: 'README.md', is_dir: false }],
            },
        },
        navigateIntoDir(pane, name) { calls.push(['directory', pane, name]); },
        joinPath(base, name) { return `${base}/${name}`; },
    });

    manager.handleItemDblClick('left', 0);
    manager.handleItemDblClick('left', 1);

    assert.deepEqual(calls, [
        ['directory', 'left', 'releases'],
        ['preview', 'sftp-session:session-a', '/srv/README.md', 'README.md'],
    ]);
    delete global.window.FilePreview;
});

test('embedded pane keeps ctrl and shift selection plus folder download', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const downloads = [];
    Object.assign(manager, {
        displayMode: 'embedded',
        activePane: 'left',
        panes: {
            left: {
                source: fileSource('sftp-session:session-a'), path: '/srv',
                files: [
                    { name: 'one.txt', is_dir: false },
                    { name: 'two.txt', is_dir: false },
                    { name: 'archive', is_dir: true },
                ],
                selected: new Set(), lastSelected: -1,
            },
        },
        setActivePane(pane) { this.activePane = pane; },
        updateSelectionVisual() {},
        showNotification() {},
        t(_key, fallback) { return fallback; },
        joinPath(base, name) { return `${base}/${name}`; },
        downloadFileToBrowser(_session, path) { downloads.push(['file', path]); },
        downloadFolderToBrowser(_session, path) { downloads.push(['folder', path]); },
    });
    const event = overrides => ({ stopPropagation() {}, ctrlKey: false, metaKey: false, shiftKey: false, ...overrides });

    manager.handleItemClick(event({}), 'left', 0);
    manager.handleItemClick(event({ ctrlKey: true }), 'left', 2);
    manager.handleItemClick(event({ shiftKey: true }), 'left', 1);
    manager.downloadSelected();

    assert.deepEqual([...manager.panes.left.selected], [0, 2, 1]);
    assert.deepEqual(downloads, [
        ['file', '/srv/one.txt'],
        ['folder', '/srv/archive'],
        ['file', '/srv/two.txt'],
    ]);
});

test('clicking file checkboxes toggles multiple items without modifier keys', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        activePane: 'left',
        panes: {
            left: {
                files: [{ name: 'one.txt' }, { name: 'two.txt' }],
                selected: new Set(), lastSelected: -1,
            },
        },
        setActivePane(pane) { this.activePane = pane; },
        updateSelectionVisual() {},
    });
    const checkboxEvent = () => ({
        stopPropagation() {}, ctrlKey: false, metaKey: false, shiftKey: false,
        target: { closest(selector) { return selector === '.fm-file-checkbox' ? this : null; } },
    });

    manager.handleItemClick(checkboxEvent(), 'left', 0);
    manager.handleItemClick(checkboxEvent(), 'left', 1);
    assert.deepEqual([...manager.panes.left.selected], [0, 1]);

    manager.handleItemClick(checkboxEvent(), 'left', 0);
    assert.deepEqual([...manager.panes.left.selected], [1]);
});

test('select all applies the captured choice to the requested pane', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        activePane: 'left',
        panes: {
            left: { files: [{ name: 'left.txt' }], selected: new Set([0]) },
            right: { files: [{ name: 'one.txt' }, { name: 'two.txt' }], selected: new Set() },
        },
        setActivePane(pane) {
            this.activePane = pane;
            // Mirrors renderWorkspaceChrome resetting the DOM checkbox from current state.
        },
        updateSelectionVisual() {},
    });

    manager.setPaneSelection('right', true);
    assert.deepEqual([...manager.panes.right.selected], [0, 1]);
    assert.deepEqual([...manager.panes.left.selected], [0]);

    manager.setPaneSelection('right', false);
    assert.deepEqual([...manager.panes.right.selected], []);
});

test('mobile open action previews a selected file through the normal open path', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const opened = [];
    Object.assign(manager, {
        activePane: 'left',
        panes: {
            left: {
                files: [{ name: 'readme.txt', is_dir: false }],
                selected: new Set([0]),
            },
        },
        hideActionSheet() {},
        handleItemDblClick(pane, index) { opened.push([pane, index]); },
    });

    manager.handleActionSheetAction('open');

    assert.deepEqual(opened, [['left', 0]]);
});

test('context menu offers transfer only when another connected file area exists', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const file = { name: 'release.tar.gz', is_dir: false };
    const leftState = filePane(manager, 'sftp-session:left', { files: [file] });
    const rightState = filePane(manager, 'sftp-session:right');
    manager.workspace.openTab(
        'left', fileSource('sftp-session:left', { label: 'Left' }), leftState,
    );
    Object.assign(manager, {
        displayMode: 'modal',
        isMobile() { return false; },
        t(_key, fallback) { return fallback; },
    });

    let actions = manager.getContextMenuItems(file, leftState, 'left').map(item => item.action);
    assert.equal(actions.includes('transfer'), false);

    manager.workspace.openTab(
        'right', fileSource('sftp-session:right', { label: 'Right' }), rightState,
    );
    manager.workspace.setLayout('split');
    manager.syncPaneFromWorkspace('left');
    manager.syncPaneFromWorkspace('right');
    actions = manager.getContextMenuItems(file, leftState, 'left').map(item => item.action);
    assert.equal(actions.includes('transfer'), true);

    rightState.source = fileSource('sftp-session:left');
    rightState.path = '/archive';
    const moveAction = manager.getContextMenuItems(file, leftState, 'left')
        .find(item => item.action === 'transfer');
    assert.equal(moveAction.text, 'Move to other pane');
    assert.equal(moveAction.icon, 'drive_file_move');
});

test('workspace operation distinguishes same-source move from cross-source copy', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    manager.workspace.setLayout('split');
    const leftState = filePane(manager, 'sftp-session:shared', {
        loading: false, error: null, path: '/source', selected: new Set([0]),
    });
    const rightState = filePane(manager, 'sftp-session:shared', {
        loading: false, error: null, path: '/target',
    });
    manager.workspace.openTab('left', fileSource('sftp-session:shared'), leftState);
    manager.workspace.openTab('right', fileSource('sftp-session:shared'), rightState);
    manager.panes = { left: leftState, right: rightState };

    assert.equal(manager.workspaceOperationBetweenPanes('left', 'right'), 'move');
    assert.equal(manager.canTransferBetweenPanes('left', 'right'), true);

    rightState.path = '/source';
    assert.equal(manager.workspaceOperationBetweenPanes('left', 'right'), 'unavailable');
    rightState.path = '/target';

    rightState.source = fileSource('sftp-session:target');
    rightState.loading = true;
    assert.equal(manager.workspaceOperationBetweenPanes('left', 'right'), 'unavailable');
    assert.equal(manager.canTransferBetweenPanes('left', 'right'), false);

    rightState.loading = false;
    assert.equal(manager.workspaceOperationBetweenPanes('left', 'right'), 'copy');
    assert.equal(manager.canTransferBetweenPanes('left', 'right'), true);

    rightState.autoHomeEligible = true;
    rightState.pendingHomeRequestId = 'right:home:1';
    assert.equal(manager.canTransferBetweenPanes('left', 'right'), false);

    rightState.autoHomeEligible = false;
    rightState.pendingHomeRequestId = null;
    assert.equal(manager.canTransferBetweenPanes('left', 'right'), true);
});

test('one contextual inter-pane action follows the active selection', () => {
    const previousDocument = global.document;
    const hint = { textContent: '' };
    const icon = { textContent: '' };
    const text = { textContent: '' };
    const button = {
        dataset: {},
        title: '',
        disabled: true,
        hidden: true,
        classList: classList(),
        querySelector(selector) {
            return selector === '.material-icons' ? icon : text;
        },
        setAttribute(name, value) { this[name] = value; },
    };
    global.document = {
        getElementById(id) {
            if (id === 'fmTransferHint') return hint;
            if (id === 'fmTransferBetween') return button;
            return null;
        },
        querySelectorAll() { return []; },
        querySelector() { return null; },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    manager.workspace.setLayout('split');
    manager.panes.left = filePane(manager, 'smb-quick:shared', {
        path: '/source',
        files: [{ name: 'report.txt', is_dir: false }],
        selected: new Set([0]),
    });
    manager.panes.right = filePane(manager, 'smb-quick:shared', {
        path: '/target',
    });
    manager.workspace.openTab(
        'left', manager.panes.left.source, manager.panes.left,
    );
    manager.workspace.openTab(
        'right', manager.panes.right.source, manager.panes.right,
    );
    Object.assign(manager, {
        displayMode: 'modal',
        activePane: 'right',
        t(_key, fallback) { return fallback; },
    });

    try {
        manager.updateWorkspaceActions();

        assert.equal(icon.textContent, 'arrow_forward');
        assert.equal(text.textContent, 'Move');
        assert.equal(button.title, 'Move left to right');
        assert.equal(button.hidden, false);
        assert.equal(button.disabled, false);
        assert.equal(button.dataset.sourcePane, 'left');
        assert.equal(hint.textContent, 'Move 1 selected');

        manager.panes.left.selected.clear();
        manager.updateWorkspaceActions();
        assert.equal(button.hidden, true);
        assert.equal(button.disabled, true);
        assert.equal(hint.textContent, 'Select files');

        manager.panes.right.files = [{ name: 'archive.txt', is_dir: false }];
        manager.panes.right.selected.add(0);
        manager.updateWorkspaceActions();
        assert.equal(icon.textContent, 'arrow_back');
        assert.equal(button.hidden, false);
        assert.equal(button.dataset.sourcePane, 'right');
    } finally {
        global.document = previousDocument;
    }
});

test('cross-source transfer actions remain available while another copy is active', () => {
    const previousDocument = global.document;
    const elements = new Map();
    const makeButton = () => ({
        dataset: {},
        title: '',
        disabled: false,
        hidden: false,
        classList: classList(),
        querySelector() { return null; },
        setAttribute() {},
    });
    const transfer = makeButton();
    const between = makeButton();
    const newFolder = makeButton();
    elements.set('fmTransfer', transfer);
    elements.set('fmTransferBetween', between);
    elements.set('fmNewFolder', newFolder);
    global.document = {
        getElementById(id) { return elements.get(id) || null; },
        querySelectorAll() { return []; },
        querySelector() { return null; },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    manager.workspace.setLayout('split');
    manager.panes.left = filePane(manager, 'sftp-session:source', {
        path: '/source',
        files: [{ name: 'queued.txt', is_dir: false }],
        selected: new Set([0]),
    });
    manager.panes.right = filePane(manager, 'smb-quick:target', {
        path: '/target',
    });
    manager.workspace.openTab(
        'left', manager.panes.left.source, manager.panes.left,
    );
    manager.workspace.openTab(
        'right', manager.panes.right.source, manager.panes.right,
    );
    Object.assign(manager, {
        displayMode: 'modal',
        activePane: 'left',
        transferExecutionInProgress: true,
        t(_key, fallback) { return fallback; },
    });

    try {
        manager.updateWorkspaceActions();

        assert.equal(transfer.disabled, false);
        assert.equal(between.hidden, false);
        assert.equal(between.disabled, false);
        assert.equal(newFolder.disabled, true);
    } finally {
        global.document = previousDocument;
    }
});

test('source launcher identifies the existing connection that enables Move', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    manager.sourceLauncherPane = 'right';
    manager.panes.left = filePane(manager, 'smb-quick:shared');
    manager.t = (_key, fallback) => fallback;

    assert.equal(manager.sourceLauncherStatus({
        sourceId: 'smb-quick:shared', status: 'Connected',
    }), 'Same connection · enables Move');
    assert.equal(manager.sourceLauncherStatus({
        sourceId: 'smb-quick:other', status: 'Connected',
    }), 'Connected');
});

test('Move picker requires an available writable source and selected items', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const state = filePane(manager, 'sftp-session:shared', {
        path: '/source',
        files: [{ name: 'report.txt', is_dir: false }],
        selected: new Set([0]),
    });

    assert.equal(manager.canOpenMovePickerForState(state), true);
    state.selected.clear();
    assert.equal(manager.canOpenMovePickerForState(state), false);
    state.selected.add(0);
    state.source.capabilities = ['list', 'read', 'rename'];
    assert.equal(manager.canOpenMovePickerForState(state), false);
    state.source.capabilities.push('write');
    state.loading = true;
    assert.equal(manager.canOpenMovePickerForState(state), false);
});

test('Move picker rejects the source folder and selected directory descendants', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const picker = {
        validTarget: true,
        sourceKind: 'sftp',
        sourcePath: '/source',
        targetPath: '/source',
        selectedItems: [{ name: 'archive', is_dir: true }],
    };

    assert.equal(manager.movePickerTargetReason(picker), 'same-folder');
    picker.targetPath = '/source/archive';
    assert.equal(manager.movePickerTargetReason(picker), 'inside-selection');
    picker.targetPath = '/source/archive/older';
    assert.equal(manager.movePickerTargetReason(picker), 'inside-selection');
    picker.targetPath = '/target';
    assert.equal(manager.movePickerTargetReason(picker), null);

    picker.sourceKind = 'smb';
    picker.sourcePath = '/Source';
    picker.targetPath = '/source/ARCHIVE/Older';
    assert.equal(manager.movePickerTargetReason(picker), 'inside-selection');
    assert.equal(manager.canonicalMovePath('/safe/../target'), null);
});

test('Move picker accepts only its correlated directory listing and shows folders', () => {
    const requests = [];
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        requestSequence: 0,
        movePickerListingTimeoutMs: 1000,
        socket: { emit(event, payload) { requests.push({ event, payload }); } },
        renderMovePicker() {},
        movePicker: {
            sourceId: 'sftp-session:shared',
            sourceKind: 'sftp',
            sourcePath: '/source',
            targetPath: '/source',
            selectedItems: [{ name: 'report.txt', is_dir: false }],
            directories: [],
            loading: false,
            validTarget: false,
            listingTimeout: null,
        },
    });

    assert.equal(manager.requestMovePickerDirectory('/source'), true);
    assert.equal(requests[0].event, 'list_directory');
    assert.equal(manager.consumeMovePickerListing({
        source_id: 'sftp-session:other',
        path: '/source',
        request_id: requests[0].payload.request_id,
        files: [],
    }), false);
    const token = `v1.abcdefghijklmnop.2.${'b'.repeat(32)}`;
    assert.equal(manager.consumeMovePickerListing({
        source_id: 'sftp-session:shared',
        path: '/source',
        request_id: requests[0].payload.request_id,
        files: [
            { name: 'notes.txt', is_dir: false },
            { name: 'z-last', is_dir: true },
            { name: '..', is_dir: true },
            { name: 'nested/name', is_dir: true },
            { name: 'a-first', is_dir: true },
        ],
        next_cursor: token,
    }), true);
    assert.equal(manager.movePicker.loading, false);
    assert.equal(manager.movePicker.validTarget, true);
    assert.deepEqual(manager.movePicker.directories, [
        { name: 'a-first', path: '/source/a-first' },
        { name: 'z-last', path: '/source/z-last' },
    ]);
    assert.equal(manager.movePicker.nextCursor, token);

    assert.equal(manager.requestMovePickerDirectory('/source', token), true);
    assert.equal(requests[1].payload.cursor, token);
    assert.equal(manager.consumeMovePickerListing({
        source_id: 'sftp-session:shared',
        path: '/source',
        request_id: requests[1].payload.request_id,
        cursor: token,
        files: [{ name: 'middle', is_dir: true }],
        next_cursor: null,
    }), true);
    assert.deepEqual(manager.movePicker.directories, [
        { name: 'a-first', path: '/source/a-first' },
        { name: 'middle', path: '/source/middle' },
        { name: 'z-last', path: '/source/z-last' },
    ]);
    assert.equal(manager.movePicker.nextCursor, null);
});

test('closing the Move picker retires its exact directory snapshot', () => {
    const emitted = [];
    const token = `v1.abcdefghijklmnop.2.${'d'.repeat(32)}`;
    let removed = false;
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        requestSequence: 0,
        socket: { emit(event, payload) { emitted.push({ event, payload }); } },
        movePicker: {
            sourceId: 'sftp-session:shared',
            nextCursor: token,
            pendingCursor: 0,
            element: { remove() { removed = true; } },
            previousFocus: null,
        },
    });

    assert.equal(manager.closeMovePicker(), true);

    assert.equal(removed, true);
    assert.equal(manager.movePicker, null);
    assert.equal(emitted.length, 1);
    assert.equal(emitted[0].event, 'cancel_directory_listing');
    assert.equal(emitted[0].payload.cursor, token);
});

test('closing the Move picker cancels its pending page-zero request', () => {
    const emitted = [];
    let removed = false;
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        requestSequence: 0,
        socket: { emit(event, payload) { emitted.push({ event, payload }); } },
        movePicker: {
            sourceId: 'sftp-session:shared',
            pendingRequestId: 'move-picker:directory:pending',
            pendingCursor: 0,
            nextCursor: null,
            element: { remove() { removed = true; } },
            previousFocus: null,
        },
    });

    assert.equal(manager.closeMovePicker(), true);

    assert.equal(removed, true);
    assert.equal(manager.movePicker, null);
    assert.equal(emitted.length, 1);
    assert.equal(emitted[0].event, 'cancel_directory_listing');
    assert.equal(
        emitted[0].payload.listing_request_id,
        'move-picker:directory:pending',
    );
});

test('Move picker continuation preserves rows, scroll and focus through the final page', () => {
    const previousDocument = global.document;
    const requests = [];
    const firstToken = `v1.abcdefghijklmnop.2.${'b'.repeat(32)}`;
    const secondToken = `v1.abcdefghijklmnop.3.${'c'.repeat(32)}`;
    const firstLoadMore = focusableControl('Load more');
    const list = paginationList(firstLoadMore);
    list.scrollTop = 226;
    global.document = { activeElement: firstLoadMore };

    try {
        const manager = Object.create(SFTPFileManager.prototype);
        Object.assign(manager, {
            requestSequence: 0,
            movePickerListingTimeoutMs: 1000,
            socket: { emit(event, payload) { requests.push({ event, payload }); } },
            escapeHtml(value) { return String(value); },
            movePickerTargetReason() { return null; },
            t(_key, fallback) { return fallback; },
            transferExecutionInProgress: false,
            movePicker: {
                sourceId: 'sftp-session:shared',
                sourceKind: 'sftp',
                sourcePath: '/source',
                targetPath: '/target',
                homePath: '/',
                selectedItems: [{ name: 'report.txt', is_dir: false }],
                directories: [{ name: 'existing', path: '/target/existing' }],
                nextCursor: firstToken,
                loading: false,
                loadingMore: false,
                validTarget: true,
                listingTimeout: null,
                focusListAfterRender: false,
                element: movePickerElement(list),
            },
        });

        assert.equal(manager.requestMovePickerDirectory('/target', firstToken), true);
        assert.equal(list.renderCount, 0);
        assert.equal(list.innerHTML, 'existing rows');
        assert.deepEqual(manager.movePicker.directories, [
            { name: 'existing', path: '/target/existing' },
        ]);
        assert.equal(firstLoadMore.disabled, true);
        assert.equal(firstLoadMore.getAttribute('aria-busy'), 'true');
        assert.equal(firstLoadMore.textContent, 'Loading...');
        assert.equal(list.getAttribute('aria-busy'), 'true');

        assert.equal(manager.consumeMovePickerListing({
            source_id: 'sftp-session:shared',
            request_id: requests[0].payload.request_id,
            path: '/target',
            cursor: firstToken,
            files: [{ name: 'middle', is_dir: true }],
            next_cursor: secondToken,
        }), true);
        const replacementLoadMore = list.currentLoadMore;
        assert.notEqual(replacementLoadMore, firstLoadMore);
        assert.equal(list.scrollTop, 226);
        assert.deepEqual(replacementLoadMore.focusOptions, { preventScroll: true });
        assert.equal(global.document.activeElement, replacementLoadMore);

        list.scrollTop = 407;
        assert.equal(manager.requestMovePickerDirectory('/target', secondToken), true);
        assert.equal(list.renderCount, 1);
        assert.equal(replacementLoadMore.disabled, true);
        assert.equal(replacementLoadMore.getAttribute('aria-busy'), 'true');

        assert.equal(manager.consumeMovePickerListing({
            source_id: 'sftp-session:shared',
            request_id: requests[1].payload.request_id,
            path: '/target',
            cursor: secondToken,
            files: [{ name: 'z-last', is_dir: true }],
            next_cursor: null,
        }), true);
        assert.equal(list.currentLoadMore, null);
        assert.equal(list.scrollTop, 407);
        assert.equal(list.getAttribute('tabindex'), '-1');
        assert.deepEqual(list.focusOptions, { preventScroll: true });
        assert.equal(global.document.activeElement, list);
    } finally {
        global.document = previousDocument;
    }
});

test('Move picker synchronous continuation errors carry the cursor and stale errors cannot finish a newer request', () => {
    const previousDocument = global.document;
    global.document = { getElementById: () => null };
global.trustedHTML = String;
    const attemptedErrors = [];
    const requests = [];
    const token = `v1.abcdefghijklmnop.2.${'b'.repeat(32)}`;
    let throwOnEmit = true;
    try {
        const manager = Object.create(SFTPFileManager.prototype);
        Object.assign(manager, {
            requestSequence: 0,
            movePickerListingTimeoutMs: 1000,
            socket: {
                emit(event, payload) {
                    requests.push({ event, payload });
                    if (throwOnEmit) throw new Error('socket unavailable');
                },
            },
            renderMovePicker() {},
            t(_key, fallback) { return fallback; },
            movePicker: {
                sourceId: 'sftp-session:shared',
                sourceKind: 'sftp',
                sourcePath: '/source',
                targetPath: '/source',
                selectedItems: [{ name: 'report.txt', is_dir: false }],
                directories: [{ name: 'existing', path: '/source/existing' }],
                nextCursor: token,
                loading: false,
                loadingMore: false,
                validTarget: true,
                listingTimeout: null,
            },
        });
        const consumeMovePickerError = manager.consumeMovePickerError.bind(manager);
        manager.consumeMovePickerError = (data, message) => {
            attemptedErrors.push(data);
            return consumeMovePickerError(data, message);
        };

        assert.doesNotThrow(() => manager.requestMovePickerDirectory('/source', token));
        const staleError = attemptedErrors[0];
        assert.equal(staleError.cursor, token);
        assert.equal(manager.movePicker.loading, false);
        assert.equal(manager.movePicker.pendingRequestId, null);

        throwOnEmit = false;
        manager.movePicker.directories = [{ name: 'existing', path: '/source/existing' }];
        manager.movePicker.nextCursor = token;
        assert.equal(manager.requestMovePickerDirectory('/source', token), true);
        const currentRequestId = requests.filter(
            request => request.event === 'list_directory',
        ).at(-1).payload.request_id;
        assert.equal(manager.movePicker.pendingRequestId, currentRequestId);

        assert.equal(manager.consumeMovePickerError(staleError, 'stale request'), false);
        assert.equal(manager.consumeMovePickerError({
            ...staleError,
            request_id: currentRequestId,
            cursor: 'stale-cursor',
        }, 'stale cursor'), false);
        assert.equal(manager.movePicker.loading, true);
        assert.equal(manager.movePicker.pendingRequestId, currentRequestId);

        assert.equal(manager.consumeMovePickerError({
            ...staleError,
            request_id: currentRequestId,
            cursor: token,
        }, 'current request'), true);
        const recoveryRequest = requests.filter(
            request => request.event === 'list_directory',
        ).at(-1).payload;
        assert.equal(recoveryRequest.cursor, 0);
        assert.equal(manager.movePicker.loading, true);
        assert.equal(manager.movePicker.pendingRequestId, recoveryRequest.request_id);
        assert.equal(manager.consumeMovePickerListing({
            source_id: 'sftp-session:shared',
            request_id: recoveryRequest.request_id,
            path: '/source',
            cursor: 0,
            files: [],
            next_cursor: null,
        }), true);
    } finally {
        global.document = previousDocument;
    }
});

test('Move picker consumes a correlated continuation listing error immediately', () => {
    const listeners = {};
    const emitted = [];
    const token = `v1.abcdefghijklmnop.2.${'b'.repeat(32)}`;
    let renders = 0;
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket: {
            on(event, callback) { listeners[event] = callback; },
            emit(event, payload) { emitted.push({ event, payload }); },
        },
        isOpen: true,
        panes: {},
        displayMode: 'embedded',
        renderMovePicker() { renders += 1; },
        t(_key, fallback) { return fallback; },
        movePicker: {
            sourceId: 'sftp-session:shared',
            sourceKind: 'sftp',
            sourcePath: '/source',
            targetPath: '/source',
            pendingPath: '/source',
            pendingRequestId: 'move-picker:directory:2',
            pendingCursor: token,
            nextCursor: token,
            directories: [{ name: 'existing', path: '/source/existing' }],
            loading: true,
            loadingMore: true,
            validTarget: true,
            listingTimeout: null,
        },
    });
    manager.setupSocketListeners();

    listeners.error({
        operation: 'list_directory',
        source_id: 'sftp-session:shared',
        request_id: 'move-picker:directory:2',
        path: '/source',
        cursor: token,
        error: 'Failed to list directory: listing expired',
    });

    const recoveryRequest = emitted.find(item => item.event === 'list_directory');
    assert.equal(manager.movePicker.loading, true);
    assert.equal(manager.movePicker.loadingMore, false);
    assert.equal(manager.movePicker.validTarget, false);
    assert.equal(manager.movePicker.error, null);
    assert.equal(manager.movePicker.continuationError, null);
    assert.deepEqual(manager.movePicker.directories, []);
    assert.equal(manager.movePicker.nextCursor, null);
    assert.equal(manager.movePicker.pendingRequestId, recoveryRequest.payload.request_id);
    assert.equal(recoveryRequest.payload.cursor, 0);
    assert.equal(emitted.some(item => (
        item.event === 'cancel_directory_listing'
        && item.payload.cursor === token
    )), true);
    assert.equal(renders, 1);

    listeners.directory_listing({
        source_id: 'sftp-session:shared',
        request_id: recoveryRequest.payload.request_id,
        path: '/source',
        cursor: 0,
        files: [{ name: 'fresh', is_dir: true }],
        next_cursor: null,
    });
    assert.equal(manager.movePicker.loading, false);
    assert.equal(manager.movePicker.validTarget, true);
    assert.deepEqual(manager.movePicker.directories, [
        { name: 'fresh', path: '/source/fresh' },
    ]);
});

test('Move picker continuation timeout restarts once and page-zero failure is terminal', () => {
    const previousDocument = global.document;
    const previousSetTimeout = global.setTimeout;
    const previousClearTimeout = global.clearTimeout;
    const timers = [];
    global.setTimeout = callback => {
        const timer = { callback, cleared: false };
        timers.push(timer);
        return timer;
    };
    global.clearTimeout = timer => { timer.cleared = true; };

    const token = `v1.abcdefghijklmnop.2.${'b'.repeat(32)}`;
    const oldLoadMore = focusableControl('Load more');
    const list = paginationList(oldLoadMore);
    list.scrollTop = 291;
    global.document = { activeElement: oldLoadMore };

    try {
        const manager = Object.create(SFTPFileManager.prototype);
        Object.assign(manager, {
            requestSequence: 0,
            movePickerListingTimeoutMs: 1000,
            socket: { emit() {} },
            escapeHtml(value) { return String(value); },
            t(_key, fallback) { return fallback; },
            transferExecutionInProgress: false,
            movePicker: {
                sourceId: 'sftp-session:shared',
                sourceKind: 'sftp',
                sourcePath: '/source',
                targetPath: '/target',
                homePath: '/',
                selectedItems: [{ name: 'report.txt', is_dir: false }],
                directories: [{ name: 'existing', path: '/target/existing' }],
                nextCursor: token,
                loading: false,
                loadingMore: false,
                validTarget: true,
                listingTimeout: null,
                continuationError: null,
                focusListAfterRender: false,
                element: movePickerElement(list),
            },
        });

        assert.equal(manager.requestMovePickerDirectory('/target', token), true);
        assert.equal(timers.length, 1);
        assert.equal(oldLoadMore.disabled, true);
        assert.equal(list.scrollTop, 291);

        timers[0].callback();

        assert.equal(manager.movePicker.loading, true);
        assert.equal(manager.movePicker.loadingMore, false);
        assert.equal(manager.movePicker.validTarget, false);
        assert.equal(manager.movePicker.error, null);
        assert.equal(manager.movePicker.continuationError, null);
        assert.deepEqual(manager.movePicker.directories, []);
        assert.equal(manager.movePicker.nextCursor, null);
        assert.equal(timers.length, 2);

        timers[1].callback();

        assert.equal(manager.movePicker.loading, false);
        assert.equal(manager.movePicker.pendingRequestId, null);
        assert.equal(timers.length, 2);
        const status = manager.movePicker.element.querySelector('[data-move-picker-status]');
        assert.equal(status.dataset.state, 'error');
        assert.equal(status.textContent, 'The destination folder could not be opened.');
    } finally {
        global.document = previousDocument;
        global.setTimeout = previousSetTimeout;
        global.clearTimeout = previousClearTimeout;
    }
});

test('Move picker initial listing failure still invalidates and clears the target', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        renderMovePicker() {},
        t(_key, fallback) { return fallback; },
        movePicker: {
            sourceId: 'sftp-session:shared',
            sourceKind: 'sftp',
            sourcePath: '/source',
            targetPath: '/old-target',
            pendingPath: '/new-target',
            pendingRequestId: 'move-picker:directory:3',
            pendingCursor: 0,
            nextCursor: 'stale-cursor',
            directories: [{ name: 'stale', path: '/old-target/stale' }],
            loading: true,
            loadingMore: false,
            validTarget: true,
            listingTimeout: null,
        },
    });

    assert.equal(manager.consumeMovePickerError({
        operation: 'list_directory',
        source_id: 'sftp-session:shared',
        request_id: 'move-picker:directory:3',
        path: '/new-target',
        cursor: 0,
    }, 'Initial listing failed'), true);

    assert.equal(manager.movePicker.loading, false);
    assert.equal(manager.movePicker.validTarget, false);
    assert.equal(manager.movePicker.error, 'Initial listing failed');
    assert.deepEqual(manager.movePicker.directories, []);
    assert.equal(manager.movePicker.nextCursor, null);
    assert.equal(manager.movePicker.pendingRequestId, null);
});

test('Move picker correlates SMB listing paths case-insensitively', () => {
    const requests = [];
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        requestSequence: 0,
        movePickerListingTimeoutMs: 1000,
        socket: { emit(event, payload) { requests.push({ event, payload }); } },
        renderMovePicker() {},
        movePicker: {
            sourceId: 'smb-quick:shared',
            sourceKind: 'smb',
            sourcePath: '/Source',
            targetPath: '/Source',
            selectedItems: [{ name: 'report.txt', is_dir: false }],
            directories: [],
            loading: false,
            validTarget: false,
            listingTimeout: null,
        },
    });

    assert.equal(manager.requestMovePickerDirectory('/Source/Archive'), true);
    assert.equal(manager.consumeMovePickerListing({
        source_id: 'smb-quick:shared',
        path: '/source/archive',
        request_id: requests[0].payload.request_id,
        files: [],
    }), true);
    assert.equal(manager.movePicker.targetPath, '/source/archive');
    assert.equal(manager.movePicker.validTarget, true);
});

test('Move picker confirms through the existing same-source move path', async () => {
    let moved;
    let removed = false;
    const manager = Object.create(SFTPFileManager.prototype);
    const state = filePane(manager, 'smb-quick:shared', {
        path: '/source',
        files: [{ name: 'report.txt', is_dir: false }],
        selected: new Set([0]),
    });
    Object.assign(manager, {
        panes: { left: state },
        displayMode: 'embedded',
        isOpen: true,
        movePicker: {
            pane: 'left',
            sourceId: 'smb-quick:shared',
            sourceKind: 'smb',
            sourcePath: '/source',
            targetPath: '/archive',
            selectedItems: [{ name: 'report.txt', is_dir: false }],
            validTarget: true,
            loading: false,
            element: { remove() { removed = true; } },
            previousFocus: null,
        },
        moveItemsWithinSource(...args) {
            moved = args;
            return Promise.resolve('complete');
        },
    });

    const result = await manager.confirmMovePicker();

    assert.equal(result, 'complete');
    assert.equal(removed, true);
    assert.equal(manager.movePicker, null);
    assert.deepEqual(moved, [
        'smb-quick:shared',
        '/source',
        '/archive',
        [{ name: 'report.txt', is_dir: false }],
        ['left'],
    ]);
});

test('Move picker refuses confirmation after the source state becomes stale', async () => {
    const staleCases = [
        ['loading', state => { state.loading = true; }],
        ['error', state => { state.error = 'Connection lost'; }],
        ['path', state => { state.path = '/other'; }],
        ['selection', state => { state.selected.clear(); }],
    ];

    for (const [name, makeStale] of staleCases) {
        let moved = false;
        let removed = false;
        const notifications = [];
        const manager = Object.create(SFTPFileManager.prototype);
        const state = filePane(manager, 'smb-quick:shared', {
            path: '/source',
            files: [{ name: 'report.txt', is_dir: false }],
            selected: new Set([0]),
        });
        Object.assign(manager, {
            panes: { left: state },
            displayMode: 'embedded',
            isOpen: true,
            movePicker: {
                pane: 'left',
                sourceId: 'smb-quick:shared',
                sourceKind: 'smb',
                sourcePath: '/source',
                targetPath: '/archive',
                selectedItems: [{ name: 'report.txt', is_dir: false }],
                validTarget: true,
                loading: false,
                element: { remove() { removed = true; } },
                previousFocus: null,
            },
            moveItemsWithinSource() {
                moved = true;
                return Promise.resolve('complete');
            },
            showNotification(message, level) {
                notifications.push({ message, level });
            },
            t(_key, fallback) { return fallback; },
        });
        makeStale(state);

        const result = await manager.confirmMovePicker();

        assert.equal(result, 'unavailable', name);
        assert.equal(moved, false, name);
        assert.equal(removed, true, name);
        assert.equal(manager.movePicker, null, name);
        assert.deepEqual(notifications, [{
            message: 'Select movable items on an available source.',
            level: 'warning',
        }], name);
    }
});

test('same-pane folder drop moves the dragged selection and refreshes once', async () => {
    const requests = [];
    const refreshes = [];
    const manager = Object.create(SFTPFileManager.prototype);
    const sourceState = filePane(manager, 'sftp-session:shared', {
        path: '/source',
        files: [
            { name: 'report.txt', is_dir: false },
            { name: 'archive', is_dir: true },
        ],
    });
    Object.assign(manager, {
        requestSequence: 0,
        panes: { left: sourceState },
        socket: { emit(event, payload, acknowledgement) {
            requests.push({ event, payload });
            acknowledgement({
                success: true,
                source_id: payload.source_id,
                old_path: payload.old_path,
                new_path: payload.new_path,
                request_id: payload.request_id,
            });
        } },
        refreshPane(pane) { refreshes.push(pane); },
        showNotification() {},
        resolveUploadConflict() { return Promise.resolve('cancel'); },
        t(_key, fallback) { return fallback; },
    });

    const result = await manager.moveSelectedToDirectory(
        'left',
        1,
        [sourceState.files[0]],
    );

    assert.equal(result, 'complete');
    assert.equal(requests.length, 1);
    assert.equal(requests[0].event, 'rename_file');
    assert.equal(requests[0].payload.old_path, '/source/report.txt');
    assert.equal(requests[0].payload.new_path, '/source/archive/report.txt');
    assert.deepEqual(refreshes, ['left']);
});

test('directory drop accepts only writable same-pane sibling folders', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const file = { name: 'report.txt', is_dir: false };
    const directory = { name: 'archive', is_dir: true };
    Object.assign(manager, {
        dragSource: 'left',
        draggedItems: [file],
        panes: {
            left: filePane(manager, 'sftp-session:shared', {
                path: '/source', files: [file, directory],
            }),
        },
    });

    assert.equal(manager.canDropDraggedItemsOnDirectory('left', 1), true);
    assert.equal(manager.canDropDraggedItemsOnDirectory('left', 0), false);
    assert.equal(manager.canDropDraggedItemsOnDirectory('right', 1), false);

    manager.draggedItems = [directory];
    assert.equal(manager.canDropDraggedItemsOnDirectory('left', 1), false);
});

test('same-source move is sequential, never replaces, and refreshes both panes once', async () => {
    const requests = [];
    const refreshes = [];
    const conflictOptions = [];
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        requestSequence: 0,
        socket: { emit(event, payload, acknowledgement) {
            requests.push({ event, payload });
            acknowledgement({
                success: payload.old_path !== '/source/two.txt',
                code: payload.old_path === '/source/two.txt' ? 'CONFLICT' : undefined,
                error: payload.old_path === '/source/two.txt'
                    ? 'A file or folder already exists at the destination.'
                    : undefined,
                source_id: payload.source_id,
                old_path: payload.old_path,
                new_path: payload.new_path,
                request_id: payload.request_id,
            });
        } },
        panes: {
            left: filePane(manager, 'smb-quick:shared', { path: '/source' }),
            right: filePane(manager, 'smb-quick:shared', { path: '/target' }),
        },
        resolveUploadConflict(_details, options) {
            conflictOptions.push(options);
            return Promise.resolve('skip');
        },
        refreshPane(pane) { refreshes.push(pane); },
        showNotification() {},
        t(_key, fallback) { return fallback; },
    });

    const result = await manager.moveSelectedBetweenPanes(
        'left',
        'right',
        [
            { name: 'one.txt', is_dir: false },
            { name: 'two.txt', is_dir: false },
            { name: 'three', is_dir: true },
        ],
    );

    assert.equal(result, 'partial');
    assert.deepEqual(requests.map(request => request.event), [
        'rename_file', 'rename_file', 'rename_file',
    ]);
    assert.equal(requests.every(request => (
        !Object.hasOwn(request.payload, 'replace')
    )), true);
    assert.deepEqual(conflictOptions, [{ allowReplace: false }]);
    assert.deepEqual(refreshes, ['left', 'right']);
});

test('same-source move retains an ephemeral source until every rename finishes', async () => {
    const scenarios = [
        {
            source: fileSource('sftp-quick:quick-a'),
            disconnectEvent: 'quick_disconnect',
            disconnectPayload: { connection_id: 'quick-a' },
        },
        {
            source: fileSource('smb-quick:owned', {
                kind: 'smb', ephemeral: true, protocol: 'SMB 3.1.1',
            }),
            disconnectEvent: 'file_source_disconnect',
            disconnectPayload: { source_id: 'smb-quick:owned' },
        },
    ];

    for (const scenario of scenarios) {
        const manager = Object.create(SFTPFileManager.prototype);
        manager.initializeWorkspaceState();
        const state = filePane(manager, scenario.source.sourceId, {
            source: scenario.source,
            path: '/source',
        });
        const tab = manager.workspace.openTab('left', scenario.source, state);
        manager.syncPaneFromWorkspace('left');
        const renameRequests = [];
        const disconnects = [];
        Object.assign(manager, {
            displayMode: 'modal',
            isOpen: true,
            quickConnections: scenario.source.kind === 'sftp'
                ? [{ connectionId: 'quick-a' }]
                : [],
            smbSources: scenario.source.kind === 'smb' ? [scenario.source] : [],
            socket: { emit(event, payload, acknowledgement) {
                if (event === 'rename_file') {
                    renameRequests.push({ payload, acknowledgement });
                    return;
                }
                disconnects.push([event, payload]);
            } },
            updatePathInput() {}, updatePaneBadge() {}, renderPane() {},
            renderWorkspaceChrome() {}, updateSessionLists() {},
            updateWorkspaceActions() {}, refreshPane() {}, showNotification() {},
            t(_key, fallback) { return fallback; },
        });

        const move = manager.moveItemsWithinSource(
            scenario.source.sourceId,
            '/source',
            '/target',
            [
                { name: 'one.txt', is_dir: false },
                { name: 'two.txt', is_dir: false },
            ],
            ['left'],
        );
        assert.equal(renameRequests.length, 1, scenario.source.sourceId);

        manager.closeSourceTab('left', tab.id);
        assert.deepEqual(disconnects, [], scenario.source.sourceId);

        renameRequests[0].acknowledgement({
            success: true,
            source_id: renameRequests[0].payload.source_id,
            old_path: renameRequests[0].payload.old_path,
            new_path: renameRequests[0].payload.new_path,
            request_id: renameRequests[0].payload.request_id,
        });
        await new Promise(resolve => setImmediate(resolve));
        assert.equal(renameRequests.length, 2, scenario.source.sourceId);
        assert.deepEqual(disconnects, [], scenario.source.sourceId);

        renameRequests[1].acknowledgement({
            success: true,
            source_id: renameRequests[1].payload.source_id,
            old_path: renameRequests[1].payload.old_path,
            new_path: renameRequests[1].payload.new_path,
            request_id: renameRequests[1].payload.request_id,
        });
        assert.equal(await move, 'complete', scenario.source.sourceId);
        assert.deepEqual(disconnects, [[
            scenario.disconnectEvent,
            scenario.disconnectPayload,
        ]], scenario.source.sourceId);
    }
});

test('same-source move stops after a cancelled conflict and refreshes both panes', async () => {
    const requests = [];
    const refreshes = [];
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        requestSequence: 0,
        socket: { emit(event, payload, acknowledgement) {
            requests.push({ event, payload });
            acknowledgement({
                success: false,
                code: 'CONFLICT',
                error: 'A file or folder already exists at the destination.',
                source_id: payload.source_id,
                old_path: payload.old_path,
                new_path: payload.new_path,
                request_id: payload.request_id,
            });
        } },
        panes: {
            left: filePane(manager, 'smb-quick:shared', { path: '/source' }),
            right: filePane(manager, 'smb-quick:shared', { path: '/target' }),
        },
        resolveUploadConflict(_details, options) {
            assert.deepEqual(options, { allowReplace: false });
            return Promise.resolve('cancel');
        },
        refreshPane(pane) { refreshes.push(pane); },
        showNotification() {},
        t(_key, fallback) { return fallback; },
    });

    const result = await manager.moveSelectedBetweenPanes(
        'left',
        'right',
        [
            { name: 'one.txt', is_dir: false },
            { name: 'two.txt', is_dir: false },
        ],
    );

    assert.equal(result, 'cancelled');
    assert.equal(requests.length, 1);
    assert.deepEqual(refreshes, ['left', 'right']);
});

test('same-source move reports an acknowledgement timeout instead of hanging', async () => {
    const notifications = [];
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        requestSequence: 0,
        moveAcknowledgementTimeoutMs: 1,
        socket: { emit() {} },
        panes: {
            left: filePane(manager, 'smb-quick:shared', { path: '/source' }),
            right: filePane(manager, 'smb-quick:shared', { path: '/target' }),
        },
        refreshPane() {},
        showNotification(message, level) {
            notifications.push({ message, level });
        },
        t(_key, fallback) { return fallback; },
    });

    const result = await manager.moveSelectedBetweenPanes(
        'left',
        'right',
        [{ name: 'one.txt', is_dir: false }],
    );

    assert.equal(result, 'error');
    assert.deepEqual(notifications, [
        { message: 'Moving 1 item(s)...', level: 'info' },
        {
            message: 'The move timed out before the server confirmed it. Refresh both folders before retrying. Moved: 0 · Skipped: 0 · Failed: 1 · Not processed: 0',
            level: 'error',
        },
    ]);
});

test('same-source drag advertises a move instead of a copy', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const item = { name: 'report.txt', is_dir: false };
    Object.assign(manager, {
        workspace: {
            layout: 'split',
            getActiveTab() { return {}; },
        },
        panes: {
            left: filePane(manager, 'smb-quick:shared', {
                path: '/source', files: [item], selected: new Set([0]),
            }),
            right: filePane(manager, 'smb-quick:shared', { path: '/target' }),
        },
    });
    const dataTransfer = {
        effectAllowed: '',
        setData() {},
    };

    manager.handleDragStart({ dataTransfer }, 'left', 0);

    assert.equal(dataTransfer.effectAllowed, 'move');
});

test('embedded same-pane drag advertises a move without a second pane', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const item = { name: 'report.txt', is_dir: false };
    manager.panes.left = filePane(manager, 'sftp-session:embedded', {
        path: '/source',
        files: [item, { name: 'archive', is_dir: true }],
        selected: new Set([0]),
    });
    manager.panes.right = manager.createEmptyPaneState();
    Object.assign(manager, {
        displayMode: 'embedded',
        draggedItems: [],
        dragSource: null,
    });
    const dataTransfer = {
        effectAllowed: '',
        setData() {},
    };

    manager.handleDragStart({ dataTransfer }, 'left', 0);

    assert.equal(manager.workspace.layout, 'single');
    assert.equal(dataTransfer.effectAllowed, 'move');
});

test('file checkbox keeps native Tab and Enter keyboard behavior', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        isOpen: true,
        displayMode: 'modal',
        activePane: 'left',
        workspace: { layout: 'split' },
        panes: { left: { selected: new Set([0]) } },
        setActivePane() { assert.fail('Tab switched file areas'); },
        handleItemDblClick() { assert.fail('Enter opened the selected file'); },
    });
    const target = {
        matches(selector) { return selector === '.fm-file-checkbox'; },
        closest(selector) { return selector.includes('button') ? this : null; },
    };

    for (const key of ['Tab', 'Enter']) {
        manager.handleKeyboardShortcut({
            key, ctrlKey: false, target,
            preventDefault() { assert.fail(`${key} native behavior was blocked`); },
        });
    }
});

test('file checkbox markup is keyboard accessible and double click never opens the item', () => {
    const previousDocument = global.document;
    let rendered = '';
    const container = {
        set innerHTML(value) { rendered = value; },
        get innerHTML() { return rendered; },
        querySelectorAll() { return []; },
    };
    global.document = {
        getElementById(id) { return id === 'fmLeftList' ? container : null; },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    let opened = false;
    Object.assign(manager, {
        panes: {
            left: {
                source: fileSource('sftp-session:session-a'), path: '/', selected: new Set(),
                files: [{ name: 'readme.txt', is_dir: false, size: 1 }],
            },
        },
        workspace: { layout: 'single' },
        displayMode: 'embedded',
        escapeHtml(value) { return String(value); },
        updatePaneStatus() {},
        t(_key, fallback) { return fallback; },
        handleItemDblClick() { opened = true; },
    });

    try {
        manager.renderPane('left');
        manager.handleItemDoubleClickEvent({
            target: { closest(selector) { return selector === '.fm-file-checkbox' ? this : null; } },
            preventDefault() {}, stopPropagation() {},
        }, 'left', 0);
    } finally {
        global.document = previousDocument;
    }

    assert.match(rendered, /<button[^>]+class="fm-file-checkbox material-icons"/);
    assert.match(rendered, /role="checkbox"[^>]+aria-checked="false"/);
    assert.equal(opened, false);
});

test('coarse pointers use touch activation instead of native file dragging', () => {
    const previousMatchMedia = global.window.matchMedia;
    const manager = Object.create(SFTPFileManager.prototype);

    try {
        global.window.matchMedia = query => ({
            matches: query === '(pointer: coarse)',
        });
        assert.equal(manager.supportsNativeFileDrag(), false);

        global.window.matchMedia = () => ({ matches: false });
        assert.equal(manager.supportsNativeFileDrag(), true);
    } finally {
        if (previousMatchMedia === undefined) delete global.window.matchMedia;
        else global.window.matchMedia = previousMatchMedia;
    }
});

test('touch taps open folders while files and checkboxes remain selectable', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const opened = [];
    const state = {
        selected: new Set(),
        lastSelected: -1,
        files: [
            { name: 'archive', is_dir: true },
            { name: 'report.txt', is_dir: false },
        ],
    };
    Object.assign(manager, {
        activePane: 'left',
        displayMode: 'embedded',
        panes: { left: state },
        setActivePane() {},
        updateSelectionVisual() {},
        handleItemDblClick(pane, index) { opened.push([pane, index]); },
    });
    const rowEvent = {
        target: { closest() { return null; } },
        preventDefault() {},
        stopPropagation() {},
    };

    manager.handleTouchItemTap(rowEvent, 'left', 0);
    assert.deepEqual(opened, [['left', 0]]);
    assert.deepEqual([...state.selected], []);

    manager.handleTouchItemTap(rowEvent, 'left', 1);
    assert.deepEqual([...state.selected], [1]);

    const checkboxEvent = {
        target: {
            closest(selector) {
                return selector === '.fm-file-checkbox' ? this : null;
            },
        },
        stopPropagation() {},
    };
    manager.handleTouchItemTap(checkboxEvent, 'left', 0);
    assert.deepEqual([...state.selected].sort(), [0, 1]);
});

test('an empty non-root folder still renders the parent directory action', () => {
    const previousDocument = global.document;
    let rendered = '';
    const container = {
        set innerHTML(value) { rendered = value; },
        get innerHTML() { return rendered; },
        querySelectorAll() { return []; },
    };
    global.document = {
        getElementById(id) { return id === 'fmLeftList' ? container : null; },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        panes: {
            left: {
                source: fileSource('smb-quick:share'), path: '/empty',
                selected: new Set(), files: [],
            },
        },
        workspace: { layout: 'single' },
        displayMode: 'modal',
        escapeHtml(value) { return String(value); },
        updatePaneStatus() {},
        t(_key, fallback) { return fallback; },
    });

    try {
        manager.renderPane('left');
    } finally {
        global.document = previousDocument;
    }

    assert.match(rendered, /data-type="parent"/);
    assert.match(rendered, /<div class="fm-file-name">\.\.<\/div>/);
    assert.match(rendered, /Empty directory/);
});

test('embedded drag and drop uses the existing directory upload path', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const folder = { isDirectory: true, isFile: false };
    let uploaded;
    Object.assign(manager, {
        displayMode: 'embedded',
        panes: {
            left: { source: fileSource('sftp-session:session-a'), path: '/srv' },
        },
        draggedItems: [], dragSource: null,
        uploadDesktopItemsToSSH(entries, target) { uploaded = { entries, target }; },
    });

    manager.handleDrop({
        dataTransfer: {
            files: [],
            items: [{ kind: 'file', webkitGetAsEntry: () => folder }],
        },
    }, 'left');

    assert.deepEqual(uploaded.entries, [folder]);
    assert.equal(uploaded.target, manager.panes.left);
});

test('the full modal suspends embedded Files and restores it when closed', async () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    let closed = 0;
    let shown = 0;
    let hidden = 0;
    let dispatched = 0;
    let restored = null;
    const embeddedContainer = {};
    const embeddedSession = {
        id: 'session-a', username: 'ops', host: 'edge.example', port: 22, connected: true,
    };
    Object.assign(manager, {
        displayMode: 'embedded', isOpen: true, embeddedContainer,
        availableSessions: [embeddedSession],
        panes: {
            left: { source: fileSource('sftp-session:session-a'), path: '/', selected: new Set() },
            right: { source: null, path: '/', selected: new Set() },
        },
        modal: { style: {}, classList: classList() },
        closeEmbedded() { closed += 1; this.displayMode = 'closed'; this.isOpen = false; },
        suspendEmbedded() {
            this.suspendedEmbeddedTarget = {
                container: this.embeddedContainer,
                sessionId: this.embeddedTarget?.sessionId || 'session-a',
                session: this.availableSessions[0],
            };
            this.displayMode = 'closed';
            this.isOpen = false;
        },
        openEmbedded(container, sessionId, session) {
            restored = { container, sessionId, session };
            this.displayMode = 'embedded';
            this.isOpen = true;
            return Promise.resolve(true);
        },
        updateSessionLists() {}, restoreLastSources() {}, applyTranslations() {},
        loadWorkspaceProfiles() {}, updatePathInput() {}, updatePaneBadge() {}, renderPane() {},
        renderWorkspaceChrome() {}, openSourceLauncher() {}, closeSourceLauncher() {},
        closeContextMenu() {},
        isMobile() { return false; }, setActivePane() {}, updateMobilePaneTabs() {},
    });
    global.window.ModalManager = {
        open() { shown += 1; },
        close() { hidden += 1; },
    };
    global.window.dispatchEvent = () => { dispatched += 1; };
    const originalGetElementById = global.document.getElementById;
    global.document.getElementById = () => ({ style: {}, classList: classList(), value: '', setAttribute() {} });

    manager.open();

    assert.equal(closed, 0);
    assert.equal(dispatched, 0);
    assert.equal(shown, 1);
    assert.equal(manager.displayMode, 'modal');
    manager.close();
    await Promise.resolve();

    assert.equal(hidden, 1);
    assert.deepEqual(restored, {
        container: embeddedContainer,
        sessionId: 'session-a',
        session: embeddedSession,
    });
    assert.equal(manager.displayMode, 'embedded');
    global.document.getElementById = originalGetElementById;
    delete global.window.ModalManager;
});

test('manual embedded close cancels a pending restore while the modal is open', () => {
    const target = { container: {}, sessionId: 'session-a', session: { id: 'session-a' } };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        displayMode: 'modal',
        embeddedTarget: target,
        suspendedEmbeddedTarget: target,
    });

    manager.closeEmbedded();

    assert.equal(manager.embeddedTarget, null);
    assert.equal(manager.suspendedEmbeddedTarget, null);
    assert.equal(manager.displayMode, 'modal');
});

test('active session changes replace the pending embedded restore target', async () => {
    const container = {};
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        displayMode: 'modal',
        embeddedTarget: null,
        suspendedEmbeddedTarget: {
            container, sessionId: 'session-a', session: { id: 'session-a' },
        },
    });

    const followed = await manager.followEmbedded('session-b', {
        username: 'deploy', host: 'next.example', port: 2222, connected: true,
    });

    assert.equal(followed, true);
    assert.deepEqual(manager.suspendedEmbeddedTarget, {
        container,
        sessionId: 'session-b',
        session: {
            id: 'session-b', username: 'deploy', host: 'next.example', port: 2222, connected: true,
        },
    });
    assert.equal(manager.embeddedTarget, manager.suspendedEmbeddedTarget);
});

test('disconnect cancels only the matching pending embedded restore target', () => {
    const target = { container: {}, sessionId: 'session-a', session: { id: 'session-a' } };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        displayMode: 'modal',
        embeddedTarget: target,
        suspendedEmbeddedTarget: target,
    });

    manager.handleEmbeddedDisconnect('session-b');
    assert.equal(manager.suspendedEmbeddedTarget, target);

    manager.handleEmbeddedDisconnect('session-a');
    assert.equal(manager.embeddedTarget, null);
    assert.equal(manager.suspendedEmbeddedTarget, null);
});

test('generic transfer failures are localized before entering the queue', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    let finalized;
    manager.t = (key, fallback) => (
        key === 'fm.transferUnavailable' ? 'Transfer nicht verfügbar' : fallback
    );
    manager.finalizeTransferById = (...args) => { finalized = args; };

    manager.failTransferById('transfer-1', 'Transfer unavailable');

    assert.deepEqual(finalized, [
        'transfer-1',
        'error',
        'Transfer nicht verfügbar',
    ]);
});

test('mobile uploads use tokenized transfers with joined target paths', () => {
    const files = [
        { name: 'first report.txt', size: 12 },
        { name: 'archive.zip', size: 345 },
    ];
    const joinCalls = [];
    const uploadRequests = [];
    const queued = [];
    const notifications = [];
    let fetchCalls = 0;
    const previousFetch = global.fetch;
    const previousDocument = global.document;
    global.fetch = () => {
        fetchCalls += 1;
        return new Promise(() => {});
    };
    global.document = { querySelector: () => null };

    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        activePane: 'left',
        panes: {
            left: {
                source: fileSource('sftp-session:mobile-session'),
                path: '/incoming/reports',
            },
        },
        getTransferClient: () => ({
            uploadFile(file, remotePath, sourceId) {
                uploadRequests.push({ file, remotePath, sourceId });
                return `mobile-${file.name}`;
            },
        }),
        joinPath(basePath, filename) {
            joinCalls.push({ basePath, filename });
            return `/joined${basePath}/${filename}`;
        },
        queueTransfer(transfer) { queued.push(transfer); },
        showUploadProgress() {},
        showNotification(...args) { notifications.push(args); },
        t(_key, fallback) { return fallback; },
    });
    const input = { files, value: 'selected', click() {} };
    manager.openUploadPicker(input);

    try {
        manager.handleMobileUpload({ target: input });
    } finally {
        global.fetch = previousFetch;
        global.document = previousDocument;
    }

    assert.deepEqual(uploadRequests, [
        { file: files[0], remotePath: '/joined/incoming/reports/first report.txt', sourceId: 'sftp-session:mobile-session' },
        { file: files[1], remotePath: '/joined/incoming/reports/archive.zip', sourceId: 'sftp-session:mobile-session' },
    ]);
    assert.deepEqual(joinCalls, [
        { basePath: '/incoming/reports', filename: 'first report.txt' },
        { basePath: '/incoming/reports', filename: 'archive.zip' },
    ]);
    assert.equal(queued.length, 2);
    assert.equal(queued[0].id, 'mobile-first report.txt');
    assert.equal(queued[0].sourceId, 'sftp-session:mobile-session');
    assert.equal(queued[0].batchId, queued[1].batchId);
    assert.equal(typeof queued[0].batchId, 'string');
    assert.notEqual(queued[0].batchId, '');
    assert.equal(queued[1].id, 'mobile-archive.zip');
    assert.equal(queued[1].sourceId, 'sftp-session:mobile-session');
    // The upload box reports progress, as for dropped files; no extra toast.
    assert.deepEqual(notifications, []);
    assert.equal(fetchCalls, 0);
    assert.equal(input.value, '');
});

test('remote filenames never enter attributes even when they contain quote and event text', () => {
    const previousDocument = global.document;
    let rendered = '';
    const container = {
        set innerHTML(value) { rendered = value; },
        get innerHTML() { return rendered; },
        querySelectorAll() { return []; },
    };
    global.document = {
        getElementById(id) { return id === 'fmLeftList' ? container : null; },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        panes: {
            left: {
                source: fileSource('sftp-session:session-a'), path: '/', selected: new Set(),
                files: [{
                    name: 'quote" onmouseover="globalThis.injected=1',
                    is_dir: false, size: 1, permissions: '-rw-------',
                }],
            },
        },
        workspace: { layout: 'single' },
        displayMode: 'embedded',
        updatePaneStatus() {},
        t(_key, fallback) { return fallback; },
    });

    try {
        manager.renderPane('left');
    } finally {
        global.document = previousDocument;
    }

    assert.equal(rendered.includes('data-name='), false);
    assert.equal(/<div class="fm-file-item[^>]*\sonmouseover=/i.test(rendered), false);
    assert.equal(rendered.includes('quote&quot; onmouseover=&quot;globalThis.injected=1'), true);
});

test('SFTP socket setup leaves upload progress and terminal state to BinaryTransferClient', () => {
    const registered = [];
    const manager = Object.create(SFTPFileManager.prototype);
    manager.socket = { on(event) { registered.push(event); } };

    manager.setupSocketListeners();

    assert.equal(registered.includes('file_progress'), false);
    assert.equal(registered.includes('file_complete'), false);
});

test('directory creation events do not refresh panes in the middle of an upload batch', () => {
    const listeners = {};
    let refreshes = 0;
    let notifications = 0;
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket: { on(event, callback) { listeners[event] = callback; } },
        uploadBatches: new Map([['batch', {}]]),
        pendingOperationRequests: new Map([
            ['upload:create:1', {
                sourceId: 'sftp-session:upload', operation: 'create_directory',
            }],
            ['manual:create:2', {
                sourceId: 'sftp-session:manual', operation: 'create_directory',
            }],
        ]),
        refreshSource() { refreshes += 1; },
        showNotification() { notifications += 1; },
        t(_key, fallback) { return fallback; },
    });
    manager.setupSocketListeners();

    listeners.directory_created({
        source_id: 'sftp-session:upload', request_id: 'upload:create:1',
        path: '/incoming/reports',
    });
    assert.equal(refreshes, 0);
    assert.equal(notifications, 0);

    manager.uploadBatches.clear();
    listeners.directory_created({
        source_id: 'sftp-session:manual', request_id: 'manual:create:2',
        path: '/manual-folder',
    });
    assert.equal(refreshes, 1);
    assert.equal(notifications, 1);
});

test('mutation responses must match both source and request before changing UI', () => {
    const listeners = {};
    let refreshes = 0;
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket: { on(event, callback) { listeners[event] = callback; } },
        uploadBatches: new Map(),
        pendingOperationRequests: new Map([['workspace:rename:1', {
            sourceId: 'sftp-session:current', operation: 'rename_file',
        }]]),
        refreshSource() { refreshes += 1; },
        showNotification() {},
        t(_key, fallback) { return fallback; },
    });
    manager.setupSocketListeners();

    listeners.file_renamed({
        source_id: 'sftp-session:stale', request_id: 'workspace:rename:1',
    });
    listeners.file_renamed({
        source_id: 'sftp-session:current', request_id: 'workspace:rename:stale',
    });
    assert.equal(refreshes, 0);

    listeners.file_renamed({
        source_id: 'sftp-session:current', request_id: 'workspace:rename:1',
    });
    assert.equal(refreshes, 1);
    assert.equal(manager.pendingOperationRequests.size, 0);
});

test('upload batch finishes on complete error and cancel then refreshes its session pane once', async () => {
    const listeners = {};
    const refreshed = [];
    const client = { on(event, callback) { listeners[event] = callback; } };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket: {},
        transferClient: null,
        transferQueue: [],
        activeTransfers: new Map(),
        isTransferring: false,
        panes: {
            left: { source: fileSource('sftp-session:batch-session') },
            right: { source: fileSource('sftp-session:other-session') },
        },
        renderTransferQueue() {},
        processTransferQueue() {},
        showUploadProgress() {},
        showUploadComplete() {},
        createTransferClient: () => client,
        refreshPane(pane) { refreshed.push(pane); },
    });
    manager.getTransferClient();
    const batch = manager.startUploadBatch(3, 'sftp-session:batch-session');
    manager.queueTransfer({ id: 'done', type: 'upload', sourceId: 'sftp-session:batch-session', batchId: batch.id });
    manager.queueTransfer({ id: 'failed', type: 'upload', sourceId: 'sftp-session:batch-session', batchId: batch.id });
    manager.queueTransfer({ id: 'cancelled', type: 'upload', sourceId: 'sftp-session:batch-session', batchId: batch.id });

    listeners.complete({ transferId: 'done' });
    listeners.error({ transferId: 'failed', error: 'no space' });
    await Promise.resolve();
    assert.deepEqual(refreshed, []);
    assert.equal(batch.completed, 2);

    listeners.cancel({ transferId: 'cancelled' });
    await Promise.resolve();
    await Promise.resolve();

    assert.equal(batch.completed, 3);
    assert.equal(batch.succeeded, 1);
    assert.equal(batch.failed, 1);
    assert.equal(batch.cancelled, 1);
    assert.equal(manager.currentUploadBatch, null);
    assert.deepEqual(refreshed, ['left']);
});

test('upload completion refreshes its original tab after another tab becomes active', async () => {
    const emitted = [];
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const destinationState = filePane(manager, 'sftp-session:upload-session', {
        path: '/srv/upload',
    });
    manager.workspace.openTab(
        'left', fileSource('sftp-session:upload-session', { label: 'Upload' }),
        destinationState,
    );
    manager.workspace.openTab(
        'left', fileSource('sftp-session:other-session', { label: 'Other' }),
        filePane(manager, 'sftp-session:other-session', { path: '/srv/other' }),
    );
    manager.syncPaneFromWorkspace('left');
    Object.assign(manager, {
        displayMode: 'modal',
        isOpen: true,
        requestSequence: 0,
        socket: { emit(event, payload) { emitted.push({ event, payload }); } },
        showUploadProgress() {},
        showUploadComplete() {},
    });

    const batch = manager.startUploadBatch(1, 'sftp-session:upload-session', destinationState);
    manager.recordUploadTerminal({
        type: 'upload',
        sourceId: 'sftp-session:upload-session',
        batchId: batch.id,
    }, 'complete');
    await Promise.resolve();
    await Promise.resolve();

    assert.equal(manager.workspace.getActiveTab('left').paneState.path, '/srv/other');
    assert.deepEqual(emitted, [{
        event: 'list_directory',
        payload: {
            source_id: 'sftp-session:upload-session',
            remote_path: '/srv/upload',
            request_id: 'left:directory:1',
            cursor: 0,
        },
    }]);
    assert.equal(destinationState.loading, true);
});

test('upload completion refreshes and caches its original tab while the workspace is closed', async () => {
    const emitted = [];
    const listeners = {};
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const destinationState = filePane(manager, 'sftp-session:upload-session', {
        path: '/srv/upload',
        files: [{ name: 'old.txt' }],
    });
    manager.workspace.openTab(
        'left', fileSource('sftp-session:upload-session', { label: 'Upload' }),
        destinationState,
    );
    manager.workspace.openTab(
        'left', fileSource('sftp-session:other-session', { label: 'Other' }),
        filePane(manager, 'sftp-session:other-session', { path: '/srv/other' }),
    );
    manager.syncPaneFromWorkspace('left');
    Object.assign(manager, {
        displayMode: 'closed',
        isOpen: false,
        requestSequence: 0,
        socket: {
            emit(event, payload) { emitted.push({ event, payload }); },
            on(event, callback) { listeners[event] = callback; },
        },
        showUploadProgress() {},
        showUploadComplete() {},
        showNotification() {},
    });
    manager.setupSocketListeners();

    const batch = manager.startUploadBatch(1, 'sftp-session:upload-session', destinationState);
    manager.recordUploadTerminal({
        type: 'upload',
        sourceId: 'sftp-session:upload-session',
        batchId: batch.id,
    }, 'complete');
    await Promise.resolve();
    await Promise.resolve();

    assert.deepEqual(emitted, [{
        event: 'list_directory',
        payload: {
            source_id: 'sftp-session:upload-session',
            remote_path: '/srv/upload',
            request_id: 'left:directory:1',
            cursor: 0,
        },
    }]);

    listeners.directory_listing({
        source_id: 'sftp-session:upload-session',
        request_id: 'left:directory:1',
        path: '/srv/upload',
        files: [{ name: 'new.txt' }],
    });

    assert.deepEqual(destinationState.files, [{ name: 'new.txt' }]);
    assert.equal(destinationState.loading, false);
    assert.equal(destinationState.pendingDirectoryRequestId, null);
});

test('directory upload batches consume every readEntries page before fixing the total', async () => {
    const uploaded = [];
    let batchTotal;
    const fileEntries = [
        { name: 'first.txt', isFile: true, isDirectory: false, file(callback) { callback({ name: this.name }); } },
        { name: 'second.txt', isFile: true, isDirectory: false, file(callback) { callback({ name: this.name }); } },
    ];
    const directory = {
        name: 'reports',
        isFile: false,
        isDirectory: true,
        createReader() {
            let page = 0;
            return {
                readEntries(resolve) {
                    resolve(page < fileEntries.length ? [fileEntries[page++]] : []);
                },
            };
        },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket: { emit(_event, _payload, ack) { ack({ success: true }); } },
        t: (_key, fallback) => fallback,
        updateWorkspaceActions() {},
        processTransferQueue() {},
        joinPath(base, name) { return `${base}/${name}`; },
        startUploadBatch(total) {
            batchTotal = total;
            return { id: 'paged-batch' };
        },
        uploadSingleFileToSSH(file, basePath, sourceId, batchId) {
            uploaded.push({ name: file.name, basePath, sourceId, batchId });
        },
    });

    await manager.uploadDesktopItemsToSSH(
        [directory],
        { source: fileSource('sftp-session:paged-session'), path: '/incoming' },
    );

    assert.equal(batchTotal, 2);
    assert.deepEqual(uploaded.map(item => item.name), ['first.txt', 'second.txt']);
    assert.equal(uploaded.every(item => item.batchId === 'paged-batch'), true);
});

test('upload batch presentation never reports a failed batch as complete', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.t = (_key, fallback) => fallback;

    assert.deepEqual(manager.uploadBatchPresentation({
        total: 1, succeeded: 0, failed: 1, cancelled: 0,
    }), {
        state: 'error',
        icon: 'error',
        heading: 'Upload failed',
        details: '0 / 1 files uploaded · 1 Failed',
    });
    assert.deepEqual(manager.uploadBatchPresentation({
        total: 3, succeeded: 2, failed: 1, cancelled: 0,
    }), {
        state: 'error',
        icon: 'error',
        heading: 'Upload finished with issues',
        details: '2 / 3 files uploaded · 1 Failed',
    });
    // The cause of the first failure is part of the summary.
    assert.deepEqual(manager.uploadBatchPresentation({
        total: 1, succeeded: 0, failed: 1, cancelled: 0,
        firstError: 'The destination is read-only. Nothing was written.',
    }), {
        state: 'error',
        icon: 'error',
        heading: 'Upload failed',
        details: '0 / 1 files uploaded · 1 Failed',
        cause: 'The destination is read-only. Nothing was written.',
    });
});

test('upload batch keeps the cause of its first failure', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.t = (_key, fallback) => fallback;
    manager.showUploadProgress = () => {};
    manager.showUploadComplete = () => {};
    manager.scheduleUploadRefresh = () => {};
    const batch = { id: 'b', total: 2, completed: 0, succeeded: 0, failed: 0, cancelled: 0 };
    manager.uploadBatches = new Map([['b', batch]]);
    manager.recordUploadTerminal({ type: 'upload', batchId: 'b', error: 'first cause' }, 'error');
    manager.recordUploadTerminal({ type: 'upload', batchId: 'b', error: 'second cause' }, 'error');
    assert.equal(batch.firstError, 'first cause');
    assert.equal(manager.uploadBatchPresentation(batch).cause, 'first cause');
});

test('default transfer client uses the shared per-socket coordinator', () => {
    const previousClient = global.BinaryTransferClient;
    const socket = {};
    const listeners = [];
    const shared = { on(event) { listeners.push(event); } };
    let receivedSocket;
    global.BinaryTransferClient = {
        forSocket(value) {
            receivedSocket = value;
            return shared;
        },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket,
        transferClient: null,
        transferQueue: [],
        activeTransfers: new Map(),
        renderTransferQueue() {},
    });

    try {
        assert.equal(manager.getTransferClient(), shared);
    } finally {
        global.BinaryTransferClient = previousClient;
    }

    assert.equal(receivedSocket, socket);
    assert.deepEqual(listeners, [
        'progress', 'complete', 'error', 'cancelling', 'cancel', 'skip',
    ]);
});

test('client events advance two queue entries and report byte progress by id', () => {
    const listeners = {};
    const client = {
        on(event, callback) { listeners[event] = callback; },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket: {},
        transferClient: null,
        transferQueue: [],
        activeTransfers: new Map(),
        isTransferring: false,
        renderTransferQueue() {},
        refreshBothPanes() {},
        createTransferClient: () => client,
    });

    manager.getTransferClient();
    manager.queueTransfer({ id: 'first', type: 'upload', filename: 'one.bin', size: 10 });
    manager.queueTransfer({ id: 'second', type: 'upload', filename: 'two.bin', size: 20 });
    listeners.progress({ transferId: 'first', transferred: 4, total: 10, percent: 40 });
    assert.equal(manager.transferQueue[0].transferred, 4);
    assert.equal(manager.transferQueue[0].progress, 40);

    listeners.complete({ transferId: 'first' });
    manager.processTransferQueue();
    assert.equal(manager.transferQueue[0].status, 'complete');
    assert.equal(manager.transferQueue[1].status, 'active');

    listeners.error({ transferId: 'second', error: 'failed' });
    assert.equal(manager.transferQueue[1].status, 'error');
    assert.equal(manager.isTransferring, false);
    assert.equal(manager.activeTransfers.size, 0);
});

test('failed transfer row renders a localized visible and accessible reason', () => {
    const previousDocument = global.document;
    const queue = { innerHTML: '' };
    const badge = { textContent: '', style: {} };
    global.document = {
        getElementById(id) {
            return { fmQueueList: queue, fmQueueBadge: badge }[id] || null;
        },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        transferQueue: [{
            id: 'failed-upload',
            type: 'upload',
            filename: 'report.txt',
            status: 'error',
            progress: 0,
            error: 'No write permission for the destination.',
            errorCode: 'PERMISSION_DENIED',
            retryable: false,
        }],
        t(key, fallback) {
            if (key === 'transfer.error.PERMISSION_DENIED') {
                return 'No write permission for the destination.';
            }
            return fallback;
        },
        escapeHtml(value) { return String(value); },
    });

    try {
        manager.renderTransferQueue();
    } finally {
        global.document = previousDocument;
    }

    assert.match(queue.innerHTML, />Failed</);
    assert.match(queue.innerHTML, /fm-transfer-error/);
    assert.match(queue.innerHTML, /No write permission for the destination\./);
    assert.match(queue.innerHTML, /title="No write permission for the destination\."/);
});

test('structured client failure reaches the queue without losing its code', () => {
    const listeners = {};
    const client = { on(event, callback) { listeners[event] = callback; } };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket: {},
        transferClient: null,
        transferQueue: [],
        activeTransfers: new Map(),
        isTransferring: false,
        renderTransferQueue() {},
        createTransferClient: () => client,
        t(_key, fallback) { return fallback; },
    });

    manager.getTransferClient();
    manager.queueTransfer({
        id: 'failed-upload', type: 'upload', filename: 'report.txt', size: 7,
    });
    listeners.error({
        transferId: 'failed-upload',
        error: 'No write permission for the destination.',
        errorCode: 'PERMISSION_DENIED',
        retryable: false,
    });

    assert.equal(manager.transferQueue[0].status, 'error');
    assert.equal(manager.transferQueue[0].errorCode, 'PERMISSION_DENIED');
    assert.equal(
        manager.transferQueue[0].error,
        'No write permission for the destination.',
    );
    assert.equal(manager.transferQueue[0].retryable, false);
});

test('a terminal event for a pending entry does not release the active queue entry', () => {
    const listeners = {};
    const client = {
        on(event, callback) { listeners[event] = callback; },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket: {},
        transferClient: null,
        transferQueue: [],
        activeTransfers: new Map(),
        isTransferring: false,
        renderTransferQueue() {},
        refreshBothPanes() {},
        createTransferClient: () => client,
    });

    manager.getTransferClient();
    manager.queueTransfer({ id: 'first', type: 'upload', filename: 'one.bin', size: 10 });
    manager.queueTransfer({ id: 'second', type: 'upload', filename: 'two.bin', size: 20 });

    listeners.complete({ transferId: 'second' });

    assert.equal(manager.transferQueue[0].status, 'active');
    assert.equal(manager.transferQueue[1].status, 'complete');
    assert.equal(manager.isTransferring, true);
    assert.equal(manager.activeTransfers.has('first'), true);
});

test('a cancellation updates its own queue entry without releasing another active transfer', () => {
    const listeners = {};
    const client = {
        on(event, callback) { listeners[event] = callback; },
    };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket: {},
        transferClient: null,
        transferQueue: [],
        activeTransfers: new Map(),
        isTransferring: false,
        renderTransferQueue() {},
        refreshBothPanes() {},
        createTransferClient: () => client,
    });

    manager.getTransferClient();
    manager.queueTransfer({ id: 'first', type: 'upload', filename: 'one.bin', size: 10 });
    manager.queueTransfer({ id: 'second', type: 'upload', filename: 'two.bin', size: 20 });

    listeners.cancel({ transferId: 'second' });

    assert.equal(manager.transferQueue[0].status, 'active');
    assert.equal(manager.transferQueue[1].status, 'cancelled');
    assert.equal(manager.isTransferring, true);
    assert.equal(manager.activeTransfers.has('first'), true);
});

test('folder downloads queue the HTTP transfer id without a binary socket event', () => {
    let requested;
    let queued;
    const socketEvents = [];
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket: { emit(event) { socketEvents.push(event); } },
        getTransferClient: () => ({
            downloadFolder(path, sourceId) {
                requested = { path, sourceId };
                return 'folder-local-id';
            },
        }),
        queueTransfer(transfer) { queued = transfer; },
        showNotification() {},
        t(_key, fallback) { return fallback; },
    });

    manager.downloadFolderToBrowser('sftp-session:session', '/remote/reports', 'reports');

    assert.deepEqual(requested, { path: '/remote/reports', sourceId: 'sftp-session:session' });
    assert.equal(queued.id, 'folder-local-id');
    assert.equal(queued.sourceId, 'sftp-session:session');
    assert.equal(socketEvents.includes('download_folder_binary'), false);
});

test('server copies queue the server-owned cancellable transfer id', async () => {
    let request;
    let queued;
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket: { emit(event, payload, ack) {
            request = { event, payload };
            ack({
                success: true,
                transfer_id: 'server-transfer-id',
                source_id: payload.source_id,
                destination_source_id: payload.destination_source_id,
                request_id: payload.request_id,
            });
        } },
        queueTransfer(transfer) { queued = transfer; },
        showNotification() {},
        t(_key, fallback) { return fallback; },
    });

    const terminal = manager.transferSSHtoSSH(
        '/source/file.bin', filePane(manager, 'sftp-session:source-session'),
        '/target/file.bin', filePane(manager, 'sftp-session:target-session'),
        { name: 'file.bin', is_dir: false, size: 10 },
    );
    await Promise.resolve();

    assert.equal(request.event, 'transfer_server_to_server');
    assert.equal(request.payload.transfer_id, undefined);
    assert.equal(queued.id, 'server-transfer-id');
    assert.deepEqual(queued.sourceIds, [
        'sftp-session:source-session', 'sftp-session:target-session',
    ]);
    manager.resolveS2STerminal('server-transfer-id', 'complete');
    await terminal;
});

test('new server copies join the visible queue and start after earlier work is terminal', async () => {
    const requests = [];
    const flushAsync = () => new Promise(resolve => setImmediate(resolve));
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    Object.assign(manager, {
        activePane: 'left',
        panes: {
            left: {
                source: fileSource('sftp-session:source-session'), path: '/source',
                files: [
                    { name: 'first.bin', is_dir: false, size: 1 },
                    { name: 'second.bin', is_dir: false, size: 2 },
                    { name: 'third.bin', is_dir: false, size: 3 },
                    { name: 'fourth.bin', is_dir: false, size: 4 },
                ],
                selected: new Set([0, 1, 2]),
            },
            right: {
                source: fileSource('sftp-session:target-session'), path: '/target',
                files: [], selected: new Set(),
            },
        },
        transferQueue: [],
        activeTransfers: new Map(),
        isTransferring: false,
        socket: {
            emit(event, payload, acknowledgement) {
                assert.equal(event, 'transfer_server_to_server');
                const id = `server-${requests.length + 1}`;
                requests.push({ id, sourcePath: payload.source_path });
                acknowledgement({
                    success: true,
                    transfer_id: id,
                    source_id: payload.source_id,
                    destination_source_id: payload.destination_source_id,
                    request_id: payload.request_id,
                });
            },
        },
        renderTransferQueue() {},
        processTransferQueue: SFTPFileManager.prototype.processTransferQueue,
        showNotification() {},
        t(_key, fallback) { return fallback; },
    });
    manager.workspace.openTab(
        'left', fileSource('sftp-session:source-session'), manager.panes.left,
    );
    manager.workspace.openTab(
        'right', fileSource('sftp-session:target-session'), manager.panes.right,
    );
    manager.workspace.setLayout('split');

    const execution = manager.executeTransfer();
    await flushAsync();
    assert.deepEqual(requests.map(request => request.sourcePath), ['/source/first.bin']);
    manager.panes.left.selected = new Set([3]);
    const queued = await manager.executeTransfer();
    assert.equal(queued, 'queued');
    assert.deepEqual(requests.map(request => request.sourcePath), ['/source/first.bin']);
    assert.deepEqual(manager.transferQueue.map(transfer => transfer.status), [
        'active', 'pending', 'pending', 'pending',
    ]);

    manager.completeS2STransfer({ transfer_id: 'server-1' });
    await flushAsync();
    assert.deepEqual(requests.map(request => request.sourcePath), [
        '/source/first.bin', '/source/second.bin',
    ]);

    manager.failS2STransfer({
        transfer_id: 'server-2',
        error: 'Permission denied for this file operation.',
        error_code: 'PERMISSION_DENIED',
        retryable: false,
    });
    await flushAsync();
    assert.deepEqual(requests.map(request => request.sourcePath), [
        '/source/first.bin', '/source/second.bin', '/source/third.bin',
    ]);

    manager.cancelTransferById('server-3');
    await flushAsync();
    assert.deepEqual(requests.map(request => request.sourcePath), [
        '/source/first.bin', '/source/second.bin', '/source/third.bin',
        '/source/fourth.bin',
    ]);

    manager.completeS2STransfer({ transfer_id: 'server-4' });
    await execution;
    assert.deepEqual(manager.transferQueue.map(transfer => transfer.status), [
        'complete', 'error', 'cancelled', 'complete',
    ]);
    assert.equal(manager.transferQueue[1].errorCode, 'PERMISSION_DENIED');
    assert.equal(
        manager.transferQueue[1].error,
        'Permission denied for this file operation.',
    );
});

test('server copy conflict cancellation reports a batch cancellation', async () => {
    const queuedTransfer = {
        id: 'queued-copy',
        type: 's2s-queued',
        status: 'pending',
        batchId: 'batch-a',
        sourceIds: ['sftp-session:source', 'sftp-session:target'],
    };
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        transferQueue: [queuedTransfer],
        activeTransfers: new Map(),
        isTransferring: false,
        pendingS2SRequests: new Map(),
        s2sEarlyTerminals: new Map(),
        s2sTerminalWaiters: new Map(),
        requestSequence: 0,
        socket: {
            emit(event, payload, acknowledgement) {
                assert.equal(event, 'transfer_server_to_server');
                const context = {
                    transfer_id: 'server-copy',
                    source_id: payload.source_id,
                    destination_source_id: payload.destination_source_id,
                    request_id: payload.request_id,
                };
                manager.failS2STransfer({
                    ...context,
                    error: 'A file or folder already exists at the destination.',
                    error_code: 'CONFLICT',
                    retryable: false,
                });
                acknowledgement({ success: true, ...context });
            },
        },
        recordUploadTerminal() {},
        releaseTransferSources() {},
        flushPendingQuickDisconnects() {},
        renderTransferQueue() {},
        processTransferQueue() {},
        showNotification() {},
        resolveUploadConflict() { return Promise.resolve('cancel'); },
        t(_key, fallback) { return fallback; },
    });

    const result = await manager.transferSSHtoSSH(
        '/source/report.txt',
        filePane(manager, 'sftp-session:source'),
        '/target/report.txt',
        filePane(manager, 'sftp-session:target'),
        { name: 'report.txt', is_dir: false, size: 10 },
        'error',
        queuedTransfer,
    );

    assert.equal(result, 'batch-cancelled');
    assert.equal(queuedTransfer.status, 'cancelled');
});

test('batch cancellation skips its remaining server copies but preserves later batches', async () => {
    const started = [];
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        transferQueue: [
            {
                id: 'batch-a-1', type: 's2s-queued', status: 'pending',
                batchId: 'batch-a', sourceIds: [],
            },
            {
                id: 'batch-a-2', type: 's2s-queued', status: 'pending',
                batchId: 'batch-a', sourceIds: [],
            },
            {
                id: 'batch-b-1', type: 's2s-queued', status: 'pending',
                batchId: 'batch-b', sourceIds: [],
            },
        ],
        activeTransfers: new Map(),
        isTransferring: false,
        transferExecutionInProgress: false,
        async transferSSHtoSSH(_sourcePath, _sourcePane, _targetPath, _targetPane, _item, _policy, transfer) {
            started.push(transfer.id);
            transfer.status = transfer.id === 'batch-a-1' ? 'cancelled' : 'complete';
            return transfer.id === 'batch-a-1' ? 'batch-cancelled' : 'complete';
        },
        recordUploadTerminal() {},
        releaseTransferSources() {},
        flushPendingQuickDisconnects() {},
        renderTransferQueue() {},
        updateWorkspaceActions() {},
        processTransferQueue() {},
    });

    await manager.drainQueuedServerTransfers();

    assert.deepEqual(started, ['batch-a-1', 'batch-b-1']);
    assert.deepEqual(
        manager.transferQueue.map(transfer => transfer.status),
        ['cancelled', 'cancelled', 'complete'],
    );
});

test('queued server copies wait for the current transfer queue owner', async () => {
    let starts = 0;
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        transferQueue: [{
            id: 'queued-copy', type: 's2s-queued', status: 'pending',
            batchId: 'batch-a', sourceIds: [],
        }],
        activeTransfers: new Map([['upload-1', { id: 'upload-1' }]]),
        isTransferring: true,
        transferExecutionInProgress: false,
        async transferSSHtoSSH() {
            starts++;
            this.transferQueue[0].status = 'complete';
            return 'complete';
        },
        renderTransferQueue() {},
        updateWorkspaceActions() {},
    });

    const result = await manager.drainQueuedServerTransfers();

    assert.equal(result, 'queued');
    assert.equal(starts, 0);
    assert.equal(manager.transferQueue[0].status, 'pending');
    assert.equal(manager.isTransferring, true);
});

test('finishing one active transfer keeps the queue owned by another active transfer', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        transferQueue: [
            { id: 'upload-1', type: 'upload', status: 'active', sourceIds: [] },
            { id: 'download-1', type: 'download', status: 'active', sourceIds: [] },
        ],
        activeTransfers: new Map([
            ['upload-1', { id: 'upload-1' }],
            ['download-1', { id: 'download-1' }],
        ]),
        isTransferring: true,
        recordUploadTerminal() {},
        releaseTransferSources() {},
        flushPendingQuickDisconnects() {},
        renderTransferQueue() {},
        processTransferQueue() {},
    });

    manager.finalizeTransferById('upload-1', 'complete');

    assert.equal(manager.isTransferring, true);
    assert.equal(manager.activeTransfers.has('download-1'), true);
});

test('cancelling a pending server copy never emits a server cancellation', () => {
    const emitted = [];
    const released = [];
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        transferQueue: [{
            id: 'queued-copy-1',
            type: 's2s-queued',
            status: 'pending',
            sourceIds: ['sftp-session:source', 'smb-quick:target'],
        }],
        activeTransfers: new Map(),
        socket: { emit(...args) { emitted.push(args); } },
        releaseTransferSources(sourceIds) { released.push(sourceIds); },
        recordUploadTerminal() {},
        renderTransferQueue() {},
        flushPendingQuickDisconnects() {},
    });

    manager.cancelQueuedTransfer('queued-copy-1');

    assert.equal(manager.transferQueue[0].status, 'cancelled');
    assert.deepEqual(released, [[
        'sftp-session:source', 'smb-quick:target',
    ]]);
    assert.deepEqual(emitted, []);
});

test('server copy retries a conflict only after explicit replace consent', async () => {
    const requests = [];
    const conflicts = [];
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        transferQueue: [],
        activeTransfers: new Map(),
        pendingS2SRequests: new Map(),
        requestSequence: 0,
        socket: {
            emit(event, payload, acknowledgement) {
                assert.equal(event, 'transfer_server_to_server');
                requests.push(payload);
                acknowledgement({
                    success: true,
                    transfer_id: `copy-${requests.length}`,
                    source_id: payload.source_id,
                    destination_source_id: payload.destination_source_id,
                    request_id: payload.request_id,
                });
            },
        },
        getPaneSourceId(state) { return state.source.sourceId; },
        retainTransferSources() {},
        releaseTransferSources() {},
        flushPendingQuickDisconnects() {},
        showNotification() {},
        matchesS2SResponse() { return true; },
        nextRequestId() { return `request-${++this.requestSequence}`; },
        waitForS2STerminal(transferId) {
            return Promise.resolve(transferId === 'copy-1' ? 'error' : 'complete');
        },
        queueTransfer(transfer) {
            transfer.status = transfer.id === 'copy-1' ? 'error' : 'complete';
            if (transfer.id === 'copy-1') {
                transfer.errorCode = 'CONFLICT';
                transfer.error = 'A file or folder already exists at the destination.';
            }
            this.transferQueue.push(transfer);
        },
        renderTransferQueue() {},
        resolveUploadConflict(details) {
            conflicts.push(details);
            return Promise.resolve('replace');
        },
        t(_key, fallback) { return fallback; },
    });
    const source = { source: fileSource('smb-quick:source') };
    const destination = { source: fileSource('smb-quick:destination') };

    const result = await manager.transferSSHtoSSH(
        '/source/report.txt',
        source,
        '/destination/report.txt',
        destination,
        { name: 'report.txt', size: 10, is_dir: false },
    );

    assert.equal(result, 'complete');
    assert.deepEqual(
        requests.map(request => request.conflict_policy),
        ['error', 'replace'],
    );
    assert.deepEqual(conflicts, [{
        filename: 'report.txt', remotePath: '/destination/report.txt',
        sourceId: 'smb-quick:destination', size: 10, modified: undefined,
    }]);
    assert.deepEqual(
        manager.transferQueue.map(transfer => transfer.id),
        ['copy-2'],
    );
});

test('an S2S terminal event received before its acknowledgement cannot strand the selection', async () => {
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        transferQueue: [],
        activeTransfers: new Map(),
        isTransferring: false,
        socket: {
            emit(_event, payload, acknowledgement) {
                const context = {
                    transfer_id: 'fast-transfer',
                    source_id: payload.source_id,
                    destination_source_id: payload.destination_source_id,
                    request_id: payload.request_id,
                };
                manager.completeS2STransfer(context);
                acknowledgement({ success: true, ...context });
            },
        },
        renderTransferQueue() {},
        processTransferQueue() {},
        showNotification() {},
        t(_key, fallback) { return fallback; },
    });

    let settled = false;
    const transfer = manager.transferSSHtoSSH(
        '/source/fast.bin', filePane(manager, 'sftp-session:source-session'),
        '/target/fast.bin', filePane(manager, 'sftp-session:target-session'),
        { name: 'fast.bin', is_dir: false, size: 1 },
    ).then(() => { settled = true; });
    await new Promise(resolve => setImmediate(resolve));

    assert.equal(settled, true);
    assert.equal(manager.transferQueue[0].status, 'complete');
    await transfer;
});

test('server copy cancellation waits for the worker terminal event', () => {
    const requests = [];
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket: { emit(event, payload, ack) {
            requests.push({ event, payload });
            ack({ success: true, state: 'cancelling' });
        } },
        transferQueue: [{ id: 's2s-id', type: 's2s', status: 'active' }],
        activeTransfers: new Map([['s2s-id', {}]]),
        isTransferring: true,
        renderTransferQueue() {},
        processTransferQueue() {},
    });

    manager.cancelQueuedTransfer('s2s-id');
    manager.cancelQueuedTransfer('s2s-id');

    assert.deepEqual(requests, [{
        event: 'cancel_transfer', payload: { transfer_id: 's2s-id' },
    }]);
    assert.equal(manager.transferQueue[0].status, 'cancelling');
    assert.equal(manager.isTransferring, true);

    manager.failS2STransfer({
        transfer_id: 's2s-id',
        error_code: 'CANCELLED',
        error: 'The transfer was cancelled.',
    });
    assert.equal(manager.transferQueue[0].status, 'cancelled');
    assert.equal(manager.isTransferring, false);
});

test('structured byte limit renders the exact localized size and limit kind', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.t = (key, fallback) => ({
        'transfer.limit.message': '{actual} exceeds the {limit} {kind} limit.',
        'transfer.limit.kind.upload': 'upload',
    }[key] || fallback);

    assert.equal(manager.transferFailureMessage(
        'LIMIT_EXCEEDED',
        'The transfer exceeds the configured limit.',
        {
            limit_kind: 'upload',
            limit_bytes: 100 * 1024 * 1024,
            actual_bytes: 142 * 1024 * 1024,
        },
    ), '142 MiB exceeds the 100 MiB upload limit.');

    assert.equal(manager.transferFailureMessage(
        'LIMIT_EXCEEDED',
        'The transfer exceeds the configured limit.',
        { limit_kind: 'raw', limit_bytes: -1, actual_bytes: true },
    ), 'The transfer exceeds the configured limit.');
});

test('source identity changes keep their actionable transfer message', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.t = (_key, fallback) => fallback;

    assert.equal(manager.transferFailureMessage(
        'SOURCE_CHANGED',
        'The source changed during the transfer. Try again.',
    ), 'The source changed during the transfer. Try again.');
});


test('embedded transport recovery preserves rows and cancels stale responses before one reload', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const files = [{name: 'keep.txt'}];
    const states = [];
    let refreshes = 0;
    Object.assign(manager, {
        displayMode: 'embedded', modalBody: {},
        panes: {left: {files, path: '/work', loading: true, pendingDirectoryRequestId: 'old', pendingHomeRequestId: 'old-home'}},
        hideActionSheet() {}, closeMovePicker() {}, closeContextMenu() {},
        onEmbeddedRecoveryChange: state => states.push(state),
        refreshPane: () => { refreshes++; },
    });
    manager.setEmbeddedTransportReady(false);
    manager.setEmbeddedTransportReady(false);
    assert.equal(manager.modalBody.inert, true);
    assert.equal(manager.panes.left.files, files);
    assert.equal(manager.panes.left.path, '/work');
    assert.equal(manager.panes.left.pendingDirectoryRequestId, null);
    assert.equal(manager.panes.left.pendingHomeRequestId, null);
    manager.setEmbeddedTransportReady(true);
    manager.setEmbeddedTransportReady(true);
    assert.equal(refreshes, 1);
    assert.deepEqual(states, ['reconnecting']);
});

for (const name of ['../outside', '/absolute', 'nested/file', 'bad\0name', '', '.', '..']) {
    test(`transfer actions reject unsafe directory entry ${JSON.stringify(name)} before joining`, async () => {
        const manager = Object.create(SFTPFileManager.prototype);
        Object.assign(manager, {
            activePane: 'left',
            panes: {
                left: filePane(manager, 'sftp-session:a', {path: '/source', files: [{name}], selected: new Set([0])}),
                right: filePane(manager, 'sftp-session:b', {path: '/target'}),
            },
            workspaceOperationBetweenPanes: () => 'copy',
            fileOperationBlocked: () => false,
            showNotification() {}, t: (_key, fallback) => fallback,
            joinPath() { assert.fail('unsafe entry reached a path join'); },
        });
        await manager.executeTransfer();
        manager.downloadSelected();
        await manager.moveItemsWithinSource('sftp-session:a', '/source', '/target', [{name}], ['left']);
        manager.panes.left.files = [{name, is_dir: true}];
        await manager.moveSelectedToDirectory('left', 0, [{name: 'safe'}]);
    });
}

test('transfer entry validation preserves literal Unicode spaces and dotfiles', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.showNotification = () => assert.fail('safe name rejected');
    for (const name of ['résumé 日本語.txt', 'space name', '.hidden', '%2e%2e%2fx']) {
        assert.equal(manager.validateTransferEntryNames([{name}]), true);
        assert.equal(manager.joinPath('/selected', name), `/selected/${name}`);
    }
});

test('literal POSIX backslashes remain downloadable and movable within SFTP', async () => {
    for (const sourceId of ['sftp-session:a', 'sftp-quick:a']) {
        const manager = Object.create(SFTPFileManager.prototype);
        const item = {name: 'report\\2026.txt', is_dir: false};
        const calls = [];
        Object.assign(manager, {
            activePane: 'left',
            panes: {
                left: filePane(manager, sourceId, {path: '/src', files: [item], selected: new Set([0])}),
                right: filePane(manager, sourceId, {path: '/dest'}),
            },
            workspaceOperationBetweenPanes: () => 'move',
            fileOperationBlocked: () => false,
            showNotification() {}, t: (_key, fallback) => fallback,
            downloadFileToBrowser: (...args) => calls.push(['download', ...args]),
            retainTransferSources() {}, releaseTransferSources() {}, updateWorkspaceActions() {},
            refreshPane() {}, flushPendingQuickDisconnects() {}, nextRequestId: () => 'move-1',
            socket: {emit(event, payload, ack) { calls.push([event, payload]); ack({...payload, success: true}); }},
        });
        manager.downloadSelected();
        assert.equal(await manager.executeTransfer(), 'complete');
        assert.equal(calls[0][2], '/src/report\\2026.txt');
        assert.equal(calls[1][0], 'rename_file');
        assert.equal(calls[1][1].new_path, '/dest/report\\2026.txt');
        manager.panes.left.files.push({name: 'folder\\2026', is_dir: true});
        assert.equal(await manager.moveSelectedToDirectory('left', 1, [item]), 'complete');
        assert.equal(calls[2][1].new_path, '/src/folder\\2026/report\\2026.txt');
        const picker = {sourceId, sourceKind: 'sftp', validTarget: true,
            sourcePath: '/src', targetPath: '/dest', selectedItems: [item]};
        assert.equal(manager.movePickerTargetReason(picker), null);
    }
});

test('cross-source copies and SMB operations still reject backslash components', async () => {
    for (const sourceId of ['sftp-session:a', 'smb-quick:a']) {
        const manager = Object.create(SFTPFileManager.prototype);
        const item = {name: 'nested\\file'};
        Object.assign(manager, {
            activePane: 'left', panes: {
                left: filePane(manager, sourceId, {path: '/src', files: [item], selected: new Set([0])}),
                right: filePane(manager, 'sftp-session:b', {path: '/dest'}),
            },
            workspaceOperationBetweenPanes: () => 'copy', fileOperationBlocked: () => false,
            showNotification() {}, t: (_key, fallback) => fallback,
            joinPath() { assert.fail('backslash crossed a non-POSIX operation boundary'); },
        });
        assert.equal(await manager.executeTransfer(), 'unavailable');
        if (sourceId.startsWith('smb-')) {
            manager.downloadSelected();
            assert.equal(await manager.moveItemsWithinSource(sourceId, '/src', '/dest', [item], []), 'unavailable');
        }
    }
});

test('Move picker selects and lists literal SFTP backslashes without admitting traversal', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const sourceId = 'sftp-session:a';
    const previousDocument = global.document;
    global.document = {body: {appendChild() {}}, activeElement: null};
    Object.assign(manager, {
        activePane: 'left', panes: {left: filePane(manager, sourceId, {
            path: '/src', files: [{name: 'report\\2026.txt'}], selected: new Set([0]),
        })},
        closeMovePicker() {}, closeContextMenu() {},
        createMovePickerDialog: () => ({querySelector: () => null}),
        requestMovePickerDirectory() {}, renderMovePicker() {}, restoreMovePickerContinuationView() {},
    });
    try {
        assert.equal(manager.openMovePicker(), true);
        assert.deepEqual(manager.movePicker.selectedItems, [{name: 'report\\2026.txt', is_dir: false}]);
        Object.assign(manager.movePicker, {loading: true, pendingPath: '/dest', pendingRequestId: 'list-1'});
        assert.equal(manager.consumeMovePickerListing({source_id: sourceId, request_id: 'list-1', path: '/dest',
            files: ['folder\\2026', '../escape', 'nested/file', 'bad\0name', '.', '..'].map(name => ({name, is_dir: true})),
        }), true);
        assert.deepEqual(manager.movePicker.directories, [{name: 'folder\\2026', path: '/dest/folder\\2026'}]);
        assert.equal(manager.movePickerTargetReason(), null);
    } finally {
        global.document = previousDocument;
    }
});

for (const failure of ['directory', 'file']) {
    test(`unreadable dropped ${failure} reports an error before starting remote writes`, async () => {
        const actions = [];
        const manager = Object.create(SFTPFileManager.prototype);
        Object.assign(manager, {
            socket:{emit(){actions.push('remote-write');}},
            joinPath:(base,name)=>`${base}/${name}`,
            startUploadBatch(){actions.push('batch');return {id:'batch'};},
            uploadSingleFileToSSH(){actions.push('upload');},
            showNotification(message,type){actions.push({message,type});},
            t:(_key,fallback)=>fallback,
            updateWorkspaceActions(){}, processTransferQueue(){},
        });
        const broken = failure === 'directory'
            ? {isDirectory:true,name:'broken',createReader(){return {readEntries(_resolve,reject){reject(new Error('private-local-path'));}};}}
            : {isFile:true,name:'broken',file(_resolve,reject){if (reject) reject(new Error('private-local-path'));}};
        await manager.uploadDesktopItemsToSSH([broken], {source:fileSource('sftp-session:test'),path:'/incoming'});
        assert.equal(actions.length,1);
        assert.equal(actions[0].type,'error');
        assert.match(actions[0].message,/read/i);
        assert.equal(actions[0].message.includes('private-local-path'),false);
    });
}

test('folder preparation keeps its original destination and reads each directory once', async () => {
    const uploads = [];
    const directories = [];
    let readers = 0;
    let release;
    const pane = {source:fileSource('sftp-session:original'),path:'/original'};
    const file = {isFile:true,name:'note.txt',file(resolve){release=()=>resolve({name:'note.txt',size:1});}};
    const entry = {isDirectory:true,name:'folder',createReader(){
        readers++;
        let read = false;
        return {readEntries(resolve){resolve(read ? [] : [file]);read=true;}};
    }};
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        socket:{emit(event,payload,ack){directories.push({event,payload});ack({success:true});}},
        t:(_key,fallback)=>fallback,
        updateWorkspaceActions(){}, processTransferQueue(){},
        joinPath:(base,name)=>`${base}/${name}`,
        registerOperationRequest:()=> 'request',
        startUploadBatch(total){assert.equal(total,1);return {id:'batch'};},
        uploadSingleFileToSSH(file,path,source){uploads.push({name:file.name,path,source});},
    });
    const pending = manager.uploadDesktopItemsToSSH([entry],pane);
    await new Promise(resolve=>setImmediate(resolve));
    pane.path='/different';
    pane.source=fileSource('sftp-session:different');
    release(); await pending;
    assert.equal(readers,1);
    assert.deepEqual(uploads,[{name:'note.txt',path:'/original/folder',source:'sftp-session:original'}]);
    assert.equal(directories[0].payload.remote_path,'/original/folder');
    assert.equal(directories[0].payload.source_id,'sftp-session:original');
});

for (const change of ['session','directory']) test(`upload picker never redirects files after a ${change} change`, () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const original = {source:fileSource('sftp-session:original'),path:'/chosen'};
    let writes = 0;
    Object.assign(manager, {
        activePane:'left', panes:{left:original},
        pendingUploadTarget:{state:original, sourceId:'sftp-session:original', path:'/chosen'},
        fileOperationBlocked:()=>false, sourceCan:()=>true,
        startUploadBatch:()=>({id:'batch'}), getTransferClient:()=>({uploadFile(){writes++;return 'unexpected';}}),
        queueTransfer(){}, showNotification(){}, t:(_key,fallback)=>fallback,
    });
    if (change === 'session') manager.panes.left = {source:fileSource('sftp-session:other'),path:'/elsewhere'};
    else original.path = '/different';
    const input = {value:'selected',files:[{name:'private.txt',size:12}]};
    manager.handleMobileUpload({target:input});
    assert.equal(writes,0);
    assert.equal(input.value,'');
});

test('late server-copy completion refreshes its sources instead of newly selected sessions', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    const listeners = {}; const refreshed = [];
    Object.assign(manager, {
        socket:{on:(event,listener)=>{listeners[event]=listener;}},
        transferQueue:[{type:'s2s',id:'transfer-a',requestId:'request-a',sourceIds:['sftp-session:a','sftp-session:b']}],
        showNotification(){}, t:(_key,fallback)=>fallback,
        refreshBothPanes(){assert.fail('refreshed unrelated active sessions');},
        refreshSource(sourceId){refreshed.push(sourceId);}, completeS2STransfer(){},
    });
    manager.setupSocketListeners();
    listeners.s2s_transfer_complete({transfer_id:'transfer-a',request_id:'request-a',source_id:'sftp-session:a',destination_source_id:'sftp-session:b',filename:'file.txt'});
    assert.deepEqual(refreshed,['sftp-session:a','sftp-session:b']);
});

test('a quick source the server closed is dropped from the chooser', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.initializeWorkspaceState();
    const listeners = {};
    const emitted = [];
    let listsUpdated = 0;
    const source = fileSource('sftp-quick:quick-a', { label: 'deploy@stage.example' });
    manager.workspace.openTab('left', source, filePane(manager, 'sftp-quick:quick-a'));
    manager.syncPaneFromWorkspace('left');
    Object.assign(manager, {
        displayMode: 'modal', isOpen: false,
        quickConnections: [
            { connectionId: 'quick-a', username: 'deploy', host: 'stage.example' },
            { connectionId: 'quick-b', username: 'deploy', host: 'prod.example' },
        ],
        smbSources: [fileSource('smb-quick:share-a', { kind: 'smb' })],
        transferQueue: [], activeTransfers: new Map(),
        socket: {
            on(event, callback) { listeners[event] = callback; },
            emit(event, payload) { emitted.push([event, payload]); },
        },
        updateSessionLists() { listsUpdated += 1; },
        updatePathInput() {}, updatePaneBadge() {}, renderPane() {}, renderWorkspaceChrome() {},
        renderTransferQueue() {}, showNotification() {},
        t(_key, fallback) { return fallback; },
    });
    manager.setupSocketListeners();
    const state = manager.panes.left;
    Object.assign(state, {
        loading: true, pendingDirectoryRequestId: 'r1', pendingDirectoryPath: '/srv', pendingDirectoryCursor: 0,
    });
    listeners.error({
        operation: 'list_directory', code: 'SOURCE_UNAVAILABLE', error: 'File source unavailable',
        source_id: 'sftp-quick:quick-a', request_id: 'r1', path: '/srv', cursor: 0,
    });
    assert.deepEqual(manager.quickConnections.map(c => c.connectionId), ['quick-b']);
    assert.equal(listsUpdated, 1);
    assert.equal(state.lost, true);
    assert.match(state.error, /^This connection was closed\. Connect again/);
    assert.deepEqual(emitted.filter(([event]) => event === 'quick_disconnect'), []);

    assert.equal(manager.forgetLostQuickSource('smb-quick:share-a'), true);
    assert.deepEqual(manager.smbSources, []);
    assert.equal(manager.forgetLostQuickSource('sftp-session:term'), false);
    assert.equal(manager.forgetLostQuickSource('sftp-quick:gone'), false);
});

test('a failure with a reason names it and keeps it for the advice', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.t = (_key, fallback) => fallback;
    assert.equal(
        manager.transferFailureMessage('TRANSFER_UNAVAILABLE', 'The transfer could not be completed.', {reason: 'read_only'}),
        'The destination is read-only. Nothing was written.',
    );
    assert.equal(
        manager.transferFailureMessage('TRANSFER_UNAVAILABLE', null, {reason: 'proxy_size'}),
        'A proxy in front of WebSSH refused the file size (HTTP 413). Nothing was uploaded.',
    );
    // An unknown reason, or one beside another code, changes nothing.
    for (const details of [{reason: 'constructor'}, {reason: '__proto__'}, {reason: 'disk on fire'}]) {
        assert.equal(manager.transferFailureMessage('TRANSFER_UNAVAILABLE', null, details), 'The transfer could not be completed.');
    }
    assert.equal(manager.transferFailureMessage('CONFLICT', null, {reason: 'read_only'}),
        'A file or folder already exists at the destination.');

    // A copy between sources may have written files before it stopped:
    // its text promises nothing about the destination.
    let copied = null;
    manager.finalizeOrBufferS2STerminal = (_id, _status, message) => { copied = message; };
    manager.failS2STransfer({transfer_id: 's', error_code: 'TRANSFER_UNAVAILABLE', reason: 'no_space'});
    assert.equal(copied,
        'The destination has no free space left, or its quota is used up. A folder copy keeps the files it copied before it stopped.');
    manager.failS2STransfer({transfer_id: 's', error_code: 'TRANSFER_UNAVAILABLE', reason: 'transfer_quota'});
    assert.equal(copied, 'Too many transfers are running. Wait until one finishes, then try again.');

    manager.transferQueue = [{id: 't1', status: 'active'}, {id: 't2', status: 'active'}];
    manager.activeTransfers = new Map();
    manager.recordUploadTerminal = () => {};
    manager.releaseTransferSources = () => {};
    manager.getTransferSourceIds = () => [];
    manager.renderTransferQueue = () => {};
    manager.updateTransferStats = () => {};
    manager.failTransferById('t1', 'x', 'TRANSFER_UNAVAILABLE', false, null, null, null, null, 'no_space');
    manager.failTransferById('t2', 'x', 'TRANSFER_UNAVAILABLE', false, null, null, null, null, '<b>');
    assert.equal(manager.transferQueue[0].reason, 'no_space');
    assert.equal(manager.transferQueue[0].error, 'The destination has no free space left, or its quota is used up. Nothing was written.');
    assert.equal(manager.transferQueue[1].reason, null);
});

test('a copy refused for names that differ only in case asks nothing and keeps its reason', async () => {
    const queuedTransfer = {
        id: 'queued-copy', type: 's2s-queued', status: 'pending',
        sourceIds: ['local:mixed', 'smb-quick:plain'],
    };
    const notices = [];
    let asked = 0;
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        transferQueue: [queuedTransfer],
        activeTransfers: new Map(),
        isTransferring: false,
        pendingS2SRequests: new Map(),
        s2sEarlyTerminals: new Map(),
        s2sTerminalWaiters: new Map(),
        requestSequence: 0,
        socket: {
            emit(_event, payload, acknowledgement) {
                const context = {
                    transfer_id: 'server-copy', source_id: payload.source_id,
                    destination_source_id: payload.destination_source_id, request_id: payload.request_id,
                };
                manager.failS2STransfer({
                    ...context, error: 'A file or folder already exists at the destination.',
                    error_code: 'CONFLICT', retryable: false, reason: 'case_collision',
                });
                acknowledgement({ success: true, ...context });
            },
        },
        recordUploadTerminal() {},
        releaseTransferSources() {},
        flushPendingQuickDisconnects() {},
        renderTransferQueue() {},
        processTransferQueue() {},
        showNotification(message) { notices.push(message); },
        resolveUploadConflict() { asked += 1; return Promise.resolve('replace'); },
        t(_key, fallback) { return fallback; },
    });

    const result = await manager.transferSSHtoSSH(
        '/mixed', filePane(manager, 'local:mixed'), '/mixed', filePane(manager, 'smb-quick:plain'),
        { name: 'mixed', is_dir: true, size: 0 }, 'error', queuedTransfer,
    );

    assert.equal(result, 'error');
    assert.equal(asked, 0);
    assert.equal(queuedTransfer.reason, 'case_collision');
    assert.match(queuedTransfer.error, /differ only in upper and lower case/);
});

test('the toast of a refused copy names its reason', () => {
    const notices = [];
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        showNotification(message, kind) { notices.push([message, kind]); },
        t(_key, fallback) { return fallback; },
    });
    manager.notifyS2SFailure({ error_code: 'TRANSFER_UNAVAILABLE', error: 'The transfer could not be completed.', reason: 'overlap' });
    manager.notifyS2SFailure({ error_code: 'CONFLICT', error: 'x', reason: 'case_collision' });
    manager.notifyS2SFailure({ error_code: 'CONFLICT', error: 'A file or folder already exists at the destination.' });
    assert.equal(notices.length, 2);
    assert.match(notices[0][0], /^Transfer failed: A folder cannot be copied into itself/);
    assert.match(notices[1][0], /differ only in upper and lower case/);
});

test('a copy refused for a name the destination forbids names it', () => {
    const notices = [];
    const manager = Object.create(SFTPFileManager.prototype);
    Object.assign(manager, {
        showNotification(message) { notices.push(message); },
        t(_key, fallback) { return fallback; },
    });
    manager.notifyS2SFailure({ error_code: 'TRANSFER_UNAVAILABLE', error: 'x', reason: 'name_refused', link_path: 'logs/12:30.log' });
    manager.notifyS2SFailure({ error_code: 'TRANSFER_UNAVAILABLE', error: 'x', reason: 'name_refused' });
    assert.match(notices[0], /does not accept the name "logs\/12:30\.log".*Nothing was copied/);
    assert.match(notices[1], /does not accept a file name/);
});

test('the transfer history count uses the singular for one entry in every language', () => {
    const {LOCALES, localeTable} = require('./i18n-locales.js');
    const table = localeTable();
    for (const locale of LOCALES) {
        const manager = Object.create(SFTPFileManager.prototype);
        manager.t = (key, fallback) => table[locale][key] ?? fallback;
        const summary = count => {
            manager.transferQueue = Array.from({length: count}, () => ({status: 'completed'}));
            return manager.getTransferQueueSummary().text;
        };
        const one = summary(1);
        const two = summary(2);
        assert.ok(one.includes('1'), `${locale}: ${one}`);
        assert.ok(two.includes('2'), `${locale}: ${two}`);
        if (locale === 'en') {
            assert.equal(one, '1 previous transfer');
            assert.equal(two, '2 previous transfers');
        }
        if (locale === 'de') {
            assert.equal(one, '1 bisherige Übertragung');
            assert.equal(two, '2 bisherige Übertragungen');
        }
    }
});
