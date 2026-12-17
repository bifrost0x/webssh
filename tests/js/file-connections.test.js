const assert = require('node:assert/strict');
const test = require('node:test');
const {loadEscapeHtml} = require('./support/escape-html');

const SCOPE = 'a'.repeat(64);
const stored = new Map();
global.window = {
    escapeHtml: loadEscapeHtml(), dispatchEvent() {},
    sessionStorage: {getItem: key => stored.get(key) ?? null, setItem: (key, value) => stored.set(key, value), removeItem: key => stored.delete(key)},
};
global.document = {getElementById: () => null,
    querySelector: selector => (selector === 'meta[name="background-scope"]' ? {content: SCOPE} : null)};
global.ProfileLauncherUtils = window.ProfileLauncherUtils = require('../../static/js/profile-launcher-utils.js');
require('../../static/js/file-workspace-state.js');
require('../../static/js/file-directory-requests.js');
require('../../static/js/file-connections.js');
require('../../static/js/sftp-file-manager.js');
const {SFTPFileManager, FileConnections} = window;
const KEY = `webssh:file-workspace:${SCOPE}`;

const address = {host: 'web', port: 22, username: 'ops', jumpHostId: 'jump', socksProxyId: ''};
const descriptor = (sourceId, extra = {}) => ({source_id: sourceId, kind: 'sftp', label: 'ops@web', endpoint: 'web:22',
    protocol: 'SFTP', capabilities: ['list', 'read'], ephemeral: sourceId.startsWith('sftp-quick:'), security: {}, access: {}, ...extra});
const session = (id, profileId, extra = {}) => ({id, connected: true, host: 'web', username: 'ops', port: 22, profile_id: profileId,
    profileId, file_source: descriptor(`sftp-session:${id}`), ...extra});

function manager(extra = {}) {
    const m = Object.create(SFTPFileManager.prototype);
    m.initializeWorkspaceState();
    const emitted = [], notices = [];
    Object.assign(m, {
        emitted, notices, isOpen: true, displayMode: 'modal', requestSequence: 0,
        availableSessions: [], quickConnections: [], smbSources: [], localSources: [], localSourceList: [], savedSmbShares: [],
        qcProfiles: [{id: 'web', name: 'web-01', host: 'web', port: 22, username: 'ops', auth_type: 'password'}],
        credentialState: {profiles: [{id: 'web', credential_status: 'ready'}]},
        socket: {emit: (event, payload) => emitted.push([event, payload]), on() {}},
        t: (_key, fallback) => fallback,
        showNotification: (message, type) => notices.push([type, message]),
        updatePathInput() {}, updatePaneBadge() {}, renderPane() {}, renderWorkspaceChrome() {}, setLoadingTimeout() {},
        closeSourceLauncher() {}, updateSessionLists() {}, setActivePane(pane) { m.workspace.setActivePane(pane); },
        ...extra,
    });
    return m;
}

function connectQuick(m, id, {pane = 'left', path = '/srv'} = {}) {
    m.handleQuickConnected({connection_id: id, host: 'web', port: 22, username: 'ops', file_source: descriptor(`sftp-quick:${id}`)},
        {files: true, pane}, {profileId: 'web', address});
    const tab = m.workspace.getActiveTab(pane);
    m.cancelDirectoryListingForState(tab.paneState);
    tab.paneState.path = path;
    return tab;
}

test.beforeEach(() => { stored.clear(); window.launchProfileForPane = undefined; window.openConnectionFormFor = undefined; });

test('a host opens its tab, then its running connection, then a new one', () => {
    const m = manager();
    const launched = [];
    window.launchProfileForPane = (...args) => launched.push(args);
    m.openHost('web', 'right');
    assert.deepEqual(launched, [['web', {files: true, pane: 'right'}]]);
    // A running session needs no sign-in.
    m.availableSessions = [session('s1', 'web')];
    m.openHost('web', 'right');
    const tab = m.workspace.getActiveTab('right');
    assert.equal(tab.source.sourceId, 'sftp-session:s1');
    m.openHost('web', 'right');
    assert.equal(m.workspace.getTabs('right').length, 1);
    assert.equal(launched.length, 1);
    // The other side gets its own tab of the same connection.
    m.openHost('web', 'left');
    assert.equal(m.workspace.getActiveTab('left').source.sourceId, 'sftp-session:s1');
});

test('a Tailscale SSH host without a session says why instead of connecting', () => {
    const m = manager({qcProfiles: [{id: 'ts', host: 'h', username: 'u', auth_type: 'tailscale'}]});
    window.launchProfileForPane = () => assert.fail('must not connect');
    assert.equal(m.openHost('ts', 'left'), 'rejected');
    assert.match(m.notices[0][1], /^Files on a Tailscale SSH host open through its terminal session/);
    assert.equal(m.buildSourceCatalog().flatMap(group => group.items)[0].readiness, 'blocked');
});

test('a closed connection comes back once by itself, in the same folder', () => {
    const m = manager();
    const launched = [];
    window.launchProfileForPane = (...args) => launched.push(args);
    const tab = connectQuick(m, 'q1', {path: '/'});
    // The folder opened when the connection was found closed.
    tab.paneState.pendingDirectoryPath = '/srv';
    assert.equal(m.markSourceLost('sftp-quick:q1', 'closed'), true);
    assert.deepEqual([tab.paneState.lost, tab.paneState.path, m.quickConnections.length], [true, '/srv', 0]);
    assert.equal(m.markSourceLost('sftp-quick:q1', 'closed'), false);
    m.reconnectLostPanes();
    m.reconnectLostPanes();
    assert.deepEqual(launched, [['web', {files: true, pane: 'left', lostSourceId: 'sftp-quick:q1'}]]);
    m.emitted.length = 0;
    m.handleQuickConnected({connection_id: 'q2', host: 'web', port: 22, username: 'ops', file_source: descriptor('sftp-quick:q2')},
        launched[0][1], {profileId: 'web', address});
    assert.equal(m.workspace.getActiveTab('left'), tab);
    assert.deepEqual([tab.source.sourceId, tab.paneState.lost, tab.source.profileId], ['sftp-quick:q2', false, 'web']);
    const listing = m.emitted.find(([event]) => event === 'list_directory')[1];
    assert.deepEqual([listing.source_id, listing.remote_path], ['sftp-quick:q2', '/srv']);
});

test('only a connection without any input comes back by itself', () => {
    for (const credentialState of [{profiles: []}, null]) {
        const m = manager({credentialState});
        window.launchProfileForPane = () => assert.fail('would ask for a password');
        connectQuick(m, 'q1');
        m.markSourceLost('sftp-quick:q1', 'closed');
        m.reconnectLostPanes();
    }
    // An ended session is the choice of the user.
    const m = manager({availableSessions: [session('s1', 'web')]});
    window.launchProfileForPane = () => assert.fail('the user ended it');
    m.openHost('web', 'left');
    m.availableSessions = [];
    m.handleSessionDisconnected('s1');
    m.reconnectLostPanes();
    assert.equal(m.workspace.getActiveTab('left').paneState.lost, true);
});

test('a connection whose tab was closed meanwhile is released', () => {
    const m = manager();
    const tab = connectQuick(m, 'q1');
    m.markSourceLost('sftp-quick:q1', 'closed');
    m.closeSourceTab('left', tab.id);
    m.emitted.length = 0;
    m.handleQuickConnected({connection_id: 'q2', host: 'web', port: 22, username: 'ops', file_source: descriptor('sftp-quick:q2')},
        {files: true, pane: 'left', lostSourceId: 'sftp-quick:q1'}, {profileId: 'web', address});
    assert.deepEqual(m.emitted, [['quick_disconnect', {connection_id: 'q2'}]]);
    assert.equal(m.quickConnections.length, 0);
});

test('a lost tab without a saved host connects again over its own route', () => {
    const m = manager({qcProfiles: []});
    const forms = [];
    window.openConnectionFormFor = (...args) => forms.push(args);
    connectQuick(m, 'q1');
    m.markSourceLost('sftp-quick:q1', 'closed');
    m.reconnectSource('left');
    assert.deepEqual(JSON.parse(JSON.stringify(forms)), [[address, {files: true, pane: 'left', lostSourceId: 'sftp-quick:q1'}]]);
});

test('a new terminal session of the host takes over its lost tab', () => {
    const m = manager();
    const tab = connectQuick(m, 'q1');
    m.markSourceLost('sftp-quick:q1', 'closed');
    m.availableSessions = [session('s2', 'web')];
    m.followNewSessions();
    assert.deepEqual([tab.source.sourceId, tab.paneState.lost, tab.paneState.path], ['sftp-session:s2', false, '/srv']);
});

test('a reload brings back layout, tabs and folders and nothing secret', () => {
    const m = manager();
    connectQuick(m, 'q1', {path: '/srv/app'});
    Object.assign(m.workspace.getActiveTab('left').source, {password: 'secret-1'});
    Object.assign(m.workspace.getActiveTab('left').source.address, {password: 'secret-2'});
    m.workspace.setLayout('split');
    m.rememberWorkspace();
    assert.doesNotMatch(stored.get(KEY), /secret/);
    const next = manager();
    assert.equal(next.restoreWorkspace(), true);
    const tab = next.workspace.getActiveTab('left');
    assert.equal(next.workspace.layout, 'split');
    assert.deepEqual([tab.source.sourceId, tab.source.profileId, tab.paneState.path, tab.paneState.directoryNeedsRefresh],
        ['sftp-quick:q1', 'web', '/srv/app', true]);
    // Closing the restored tab still closes the connection on the server.
    next.closeSourceTab('left', tab.id);
    assert.deepEqual(next.emitted.at(-1), ['quick_disconnect', {connection_id: 'q1'}]);
});

test('signing out removes the stored workspace for good', () => {
    const m = manager();
    connectQuick(m, 'q1');
    m.rememberWorkspace();
    m.forgetWorkspace();
    // The connection that ends with the sign-in must not write it again.
    m.markSourceLost('sftp-quick:q1', 'closed');
    m.rememberWorkspace();
    assert.equal(stored.has(KEY), false);
});

test('a stored record keeps only what it may hold', () => {
    const tab = {sourceId: 'sftp-quick:q1', kind: 'sftp', label: 'x', path: 'relative', password: 'p', profileId: 7,
        capabilities: ['list', 4], access: {list: 'granted', bad: '<b>', '__proto__x!': true}, address: {host: 'h', username: 'u', port: 70000}};
    const record = FileConnections.parse(JSON.stringify({layout: 'other', activePane: 'middle', panes: {left: {active: '1', tabs: [
        tab, {...tab, sourceId: 'sftp-quick:../x'}, {...tab, kind: 'ftp'}, null, ...Array(40).fill(tab)]}}}));
    assert.deepEqual([record.layout, record.activePane, record.panes.left.active, record.panes.right.tabs.length], ['single', 'left', 0, 0]);
    assert.ok(record.panes.left.tabs.length <= 20);
    const {source, path} = record.panes.left.tabs[0];
    assert.equal(path, '/');
    assert.deepEqual([source.password, source.profileId, source.address, source.capabilities, source.access],
        [undefined, null, null, ['list'], {list: 'granted'}]);
    for (const raw of ['', 'null', '[]', '{', '"x"', '{"panes":{"left":{"tabs":{}}}}']) assert.equal(FileConnections.parse(raw), null, raw);
});

test('both sides are taken only in the split layout, a connecting side counts', () => {
    const m = manager();
    connectQuick(m, 'q1');
    assert.equal(m.bothSidesOccupied(), false);
    m.workspace.setLayout('split');
    assert.equal(m.bothSidesOccupied(), false);
    m.pendingConnection = {requestId: 'r', pane: 'right', label: 'db'};
    assert.equal(m.bothSidesOccupied(), true);
    assert.equal(m.railModel().current, 'profile:web');
});

test('network places are the saved shares of the catalogue, with what opening them needs', () => {
    const share = id => ({id, name: `share-${id}`, host: 'nas', share: 'media', username: 'ops'});
    const m = manager({savedSmbShares: [share('a'), share('b')], localSourceList: [{sourceId: 'local:home', name: 'home', readOnly: true}],
        credentialState: {profiles: [{id: 'web', credential_status: 'ready'}, {id: 'smb:a', credential_status: 'ready'}]}});
    assert.deepEqual(m.networkPlaces().map(place => [place.key, place.label, place.endpoint, place.protocol, place.readiness]), [
        ['smb-saved:a', 'share-a', 'ops@nas/media', 'SMB', 'saved'],
        ['smb-saved:b', 'share-b', 'ops@nas/media', 'SMB', 'password-needed'],
    ]);
    assert.deepEqual(manager().networkPlaces(), []);
});

test('a network place opens in the full Files view through the saved share', () => {
    const opened = [];
    const m = manager({savedSmbShares: [{id: 'a', name: 'media', host: 'nas', share: 'media', username: 'ops'}],
        open() { opened.push('files'); },
        openSMBSourceDialog: (share, options) => { opened.push([share.id, options.pane, options.connect]); return true; }});
    m.openPlaceInFiles(m.networkPlaces()[0]);
    assert.deepEqual(opened, ['files', ['a', 'left', true]]);
});

test('the saved shares, local directories and saved passwords are asked for again once the realtime connection is up', () => {
    const handlers = new Map();
    let credentialLoads = 0;
    const m = manager({smbEnabled: true, loadCredentialState() { credentialLoads += 1; }});
    m.socket.on = (event, handler) => handlers.set(event, handler);
    m.setupSocketListeners();
    handlers.get('connect')();
    assert.deepEqual(m.emitted.map(([event]) => event), ['list_smb_shares', 'list_local_sources']);
    assert.equal(credentialLoads, 1);
});
