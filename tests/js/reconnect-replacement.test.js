const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

function setup() {
    const source = fs.readFileSync(path.join(__dirname, '../../static/js/app.js'), 'utf8');
    const handlers = {}, sent = [], removed = [], notices = [], returned = [], accepted = [];
    const manager = {
        sessions: {old: {connected: true}}, pendingReconnectSessionId: 'old',
        createPendingConnection() {}, clearPendingConnection() {},
        takenOffers: new Map(), offerAccepted() {}, takeOffer() {}, returnOffer(id, result) { returned.push([id, result?.refused]); }, signInAccepted(id) { accepted.push(id); },
        createSession(data) { this.sessions[data.session_id] = {}; return data.session_id; },
        removeSessionUI(id) { removed.push(id); delete this.sessions[id]; },
        getFirstEmptyPaneIndex: () => 0, resolvePaneForNewSession: pane => pane ?? 0, assignSessionToPane() {},
    };
    let tick = 0;
    const fields = new Map();
    const field = id => {
        if (!fields.has(id)) fields.set(id, {value: '', addEventListener(_event, fn) {this.submit = fn;}});
        return fields.get(id);
    };
    for (const [id, value] of Object.entries({hostInput: 'private', portInput: '22', usernameInput: 'user',
        authTypeSelect: 'password', passwordInput: 'secret'})) field(id).value = value;
    const context = {SessionManager: manager, console, Uint32Array, Date: {now: () => ++tick},
        ConnectionHistory: {addConnection() {}},
        ConnectionCommandManager: {getPayload: () => ({})},
        refreshConnectionProfileJumpResolution: () => false, setInterval() {},
        document: {getElementById: field, querySelector: () => null},
        window: {crypto: {getRandomValues: a => a.fill(1)}, ModalManager: {close() {}}},
        socket: {on: (name, fn) => {handlers[name] = fn;}, emit: (name, data) => sent.push({name, data})},
        closeProfileManagementModal() {}, closeAuthBannerPrompt() {},
        stopConnectTimer() {}, setConnectLoading() {}, clearPendingPane() {},
        showNotification(message, type) { notices.push([message, type]); }, rememberTransientId(set, id) {set.add(id);},
        APP_ROOT: '',
    };
    vm.runInNewContext(`let selectedConnectionProfileState = null; let currentConnectRequestId = null, connectionModalRequestId = null, pendingPaneIndex = null, connectSeconds = 0, connectTimer = null;
        const pendingRequestPaneMap = new Map(), pendingReconnectSessionMap = new Map(), herdrFallbackNotified = new Set();
        const cancelledConnectRequestIds = new Set(), cancellingConnectRequestIds = new Set(), completedWhileCancellingRequestIds = new Set();
        let fileConnection = null;
        function discardLateConnection() {}
    ` + source.slice(source.indexOf('    function startConnection('), source.indexOf('    function openConnectionModalForPane('))
        + source.slice(source.indexOf("    socket.on('ssh_connected'"), source.indexOf("    socket.on('ssh_output'"))
        + source.slice(source.indexOf('    // The files connection this page asked for'), source.indexOf("    socket.on('ssh_disconnected'"))
        + source.slice(source.indexOf('    function finishConnectionCancellation('), source.indexOf('    function setPendingCancellationBusy('))
        + source.slice(source.indexOf("        document.getElementById('connectionForm').addEventListener('submit'"), source.indexOf("        document.getElementById('authTypeSelect').addEventListener('change'"))
        + '\nglobalThis.start = startConnection; globalThis.cancel = finishConnectionCancellation;', context);
    return {context, manager, handlers, sent, removed, notices, returned, accepted, field, submit: () => field('connectionForm').submit({preventDefault() {}})};
}

test('successful form connection replaces only the original session and preserves attached tmux', () => {
    const {submit, handlers, sent, removed} = setup();
    submit();
    assert.deepEqual(removed, []);
    handlers.ssh_connected({session_id: 'new', client_request_id: sent[0].data.client_request_id});
    assert.deepEqual(removed, ['old']);
    assert.equal(sent[1].name, 'ssh_disconnect');
    assert.equal(sent[1].data.session_id, 'old');
    assert.equal(sent[1].data.preserve_tmux, true);
});

test('a form that no longer resumes the tmux session of the tab leaves it running', () => {
    for (const [name, detached] of [['webssh_a', false], ['webssh_b', true], [undefined, true]]) {
        const {manager, submit, handlers, sent} = setup();
        manager.sessions.old = {connected: true, useTmux: true, tmuxSessionName: 'webssh_a'};
        const kept = [];
        manager.detachSession = (id, options) => kept.push([id, {...options}]);
        submit();
        handlers.ssh_connected({session_id: 'new', client_request_id: sent[0].data.client_request_id, tmux_session_name: name});
        assert.deepEqual(kept, detached ? [['old', {keepWindow: true}]] : []);
        // Detached as well: a plain close could end tmux if the new connection dropped again.
        assert.deepEqual(sent.filter(item => item.name === 'ssh_disconnect').map(item => item.data.detach), detached ? [] : [true]);
    }
});

test('failed tmux form submission retains reconnect identity and name for retry', () => {
    const {manager, handlers, sent, field, submit} = setup();
    manager.pendingReconnectTmux = 'original-tmux';
    manager.pendingDisplayName = 'Original';
    field('useTmuxCheck').checked = true;
    submit();
    assert.equal(sent[0].data.reconnect_tmux_name, 'original-tmux');
    handlers.ssh_error({client_request_id: sent[0].data.client_request_id, error: 'bad password'});
    field('passwordInput').value = 'correct-password';
    submit();
    assert.equal(sent[1].data.reconnect_tmux_name, 'original-tmux');
    assert.equal(sent[1].data.display_name, 'Original');
    handlers.ssh_connected({session_id: 'new', client_request_id: sent[1].data.client_request_id});
    assert.equal(sent[2].data.replacement_session_id, 'new');
    assert.equal(manager.pendingReconnectTmux, null);
});

test('only a refused sign-in is remembered as one', () => {
    const {context, handlers, returned, accepted, sent} = setup();
    for (const [code, hop] of [['auth_failed', 'target'], ['auth_failed', 'jump_host'], ['timeout']]) {
        context.start({host: 'private', port: 22, username: 'user'}, null);
        handlers.ssh_error({client_request_id: sent.at(-1).data.client_request_id, code, details: {hop}, error: 'failed'});
    }
    assert.deepEqual(returned.map(([, refused]) => refused), [true, false, false]);
    context.start({host: 'private', port: 22, username: 'user'}, null);
    const id = sent.at(-1).data.client_request_id;
    handlers.ssh_connected({session_id: 'new', client_request_id: id});
    assert.deepEqual(accepted, [id]);
});

for (const outcome of ['error', 'cancel']) {
    test(`${outcome} preserves original and does not leak replacement into next request`, () => {
        const {context, handlers, sent, removed} = setup();
        context.start({host: 'private', port: 22, username: 'user'}, null, 'old');
        const id = sent[0].data.client_request_id;
        if (outcome === 'error') handlers.ssh_error({client_request_id: id, error: 'failed'});
        else context.cancel(id);
        assert.deepEqual(removed, []);
        context.start({host: 'other', port: 22, username: 'user'}, null);
        handlers.ssh_connected({session_id: 'new', client_request_id: sent[1].data.client_request_id});
        assert.deepEqual(removed, []);
        assert.equal(sent.filter(item => item.name === 'ssh_disconnect').length, 0);
    });
}

test('form connection of a Herdr host asks for the Herdr mode unless tmux or a startup command is chosen', () => {
    const utils = require('../../static/js/profile-launcher-utils.js');
    const request = prepare => {
        const {context, manager, sent, field, submit} = setup();
        context.window.ProfileLauncherUtils = utils;
        context.window.ProfileManager = {
            connectionProfileId: () => 'saved',
            getProfile: id => (id === 'saved' ? {id, herdr: true, use_herdr: true} : null),
        };
        prepare?.({context, manager, field});
        submit();
        return sent[0].data;
    };
    const plain = request();
    assert.equal(plain.use_herdr, true);
    assert.equal(plain.profile_id, 'saved');
    assert.equal(Object.hasOwn(plain, 'use_tmux'), false);
    const tmux = request(({field}) => { field('useTmuxCheck').checked = true; });
    assert.equal(tmux.use_tmux, true);
    assert.equal(Object.hasOwn(tmux, 'use_herdr'), false);
    const startup = request(({context}) => {
        context.ConnectionCommandManager.getPayload = () => ({startup_mode: 'free_text', startup_commands: 'pwd'});
    });
    assert.equal(Object.hasOwn(startup, 'use_herdr'), false);
    const other = request(({context}) => { context.window.ProfileManager.connectionProfileId = () => null; });
    assert.equal(Object.hasOwn(other, 'use_herdr'), false);
});

test('form reconnect of a Herdr session asks for the mode again and clears it after success', () => {
    const utils = require('../../static/js/profile-launcher-utils.js');
    const {context, manager, handlers, sent, submit} = setup();
    context.window.ProfileLauncherUtils = utils;
    manager.pendingReconnectProfileId = 'saved';
    manager.pendingReconnectHerdr = true;
    submit();
    assert.equal(sent[0].data.use_herdr, true);
    handlers.ssh_connected({session_id: 'new', client_request_id: sent[0].data.client_request_id});
    assert.equal(manager.pendingReconnectHerdr, false);
});

test('a missing Herdr is mentioned once per host, not on every reconnect', () => {
    const utils = require('../../static/js/profile-launcher-utils.js');
    const {context, handlers, sent, notices} = setup();
    context.window.ProfileLauncherUtils = utils;
    context.window.ProfileManager = {getProfile: id => ({id, herdr: true, use_herdr: true})};
    const connected = (sessionId, profileId, session) => {
        context.start({host: `${profileId}.example`, port: 22, username: 'user'}, null);
        handlers.ssh_connected({session_id: sessionId, client_request_id: sent.at(-1).data.client_request_id,
            host: `${profileId}.example`, profile_id: profileId, ...session});
    };
    connected('a', 'one', {herdr: true, use_herdr: false});
    connected('b', 'one', {herdr: true, use_herdr: false});
    connected('c', 'two', {herdr: true, use_herdr: true});
    connected('d', 'three', {herdr: false, use_herdr: false});
    const herdrNotices = () => notices.filter(([message]) => message.startsWith('Herdr'));
    assert.deepEqual(herdrNotices(), [['Herdr was not found on one.example. A standard shell was started instead.', 'info']]);
    connected('e', 'two', {herdr: true, use_herdr: false});
    assert.equal(herdrNotices().length, 2);
    assert.match(herdrNotices()[1][0], /two\.example/);
});

test('a failed direct reconnect does not name the next session', () => {
    const {manager, handlers} = setup();
    manager.pendingDisplayName = 'Reconnected host';
    handlers.ssh_error({client_request_id: 'reconnect_1', error: 'failed'});
    assert.equal(manager.pendingDisplayName, null);
});

test('a cancelled direct reconnect does not name the next session', () => {
    const {context, manager} = setup();
    manager.pendingDisplayName = 'Reconnected host';
    context.cancel('reconnect_1');
    assert.equal(manager.pendingDisplayName, null);
});

test('a failed direct reconnect keeps the name of a form connection in progress', () => {
    const {manager, handlers, sent, submit} = setup();
    manager.pendingDisplayName = 'Form host';
    submit();
    assert.ok(sent[0].data.client_request_id);
    handlers.ssh_error({client_request_id: 'reconnect_1', error: 'failed'});
    assert.equal(manager.pendingDisplayName, 'Form host');
});

// The launcher and the dialog also open files; the same single attempt runs.
function setupFiles() {
    const harness = setup();
    const events = [];
    harness.context.window.sftpFileManager = {
        setPendingConnection: pending => events.push(['pending', pending && {...pending}]),
        handleQuickConnected: (data, target, origin) => events.push(['connected', data.connection_id, target, origin]),
    };
    harness.context.ProfileManager = {getProfile: id => (id === 'web' ? {id, name: 'web-01'} : null)};
    harness.context.connectionFailure = harness.context.window.connectionFailure = undefined;
    const target = {files: true, pane: 'right'};
    harness.context.start({host: 'web', port: 22, username: 'ops', password: 'secret', profile_id: 'web',
        proxy_jump: {jump_host_id: 'jump', password: 'jump-secret'}}, target);
    return {...harness, events, target, id: harness.sent[0].data.client_request_id};
}

test('a files target opens a files connection and no terminal', () => {
    const {context, handlers, sent, events, target, id} = setupFiles();
    assert.equal(sent[0].name, 'quick_connect');
    assert.match(id, /^quick_[a-z0-9]+_[a-z0-9]{4}$/);
    assert.deepEqual(events[0], ['pending', {requestId: id, pane: 'right', lostSourceId: undefined, label: 'web-01'}]);
    // One attempt at a time, terminal or files.
    assert.equal(context.start({host: 'other', port: 22, username: 'user'}, null), false);
    handlers.quick_connect_success({client_request_id: id, connection_id: 'c1'});
    assert.deepEqual(events[1], ['pending', null]);
    const [, connection, usedTarget, origin] = events[2];
    assert.equal(connection, 'c1');
    assert.equal(usedTarget, target);
    // The tab remembers the route, never a password.
    assert.equal(JSON.stringify(origin), JSON.stringify({profileId: 'web',
        address: {host: 'web', port: 22, username: 'ops', jumpHostId: 'jump', socksProxyId: ''}}));
    assert.notEqual(context.start({host: 'other', port: 22, username: 'user'}, null), false);
});

test('a files connection nobody waits for is closed again', () => {
    const {context, handlers, sent, events, id} = setupFiles();
    handlers.quick_connect_success({client_request_id: 'quick_foreign', connection_id: 'foreign'});
    context.cancel(id);
    handlers.quick_connect_success({client_request_id: id, connection_id: 'late'});
    assert.deepEqual(sent.slice(1).map(item => [item.name, item.data.connection_id]),
        [['quick_disconnect', 'foreign'], ['quick_disconnect', 'late']]);
    assert.equal(events.some(([name]) => name === 'connected'), false);
});

test('a failed files connection ends the waiting state and frees the next attempt', () => {
    const {context, handlers, events, notices, id} = setupFiles();
    handlers.quick_connect_error({client_request_id: 'quick_foreign', error: 'other'});
    assert.equal(events.length, 1);
    handlers.quick_connect_error({client_request_id: id, error: 'refused'});
    assert.deepEqual(events[1], ['pending', null]);
    assert.equal(notices.length, 1);
    assert.notEqual(context.start({host: 'other', port: 22, username: 'user'}, null), false);
});

test('submitting the form during another attempt says so', () => {
    const {context, submit, sent, notices} = setup();
    context.i18n = {t: key => key};
    context.start({host: 'other', port: 22, username: 'user'}, null);
    submit();
    assert.equal(sent.length, 1);
    assert.deepEqual(notices, [['connection.connectBusy', 'info']]);
});
