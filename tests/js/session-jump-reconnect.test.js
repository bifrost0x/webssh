const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const SessionReconnectPlan = require('../../static/js/session-reconnect-plan.js');

function setup({jumps = {bastion: {id: 'bastion', auth_type: 'key'}}, keys = [{id: 'key', usable: true}], keysLoaded = true} = {}) {
    const sent = [];
    const context = { document: { body: { dataset: {} } }, window: { WebSSHConfirm: {ask: async () => true},
        socket: { emit: (event, payload) => sent.push({event, payload}) },
        showNotification() {}, SessionReconnectPlan, ProfileManager: {keys, keysLoaded},
        JumpHostManager: {loaded: jumps !== null, getById: id => jumps?.[id] || null},
    }, setTimeout: fn => fn() };
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../../static/js/session-manager.js'), 'utf8')
        + '\n globalThis.manager = SessionManager;', context);
    const manager = context.manager;
    manager.getDisplayLabel = () => 'test';
    manager.closeSession = () => {};
    manager.removeSessionUI = () => {};
    manager.sessions.test = {host: 'private.example', port: 22, username: 'test', keyId: 'key',
        authType: 'key', viaJump: 'bastion.example', jumpHostId: 'bastion', connected: true,
        useTmux: true, tmuxSessionName: 'test'};
    return {manager, sent, window: context.window};
}

for (const persistent of [false, true]) {
    test(`reconnect preserves saved bastion reference (persistent=${persistent})`, async () => {
        const {manager, sent} = setup();
        manager.sessions.test.isPersistentCandidate = persistent;
        await manager.requestReconnect('test');
        assert.equal(sent.length, 1);
        assert.equal(sent[0].payload.proxy_jump.jump_host_id, 'bastion');
        assert.match(sent[0].payload.client_request_id, /^reconnect_/);
    });
    for (const [name, options] of [['deleted', {jumps: {}}], ['not loaded', {jumps: null}],
        ['password', {jumps: {bastion: {id: 'bastion', auth_type: 'password'}}}]]) {
        test(`${name} bastion opens form before removing session (persistent=${persistent})`, async () => {
            const {manager, sent} = setup(options);
            manager.sessions.test.isPersistentCandidate = persistent;
            let form = false;
            manager.prefillConnectionForm = (_id, force) => { form = force; };
            manager.closeSession = manager.removeSessionUI = () => assert.fail('removed before route resolution');
            await manager.requestReconnect('test');
            assert.equal(form, true);
            assert.equal(sent.length, 0);
        });
    }
    for (const [name, options] of [['deleted', {keys: []}], ['unusable', {keys: [{id: 'key', usable: false}]}],
        ['not yet loaded', {keys: [], keysLoaded: false}]]) {
        test(`a session whose key is ${name} keeps running and opens the form (R1, R2, persistent=${persistent})`, async () => {
            const {manager, sent} = setup(options);
            Object.assign(manager.sessions.test, {isPersistentCandidate: persistent, viaJump: null, jumpHostId: null});
            let form = false;
            manager.prefillConnectionForm = (_id, force) => { form = force; };
            manager.closeSession = manager.removeSessionUI = () => assert.fail('closed although the key cannot reconnect');
            manager.directReconnect = () => assert.fail('dialed with a key that cannot be used');
            await manager.requestReconnect('test');
            assert.equal(form, true);
            assert.equal(sent.length, 0);
        });
    }
}

test('a key deleted while the reconnect question is open keeps the session and opens the form (R2)', async () => {
    const keys = [{id: 'key', usable: true}];
    const {manager, sent, window} = setup({keys});
    window.WebSSHConfirm.ask = async () => { keys.length = 0; return true; };
    let form = false;
    manager.prefillConnectionForm = (_id, force) => { form = force; };
    manager.closeSession = () => assert.fail('closed although the key was deleted meanwhile');
    await manager.requestReconnect('test');
    assert.equal(form, true);
    assert.equal(sent.length, 0);
});

test('a deleted key sends a persistent candidate to the form instead of dialing (R1)', () => {
    const {manager, sent} = setup({keys: []});
    Object.assign(manager.sessions.test, {isPersistentCandidate: true, viaJump: null, jumpHostId: null});
    let form = false;
    manager.prefillConnectionForm = (_id, force) => { form = force; };
    manager.removeSessionUI = () => assert.fail('removed although the key cannot reconnect');
    manager.directReconnect('test');
    assert.equal(form, true);
    assert.equal(sent.length, 0);
});

function routeHelper() {
    const elements = new Map();
    const element = id => {
        if (!elements.has(id)) elements.set(id, {value: '', checked: false,
            classList: {toggle() {}, add() {}}, focus() {}});
        return elements.get(id);
    };
    const context = {document: {getElementById: element}, window: {
        SessionReconnectPlan, setConnectionAdvancedExpanded() {}, JumpHostManager: {loaded: true,
            getById: () => null, updatePasswordVisibility() {}},
    }};
    const source = fs.readFileSync(path.join(__dirname, '../../static/js/app.js'), 'utf8');
    vm.runInNewContext(source.slice(source.indexOf('    let selectedConnectionProfileState ='),
        source.indexOf('    let connectionHistoryStorage ='))
        + '\n globalThis.blocked = refreshConnectionProfileJumpResolution;', context);
    return {context, element, prepare: context.window.prepareSessionReconnectJump};
}

test('the route helper applies the plan to the form', () => {
    const {context, element, prepare} = routeHelper();
    assert.equal(prepare({jumpHostId: 'deleted'}, {applyToForm: true}).requiresForm, true);
    assert.equal(element('jumpHostSelect').value, '');
    assert.equal(context.blocked(), true);
    element('connectionProfileDirectConfirm').checked = true;
    assert.equal(context.blocked(), false);
    context.window.JumpHostManager.getById = () => ({auth_type: 'password'});
    assert.deepEqual({...prepare({jumpHostId: 'saved'}, {applyToForm: true})}, {requiresForm: true, proxyJump: {jump_host_id: 'saved'}});
    assert.equal(element('jumpHostSelect').value, 'saved');
    assert.equal(context.blocked(), false);
});

for (const [name, options, ask] of [['a password session', {}, false], ['a session with a deleted key', {keys: []}, false],
    ['a key deleted during the question', {}, true]]) {
    test(`the form reconnect of ${name} keeps the tab's own name`, async () => {
        const keys = [{id: 'key', usable: true}];
        const {manager, window} = setup(name.includes('deleted key') ? options : {keys});
        Object.assign(manager.sessions.test, {viaJump: null, jumpHostId: null, displayName: 'prod shell'});
        if (name.includes('password')) Object.assign(manager.sessions.test, {authType: 'password', keyId: null});
        if (ask) window.WebSSHConfirm.ask = async () => { keys.length = 0; return true; };
        manager.pendingDisplayNames = {[manager.endpointKey('private.example', 22, 'test')]: 'other tab'};
        manager.prefillConnectionForm = () => {};
        await manager.requestReconnect('test');
        assert.equal(manager.pendingDisplayName, 'prod shell');
        assert.equal(manager.pendingDisplayNames[manager.endpointKey('private.example', 22, 'test')], 'prod shell');
    });
}

test('a container opens on the server of the session, also after the saved host was changed', () => {
    const SavedHostRoute = require('../../static/js/saved-host-route.js');
    for (const [saved, wanted] of [[{host: 'private.example'}, 'p'], [{host: 'elsewhere.example'}, null], [null, null]]) {
        const {manager, window} = setup();
        const started = [];
        Object.assign(window, {SavedHostRoute, startConnection: payload => started.push(payload)});
        window.ProfileManager.profiles = saved ? [{id: 'p', port: 22, username: 'test', jump_host_id: 'bastion', ...saved}] : [];
        manager.sessions.test.profileId = 'p';
        manager.openContainer('test', 'web-1');
        assert.deepEqual(started.map(item => [item.host, item.profile_id, item.guest]), [['private.example', wanted, 'web-1']]);
        assert.equal(started[0].use_tmux, undefined);
        // The tab it opened is found again.
        manager.sessions.shell = {...manager.sessions.test, id: 'shell', profileId: wanted, guest: 'web-1', useTmux: false};
        assert.equal(manager.containerSession('test', 'web-1')?.id, 'shell');
        // An older tab does not follow the changed host to another server.
        Object.assign(manager.sessions.shell, {profileId: 'p', connected: false});
        window.ProfileManager.profilesLoaded = true;
        manager.retryEndedSession('shell');
        assert.deepEqual(started.slice(1).map(item => [item.host, item.profile_id, item.guest]), [['private.example', wanted, 'web-1']]);
    }
});
