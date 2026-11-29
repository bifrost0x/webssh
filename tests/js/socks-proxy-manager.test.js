const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function setup(response) {
    const notifications = [];
    const sent = [];
    const element = {reportValidity: () => true, dataset: {}, classList: {contains: () => true}, hidden: false};
    const window = {
        addEventListener() {},
        showNotification: (message, type) => notifications.push({message, type}),
        socket: {
            connected: true,
            timeout: () => ({emit: (event, payload, callback) => { sent.push({event, payload}); callback(null, response); }}),
        },
    };
    const context = {window, document: {getElementById: () => element}};
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../../static/js/socks-proxy-manager.js'), 'utf8'), context);
    const manager = window.SocksProxyManager;
    manager.renderEditorState = manager.renderList = () => {};
    manager.draft = () => 'draft';
    return {manager, notifications, sent, window};
}

test('a rejected save leaves the server error to the global error handler', async () => {
    const {manager, notifications, sent} = setup({success: false, error: 'Invalid host format', code: 'validation_error'});
    await manager.save('Proxy', 'bad host!', '1080', '', 'none', true);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].event, 'save_socks_proxy');
    assert.deepEqual(notifications, []);
    assert.equal(manager.pending, false);
});

test('usage errors name hosts and persistent sessions separately', () => {
    const {manager, notifications} = setup();
    assert.equal(manager.handleUsageError({error: 'SOCKS proxy is used by 2 profiles', usages: ['A', 'B']}), true);
    assert.equal(manager.handleUsageError({error: 'SOCKS proxy is used by 1 persistent session', usages: ['Build box']}), true);
    assert.equal(manager.handleUsageError({error: 'Invalid host format'}), false);
    assert.deepEqual(notifications.map(item => item.message), [
        'This SOCKS5 proxy is used by 2 host(s): A, B',
        'This SOCKS5 proxy is still used by 1 persistent session(s). Close them before deleting the proxy: Build box',
    ]);
});

function withCredentials(setupResult, draft) {
    const calls = [];
    setupResult.manager.upsertSocksProxy = proxy => calls.push(['upsert', proxy.id]);
    setupResult.manager.resetEditor = () => calls.push(['reset']);
    setupResult.manager.getById = id => (id ? {id, host: 'proxy.example', port: 1080, username: 'u', auth_type: 'password', remote_dns: true} : null);
    // The page talks to the Go server, which saves a record and its password
    // in one request; no feature check decides the path.
    setupResult.window.NativeCredentials = {
        inlineDraft: () => draft,
        passwordNameTaken: () => false,
        mutate: async (method, payload) => {
            calls.push(['mutate', method, payload.resource_kind || payload.resource_id, payload.credential_id ?? null,
                Object.hasOwn(payload, 'password'), payload.resource.host]);
            return {resource: {id: 'sp-1'}};
        },
    };
    return calls;
}

test('a new SOCKS5 proxy and its saved password are stored in one request', async () => {
    const result = setup({success: true, socks_proxy: {id: 'sp-1'}});
    const calls = withCredentials(result, {credential_id: 'saved-1'});
    await result.manager.save('Proxy', 'proxy.example', '1080', 'u', 'password', true);
    assert.deepEqual(calls, [['mutate', 'create_for_resource', 'socks', 'saved-1', false, 'proxy.example'], ['upsert', 'sp-1'], ['reset']]);
    assert.equal(result.sent.length, 0);
    assert.equal(result.manager.pending, false);
});

test('an edited SOCKS5 proxy with a new password is stored in one request', async () => {
    const result = setup({success: true, socks_proxy: {id: 'sp-1'}});
    const calls = withCredentials(result, {name: 'Proxy password', password: 'synthetic-secret'});
    result.manager.editingId = 'sp-1';
    await result.manager.save('Proxy', 'proxy.example', '1080', 'u', 'password', true);
    assert.deepEqual(calls, [['mutate', 'create', 'socks:sp-1', null, true, 'proxy.example'], ['upsert', 'sp-1'], ['reset']]);
    assert.equal(result.sent.length, 0);
});

test('a SOCKS5 proxy without a password is saved on its own', async () => {
    const result = setup({success: true, socks_proxy: {id: 'sp-1'}});
    const calls = withCredentials(result, null);
    await result.manager.save('Proxy', 'proxy.example', '1080', '', 'none', true);
    assert.deepEqual(result.sent.map(item => item.event), ['save_socks_proxy']);
    assert.deepEqual(calls, [['upsert', 'sp-1'], ['reset']]);
    assert.equal(result.manager.pending, false);
});
