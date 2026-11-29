const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

// The Go server saves a jump host and its password in one request; no
// feature check decides the path.
function setup(draft) {
    const calls = [];
    const sent = [];
    const element = {checked: false, dataset: {}, classList: {contains: () => true}, hidden: false};
    const window = {
        addEventListener() {},
        showNotification: (message, type) => calls.push(['notify', message, type]),
        socket: {
            connected: true,
            timeout: () => ({emit: (event, payload, callback) => {
                sent.push({event, payload});
                callback(null, {success: true, jump_host: {id: 'jh-1'}});
            }}),
        },
        NativeCredentials: {
            inlineDraft: () => draft,
            passwordNameTaken: () => false,
            mutate: async (method, payload) => {
                calls.push(['mutate', method, payload.resource_kind || payload.resource_id, payload.credential_id ?? null,
                    Object.hasOwn(payload, 'password'), payload.resource.host]);
                return {resource: {id: 'jh-1'}};
            },
        },
    };
    const context = {window, document: {getElementById: () => element}};
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../../static/js/jump-host-manager.js'), 'utf8'), context);
    const manager = window.JumpHostManager;
    manager.renderEditorState = manager.renderList = () => {};
    manager.draft = () => 'draft';
    manager.upsertJumpHost = jumpHost => calls.push(['upsert', jumpHost.id]);
    manager.resetEditor = () => calls.push(['reset']);
    manager.getById = id => (id ? {id, host: 'bastion.example', port: 22, username: 'u', auth_type: 'password', key_id: null} : null);
    return {manager, calls, sent};
}

test('a new jump host and its saved password are stored in one request', async () => {
    const {manager, calls, sent} = setup({credential_id: 'saved-1'});
    await manager.save('Bastion', 'bastion.example', '22', 'u', 'password', null);
    assert.deepEqual(calls, [['mutate', 'create_for_resource', 'jump', 'saved-1', false, 'bastion.example'], ['upsert', 'jh-1'], ['reset']]);
    assert.equal(sent.length, 0);
    assert.equal(manager.pending, false);
});

test('an edited jump host with a new password is stored in one request', async () => {
    const {manager, calls, sent} = setup({name: 'Bastion password', password: 'synthetic-secret'});
    manager.editingId = 'jh-1';
    await manager.save('Bastion', 'bastion.example', '22', 'u', 'password', null);
    assert.deepEqual(calls, [['mutate', 'create', 'jump:jh-1', null, true, 'bastion.example'], ['upsert', 'jh-1'], ['reset']]);
    assert.equal(sent.length, 0);
});

test('a jump host with key authentication is saved on its own', async () => {
    const {manager, calls, sent} = setup(null);
    await manager.save('Bastion', 'bastion.example', '22', 'u', 'key', 'key-1');
    assert.deepEqual(sent.map(item => item.event), ['save_jump_host']);
    assert.equal(sent[0].payload.key_id, 'key-1');
    assert.deepEqual(calls, [['upsert', 'jh-1'], ['reset']]);
    assert.equal(manager.pending, false);
});
