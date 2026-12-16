const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const vm = require('node:vm');
function load() {
    const context = { window: {}, document: { addEventListener() {} } };
    const file = 'static/js/credential-picker.js';
    if (fs.existsSync(file)) vm.runInNewContext(fs.readFileSync(file, 'utf8'), context);
    return context.window.CredentialPicker;
}
test('saved password requires an enabled store, a valid assignment and an exact explicit resource', () => {
    const picker = load();
    assert.ok(picker, 'shared credential picker is available');
    const use = {resource_id: 'jump:1', valid: true};
    const state = {enabled: true, profiles: [{id: 'jump:1', host: 'host', port: 22, username: 'alice'}], credentials: [{uses: [use]}]};
    const target = {host: 'host', port: '22', username: 'alice'};
    assert.equal(picker.available(state, 'jump:1', target), true);
    assert.equal(picker.available(state, '1', target), false);
    assert.equal(picker.available(state, 'jump:1', {...target, host: 'elsewhere'}), false);
    use.valid = false;
    assert.equal(picker.available(state, 'jump:1', target), false);
    use.valid = true;
    state.enabled = false;
    assert.equal(picker.available(state, 'jump:1', target), false);
    // The passphrase vault of 3.3 is gone; its state grants nothing.
    assert.equal(picker.available({profiles: state.profiles, vault: {unlocked: true, credentials: [{profile_id: 'jump:1', valid: true}]}}, 'jump:1', target), false);
});
test('SMB credential selection binds the share and domain as well as host and user', () => {
    const picker = load();
    assert.ok(picker, 'shared credential picker is available');
    const target = {host: 'nas', username: 'alice', share: 'docs', domain: 'office'};
    const state = {enabled: true, profiles: [{id: 'smb:1', ...target}], credentials: [{uses: [{resource_id: 'smb:1', valid: true}]}]};
    assert.equal(picker.available(state, 'smb:1', target), true);
    assert.equal(picker.available(state, 'smb:1', {...target, share: 'private'}), false);
    assert.equal(picker.available(state, 'smb:1', {...target, domain: 'other'}), false);
});

test('SSH credential availability distinguishes an omitted direct route from a SOCKS route', () => {
    const picker = load();
    const target = {host: 'host', port: 22, username: 'alice', auth_type: 'password', jump_host_id: null};
    const resource = {id: 'profile', ...target, socks_proxy_id: 'proxy-a'};
    const state = {enabled: true, profiles: [resource], credentials: [{uses: [{resource_id: 'profile', valid: true}]}]};
    assert.equal(picker.available(state, 'profile', target), false);
    assert.equal(picker.available(state, 'profile', {...target, socks_proxy_id: 'proxy-a'}), true);
    assert.equal(picker.available(state, 'profile', {...target, socks_proxy_id: 'proxy-b'}), false);
    resource.socks_proxy_id = null;
    assert.equal(picker.available(state, 'profile', target), true);
    assert.equal(picker.available(state, 'profile', {...target, socks_proxy_id: 'proxy-a'}), false);
});

// The SMB dialog has one select for saved passwords; use() prepares the chosen one.
function smbForm(profile, fields) {
    const calls = [];
    const node = (extra = {}) => ({classList: {contains: () => true}, dataset: {}, addEventListener() {}, append() {}, after() {}, setAttribute() {}, value: '', ...extra});
    const form = node(), elements = {smbSourceModal: node(), smbSourcePassword: null};
    elements.smbSourcePassword = node({closest: name => name === 'form' ? form : node(), required: true, disabled: false});
    for (const [id, value] of Object.entries(fields)) elements[id] = node({value});
    const context = {
        DOMException, MutationObserver: class { observe() {} },
        document: {addEventListener() {}, createElement: () => node(), getElementById: id => elements[id] || null},
        window: {NativeCredentials: {
            load: async () => ({enabled: true, credentials: [{id: 'c1', uses: [{resource_id: 'smb:1', valid: profile?.ready === true}]}], profiles: profile ? [profile] : []}),
            mutate: async (method, payload) => { calls.push([method, payload.resource_id, payload.credential_id]); },
            reviewAssignment: async (...args) => { calls.push(['review', ...args.slice(0, 2)]); },
            authorizeTarget: async (id, target) => { calls.push(['once', id, target.share]); return {credential_target_token: 'token'}; },
        }},
    };
    vm.runInNewContext(fs.readFileSync('static/js/credential-picker.js', 'utf8'), context);
    context.window.CredentialPicker.install();
    return {calls, picker: context.window.CredentialPicker, elements};
}
const smbFields = {smbSourceHost: 'nas', smbSourceUsername: 'alice', smbSourceShare: 'docs', smbSourceDomain: ''};
const smbShare = {id: 'smb:1', host: 'nas', username: 'alice', share: 'docs', domain: ''};
for (const [name, profile, fields, calls, id, token] of [
    ['a saved share keeps the chosen password', smbShare, {}, [['assign', 'smb:1', 'c1']], 'smb:1', null],
    ['a saved share with this password needs nothing more', {...smbShare, credential_id: 'c1', ready: true}, {}, [], 'smb:1', null],
    ['an assignment to review is never renewed without the question', {...smbShare, credential_id: 'c1'}, {}, [['review', 'smb:1', 'c1']], 'smb:1', null],
    ['an edited destination is approved once and not assigned', smbShare, {smbSourceShare: 'private'}, [['once', 'c1', 'private']], 'c1', 'token'],
    ['an unsaved share is approved once', null, {smbSourceSaved: ''}, [['once', 'c1', 'docs']], 'c1', 'token'],
]) test(`SMB saved password: ${name}`, async () => {
    const form = smbForm(profile, {smbSourceSaved: '1', ...smbFields, ...fields});
    await form.picker.use('smbSourcePassword', 'c1', () => true);
    assert.deepEqual(form.calls, calls);
    assert.equal(form.picker.get('smbSourcePassword'), id);
    assert.equal(form.picker.token('smbSourcePassword'), token);
});
test('SMB saved password: a destination changed meanwhile is not used', async () => {
    const form = smbForm(null, {smbSourceSaved: '', ...smbFields});
    const pending = form.picker.use('smbSourcePassword', 'c1', () => true);
    form.elements.smbSourceHost.value = 'other';
    await assert.rejects(pending, {name: 'AbortError'});
    assert.deepEqual(form.calls, []);
    assert.equal(form.picker.get('smbSourcePassword'), null);
});
