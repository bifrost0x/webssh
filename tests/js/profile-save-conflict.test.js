const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const hostsShim = require('../../static/js/realtime-shim-hosts.js');

function editorRig() {
    const fields = {};
    const field = (value = '') => ({value, checked: false, dataset: {}, hidden: false,
        classList: {contains: name => name === 'show'}});
    for (const id of ['profileEditorPostConnectMode', 'profileEditorName', 'profileEditorGroup', 'profileEditorHost',
        'profileEditorPort', 'profileEditorUsername', 'profileEditorAuthType', 'profileEditorKeySelect',
        'profileEditorJumpHostSelect', 'profileEditorPlatformIcon', 'profileEditorRole', 'profileEditorView',
        'profileManagementModal']) fields[id] = field();
    fields.profileEditorView.classList = {contains: () => false};
    fields.profileEditorPostConnectMode.value = 'none';
    fields.profileEditorAuthType.value = 'password';
    fields.profileEditorName.value = 'Web';
    fields.profileEditorHost.value = 'web.example';
    fields.profileEditorUsername.value = 'root';
    fields.profileEditorPort.value = '22';
    const buttons = [{disabled: false, setAttribute() {}, removeAttribute() {}}];
    const source = fs.readFileSync(path.join(__dirname, '../../static/js/profile-manager.js'), 'utf8');
    const context = {window: {}, document: {getElementById: id => fields[id] || null, querySelectorAll: () => buttons}};
    vm.createContext(context);
    vm.runInContext(source, context);
    const manager = context.window.ProfileManager;
    const sent = [];
    const notices = [];
    context.window.socket = {emit: (event, payload, ack) => sent.push([event, payload, ack])};
    context.window.showNotification = (text, kind) => notices.push([text, kind]);
    manager.editorSnapshot = () => 'draft';
    manager.herdrEditorPayload = () => null;
    manager.renderProfileSelect = () => {};
    manager.renderManagementList = () => {};
    manager.refreshEmptyPanes = () => {};
    manager.showManagementList = () => {};
    manager.profiles = [{id: 'web', name: 'Web', host: 'web.example', port: 22, username: 'root',
        auth_type: 'password', updated_at: '2026-11-29T10:00:00+00:00'}];
    manager.editingProfileId = 'web';
    manager.editingProfileStamp = '2026-11-29T10:00:00+00:00';
    return {manager, sent, notices, fields};
}

const flush = () => new Promise(resolve => setImmediate(resolve));
const stale = {success: false, code: 'precondition_failed', error: 'This host was changed in another window.'};
const stored = {id: 'web', name: 'Web', host: 'web.example', port: 2201, username: 'root', auth_type: 'password',
    updated_at: '2026-11-29T10:05:00+00:00'};

test('a host edit names the version the editor loaded', async () => {
    const {manager, sent} = editorRig();
    await manager.saveFromEditor();
    assert.equal(sent[0][0], 'save_profile');
    assert.equal(sent[0][1].expected_updated_at, '2026-11-29T10:00:00+00:00');
});

test('a new host is saved without a version', async () => {
    const {manager, sent} = editorRig();
    manager.editingProfileId = null;
    manager.editingProfileStamp = null;
    await manager.saveFromEditor();
    assert.equal(Object.hasOwn(sent[0][1], 'expected_updated_at'), false);
});

test('a stale save asks before anything else and overwrites with the stored version', async () => {
    const {manager, sent, notices} = editorRig();
    const asked = [];
    manager.askSaveConflict = async () => { asked.push(true); return 'overwrite'; };
    await manager.saveFromEditor();
    await sent[0][2](stale);
    assert.equal(sent[1][0], 'list_profiles');
    sent[1][1]({success: true, profiles: [stored]});
    await flush();
    assert.equal(asked.length, 1);
    assert.equal(sent[2][0], 'save_profile');
    assert.equal(sent[2][1].expected_updated_at, stored.updated_at);
    assert.equal(sent[2][1].port, 22, 'the form is saved as it is');
    assert.deepEqual(notices, [], 'no raw error toast');
});

test('reload shows the stored version and keeping the draft sends nothing', async () => {
    const {manager, sent} = editorRig();
    const opened = [];
    manager.openEditor = (id, options) => opened.push([id, options]);
    manager.askSaveConflict = async () => 'reload';
    await manager.saveFromEditor();
    await sent[0][2](stale);
    sent[1][1]({success: true, profiles: [stored]});
    await flush();
    assert.deepEqual(opened.map(([id, options]) => [id, options.confirmed]), [['web', true]]);
    assert.equal(manager.profiles.find(item => item.id === 'web').port, 2201);
    assert.equal(sent.length, 2);

    const kept = editorRig();
    kept.manager.askSaveConflict = async () => null;
    await kept.manager.saveFromEditor();
    await kept.sent[0][2](stale);
    kept.sent[1][1]({success: true, profiles: [stored]});
    await flush();
    assert.equal(kept.sent.length, 2, 'no further save');
    assert.equal(kept.manager.editingProfileStamp, '2026-11-29T10:00:00+00:00');
});

test('a host deleted in another window is reported without a dialog', async () => {
    const {manager, sent, notices} = editorRig();
    manager.askSaveConflict = async () => { throw new Error('no dialog expected'); };
    await manager.saveFromEditor();
    await sent[0][2](stale);
    sent[1][1]({success: true, profiles: []});
    await flush();
    assert.equal(notices.length, 1);
    assert.equal(notices[0][1], 'error');
});

test('the realtime shim leaves a stale save to the editor', () => {
    const answered = hostsShim.requests.save_profile.answeredByPage;
    assert.equal(answered({code: 'precondition_failed'}), true);
    assert.equal(answered({code: 'validation_error'}), false);
});

test('a favorite toggled while editing does not advance the version the editor names', () => {
    const {manager} = editorRig();
    manager.toggleFavorite('web', acknowledge => acknowledge({success: true,
        profile: {...manager.profiles[0], favorite: true, updated_at: '2026-11-29T10:09:00+00:00'}}));
    assert.equal(manager.profiles[0].favorite, true);
    assert.equal(manager.editingProfileStamp, '2026-11-29T10:00:00+00:00',
        'another window may have changed the host; only a reload or an explicit overwrite moves the version');
});
