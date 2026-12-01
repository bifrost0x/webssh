const test = require('node:test');
const assert = require('node:assert/strict');

global.window = {};
global.document = {};
global.ProfileLauncherUtils = require('../../static/js/profile-launcher-utils.js');
require('../../static/js/file-directory-requests.js');
require('../../static/js/sftp-file-manager.js');
const Manager = window.SFTPFileManager;

function manager(ready = []) {
    const m = Object.create(Manager.prototype);
    m.t = (_key, fallback) => fallback;
    m.credentialState = {profiles: ready.map(id => ({id, credential_status: 'ready'}))};
    return m;
}

test('a saved host behind a jump host needs the jump host credentials for Quick SFTP', () => {
    window.JumpHostManager = {loaded: true, jumpHosts: [{id: 'jump', auth_type: 'password'}]};
    window.SocksProxyManager = {loaded: true, socksProxies: []};
    const profile = {id: 'host', host: 'h', username: 'u', auth_type: 'password', jump_host_id: 'jump'};
    assert.equal(manager(['host', 'jump:jump']).quickSftpReadiness(profile).state, 'saved');
    assert.equal(manager(['host']).quickSftpReadiness(profile).state, 'password-needed');
    assert.equal(manager([]).quickSftpReadiness(profile).state, 'password-needed');
    // A jump host that signs in with a missing key is named as such.
    window.ProfileManager = {keys: [], keysLoaded: true};
    window.JumpHostManager = {loaded: true, jumpHosts: [{id: 'jump', auth_type: 'key', key_id: 'k'}]};
    assert.equal(manager(['host']).quickSftpReadiness(profile).state, 'key-missing');
    window.ProfileManager = {keys: [{id: 'k', usable: true}], keysLoaded: true};
    assert.equal(manager(['host']).quickSftpReadiness(profile).state, 'saved');
    delete window.ProfileManager;
    // The chooser waits for the jump hosts before it rates the host.
    window.JumpHostManager = {loaded: false, jumpHosts: []};
    assert.equal(manager(['host']).quickSftpReadiness(profile).state, 'loading');
});

test('Quick SFTP sends the jump host of a saved host with its saved password', () => {
    const jumpHosts = {jk: {id: 'jk', auth_type: 'key', key_id: 'k'}, jp: {id: 'jp', auth_type: 'password'}};
    window.JumpHostManager = {getById: id => jumpHosts[id] || null};
    window.SocksProxyManager = {getById: () => null};
    window.isSecureContext = true;
    assert.deepEqual(manager().quickSftpRoute({id: 'host'}).route, {});
    assert.deepEqual(manager().quickSftpRoute({id: 'host', jump_host_id: 'jk'}).route, {jump_host_id: 'jk'});
    assert.deepEqual(manager(['jump:jp']).quickSftpRoute({id: 'host', jump_host_id: 'jp'}).route,
        {jump_host_id: 'jp', jump_saved_password: true});
    // The saved password wins over one typed for the connection.
    assert.deepEqual(manager(['jump:jp']).quickSftpRoute({id: 'host', jump_host_id: 'jp'}, 'typed').route,
        {jump_host_id: 'jp', jump_saved_password: true});
    window.isSecureContext = false;
    // Over plain HTTP the saved password is never used.
    assert.match(manager(['jump:jp']).quickSftpRoute({id: 'host', jump_host_id: 'jp'}).error, /^Enter the password of jump host/);
    assert.deepEqual(manager(['jump:jp']).quickSftpRoute({id: 'host', jump_host_id: 'jp'}, 'typed').route,
        {jump_host_id: 'jp', jump_password: 'typed'});
    // A jump host that is not loaded is left to the server to resolve.
    window.isSecureContext = true;
    assert.deepEqual(manager().quickSftpRoute({id: 'host', jump_host_id: 'gone'}).route, {jump_host_id: 'gone'});
});

test('Quick SFTP takes a password typed for a jump host without a usable saved one', () => {
    window.JumpHostManager = {getById: id => (id === 'jp' ? {id: 'jp', name: 'Bastion', auth_type: 'password'} : null)};
    window.SocksProxyManager = {getById: () => null};
    window.isSecureContext = true;
    const profile = {id: 'host', jump_host_id: 'jp'};
    assert.equal(manager([]).quickSftpRoute(profile).error, 'Enter the password of jump host Bastion.');
    assert.deepEqual(manager([]).quickSftpRoute(profile, 'typed').route, {jump_host_id: 'jp', jump_password: 'typed'});
    assert.equal(manager([]).quickSftpJumpNeedingPassword(profile).id, 'jp');
    assert.equal(manager(['jump:jp']).quickSftpJumpNeedingPassword(profile), null);
    assert.equal(manager([]).quickSftpJumpNeedingPassword({id: 'host'}), null);
    window.isSecureContext = false;
    assert.equal(manager(['jump:jp']).quickSftpJumpNeedingPassword(profile).id, 'jp');
});

test('a plain HTTP page on localhost does not count on saved passwords', () => {
    window.JumpHostManager = {getById: () => ({id: 'jp', name: 'Bastion', auth_type: 'password'})};
    window.isSecureContext = true;
    window.location = {protocol: 'http:'};
    global.document = {body: {dataset: {reachedOverHttps: 'false'}}};
    const profile = {id: 'host', jump_host_id: 'jp'};
    try {
        assert.equal(manager(['jump:jp']).quickSftpSavedPasswordsUsable(), false);
        assert.equal(manager(['jump:jp']).quickSftpJumpNeedingPassword(profile).id, 'jp');
        assert.deepEqual(manager(['jump:jp']).quickSftpRoute(profile, 'typed').route, {jump_host_id: 'jp', jump_password: 'typed'});
        global.document.body.dataset.reachedOverHttps = 'true';
        assert.deepEqual(manager(['jump:jp']).quickSftpRoute(profile, 'typed').route, {jump_host_id: 'jp', jump_saved_password: true});
    } finally {
        global.document = {};
        delete window.location;
    }
});

test('the pending Quick SFTP attempt is the only one it waits for', () => {
    const m = manager();
    m.quickConnectRequestId = 'quick_a';
    assert.equal(m.awaitsQuickConnect('quick_a'), true);
    for (const id of ['quick_b', 'quick_', '', null, undefined, 42]) assert.equal(m.awaitsQuickConnect(id), false);
    m.quickConnectRequestId = null;
    assert.equal(m.awaitsQuickConnect('quick_a'), false);
    assert.equal(m.awaitsQuickConnect(null), false);
});

test('a SOCKS5 proxy that signs in names HTTPS as the reason on a plain HTTP page', () => {
    window.SocksProxyManager = {getById: () => ({id: 'p', auth_type: 'password'})};
    const profile = {id: 'host', socks_proxy_id: 'p'};
    window.isSecureContext = false;
    assert.match(manager(['socks:p']).quickSftpRoute(profile).error, /require HTTPS/);
    window.isSecureContext = true;
    assert.match(manager([]).quickSftpRoute(profile).error, /^Save a password/);
    assert.deepEqual(manager(['socks:p']).quickSftpRoute(profile).route, {socks_proxy_id: 'p', socks_saved_password: true});
});

test('a typed jump host password stays with the jump host it was typed for', () => {
    const jumpHosts = {ja: {id: 'ja', name: 'A', auth_type: 'password'}, jb: {id: 'jb', name: 'B', auth_type: 'password'}};
    window.JumpHostManager = {getById: id => jumpHosts[id] || null};
    window.SocksProxyManager = {getById: () => null};
    window.isSecureContext = false;
    const element = () => ({value: '', textContent: '', classList: {toggle() {}, contains: () => false, add() {}, remove() {}}});
    const elements = {fmQcJumpGroup: element(), fmQcJumpPassword: element(), fmQcJumpLabel: element(),
        fmQcJumpHint: element(), fmQcJumpSave: element(), fmQcProfile: element()};
    global.document = {getElementById: id => elements[id] || null, body: {dataset: {}}};
    try {
        const m = manager();
        m.qcProfiles = [{id: 'a', jump_host_id: 'ja'}, {id: 'b', jump_host_id: 'jb'}, {id: 'c', jump_host_id: 'ja'}];
        const pick = id => { elements.fmQcProfile.value = id; m.updateQuickJumpField(); };
        pick('a');
        elements.fmQcJumpPassword.value = 'secret-of-a';
        // A refresh for the same jump host keeps it, also for another host behind it.
        m.updateQuickJumpField();
        pick('c');
        assert.equal(elements.fmQcJumpPassword.value, 'secret-of-a');
        // Another jump host never gets it.
        pick('b');
        assert.equal(elements.fmQcJumpPassword.value, '');
        elements.fmQcJumpPassword.value = 'secret-of-a';
        assert.equal(m.quickJumpPasswordOwner, 'jb');
        pick('');
        assert.equal(elements.fmQcJumpPassword.value, '');
        assert.equal(m.quickJumpPasswordOwner, null);
    } finally {
        global.document = {};
    }
});

test('Quick SFTP sends a typed jump password only to the jump host it was typed for', () => {
    const source = require('node:fs').readFileSync(require('node:path').join(__dirname, '../../static/js/sftp-file-manager.js'), 'utf8');
    const submit = source.slice(source.indexOf('submitQuickConnect() {'), source.indexOf('const host = document.getElementById(\'fmQcHost\')'));
    assert.match(submit, /jumpOwner === this\.quickJumpPasswordOwner/);
    assert.match(submit, /this\.quickSftpRoute\(profile, typedJump\)/);
});
