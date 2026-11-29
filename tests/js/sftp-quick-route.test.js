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
    assert.match(manager([]).quickSftpRoute({id: 'host', jump_host_id: 'jp'}).error, /^Save a password for this jump host/);
    assert.deepEqual(manager(['jump:jp']).quickSftpRoute({id: 'host', jump_host_id: 'jp'}).route,
        {jump_host_id: 'jp', jump_saved_password: true});
    window.isSecureContext = false;
    assert.match(manager(['jump:jp']).quickSftpRoute({id: 'host', jump_host_id: 'jp'}).error, /require HTTPS/);
    // A jump host that is not loaded is left to the server to resolve.
    window.isSecureContext = true;
    assert.deepEqual(manager().quickSftpRoute({id: 'host', jump_host_id: 'gone'}).route, {jump_host_id: 'gone'});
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
