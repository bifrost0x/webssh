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

test('a saved host behind a jump host is ready for Quick SFTP without the jump host password', () => {
    window.JumpHostManager = {loaded: true, jumpHosts: [{id: 'jump', auth_type: 'password'}]};
    window.SocksProxyManager = {loaded: true, socksProxies: []};
    const profile = {id: 'host', host: 'h', username: 'u', auth_type: 'password', jump_host_id: 'jump'};
    assert.equal(manager(['host']).quickSftpReadiness(profile).state, 'saved');
    assert.equal(manager([]).quickSftpReadiness(profile).state, 'password-needed');
    // Not waiting for jump hosts that Quick SFTP does not use.
    window.JumpHostManager = {loaded: false, jumpHosts: []};
    assert.notEqual(manager(['host']).quickSftpReadiness(profile).state, 'loading');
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
