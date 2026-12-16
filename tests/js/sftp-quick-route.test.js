const test = require('node:test');
const assert = require('node:assert/strict');

global.window = {};
global.document = {};
global.ProfileLauncherUtils = require('../../static/js/profile-launcher-utils.js');
require('../../static/js/file-directory-requests.js');
require('../../static/js/file-connections.js');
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
