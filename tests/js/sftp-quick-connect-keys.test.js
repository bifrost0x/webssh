const test = require('node:test');
const assert = require('node:assert/strict');

global.window = {};
global.document = {};
global.ProfileLauncherUtils = require('../../static/js/profile-launcher-utils.js');
require('../../static/js/file-directory-requests.js');
require('../../static/js/sftp-file-manager.js');
const Manager = window.SFTPFileManager;

test('the Quick SFTP key list names the type the server sends for each key', () => {
    const elements = {
        fmQcProfile: {value: '', innerHTML: '', appendChild() {}},
        fmQcHost: {focus() {}},
        fmQcKeySelect: {value: '', innerHTML: '', options: [], appendChild(option) { this.options.push(option); }},
    };
    global.document = {
        getElementById: id => elements[id] || null,
        createElement: () => ({value: '', textContent: ''}),
    };
    const handlers = {};
    const m = Object.create(Manager.prototype);
    m.loadCredentialState = () => {};
    m.qcModal = {classList: {add() {}}, setAttribute() {}};
    m.socket = {emit() {}, once: (event, handler) => { handlers[event] = handler; }};
    m.openQuickConnect();
    handlers.keys_list({keys: [{id: 'k1', name: 'my-key', key_type: 'ed25519'}, {id: 'k2', name: 'old'}]});
    assert.deepEqual(elements.fmQcKeySelect.options.map(option => option.textContent), ['my-key (ed25519)', 'old (unknown)']);
});
