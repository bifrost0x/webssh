const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
function setup() {
    const listeners = {}, sent = [], nodes = {};
    for (const id of ['sshHostKeyModal', 'sshHostKeyTarget', 'sshHostKeyFingerprint', 'sshHostKeyCancel', 'sshHostKeyAccept', 'sshHostKeyHowto', 'sshHostKeyHowtoCommand']) {
        nodes[id] = {textContent: '', addEventListener(name, fn) { this[name] = fn; }};
    }
    const window = {ModalManager: {open() {}, close() {}}};
    vm.runInNewContext(fs.readFileSync('static/js/ssh-host-trust.js', 'utf8'), {window, document: {getElementById: id => nodes[id]}});
    window.SSHHostTrust.init({on: (name, fn) => listeners[name] = fn, emit: (...args) => sent.push(args)}, id => id === 'current');
    return {listeners, sent, nodes};
}
test('unknown or stale requests cannot show a trust prompt', () => {
    const {listeners, sent} = setup();
    listeners.ssh_host_key({prompt_id: 'p', client_request_id: 'old', fingerprint: 'SHA256:key'});
    assert.equal(sent[0][1].accepted, false);
});
test('acceptance binds the displayed exact prompt and request', () => {
    const {listeners, sent, nodes} = setup();
    listeners.ssh_host_key({prompt_id: 'p', client_request_id: 'current', fingerprint: 'SHA256:key', host: '<host>', port: 22, key_type: 'ssh-ed25519'});
    assert.match(nodes.sshHostKeyTarget.textContent, /<host>:22/);
    assert.equal(nodes.sshHostKeyFingerprint.textContent, 'ssh-ed25519\nSHA256:key');
    nodes.sshHostKeyAccept.click();
    assert.equal(sent[0][1].prompt_id, 'p');
    assert.equal(sent[0][1].client_request_id, 'current');
    assert.equal(sent[0][1].accepted, true);
});
test('the fingerprint command names the host key file of the key type', () => {
    for (const [type, file] of [['ssh-ed25519', 'ed25519'], ['ssh-mldsa44-ed25519', 'mldsa44_ed25519'], ['ecdsa-sha2-nistp256', 'ecdsa'], ['ssh-rsa', 'rsa']]) {
        const {listeners, nodes} = setup();
        listeners.ssh_host_key({prompt_id: 'p', client_request_id: 'current', fingerprint: 'SHA256:key', key_type: type});
        assert.equal(nodes.sshHostKeyHowtoCommand.textContent, `ssh-keygen -lf /etc/ssh/ssh_host_${file}_key.pub`);
    }
});
test('disconnect clears pending approval', () => {
    const {listeners, sent, nodes} = setup();
    listeners.ssh_host_key({prompt_id: 'p', client_request_id: 'current', fingerprint: 'SHA256:key'});
    listeners.disconnect();
    nodes.sshHostKeyAccept.click();
    assert.equal(sent.length, 0);
});

test('backdrop dismissal rejects the prompt and allows the next connection decision', () => {
    const {listeners, sent, nodes} = setup();
    listeners.ssh_host_key({prompt_id: 'first', client_request_id: 'current', fingerprint: 'SHA256:first'});
    let stopped = false;
    nodes.sshHostKeyModal.click({target: nodes.sshHostKeyModal, stopPropagation() { stopped = true; }});
    assert.equal(stopped, true);
    assert.equal(sent[0][1].accepted, false);
    listeners.ssh_host_key({prompt_id: 'second', client_request_id: 'current', fingerprint: 'SHA256:second'});
    nodes.sshHostKeyAccept.click();
    assert.equal(sent[1][1].prompt_id, 'second');
    assert.equal(sent[1][1].accepted, true);
});

// Quick SFTP: only the attempt the file manager is waiting for may ask, so
// a prompt for any other request id is declined without a dialog.
function fileManagerClass() {
    if (!global.window) {
        global.window = {};
        global.document = {};
        require('../../static/js/file-directory-requests.js');
        require('../../static/js/sftp-file-manager.js');
    }
    return global.window.SFTPFileManager;
}
function quickSetup() {
    const listeners = {}, sent = [], nodes = {}, opened = [];
    for (const id of ['sshHostKeyModal', 'sshHostKeyTarget', 'sshHostKeyFingerprint', 'sshHostKeyCancel', 'sshHostKeyAccept']) {
        nodes[id] = {id, textContent: '', addEventListener(name, fn) { this[name] = fn; }};
    }
    const window = {ModalManager: {open(modal) { opened.push(modal.id); }, close() {}}};
    const manager = Object.create(fileManagerClass().prototype);
    manager.quickConnectRequestId = 'quick_mine';
    vm.runInNewContext(fs.readFileSync('static/js/ssh-host-trust.js', 'utf8'), {window, document: {getElementById: id => nodes[id]}});
    window.SSHHostTrust.init({on: (name, fn) => listeners[name] = fn, emit: (...args) => sent.push(args)},
        id => manager.awaitsQuickConnect(id));
    return {listeners, sent, nodes, opened, manager};
}

test('Quick SFTP asks for the host keys of its own pending attempt, jump host and target', () => {
    const {listeners, sent, nodes, opened} = quickSetup();
    listeners.ssh_host_key({prompt_id: 'jump', client_request_id: 'quick_mine', context: 'jump_host', fingerprint: 'SHA256:jump', host: 'bastion', port: 22});
    assert.deepEqual(opened, ['sshHostKeyModal']);
    assert.match(nodes.sshHostKeyTarget.textContent, /bastion:22/);
    nodes.sshHostKeyAccept.click();
    listeners.ssh_host_key({prompt_id: 'target', client_request_id: 'quick_mine', context: 'target', fingerprint: 'SHA256:target', host: 'inner', port: 22});
    nodes.sshHostKeyAccept.click();
    assert.deepEqual(sent.map(item => [item[1].prompt_id, item[1].accepted]), [['jump', true], ['target', true]]);
});

test('Quick SFTP declines host-key prompts of foreign or finished request ids', () => {
    const {listeners, sent, opened, manager} = quickSetup();
    for (const id of ['quick_other', 'quick_', '', undefined, 'reconnect_x']) {
        listeners.ssh_host_key({prompt_id: `p-${id}`, client_request_id: id, fingerprint: 'SHA256:key'});
    }
    manager.quickConnectRequestId = null;
    listeners.ssh_host_key({prompt_id: 'late', client_request_id: 'quick_mine', fingerprint: 'SHA256:key'});
    assert.deepEqual(opened, []);
    assert.equal(sent.length, 6);
    assert.ok(sent.every(item => item[1].accepted === false));
});

test('the Quick SFTP result closes its pending host-key prompt', () => {
    const {listeners, sent, nodes} = quickSetup();
    listeners.ssh_host_key({prompt_id: 'p', client_request_id: 'quick_mine', fingerprint: 'SHA256:key'});
    listeners.quick_connect_error({client_request_id: 'quick_mine', code: 'timeout'});
    nodes.sshHostKeyAccept.click();
    assert.equal(sent.length, 0);
});

test('the prompt names the host key file to check for the offered key type', () => {
    for (const [type, file] of [['ssh-ed25519', 'ed25519'], ['ecdsa-sha2-nistp256', 'ecdsa'], ['rsa-sha2-512', 'rsa'], ['ssh-rsa', 'rsa']]) {
        const {listeners, nodes} = setup();
        nodes.sshHostKeyHowto.open = true;
        listeners.ssh_host_key({prompt_id: 'p', client_request_id: 'current', fingerprint: 'SHA256:key', host: 'h', port: 22, key_type: type});
        assert.equal(nodes.sshHostKeyHowtoCommand.textContent, `ssh-keygen -lf /etc/ssh/ssh_host_${file}_key.pub`);
        assert.equal(nodes.sshHostKeyHowto.open, false);
    }
});
