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

// Files ask like a terminal: for the jump host and the target, and their
// result closes a prompt that is still open.
test('a files connection asks for the host keys of its jump host and its target', () => {
    const {listeners, sent, nodes} = setup();
    listeners.ssh_host_key({prompt_id: 'jump', client_request_id: 'current', context: 'jump_host', fingerprint: 'SHA256:jump', host: 'bastion', port: 22});
    assert.match(nodes.sshHostKeyTarget.textContent, /bastion:22/);
    nodes.sshHostKeyAccept.click();
    listeners.ssh_host_key({prompt_id: 'target', client_request_id: 'current', context: 'target', fingerprint: 'SHA256:target', host: 'inner', port: 22});
    nodes.sshHostKeyAccept.click();
    assert.deepEqual(sent.map(item => [item[1].prompt_id, item[1].accepted]), [['jump', true], ['target', true]]);
});

test('the result of a files connection closes its pending host-key prompt', () => {
    for (const result of ['quick_connect_error', 'quick_connect_success']) {
        const {listeners, sent, nodes} = setup();
        listeners.ssh_host_key({prompt_id: 'p', client_request_id: 'current', fingerprint: 'SHA256:key'});
        listeners[result]({client_request_id: 'current', code: 'timeout'});
        nodes.sshHostKeyAccept.click();
        assert.equal(sent.length, 0, result);
    }
});

test('the page awaits prompts only for its current attempt, a reconnect or a gateway', () => {
    const app = fs.readFileSync('static/js/app.js', 'utf8');
    const start = app.indexOf('window.SSHHostTrust?.init(socket, ') + 'window.SSHHostTrust?.init(socket, '.length;
    const awaits = vm.runInNewContext(`let currentConnectRequestId = 'quick_mine';
        const cancelledConnectRequestIds = new Set(['quick_stopped']), window = {SSHGatewayDialog: {has: id => id === 'gateway_1'}};
        (${app.slice(start, app.indexOf(');\n', start))})`, {});
    assert.equal(awaits('quick_mine'), true);
    assert.equal(awaits('gateway_1'), true);
    for (const id of ['quick_other', 'quick_', 'quick_stopped', '', null, undefined]) assert.equal(awaits(id), false, String(id));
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
