const assert = require('node:assert/strict');
const test = require('node:test');

const { loadEscapeHtml } = require('./support/escape-html');

global.window = { escapeHtml: loadEscapeHtml() };
global.document = {
    getElementById: () => null,
    querySelector: () => ({ content: 'csrf' }),
    createElement: () => ({ click() {}, remove() {}, style: {} }),
    body: { appendChild() {} },
};

const transferShim = require('../../static/js/realtime-shim-transfer.js');
const BinaryTransferClient = require('../../static/js/binary-transfer-client.js');
require('../../static/js/file-workspace-state.js');
require('../../static/js/profile-launcher-utils.js');
require('../../static/js/file-directory-requests.js');
require('../../static/js/file-connections.js');
require('../../static/js/sftp-file-manager.js');
const SFTPFileManager = global.window.SFTPFileManager;

const flush = () => new Promise(resolve => setImmediate(resolve));
const refused = {
    transfer_id: 'zip-1', direction: 'download', status: 'failed', error_code: 'TRANSFER_UNAVAILABLE',
    error: 'Folder downloads do not include symbolic links: docs/latest', retryable: false, link_path: 'docs/latest',
};

test('the realtime shim keeps the link of a refused folder download', () => {
    const [event, payload] = transferShim.events['transfer.finished'](refused);
    assert.equal(event, 'transfer_finished');
    assert.equal(payload.link_path, 'docs/latest');
});

test('the transfer client reports the link with the failed folder download', async () => {
    const handlers = new Map();
    const socket = {
        connected: true,
        on: (event, handler) => handlers.set(event, handler),
        emit: (event, payload, ack) => {
            if (event === 'prepare_transfer') ack({success: true, transfer_id: 'zip-1', url: '/api/transfers/t/folder-download'});
        },
    };
    const client = new BinaryTransferClient(socket);
    const errors = [];
    client.on('error', data => errors.push(data));
    client.downloadFolder('/srv/site', 'sftp-session:a');
    await flush();
    handlers.get('transfer_finished')(refused);
    assert.equal(errors.length, 1);
    assert.equal(errors[0].errorCode, 'TRANSFER_UNAVAILABLE');
    assert.equal(errors[0].linkPath, 'docs/latest');

    const unsafe = new BinaryTransferClient({on() {}, emit() {}});
    assert.equal(unsafe.normalizeFailure({...refused, link_path: 'a\u001bb'}).linkPath, undefined);
    assert.equal(unsafe.normalizeFailure({...refused, error_code: 'NOT_FOUND'}).linkPath, undefined);
});

test('the file manager names the link in the translated message', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.t = (key, fallback) => ({
        'transfer.error.link': 'Ordner-Downloads enthalten keine symbolischen Links: „{path}“.',
    }[key] || fallback);
    assert.equal(
        manager.transferFailureMessage('TRANSFER_UNAVAILABLE', null, {linkPath: 'docs/latest'}),
        'Ordner-Downloads enthalten keine symbolischen Links: „docs/latest“.',
    );
    assert.equal(
        manager.transferFailureMessage('TRANSFER_UNAVAILABLE', null, {linkPath: 'a/$&b'}),
        'Ordner-Downloads enthalten keine symbolischen Links: „a/$&b“.',
        'the path is inserted literally',
    );
    assert.equal(
        manager.transferFailureMessage('TRANSFER_UNAVAILABLE', null, {}),
        'The transfer could not be completed.',
    );
});

test('a special file is named with its own message, through shim and client', async () => {
    const special = {...refused, link_path: 'run/fifo', reason: 'special_file'};
    const [, payload] = transferShim.events['transfer.finished'](special);
    assert.equal(payload.reason, 'special_file');
    assert.equal(payload.link_path, 'run/fifo');

    const client = new BinaryTransferClient({on() {}, emit() {}});
    const failure = client.normalizeFailure(special);
    assert.equal(failure.linkPath, 'run/fifo');
    assert.equal(failure.reason, 'special_file');

    const manager = Object.create(SFTPFileManager.prototype);
    manager.t = (key, fallback) => ({
        'transfer.error.link': 'link {path}',
        'transfer.error.special': 'special {path}',
    }[key] || fallback);
    assert.equal(
        manager.transferFailureMessage('TRANSFER_UNAVAILABLE', null, {linkPath: 'run/fifo', reason: 'special_file'}),
        'special run/fifo',
    );
    assert.equal(manager.transferFailureMessage('TRANSFER_UNAVAILABLE', null, {linkPath: 'docs/latest'}), 'link docs/latest');
});
