// A folder copied onto itself, into its own subtree or onto a folder that
// contains it is refused by the server: before the copy starts with
// invalid_request and the reason overlap, after it started with
// TRANSFER_UNAVAILABLE and the same reason. The page explains both instead
// of the generic transfer failure text.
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

const acks = require('../../static/js/realtime-acks.js');
const transferShim = require('../../static/js/realtime-shim-transfer.js');
require('../../static/js/file-workspace-state.js');
require('../../static/js/profile-launcher-utils.js');
require('../../static/js/file-directory-requests.js');
require('../../static/js/file-connections.js');
require('../../static/js/sftp-file-manager.js');
const SFTPFileManager = global.window.SFTPFileManager;

const request = {
    source_id: 'sftp-session:a', request_id: 'r1', destination_source_id: 'sftp-session:a',
    source_path: '/srv/b', dest_path: '/srv/b/sub',
};
const copyFailure = err => transferShim.requests.transfer_server_to_server.failure(acks.failure(err), request);

const pageText = details => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.t = (key, fallback) => fallback;
    return manager.transferFailureMessage(details.error_code, details.error, {...details, copy: true});
};

test('the shim turns a refused overlapping copy into a transfer failure with its reason', () => {
    const failed = copyFailure({
        code: 'invalid_request', message: 'A folder cannot be copied into itself or onto a folder that contains it',
        details: {reason: 'overlap'},
    });
    assert.equal(failed.success, false);
    assert.equal(failed.error_code, 'TRANSFER_UNAVAILABLE');
    assert.equal(failed.reason, 'overlap');
    assert.equal(failed.retryable, false);
    assert.equal(failed.request_id, 'r1');
});

test('a malformed copy request keeps the answer of the Python handler', () => {
    for (const err of [{code: 'invalid_request', message: 'Invalid path'},
        {code: 'invalid_request', message: 'x', details: {reason: 'case_collision'}}]) {
        const failed = copyFailure(err);
        assert.equal(failed.error, 'Missing required fields');
        assert.equal(failed.error_code, undefined);
        assert.equal(failed.reason, undefined);
    }
});

test('the shim keeps the overlap reason of a copy that ended', () => {
    const [name, payload] = transferShim.events['transfer.finished']({
        transfer_id: 'copy-1', direction: 'server_to_server', status: 'failed', error_code: 'TRANSFER_UNAVAILABLE',
        error: 'The transfer could not be completed.', retryable: false, reason: 'overlap',
        copy: {source_id: 'sftp-session:a', request_id: 'r1', destination_source_id: 'sftp-quick:b'},
    });
    assert.equal(name, 's2s_transfer_error');
    assert.equal(payload.reason, 'overlap');
});

test('the file manager explains an overlapping copy', () => {
    const refused = copyFailure({code: 'invalid_request', message: 'refused', details: {reason: 'overlap'}});
    assert.match(pageText(refused), /cannot be copied into itself/);
    assert.equal(
        pageText({error_code: 'TRANSFER_UNAVAILABLE', error: 'The transfer could not be completed.'}),
        'The transfer could not be completed.',
    );
});
