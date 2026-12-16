// A folder copy to a case-insensitive destination that holds names
// differing only in case is refused by the server with CONFLICT and the
// reason case_collision; the page explains it instead of the generic
// conflict text.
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
require('../../static/js/file-workspace-state.js');
require('../../static/js/profile-launcher-utils.js');
require('../../static/js/file-directory-requests.js');
require('../../static/js/file-connections.js');
require('../../static/js/sftp-file-manager.js');
const SFTPFileManager = global.window.SFTPFileManager;

const refused = {
    transfer_id: 'copy-1', direction: 'server_to_server', status: 'failed', error_code: 'CONFLICT',
    error: 'A file or folder already exists at the destination.', retryable: false, reason: 'case_collision',
};

test('the realtime shim keeps the case collision reason of a copy', () => {
    const [, payload] = transferShim.events['transfer.finished'](refused);
    assert.equal(payload.reason, 'case_collision');
});

test('the file manager explains a case collision of a copy', () => {
    const manager = Object.create(SFTPFileManager.prototype);
    manager.t = (key, fallback) => fallback;
    assert.match(
        manager.transferFailureMessage('CONFLICT', null, {copy: true, reason: 'case_collision'}),
        /differ only in upper and lower case/,
    );
    assert.equal(
        manager.transferFailureMessage('CONFLICT', null, {copy: true}),
        'A file or folder already exists at the destination.',
    );
});
