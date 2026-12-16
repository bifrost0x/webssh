// The refusals of a local directory arrive with an English message and a
// reason; the page shows the translated text for the reason, in the rename
// dialog as for a delete, and names a source that was not fully checked in
// its pane header before anyone tries.
const assert = require('node:assert/strict');
const test = require('node:test');

const { loadEscapeHtml } = require('./support/escape-html');
const { localeTable, LOCALES } = require('./i18n-locales');

global.window = { escapeHtml: loadEscapeHtml(), ByteSize: require('../../static/js/byte-size') };
global.document = { getElementById: () => null };
require('../../static/js/file-workspace-state.js');
require('../../static/js/profile-launcher-utils.js');
require('../../static/js/file-directory-requests.js');
require('../../static/js/file-connections.js');
require('../../static/js/sftp-file-manager.js');
const SFTPFileManager = global.window.SFTPFileManager;
const FileDirectoryRequests = global.window.FileDirectoryRequests;

const REASONS = ['local_checking', 'local_unverified', 'local_mounts_changed', 'local_reserved_name',
    'local_hides_unread', 'local_below_unread', 'local_uncheckable'];

function manager(table = {}) {
    const m = Object.create(SFTPFileManager.prototype);
    m.t = (key, fallback) => table[key] ?? fallback;
    return m;
}

test('every local refusal reason has a text in every language', () => {
    for (const locale of LOCALES) {
        const table = localeTable()[locale];
        for (const reason of REASONS) {
            const [key] = FileDirectoryRequests.FILE_REFUSALS[reason];
            assert.equal(typeof table[key], 'string', `${locale} ${key}`);
        }
        for (const key of ['fm.workspace.localUnverified', 'fm.workspace.localPartlyChecked']) {
            assert.equal(typeof table[key], 'string', `${locale} ${key}`);
        }
    }
});

test('a refusal with a local reason is shown translated, others are left alone', () => {
    const de = localeTable().de;
    const m = manager(de);
    const text = m.fileRefusalText({ code: 'PERMISSION_DENIED', error: 'This local directory could not be checked completely', reason: 'local_unverified' });
    assert.equal(text, de['fm.local.unverified']);
    assert.equal(m.fileRefusalText({ code: 'PERMISSION_DENIED', error: 'x', reason: 'read_only' }), null);
    assert.equal(m.fileRefusalText({ code: 'PERMISSION_DENIED', error: 'x', reason: 'constructor' }), null);
});

test('the rename dialog shows the reason of a local refusal', () => {
    require('../../static/js/file-mutation-dialog.js');
    const Dialog = global.window.FileMutationDialog;
    const m = manager();
    const dialog = Object.create(Dialog.prototype);
    dialog.manager = m;
    assert.match(dialog.renameError({ code: 'PERMISSION_DENIED', error: 'x', reason: 'local_hides_unread' }), /cannot read a folder inside this one/);
    assert.equal(dialog.renameError({ code: 'PERMISSION_DENIED', error: 'x' }), 'Permission denied. You cannot rename items in this directory.');
});

test('the pane header names a local source that was not fully checked', () => {
    const m = manager();
    const source = m.normalizeSourceDescriptor({
        source_id: 'local:media', kind: 'local', label: 'Local: media', endpoint: '', protocol: 'Local',
        capabilities: ['list', 'write'], notice: 'local_partly_checked',
    });
    assert.equal(source.notice, 'local_partly_checked');
    assert.match(m.sourceNotice(source), /some folders cannot be renamed or deleted/);
    const forged = m.normalizeSourceDescriptor({
        source_id: 'local:media', kind: 'local', label: 'Local: media', endpoint: '', protocol: 'Local',
        capabilities: [], notice: '<b>x</b>',
    });
    assert.equal(forged.notice, undefined);
    assert.equal(m.sourceNotice(forged), '');
    // The header reads the source of the open tab.
    const workspace = new global.window.FileWorkspaceState(() => ({}));
    assert.match(m.sourceNotice(workspace.openTab('left', source).source), /some folders cannot be renamed or deleted/);
    assert.equal(m.sourceNotice(workspace.openTab('right', forged).source), '');
});

test('a new name with a backslash names the rule', () => {
    const m = manager();
    assert.equal(m.fileRefusalText({ code: 'INVALID_REQUEST', error: 'Names cannot contain a backslash.', reason: 'name_backslash' }),
        'Enter a name without / or \\, not a path.');
});
