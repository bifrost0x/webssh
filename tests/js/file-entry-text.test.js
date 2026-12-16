// What a delete or overwrite question says, how a listing is sorted, and that
// a range selection follows the order shown.
const assert = require('node:assert/strict');
const test = require('node:test');
const { loadEscapeHtml } = require('./support/escape-html');

global.window = { escapeHtml: loadEscapeHtml(), ByteSize: require('../../static/js/byte-size') };
global.document = { getElementById: () => null };
global.window.VisibleText = require('../../static/js/visible-text.js');
require('../../static/js/file-workspace-state.js');
require('../../static/js/profile-launcher-utils.js');
require('../../static/js/file-directory-requests.js');
require('../../static/js/file-connections.js');
require('../../static/js/file-entry-text.js');
require('../../static/js/sftp-file-manager.js');
const SFTPFileManager = global.window.SFTPFileManager;
const text = global.window.FileEntryText;

const source = { sourceId: 'sftp-session:a', label: 'nas', endpoint: 'root@10.0.0.5:22' };
const RLO = String.fromCodePoint(0x202e);

function manager(files, extra = {}) {
    const state = { source, path: '/srv', files, selected: new Set(), lastSelected: -1, nextDirectoryCursor: null, ...extra };
    const instance = Object.create(SFTPFileManager.prototype);
    Object.assign(instance, {
        panes: { left: state }, displayMode: 'embedded', activePane: 'left', notes: [],
        t: (_key, fallback) => fallback,
        setActivePane() {}, updateSelectionVisual() {}, fileOperationBlocked: () => false, sourceCan: () => true,
        showNotification(message) { this.notes.push(message); },
    });
    return { instance, state };
}

test('the source is named with user, host and port', () => {
    assert.equal(text.sourceText(source), 'nas (root@10.0.0.5:22)');
    assert.equal(text.sourceText({ label: 'root@10.0.0.5', endpoint: '10.0.0.5:22' }), 'root@10.0.0.5:22');
    assert.equal(text.sourceText({ label: 'Media', endpoint: '' }), 'Media');
});

test('deleting one folder names host, full path and its content', () => {
    const { instance, state } = manager([{ name: `a${RLO}b`, is_dir: true }]);
    const question = text.deleteQuestion(instance, state, state.files);
    assert.equal(question.title, 'Delete "a[U+202E]b"?');
    assert.equal(question.message, 'nas (root@10.0.0.5:22)\n/srv/a[U+202E]b\nFolder and everything in it\nThis cannot be undone!');
});

test('deleting many items lists some, counts the rest and says what is not loaded', () => {
    const files = Array.from({ length: 12 }, (_, i) => ({ name: `f${i}`, is_dir: i < 2 }));
    const { instance, state } = manager(files, { nextDirectoryCursor: 'next' });
    const { title, message } = text.deleteQuestion(instance, state, files);
    assert.equal(title, 'Delete 12 items?');
    for (const part of ['\n/srv\n', '\nf0/\n', '\nf9\n', 'and 2 more', 'everything in them: 2', 'Only loaded entries']) {
        assert.ok(message.includes(part), part);
    }
    assert.ok(!message.includes('f10'));
    assert.ok(!text.deleteQuestion(instance, state, files.slice(0, 3)).message.includes('Only loaded'));
    // A listing that ended at the member limit has no cursor but more entries.
    Object.assign(state, { nextDirectoryCursor: null, memberLimitReached: true });
    assert.ok(text.deleteQuestion(instance, state, files).message.includes('Only loaded entries'));
    state.memberLimitReached = false;
    assert.ok(!text.deleteQuestion(instance, state, files).message.includes('Only loaded entries'));
});

test('the delete request carries the true name', async () => {
    const { instance, state } = manager([{ name: `a${RLO}b`, is_dir: false }]);
    state.selected.add(0);
    const sent = [];
    global.window.WebSSHConfirm = { ask: async () => true };
    global.window.FileBatchOperations = { deletePaths: async (_manager, id, paths) => sent.push(id, ...paths) };
    await instance.deleteSelected();
    assert.deepEqual(sent, ['sftp-session:a', `/srv/a${RLO}b`]);
});

test('an overwrite question shows both files as far as they are known', () => {
    const { instance, state } = manager([{ name: 'Report.txt', is_dir: false, size: 2048, modified: 1700000000 }]);
    const ask = (remotePath, sourceId = source.sourceId) => text.conflictLines(instance, { remotePath, sourceId, size: 10, modified: 1700000000000 });
    assert.match(ask('/srv/Report.txt').join('|'), /^nas \(root@10\.0\.0\.5:22\)\|\/srv\/Report\.txt\|Existing: 2(\.0)? KiB, .*2023.*\|New: 10 B, .*2023/);
    assert.ok(!ask('/srv/report.txt').join().includes('Existing'));
    assert.ok(!ask('/other/Report.txt').join().includes('Existing'));
    state.loading = true;
    assert.ok(!ask('/srv/Report.txt').join().includes('Existing'));
    assert.deepEqual(text.conflictLines(instance, { filename: 'x' }), []);
});

test('sorting keeps folders first and breaks ties by name', () => {
    const files = [
        { name: 'b', size: 1, modified: 3 }, { name: 'a', size: 9, modified: 1 }, { name: 'c', size: 1, modified: 2 },
        { name: 'z', is_dir: true, size: 4096, modified: 9 }, { name: 'y', is_dir: true, size: 1, modified: 8 },
    ];
    const order = sort => [...files].sort(text.compare(sort)).map(file => file.name).join('');
    assert.equal(order(), 'yzabc');
    assert.equal(order({ key: 'name', descending: true }), 'zycba');
    assert.equal(order({ key: 'size' }), 'yzbca');
    assert.equal(order({ key: 'size', descending: true }), 'yzabc');
    assert.equal(order({ key: 'modified', descending: true }), 'zybca');
});

test('a Shift range takes the rows shown between both clicks', () => {
    // The server's order differs from the order shown: a b c d.
    const { instance, state } = manager([{ name: 'a' }, { name: 'd' }, { name: 'b' }, { name: 'c' }]);
    const picked = () => [...state.selected].map(i => state.files[i].name).sort().join('');
    instance.handleItemClick({ stopPropagation() {}, preventDefault() {} }, 'left', 0);
    instance.handleItemClick({ shiftKey: true, stopPropagation() {}, preventDefault() {} }, 'left', 2);
    assert.equal(picked(), 'ab');
    // A start that is no longer listed selects only the clicked row.
    state.selected.clear();
    state.lastSelected = 40;
    instance.handleItemClick({ shiftKey: true, stopPropagation() {}, preventDefault() {} }, 'left', 3);
    assert.equal(picked(), 'c');
});

test('the panel beside a terminal ignores the sorting of the File Manager', () => {
    const { instance } = manager([{ name: 'a', size: 1 }, { name: 'b', size: 9 }]);
    instance.paneSort = { left: { key: 'size', descending: true } };
    const order = () => instance.sortedPaneFiles('left').map(file => file.name).join('');
    assert.equal(order(), 'ab');
    instance.displayMode = 'modal';
    assert.equal(order(), 'ba');
});

test('a Shift range follows the rows on screen, not a newer sorting', () => {
    const { instance, state } = manager([{ name: 'a', size: 3 }, { name: 'b', size: 1 }, { name: 'c', size: 2 }]);
    state.shownFiles = [state.files[1], state.files[2], state.files[0]];
    instance.handleItemClick({ stopPropagation() {}, preventDefault() {} }, 'left', 1);
    instance.handleItemClick({ shiftKey: true, stopPropagation() {}, preventDefault() {} }, 'left', 2);
    assert.deepEqual([...state.selected].sort(), [1, 2]);
    instance.handleItemClick({ stopPropagation() {}, preventDefault() {} }, 'left', 1);
    instance.handleItemClick({ shiftKey: true, stopPropagation() {}, preventDefault() {} }, 'left', 0);
    assert.deepEqual([...state.selected].sort(), [0, 1, 2]);
});

test('select all says when the folder has entries that are not loaded', () => {
    const { instance, state } = manager([{ name: 'a' }]);
    instance.setPaneSelection('left', true);
    assert.deepEqual(instance.notes, []);
    state.nextDirectoryCursor = 'next';
    instance.setPaneSelection('left', true);
    assert.match(instance.notes[0], /Only loaded entries are selected/);
});

test('file names that match object members get the plain icon', () => {
    const { instance } = manager([]);
    for (const name of ['x.constructor', 'x.toString', 'x.__proto__']) {
        assert.equal(instance.getFileIcon(name), instance.getFileIcon('x.unknown'));
    }
});
