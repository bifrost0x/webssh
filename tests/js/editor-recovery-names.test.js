// The editor's SMB recovery notices name the files to keep during a manual
// recovery. "$$", "$&", "$`" and "$'" are legal in such names and must reach
// the notice literally, not as String.replace patterns.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

function setup() {
    const source = fs.readFileSync(path.join(__dirname, '../../static/js/file-preview.js'), 'utf8');
    const part = source.slice(source.indexOf('const FilePreview = {'), source.indexOf('window.FilePreview = FilePreview;'));
    const classes = () => {
        const values = new Set();
        return {
            add: (...items) => items.forEach(item => values.add(item)),
            remove: (...items) => items.forEach(item => values.delete(item)),
            contains: item => values.has(item),
            toggle(item, force = !values.has(item)) {
                if (force) values.add(item);
                else values.delete(item);
                return force;
            },
        };
    };
    const fields = Object.fromEntries(['editorStatus', 'previewFilename', 'previewSize', 'editorReview', 'editorReviewTarget', 'editorReviewDiff', 'editorReviewLimited', 'editorReviewOriginal', 'editorReviewEdited', 'editorCommitBtn', 'editorBackupBtn'].map(id => [id, { classList: classes(), focus() {} }]));
    const makeDiffNode = () => ({ dataset: {}, children: [], appendChild(child) { this.children.push(child); } });
    fields.editorReviewDiff.ownerDocument = { createElement: makeDiffNode, createDocumentFragment: makeDiffNode };
    fields.editorReviewDiff.replaceChildren = fragment => { fields.editorReviewDiff.children = fragment.children; };
    fields.editorContent = { value: 'one', classList: classes() };
    const events = [];
    const context = { setTimeout: fn => { context.timeout = fn; return 1; }, clearTimeout() {}, window: { ByteSize: require('../../static/js/byte-size'), WebSSHConfirm: { ask: async () => true }, removeEventListener() {}, addEventListener() {}, ModalManager: { open() {} } }, document: { getElementById: id => fields[id] || null }, socket: { connected: true, emit: (event, data) => events.push({event, data}) }, showNotification() {}, console };
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../../static/js/file-edit-diff.js'), 'utf8'), context);
    vm.runInNewContext(part + '\nglobalThis.preview = FilePreview;', context);
    const preview = context.preview;
    Object.assign(preview, { currentSourceId: 'sftp-session:s', currentPath: '/a', editMode: true, dirty: true, editRevision: 'r1', editBaseline: '', editTarget: { sourceId: 'sftp-session:s', path: '/a', endpoint: 'user@first.example:22' } });
    preview.refresh = () => { preview.refreshed = true; };
    return { preview, fields, events, context, classes };
}

function save(preview) {
    preview.saveEdit();
    preview.commitReviewedEdit();
}

const NAME = "budget$$2026$'.xlsx";

test('a retained SMB recovery backup is named exactly', () => {
    const {preview, fields, events, context} = setup();
    save(preview);
    context.timeout();
    preview.handleFileSaved({...events[0].data, revision: 'r2',
        warning_code: 'SMB_RECOVERY_BACKUP_RETAINED', recovery_leaves: [NAME]});
    assert.ok(String(fields.editorStatus.textContent).endsWith(NAME), `notice: ${fields.editorStatus.textContent}`);
});

test('the files of a required SMB recovery are named exactly', () => {
    const {preview, fields, events} = setup();
    save(preview);
    const leaves = [NAME, ".x$&.webssh-recovery-0123456789abcdef01234567.bak"];
    preview.handleSocketError({operation: 'save_file', request_id: events[0].data.request_id,
        source_id: events[0].data.source_id, code: 'SMB_RECOVERY_REQUIRED', recovery_leaves: leaves});
    assert.ok(String(fields.editorStatus.textContent).endsWith(leaves.join(', ')), `notice: ${fields.editorStatus.textContent}`);
});
