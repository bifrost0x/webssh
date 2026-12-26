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
    const context = { trustedHTML: String, setTimeout: fn => { context.timeout = fn; return 1; }, clearTimeout() {}, window: { ByteSize: require('../../static/js/byte-size'), WebSSHConfirm: { ask: async () => true }, removeEventListener() {}, addEventListener() {}, ModalManager: { open() {} } }, document: { getElementById: id => fields[id] || null }, socket: { connected: true, emit: (event, data) => events.push({event, data}) }, showNotification() {}, console };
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

const previewPanels = ['previewLoading', 'previewError', 'previewBinary', 'previewImage', 'previewContent'];
test('a file opened for editing over unsaved edits enters the editor once they are discarded', async () => {
    const { preview, fields, context, events } = setupOpening();
    preview.handleEditData({ ...events[1].data, content: 'first', revision: 'first-revision' });
    fields.editorContent.value = 'unsaved';
    preview.markDirty();
    let answer;
    context.window.WebSSHConfirm.ask = () => new Promise(resolve => { answer = resolve; });
    const opening = preview.openForEditing('sftp-session:s', '/new/second.txt', 'second.txt');
    // Nothing changes while the question is open.
    assert.equal(preview.currentPath, '/new/new.txt');
    assert.equal(fields.editorContent.value, 'unsaved');
    answer(true);
    await opening;
    assert.equal(preview.currentPath, '/new/second.txt');
    assert.equal(events.at(-1).event, 'open_file_for_edit');
    assert.equal(events.at(-1).data.path, '/new/second.txt');
});

function setupOpening(filename = 'new.txt') {
    const fixture = setup();
    const { preview, fields, context, classes } = fixture;
    for (const id of [...previewPanels, 'previewTruncated', 'previewCode', 'previewLineNumbers',
        'previewErrorMessage', 'previewImageElement', 'previewTruncatedSize', 'previewTotalSize',
        'fileEditor', 'previewEditBtn', 'previewCopyBtn', 'previewDownloadBtn', 'previewRefreshBtn']) {
        fields[id] = { classList: classes(), focus() {}, src: '' };
        fields[id].classList.add('hidden');
    }
    context.socket.on = () => {};
    context.socket.off = () => {};
    fields.editorContent.focus = () => {};
    preview.modal = { classList: classes() };
    preview.editMode = false;
    preview.dirty = false;
    preview.openForEditing('sftp-session:s', `/new/${filename}`, filename);
    return fixture;
}

for (const order of ['preview-first', 'edit-first']) {
    for (const kind of ['text', 'truncated', 'binary', 'error', 'image', 'image-error']) {
        test(`direct editor keeps preview hidden and restores it on cancel (${order}, ${kind})`, async () => {
            const image = kind.startsWith('image');
            const { preview, fields, events } = setupOpening(image ? 'new.svg' : 'new.txt');
            assert.deepEqual(events.map(item => item.event), [image ? 'download_file_binary' : 'preview_file', 'open_file_for_edit']);
            const previewRequest = events[0].data;
            const editRequest = events[1].data;
            const deliverPreview = () => {
                if (image) {
                    preview._pendingImageHandler({ ...previewRequest, encoding: 'base64', file_data: 'PHN2Zy8+', size: 6 });
                    if (kind === 'image-error') fields.previewImageElement.onerror();
                } else if (kind === 'error') {
                    preview.handlePreviewError({ ...previewRequest, error: 'Preview unavailable' });
                } else {
                    preview.handlePreviewData({ ...previewRequest, filename: 'new.txt', content: 'preview\n',
                        size: 12, read_size: 8, truncated: kind === 'truncated', is_binary: kind === 'binary' });
                }
            };
            const deliverEdit = () => {
                preview.handleEditData({ ...editRequest, content: 'full editable content', revision: 'revision',
                    original_bytes: 'ZnVsbA==', encoding: 'utf-8', newline: 'lf' });
                fields.editorContent.value = 'unsaved draft';
                preview.markDirty();
            };
            if (order === 'preview-first') { deliverPreview(); deliverEdit(); }
            else { deliverEdit(); deliverPreview(); }

            assert.equal(preview.editMode, true);
            assert.equal(fields.fileEditor.classList.contains('hidden'), false);
            for (const id of [...previewPanels, 'previewTruncated', 'previewEditBtn', 'previewCopyBtn', 'previewDownloadBtn', 'previewRefreshBtn']) {
                assert.equal(fields[id].classList.contains('hidden'), true, `${id} stays hidden while editing`);
            }
            assert.equal(fields.editorContent.value, 'unsaved draft');
            assert.equal(preview.editBaseline, 'full editable content');
            assert.equal(preview.editRevision, 'revision');
            assert.equal(preview.editOriginalBytes, 'ZnVsbA==');
            assert.equal(preview.dirty, true);

            await preview.cancelEdit();
            const expected = { text: 'previewContent', truncated: 'previewContent', binary: 'previewBinary',
                error: 'previewError', image: 'previewImage', 'image-error': 'previewError' }[kind];
            for (const id of previewPanels) {
                assert.equal(fields[id].classList.contains('hidden'), id !== expected, `${id} restored after cancel`);
            }
            assert.equal(fields.fileEditor.classList.contains('hidden'), true);
            assert.equal(fields.previewTruncated.classList.contains('hidden'), kind !== 'truncated');
            assert.equal(fields.previewEditBtn.classList.contains('hidden'), !['text', 'truncated'].includes(kind));
            assert.equal(events.length, 2, 'cancel only reveals the received preview, without any extra request');
            if (['text', 'truncated'].includes(kind)) {
                assert.equal(preview._previewFullContent, 'preview\n');
                assert.equal(fields.previewCode.textContent, 'preview');
            }
        });
    }
}

test('cancelling direct editing before its preview arrives restores loading until the matching response', async () => {
    const { preview, fields, events } = setupOpening();
    preview.handleEditData({ ...events[1].data, content: '', revision: 'empty' });
    assert.equal(fields.previewLoading.classList.contains('hidden'), true);
    await preview.cancelEdit();
    assert.equal(fields.previewLoading.classList.contains('hidden'), false);
    assert.equal(fields.previewEditBtn.classList.contains('hidden'), true);
    preview.handlePreviewData({ ...events[0].data, filename: 'new.txt', content: '', size: 0 });
    assert.equal(fields.previewLoading.classList.contains('hidden'), true);
    assert.equal(fields.previewContent.classList.contains('hidden'), false);
    assert.equal(fields.previewEditBtn.classList.contains('hidden'), false);
});

test('an abandoned image error cannot replace the preview of another source', () => {
    const { preview, fields, events } = setupOpening('new.svg');
    preview._pendingImageHandler({ ...events[0].data, encoding: 'base64', file_data: 'PHN2Zy8+', size: 6 });
    const oldError = fields.previewImageElement.onerror;
    preview.open('smb-quick:other', '/other.txt', 'other.txt');
    preview.handlePreviewData({ ...events.at(-1).data, filename: 'other.txt', content: 'other source', size: 12 });
    oldError();
    assert.equal(fields.previewContent.classList.contains('hidden'), false);
    assert.equal(fields.previewError.classList.contains('hidden'), true);
    assert.equal(preview._previewFullContent, 'other source');
    assert.equal(preview.currentSourceId, 'smb-quick:other');
});

test('late responses from an abandoned direct editor cannot change the new target or draft', () => {
    const { preview, fields, events } = setupOpening();
    const oldPreview = events[0].data;
    const oldEdit = events[1].data;
    preview.openForEditing('smb-quick:other', '/other.txt', 'other.txt');
    preview.handleEditData({ ...events.at(-1).data, content: 'current', revision: 'current-revision' });
    fields.editorContent.value = 'current draft';
    preview.markDirty();
    preview.handlePreviewData({ ...oldPreview, filename: 'new.txt', content: 'stale preview', size: 13 });
    preview.handlePreviewError({ ...oldPreview, error: 'stale error' });
    preview.handleEditData({ ...oldEdit, content: 'stale editor', revision: 'stale-revision' });
    assert.equal(fields.previewContent.classList.contains('hidden'), true);
    assert.equal(fields.previewError.classList.contains('hidden'), true);
    assert.equal(fields.fileEditor.classList.contains('hidden'), false);
    assert.equal(fields.editorContent.value, 'current draft');
    assert.equal(preview.editRevision, 'current-revision');
    assert.equal(preview.currentSourceId, 'smb-quick:other');
});

test('unconfirmed save blocks another mutation and preserves the draft', () => {
    const {preview, events, fields, context} = setup();
    save(preview);
    context.timeout();
    save(preview);
    assert.equal(events.length, 1);
    assert.equal(fields.editorContent.value, 'one');
    assert.equal(preview.saveOutcomeUnknown, true);
});

for (const warning of [undefined, 'SMB_RECOVERY_BACKUP_RETAINED']) {
    test(`retained editor invalidates original-byte backup after save (${warning || 'late acknowledgement'})`, () => {
        const {preview, fields, events, context} = setup();
        preview.editOriginalBytes = 'b3JpZ2luYWw=';
        save(preview);
        context.timeout();
        fields.editorContent.value = 'second edit';
        preview.handleFileSaved({...events[0].data, revision: 'r2', warning_code: warning});
        preview.saveEdit();
        assert.equal(preview.editBaseline, 'one');
        assert.equal(preview.editOriginalBytes, null);
        assert.equal(fields.editorBackupBtn.disabled, true);
        assert.equal(fields.editorReviewOriginal.value, 'one');
    });
}

test('save acknowledgement preserves text entered while saving and updates revision', () => {
    const {preview, fields, events} = setup();
    save(preview);
    const sent = events[0].data;
    fields.editorContent.value = 'two';
    preview.markDirty();
    preview.handleFileSaved({...sent, revision: 'r2'});
    assert.equal(preview.editMode, true);
    assert.equal(preview.dirty, true);
    assert.equal(preview.editRevision, 'r2');
    assert.equal(preview.refreshed, undefined);
    save(preview);
    assert.equal(events[1].data.content, 'two');
    assert.equal(events[1].data.expected_revision, 'r2');
});

test('opening another file clears old copy content until fresh response', async () => {
    const {preview, context} = setup();
    preview.showLoading = () => {};
    preview._previewFullContent = 'old file';
    let copied = false;
    context.TerminalManager = { writeTextToClipboard: async () => { copied = true; } };
    await preview.open('sftp-session:s', '/b', 'b.txt');
    await preview.copyToClipboard();
    assert.equal(copied, false);
    assert.equal(preview._previewFullContent, null);
});

test('copy uses existing clipboard helper when browser Clipboard API is absent', async () => {
    const {preview, context} = setup();
    preview._previewFullContent = 'current file\n';
    context.navigator = {};
    let copied;
    context.TerminalManager = { writeTextToClipboard: async text => { copied = text; } };
    await preview.copyToClipboard();
    assert.equal(copied, 'current file\n');
});

test('unchanged successful save closes editor and duplicate submission is ignored', () => {
    const {preview, events} = setup();
    save(preview);
    save(preview);
    assert.equal(events.length, 1);
    preview.handleFileSaved({...events[0].data, revision: 'r2'});
    assert.equal(preview.editMode, false);
    assert.equal(preview.dirty, false);
    assert.equal(preview.refreshed, true);
});

test('failed save retains dirty text and permits a deliberate retry', () => {
    const {preview, events} = setup();
    save(preview);
    preview.handleSocketError({...events[0].data, operation: 'save_file', error: 'failed'});
    assert.equal(preview.dirty, true);
    save(preview);
    assert.equal(events.length, 2);
});

test('late acknowledgement reconciles uncertainty before another save is allowed', () => {
    const {preview, fields, events, context} = setup();
    save(preview);
    const first = events[0].data;
    context.timeout();
    assert.equal(preview.dirty, true);
    save(preview);
    assert.equal(events.length, 1);
    fields.editorContent.value = 'new draft';
    preview.handleFileSaved({...first, revision: 'late'});
    assert.equal(preview.editRevision, 'late');
    assert.equal(preview.editMode, true);
    save(preview);
    assert.equal(events.length, 2);
    preview.handleSocketError({...events[1].data, operation: 'save_file', error: 'conflict'});
    fields.editorContent.value = 'new draft';
    save(preview);
    assert.equal(events[2].data.expected_revision, 'late');
});

test('late acknowledgement reconciles revision and retains newer text', () => {
    const {preview, fields, events, context} = setup();
    save(preview);
    context.timeout();
    fields.editorContent.value = 'new draft';
    preview.handleFileSaved({...events[0].data, revision: 'r2'});
    assert.equal(preview.editMode, true);
    assert.equal(preview.dirty, true);
    save(preview);
    assert.equal(events[1].data.expected_revision, 'r2');
    assert.equal(events[1].data.content, 'new draft');
});

test('older acknowledgement cannot roll revision back after newer success', () => {
    const {preview, fields, events, context} = setup();
    save(preview);
    context.timeout();
    fields.editorContent.value = 'two';
    preview.handleFileSaved({...events[0].data, revision: 'r2'});
    save(preview);
    fields.editorContent.value = 'three';
    preview.handleFileSaved({...events[1].data, revision: 'r3'});
    preview.handleFileSaved({...events[0].data, revision: 'r2'});
    assert.equal(preview.editRevision, 'r3');
    assert.equal(fields.editorContent.value, 'three');
});

test('reopening the same file ignores acknowledgement from abandoned editor', async () => {
    const {preview, events, context} = setup();
    save(preview);
    context.timeout();
    preview.showLoading = () => {};
    await preview.open('sftp-session:s', '/a', 'a.txt');
    preview.editMode = true;
    preview.editRevision = 'reopened';
    preview.handleFileSaved({...events[0].data, revision: 'old'});
    assert.equal(preview.editRevision, 'reopened');
});

test('disconnect preserves the draft and blocks retry until the result is reconciled', () => {
    const {preview, events, context} = setup();
    save(preview);
    context.socket.connected = false;
    preview.interruptSave();
    save(preview);
    assert.equal(events.length, 1);
    context.socket.connected = true;
    save(preview);
    assert.equal(events.length, 1);
    assert.equal(preview.saveOutcomeUnknown, true);
});


test('save requires deliberate review and commit with exact baseline and target', () => {
    const { preview, fields, events } = setup();
    preview.saveEdit();
    assert.equal(events.length, 0);
    assert.equal(fields.editorReviewOriginal.value, '');
    assert.equal(fields.editorReviewEdited.value, 'one');
    assert.match(fields.editorReviewTarget.textContent, /user@first.example:22/);
    assert.match(fields.editorReviewTarget.textContent, /\/a/);
    preview.commitReviewedEdit();
    assert.equal(events.length, 1);
    assert.equal(events[0].data.content, 'one');
    assert.equal(events[0].data.expected_revision, 'r1');
});

test('edited text and changed revision invalidate an earlier review', () => {
    for (const change of ['text', 'revision', 'path', 'source']) {
        const { preview, fields, events } = setup();
        preview.saveEdit();
        if (change === 'text') fields.editorContent.value = 'unreviewed';
        if (change === 'revision') preview.editRevision = 'r2';
        if (change === 'path') preview.currentPath = '/other';
        if (change === 'source') preview.currentSourceId = 'smb-quick:other';
        preview.commitReviewedEdit();
        assert.equal(events.length, 0, change);
        assert.equal(fields.editorContent.value, change === 'text' ? 'unreviewed' : 'one');
    }
});

test('dirty state clears when content returns to the loaded baseline', () => {
    const { preview, fields } = setup();
    fields.editorContent.value = '';
    preview.markDirty();
    assert.equal(preview.dirty, false);
});

test('opening another source cannot discard a draft without confirmation', async () => {
    const { preview, fields, context, events } = setup();
    context.window.WebSSHConfirm.ask = async () => false;
    await preview.open('smb-quick:other', '/other', 'other.txt');
    assert.equal(preview.currentSourceId, 'sftp-session:s');
    assert.equal(preview.currentPath, '/a');
    assert.equal(fields.editorContent.value, 'one');
    assert.equal(events.length, 0);
});

test('non-atomic SMB consent cannot save content changed since the review', async () => {
    const { preview, fields, context, events } = setup();
    save(preview);
    fields.editorContent.value = 'unreviewed';
    context.window.WebSSHConfirm.ask = async () => true;
    preview.handleSocketError({ ...events[0].data, operation: 'save_file', code: 'SMB_RECOVERABLE_REPLACE_REQUIRED', save_challenge: 'challenge' });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(events.length, 1);
    assert.equal(fields.editorContent.value, 'unreviewed');
});

test('duplicate edit response cannot overwrite a draft or its captured revision', () => {
    const { preview, fields } = setup();
    fields.editorContent.focus = () => {};
    preview.currentEditRequestId = 'load';
    const data = { source_id: 'sftp-session:s', path: '/a', request_id: 'load', content: 'loaded', revision: 'loaded-revision', original_bytes: 'bG9hZGVk', endpoint: 'authoritative.example:22' };
    preview.handleEditData(data);
    assert.equal(preview.editBaseline, 'loaded');
    assert.equal(preview.editOriginalBytes, 'bG9hZGVk');
    assert.equal(preview.editTarget.endpoint, 'authoritative.example:22');
    fields.editorContent.value = 'draft';
    preview.handleEditData({ ...data, content: 'stale', revision: 'stale' });
    assert.equal(fields.editorContent.value, 'draft');
    assert.equal(preview.editRevision, 'loaded-revision');
});

test('pending save still requires confirmation after a draft is reverted', async () => {
    const { preview, fields, context, events } = setup();
    save(preview);
    fields.editorContent.value = '';
    preview.markDirty();
    assert.equal(preview.dirty, false);
    context.window.WebSSHConfirm.ask = async () => false;
    await preview.open('smb-quick:other', '/other', 'other.txt');
    assert.equal(preview.currentSourceId, 'sftp-session:s');
    assert.equal(events.length, 1);
});

test('oversized pasted draft is retained without generating a review or a save', () => {
    const { preview, fields, events } = setup();
    fields.editorContent.value = 'a'.repeat(5 * 1024 * 1024 + 1);
    preview.saveEdit();
    assert.equal(preview.editReview, null);
    assert.match(fields.editorStatus.textContent, /too large/i);
    assert.equal(events.length, 0);
    assert.equal(fields.editorContent.value.length, 5 * 1024 * 1024 + 1);
});

test('preview file sizes use the shared byte formatter', () => {
    const { preview } = setup();
    const cases = [
        [0, '0 B'], [undefined, '0 B'], [null, '0 B'], [NaN, '0 B'],
        [1, '1 B'], [1023, '1023 B'], [1024, '1 KiB'], [1536, '1.5 KiB'],
        [1024 ** 2, '1 MiB'], [5 * 1024 ** 3, '5 GiB'], [2 ** 40, '1 TiB'],
    ];
    for (const [input, expected] of cases) {
        assert.equal(preview.formatFileSize(input), expected, String(input));
    }
});
