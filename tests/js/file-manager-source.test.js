const assert = require('node:assert/strict');
const test = require('node:test');
const {at, between, count, read} = require('./support/source-text');

const preview = () => read('static/js/file-preview.js');
const manager = () => read('static/js/sftp-file-manager.js');

test('file preview addresses files by their canonical source id', () => {
    const body = between(preview(), 'const FilePreview = {', 'window.FilePreview = FilePreview;');
    assert.ok(body.includes('currentSourceId: null'));
    assert.ok(body.includes('source_id: this.currentSourceId'));
});

test('a new pane starts without a source', () => {
    assert.ok(between(manager(), 'createEmptyPaneState()', 'normalizeSourceDescriptor(').includes('source: null'));
});

test('the file manager trusts only source capabilities the server supplied', () => {
    const source = manager();
    for (const fallback of [
        'defaultSftpCapabilities()',
        'session.file_source || session.fileSource || {',
        'connection.file_source || connection.fileSource || {',
        "source?.security?.hostKeyVerified || source?.kind === 'sftp'",
    ]) assert.equal(source.includes(fallback), false, fallback);
});

test('an empty source shows one action icon', () => {
    const source = manager();
    const emptyState = between(source, 'if (!this.getPaneSourceId(state))', 'const sortedFiles =');
    assert.equal(count(emptyState, 'folder_open'), 1);
});

test('the file manager does not open the source launcher implicitly', () => {
    const source = manager();
    assert.equal(between(source, '    open() {', '    close(options = {})').includes('openSourceLauncher'), false);
    assert.equal(between(source, '    setWorkspaceLayout(layout) {', '    buildSourceCatalog()').includes('openSourceLauncher'), false);
});

test('the file manager offers a move picker, folder drops and SMB help', () => {
    const source = manager();
    const template = read('internal/httpapi/pages/index.gohtml');
    const paneMarkup = between(source, '    paneMarkup(paneSide, active) {', '`;');
    assert.equal(count(paneMarkup, 'data-pane-action="move"'), 1);
    assert.equal(count(source, 'data-pane-action="move"'), 1);
    for (const fragment of [
        "${this.paneMarkup('left', true)}",
        "${this.paneMarkup('right', false)}",
        'id="fmMove"',
        'openMovePicker(pane)',
        'consumeMovePickerListing(data)',
        'movePickerTargetReason(picker)',
        "dialog.setAttribute('role', 'dialog')",
        "dialog.setAttribute('aria-modal', 'true')",
        'setupDirectoryDropTarget(item, pane, index)',
        'moveSelectedToDirectory(pane, targetIndex, selectedItems)',
        'canStartSamePaneMove(pane)',
    ]) assert.ok(source.includes(fragment), fragment);
    assert.equal(count(source, 'id="fmTransferBetween"'), 1);
    assert.ok(template.includes('SFTP-File-Workspace-and-Transfers'));
    assert.ok(template.includes('target="_blank" rel="noopener noreferrer"'));
});

test('the image preview keeps its listener until the correlated response arrives', () => {
    const handler = between(preview(), 'const handleBinaryDownload = (data) => {', 'this._pendingImageHandler = handleBinaryDownload;');
    assert.ok(at(handler, 'this.matchesResponse(data, requestId)') < at(handler, "socket.off('file_download_ready_binary', handleBinaryDownload)"));
});
