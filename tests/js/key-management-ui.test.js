const assert = require('node:assert/strict');
const test = require('node:test');
const {at, between, indexPage, read} = require('./support/source-text');
const {LOCALES, localeTable} = require('./i18n-locales.js');

const template = indexPage();
const profileManager = read('static/js/profile-manager.js');
const app = read('static/js/app.js');
const style = read('static/css/style.css');

test('the host editor contains an accessible inline key uploader', () => {
    const keyGroup = between(template, 'id="profileEditorKeyGroup"', 'id="profileEditorJumpHostSelect"');
    for (const fragment of [
        'id="profileEditorAddKeyBtn"', 'type="button"', 'aria-controls="profileEditorAddKeyPanel"', 'aria-expanded="false"',
        'id="profileEditorAddKeyPanel"', 'id="profileEditorNewKeyName"', 'id="profileEditorNewKeyContent"',
        'id="profileEditorKeyUploadStatus"', 'role="status"', 'aria-live="polite"',
    ]) assert.ok(keyGroup.includes(fragment), fragment);
    // Inside the host editor form; a nested form would submit the wrong one.
    assert.equal(keyGroup.includes('<form'), false);
});

test('key changes use acknowledgements and keep the local state', () => {
    for (const fragment of [
        'uploadKey(name, keyContent, callback = null)', 'beginKeyRename(keyId)', 'cancelKeyRename()', 'submitKeyRename(keyId, name)',
        'beginKeyReplacement(keyId)', 'cancelKeyReplacement()', 'submitKeyReplacement(keyId, keyContent)', 'upsertKeySummary(summary)',
        // Upload and replacement go through sendKeyChange, which retries with
        // a step-up grant or passphrase; rename emits directly.
        'window.socket.emit(event, {...payload, ...extra}, resolve)', "this.sendKeyChange('upload_key'", "window.socket.emit('rename_key'",
        "this.sendKeyChange('replace_key'", 'this.upsertKeySummary(acknowledgement.key)', 'profileEditorKeySelect', 'editingKeyId',
        'editingKeyName', 'keyRenamePending', 'inlineKeyUploadPending', 'replacingKeyId', 'replacementKeyContent', 'keyReplacePending',
    ]) assert.ok(profileManager.includes(fragment), fragment);
});

test('cancelling the inline key uploader discards the pasted key', () => {
    const cancel = between(profileManager, "getElementById('profileEditorCancelKeyBtn')", "getElementById('profileEditorUploadKeyBtn')");
    assert.ok(cancel.includes("'profileEditorNewKeyContent'"));
    assert.ok(cancel.includes("field.value = ''"));
});

test('a failed key rename keeps the submitted draft', () => {
    assert.ok(profileManager.includes('this.editingKeyName = name;'));
    assert.ok(profileManager.includes('input.value = this.editingKeyName ?? key.name;'));
    const failure = between(profileManager, 'if (!acknowledgement?.success', 'this.editingKeyId = null;');
    assert.equal(failure.includes('this.editingKeyName = null'), false);
});

test('the key list uses delegated actions and renders names as text', () => {
    for (const fragment of [
        "closest('[data-key-action]')", 'button.dataset.keyAction = action', "'rename',", "'save-rename',", "'cancel-rename',",
        "'replace',", "'confirm-replace',", "'cancel-replace',", 'nameStrong.textContent = key.name',
    ]) assert.ok(profileManager.includes(fragment), fragment);
    assert.equal(profileManager.includes('innerHTML = key.name'), false);
});

test('key replacement is accessible, warns and keeps secrets out of markup', () => {
    for (const fragment of [
        "replacementEditor.className = 'key-replace-editor'", "textarea.className = 'form-control key-replace-input'",
        "status.setAttribute('role', 'status')", "status.setAttribute('aria-live', 'polite')", 'warning.id = warningId',
        "textarea.setAttribute('aria-describedby', `${warningId} ${statusId}`)", 'warning.textContent = this.t(', 'label.textContent = this.t(',
        "'keys.replaceWarning'",
    ]) assert.ok(profileManager.includes(fragment), fragment);
    assert.equal(profileManager.includes('replacementEditor.innerHTML'), false);
    const table = localeTable();
    for (const key of ['keys.replaceWarning', 'keys.replaceConfirm', 'keys.replaceFailed']) {
        for (const locale of LOCALES) assert.ok(table[locale][key], `${locale}: ${key}`);
    }
});

test('key events refresh the key list without resetting the host editor', () => {
    for (const fragment of ["socket.on('key_replaced'", "socket.on('key_renamed'", 'ProfileManager.upsertKeySummary(data.key)']) {
        assert.ok(app.includes(fragment), fragment);
    }
    const keyUploaded = app.slice(at(app, "socket.on('key_uploaded'"), at(app, "socket.on('key_deleted'"));
    assert.equal(keyUploaded.includes('profileEditorForm'), false);
});

test('inline key controls are responsive', () => {
    for (const selector of [
        '.profile-inline-key', '.key-item-actions', '.key-rename-editor', '.key-replace-editor', '.key-replace-warning',
        '.key-replace-status.error', '.profile-inline-key-status.error', '@media (max-width: 375px)',
    ]) assert.ok(style.includes(selector), selector);
});
