// The editor refuses a binary file and a file with carriage returns that no
// line feed follows. The server names the reason; the page says it in the
// user's language, and other server texts stay as they are.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {LOCALES, localeTable} = require('./i18n-locales.js');

function preview(i18n) {
    const source = fs.readFileSync(path.join(__dirname, '../../static/js/file-preview.js'), 'utf8');
    const part = source.slice(source.indexOf('const FilePreview = {'), source.indexOf('window.FilePreview = FilePreview;'));
    const context = {window: {i18n}, i18n, document: {getElementById: () => null}, console};
    vm.runInNewContext(`${part}\nglobalThis.preview = FilePreview;`, context);
    return context.preview;
}

test('the reasons of a refused editor open are translated in every language', () => {
    const tables = localeTable();
    for (const locale of LOCALES) {
        const table = tables[locale];
        const p = preview({t: (key, fallback) => table[key] ?? fallback});
        for (const [reason, key] of [['lone_cr', 'editor.loneCarriageReturn'], ['binary', 'editor.binaryFile']]) {
            const text = p.editErrorMessage({code: 'FILE_BINARY', reason, error: 'server text'});
            assert.ok(table[key], `${locale} ${key}`);
            assert.equal(text, table[key], `${locale} ${reason}`);
            if (locale !== 'en') assert.notEqual(text, tables.en[key], `${locale} ${reason}`);
        }
    }
});

test('other refusals keep the server text, and a missing one falls back', () => {
    const p = preview({t: (key, fallback) => fallback});
    assert.equal(p.editErrorMessage({code: 'FILE_TOO_LARGE', error: 'File too large to edit. Maximum: 1MB'}),
        'File too large to edit. Maximum: 1MB');
    assert.equal(p.editErrorMessage({code: 'FILE_BINARY', reason: 'something new', error: 'server text'}), 'server text');
    assert.equal(p.editErrorMessage({}), 'Failed to open file');
});
