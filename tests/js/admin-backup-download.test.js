const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {LOCALES, localeTable} = require('./i18n-locales.js');

const source = fs.readFileSync(path.join(__dirname, '../../static/js/admin.js'), 'utf8');

function loadBackupFilename() {
    const start = source.indexOf('    function backupFilename(');
    const end = source.indexOf('    async function downloadBackup(');
    assert.ok(start > 0 && end > start);
    const context = {};
    vm.runInNewContext(`${source.slice(start, end)}\nthis.backupFilename = backupFilename;`, context);
    return context.backupFilename;
}

test('the download keeps the name and extension the server sends', () => {
    const backupFilename = loadBackupFilename();
    assert.equal(backupFilename('attachment; filename="webssh-backup-20261129T101500Z.tar"'),
        'webssh-backup-20261129T101500Z.tar');
    assert.equal(backupFilename('attachment; filename="webssh-backup-20261129T101500Z.zip"'),
        'webssh-backup-20261129T101500Z.zip');
});

test('a missing or unexpected name falls back to a tar name', () => {
    const backupFilename = loadBackupFilename();
    assert.equal(backupFilename(null), 'webssh-backup.tar');
    assert.equal(backupFilename('attachment'), 'webssh-backup.tar');
    assert.equal(backupFilename('attachment; filename="../../evil.tar"'), 'webssh-backup.tar');
    assert.equal(backupFilename('attachment; filename="webssh-backup-x/../y.tar"'), 'webssh-backup.tar');
});

test('the upload field accepts tar archives and earlier ZIP backups', () => {
    const page = fs.readFileSync(path.join(__dirname, '../../internal/httpapi/pages/admin.gohtml'), 'utf8');
    const input = /<input type="file" id="backupUploadFile"[^>]*>/.exec(page);
    assert.ok(input);
    const accept = /accept="([^"]*)"/.exec(input[0])[1].split(',');
    for (const type of ['.tar', '.zip', 'application/x-tar', 'application/zip']) {
        assert.ok(accept.includes(type), type);
    }
});

test('creating and downloading a backup is preceded by the secret key warning', () => {
    const page = fs.readFileSync(path.join(__dirname, '../../internal/httpapi/pages/admin.gohtml'), 'utf8');
    const warning = page.indexOf('id="backupSecretKeyWarning"');
    assert.ok(warning > 0);
    assert.match(page.slice(warning, page.indexOf('</p>', warning)), /data-i18n="backup\.secretKeyWarning"[^>]*>[^<]*SECRET_KEY/);
    for (const id of ['backupCreateBtn', 'backupDownloadBtn']) {
        const button = new RegExp(`<button [^>]*id="${id}"[^>]*>`).exec(page);
        assert.ok(button, id);
        assert.ok(button.index > warning, `${id} follows the warning`);
        assert.match(button[0], /aria-describedby="backupSecretKeyWarning"/, id);
    }
    const tables = localeTable();
    for (const locale of LOCALES) {
        assert.match(tables[locale]['backup.secretKeyWarning'] || '', /SECRET_KEY/, locale);
    }
});
