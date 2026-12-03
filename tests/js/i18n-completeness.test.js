const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {LOCALES, localeEntries} = require('./i18n-locales.js');

const locales = Object.fromEntries(LOCALES.map(locale => [locale, localeEntries(locale)]));
const placeholders = value => (value.match(/\{\{?\w+\}?\}|%[sd]/g) || []).sort();

const registered = Object.fromEntries(Object.entries(locales).map(([language, entries]) => [language, Object.fromEntries(entries)]));

test('translation table includes every supported language', () => {
    assert.deepEqual(Object.keys(locales).sort(), ['de', 'en', 'es', 'fr', 'vi', 'zh']);
});

test('all page templates reference existing translation keys', () => {
    const english = registered.en;
    const templateRoot = path.join(__dirname, '../../internal/httpapi/pages');
    const templates = fs.readdirSync(templateRoot, {recursive: true}).filter(file => file.endsWith('.gohtml'));
    assert.ok(templates.length > 0, 'No templates found');
    for (const template of templates) {
        const markup = fs.readFileSync(path.join(templateRoot, template), 'utf8');
        const references = markup.matchAll(/data-i18n(?:-[a-z-]+)?="([\w.]+)"/g);
        for (const [, key] of references) {
            assert.ok(Object.hasOwn(english, key), `${template}: unknown ${key}`);
        }
    }
});

for (const [locale, entries] of Object.entries(locales)) {
    test(`${locale} has unique keys and nonempty string translations`, () => {
        const seen = new Set();
        for (const [key, value] of entries) {
            assert.ok(!seen.has(key), `${locale}: duplicate ${key}`);
            seen.add(key);
            assert.equal(typeof value, 'string', `${locale}: ${key} must be text`);
            assert.ok(value.trim(), `${locale}: empty ${key}`);
        }
    });
    test(`${locale} matches English keys and interpolation placeholders`, () => {
        const values = Object.fromEntries(entries);
        const english = Object.fromEntries(locales.en);
        assert.deepEqual(Object.keys(values).sort(), Object.keys(english).sort());
        for (const [key, value] of entries) {
            assert.deepEqual(placeholders(value), placeholders(english[key]), `${locale}: ${key}`);
        }
    });
}

test('chmod help explains separate modes, optional recursion and preview in every locale', () => {
    const required = {
        en: [/files/i, /folders/i, /optional/i, /preview/i, /apply/i],
        de: [/Dateien/, /Ordner/, /optional/i, /Vorschau/, /anwenden/i],
        vi: [/tệp/, /thư mục/, /tùy chọn/, /xem trước/, /áp dụng/],
        fr: [/fichiers/, /dossiers/, /facultative/, /aperçu/, /appliqu/],
        es: [/archivos/, /carpetas/, /opcional/, /vista previa/, /aplic/],
        zh: [/文件/, /文件夹/, /可选/, /预览/, /应用/],
    };
    for (const [locale, patterns] of Object.entries(required)) {
        const help = Object.fromEntries(locales[locale])['fm.chmodHelpUsage'];
        assert.doesNotMatch(help, /20/, `${locale}: obsolete selection cap`);
        for (const pattern of patterns) assert.match(help, pattern, `${locale}: missing ${pattern}`);
    }
    const manager = fs.readFileSync(path.join(__dirname, '../../static/js/sftp-file-manager.js'), 'utf8');
    const fallback = /data-i18n="fm.chmodHelpUsage">([^<]+)</.exec(manager)[1];
    assert.match(fallback, /optional/i);
    assert.match(fallback, /preview/i);
    assert.match(fallback, /apply/i);
    assert.doesNotMatch(fallback, /20|Select one /);
});

test('logout confirmation says that only tmux sessions keep running', () => {
    // Logout ends every SSH connection; only remote tmux sessions survive it.
    for (const [language, entries] of Object.entries(locales)) {
        const message = Object.fromEntries(entries)['auth.logoutConfirm'];
        assert.match(message, /tmux/, `${language}: auth.logoutConfirm`);
    }
    const english = Object.fromEntries(locales.en)['auth.logoutConfirm'];
    const app = fs.readFileSync(path.join(__dirname, '../../static/js/app.js'), 'utf8');
    assert.ok(app.includes(`: '${english}';`), 'app.js fallback matches the English text');
});
