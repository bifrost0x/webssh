// Two texts that name what a sign-in or a protected change needs: the
// refusal of an authenticator code that was already used (sign-in page,
// i18n-auth.js) and the proof of a protected change once MFA is on
// (security page, i18n.js). Both render in every language instead of the
// key or the English fallback.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {LOCALES, localeTable, runI18n} = require('./i18n-locales.js');

global.document = { addEventListener() {} };
const { totpFailureMessage } = require('../../static/js/auth.js');
delete global.document;

function authBundle() {
    const window = { localStorage: { getItem: () => 'en', setItem() {} }, dispatchEvent() {} };
    const context = vm.createContext({
        CustomEvent: class CustomEvent { constructor(name, options) { this.detail = options.detail; } },
        document: { documentElement: {}, title: '', addEventListener() {}, querySelector: () => null, querySelectorAll: () => [] },
        window,
    });
    vm.runInContext(fs.readFileSync('static/js/i18n-auth.js', 'utf8'), context);
    return window.i18n;
}

test('a reused authenticator code is explained in every language of the sign-in page', () => {
    const i18n = authBundle();
    const t = (key, fallback) => i18n.t(key, fallback);
    const english = 'This code was already used. Wait for the next code in your authenticator app.';
    for (const locale of LOCALES) {
        i18n.setLanguage(locale);
        const text = totpFailureMessage({ code: 'invalid_code', error: 'TOTP code was already used' }, t);
        assert.equal(text, localeTable()[locale]['auth.totpCodeUsed'], locale);
        assert.notEqual(text, 'auth.totpCodeUsed', locale);
        if (locale !== 'en') assert.notEqual(text, english, locale);
    }
    i18n.setLanguage('en');
    assert.equal(totpFailureMessage({ error: 'TOTP code was already used' }, t), english);
    assert.equal(totpFailureMessage({ code: 'invalid_code' }, t),
        'The code is not valid. Check the time on your device and enter the current code.');
    assert.equal(totpFailureMessage({ error: 'Locked' }, t), 'Locked');
    assert.equal(totpFailureMessage({}, t), 'The code could not be verified.');
});

test('the security page names the registered factors in every language', () => {
    const markup = fs.readFileSync('internal/httpapi/pages/security.gohtml', 'utf8');
    const english = /<dd data-i18n="security\.confirmationFactor"[^>]*>([^<]+)<\/dd>/.exec(markup)?.[1];
    assert.ok(english, 'the security page has the confirmationFactor text');
    const element = {
        tagName: 'DD', textContent: english,
        getAttribute: name => (name === 'data-i18n' ? 'security.confirmationFactor' : null),
    };
    const document = {
        documentElement: {}, title: '', readyState: 'complete', addEventListener() {}, querySelector: () => null,
        querySelectorAll: selector => (selector === '[data-i18n]' ? [element] : []),
    };
    const window = { localStorage: { getItem: () => 'en', setItem() {} }, dispatchEvent() {} };
    const context = runI18n({
        window, document, URL,
        CustomEvent: class CustomEvent { constructor(name, options) { this.detail = options.detail; } },
        setTimeout() {}, clearTimeout() {},
    });
    const i18n = context.window.i18n;
    const table = localeTable();
    for (const locale of LOCALES) {
        i18n.currentLang = locale;
        i18n.updatePageText();
        assert.equal(element.textContent, table[locale]['security.confirmationFactor'], locale);
        if (locale !== 'en') assert.notEqual(element.textContent, english, locale);
    }
    assert.equal(table.en['security.confirmationFactor'], english, 'the page and the English text agree');
});
