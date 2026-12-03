// Every error code the automation backend returns has an actionable message.
const assert = require('node:assert/strict');
const test = require('node:test');
const {at, files, read} = require('./support/source-text');
const {LOCALES, localeTable} = require('./i18n-locales.js');

// Raised only by password management, whose own interface explains them.
const CREDENTIAL_INTERFACE_ONLY = ['credential_in_use', 'replacement_confirmation_required'];

// The codes the automation service and its saved passwords answer with.
function backendCodes() {
    const codes = new Set();
    for (const file of files('internal/automation', '.go').filter(file => !file.endsWith('_test.go'))) {
        for (const [, code] of read(file).matchAll(/\b(?:Fail\(|NotDispatched\{Code: )"([a-z_]+)"/g)) codes.add(code);
    }
    for (const [, code] of read('internal/fault/codes_automation.go').matchAll(/Code = "([a-z_]+)"/g)) codes.add(code);
    const data = read('internal/fault/codes_data.go');
    const passwords = data.slice(at(data, '// Codes of the saved passwords'));
    for (const [, code] of passwords.slice(0, at(passwords, '\n)\n')).matchAll(/Code = "([a-z_]+)"/g)) codes.add(code);
    return codes;
}

function mappedCodes() {
    const block = read('static/js/automation.js').match(/const errors = new Set\(\[(.*?)\]\);/s);
    assert.ok(block, 'automation.js: error code list not found');
    return new Set([...block[1].matchAll(/'([a-z_]+)'/g)].map(match => match[1]));
}

test('every backend code is explained in the automation interface', () => {
    const mapped = mappedCodes();
    assert.deepEqual([...backendCodes()].filter(code => !mapped.has(code)).sort(), CREDENTIAL_INTERFACE_ONLY);
});

test('every mapped code has a message in every language', () => {
    const table = localeTable();
    const incomplete = [...mappedCodes()].filter(code => LOCALES.some(locale => !table[locale][`automation.error.${code}`]));
    assert.deepEqual(incomplete.sort(), []);
});

test('the host key message names the hosts', () => {
    const table = localeTable();
    for (const locale of LOCALES) assert.ok(table[locale]['automation.error.host_key_required'].includes('{hosts}'), locale);
});
