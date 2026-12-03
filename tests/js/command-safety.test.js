const test = require('node:test');
const assert = require('node:assert/strict');
const launcher = require('../../static/js/session-command-launcher.js');
const catalog = require('../../internal/commands/system_commands.json');
const {localeTable, runI18n} = require('./i18n-locales.js');

test('only the exact known template receives an impact label; custom and edited text stays unclassified', () => {
    const original = catalog.find(item => item.id === 'sys-016');
    const entries = launcher.buildLauncherEntries([original, {...original, isSystem:false}, {...original, parameters:'-h; reboot'}], []);
    assert.equal(entries[0].safety?.impact, 'read-only');
    assert.equal(entries[1].safety, null);
    assert.equal(entries[2].safety, null);
});

test('impact guidance and template mutability remain distinct in all six languages', () => {
    const window = {};
    runI18n({window, document:{addEventListener() {}}});
    for (const language of ['en','de','fr','es','vi','zh']) {
        window.i18n.currentLang = language;
        const keys = ['recommended', 'all', 'read-only','changes-system','deletes-data','network-load','unknown','requires','prerequisites','scope'];
        for (const key of keys) assert.notEqual(window.i18n.t(`commandSafety.${key}`), `commandSafety.${key}`, language);
        assert.notEqual(window.i18n.t('commands.systemSource'), window.i18n.t('commandSafety.read-only'));
    }
});

test('customer recovery guidance covers dynamic and visible states in every language', () => {
    const fs = require('node:fs');
    const dictionaries = Object.fromEntries(Object.entries(localeTable()).map(([language, values]) => [language,
        Object.fromEntries(Object.entries(values).filter(([key]) => key.startsWith('customer.')))]));
    const required = ['permission','unknown','conflict','source','failure','extraWindowLayout','key_required','password_required','interactive','nextSteps'];
    const controller = fs.readFileSync('static/js/customer-workflows.js','utf8');
    for (const match of controller.matchAll(/\bt\('([a-zA-Z]+)'\)/g)) required.push(match[1]);
    for (const language of ['en','de','fr','es','vi','zh']) {
        for (const key of required) assert.ok(dictionaries[language][`customer.${key}`]?.trim(), `${language}: ${key}`);
        if (language !== 'en') for (const [key,value] of Object.entries(dictionaries[language])) assert.notEqual(value,dictionaries.en[key],`${language}: ${key} must be translated`);
    }
    assert.match(dictionaries.en['customer.presetsHint'], /never connect/i);
    assert.match(dictionaries.en['customer.excluded'], /passwords.*SSH private keys/i);
    assert.match(dictionaries.en['customer.unknown'], /before.*retry/i);
});
