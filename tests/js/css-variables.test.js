// Stylesheets must not depend on custom properties that nothing defines: a
// var() without a fallback computes to an invalid value when the property is
// undefined, which silently drops the declaration (for example error text
// losing its colour).
const assert = require('node:assert/strict');
const test = require('node:test');
const {files, read} = require('./support/source-text');

test('custom properties used without a fallback are defined', () => {
    const defined = new Set();
    for (const file of [...files('static/css', '.css'), ...files('internal/httpapi/pages', '.gohtml'), ...files('static/js', '.js')]) {
        const text = read(file);
        for (const [, name] of text.matchAll(/(--[\w-]+)\s*:/g)) defined.add(name);
        for (const [, name] of text.matchAll(/setProperty\(\s*['"](--[\w-]+)/g)) defined.add(name);
    }
    // theme-preference.js sets one --ct-* property for each colour of a custom theme.
    const context = {document: {body: null}, window: {}};
    require('node:vm').runInNewContext(read('static/js/theme-preference.js'), context);
    for (const name of context.window.ThemePreference.COLORS) defined.add(`--ct-${name.replaceAll('_', '-')}`);
    const undefinedUses = [];
    for (const file of files('static/css', '.css')) {
        const text = read(file);
        for (const match of text.matchAll(/var\(\s*(--[\w-]+)\s*\)/g)) {
            if (!defined.has(match[1])) undefinedUses.push(`${file}:${text.slice(0, match.index).split('\n').length} ${match[1]}`);
        }
    }
    assert.deepEqual(undefinedUses, []);
});
