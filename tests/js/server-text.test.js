const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const serverText = require('../../static/js/server-text.js');
const root = path.join(__dirname, '..', '..');

function withTexts(texts, run) {
    const before = globalThis.i18n;
    globalThis.i18n = {
        t: (key, fallback, values = {}) => (texts[key] ?? fallback ?? key)
            .replace(/\{(\w+)\}/g, (all, name) => (Object.hasOwn(values, name) ? String(values[name]) : all)),
    };
    try { run(); } finally { globalThis.i18n = before; }
}

test('a refusal is translated by its reason, then by its code, and else keeps the server text', () => {
    withTexts({'serverText.host_format': 'Ungültiger Host', 'serverText.internal': 'Interner Fehler'}, () => {
        assert.equal(serverText.message({reason: 'host_format', code: 'validation_error', error: 'Invalid host format'}), 'Ungültiger Host');
        assert.equal(serverText.message({code: 'internal', error: 'Internal error'}), 'Interner Fehler');
        assert.equal(serverText.message({code: 'validation_error', error: 'Something else'}), 'Something else');
        assert.equal(serverText.message({reason: 'backup data schema is current', error: 'x'}), 'x');
        assert.equal(serverText.message(null, 'Failed'), 'Failed');
    });
});

test('a record in use names what uses it', () => {
    withTexts({'serverText.reference_in_use': 'Used by: {names}'}, () => {
        assert.equal(serverText.message({reason: 'reference_in_use', usages: ['web', 'db']}), 'Used by: web, db');
        assert.equal(serverText.message({reason: 'reference_in_use', usages: [{name: 'web'}, {id: 'x'}]}), 'Used by: web');
    });
});

test('every reason of the server has a text', () => {
    const english = fs.readFileSync(path.join(root, 'static/js/i18n/en.js'), 'utf8');
    const known = new Set([...english.matchAll(/["']serverText\.([a-z0-9_]+)["']/g)].map(match => match[1]));
    const missing = [];
    for (const file of fs.readdirSync(path.join(root, 'internal'), {recursive: true})) {
        if (!file.endsWith('.go') || file.endsWith('_test.go')) continue;
        const source = fs.readFileSync(path.join(root, 'internal', file), 'utf8');
        const found = [...source.matchAll(/(?:fault\.Refused\(fault\.\w+|\brefused\(|\binvalid\(|\brefuse\(w, http\.\w+)(?:, )?"([a-z0-9]+(?:_[a-z0-9]+)+)"/g),
            ...source.matchAll(/^\tmsg\w+:\s+"([a-z0-9_]+)",$/gm)];
        // wrong_secret shows the prompt again with a text of its own.
        for (const [, reason] of found) if (!known.has(reason) && reason !== 'wrong_secret') missing.push(`${file}: ${reason}`);
    }
    assert.deepEqual(missing, []);
});
