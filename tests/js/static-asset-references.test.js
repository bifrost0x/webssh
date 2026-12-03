const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const {files, read, root} = require('./support/source-text');

const exists = file => fs.statSync(path.join(root, file), {throwIfNoEntry: false})?.isFile() === true;
const size = file => fs.statSync(path.join(root, file)).size;

test('template asset references use content-addressed URLs of existing files', () => {
    const invalid = [];
    let references = 0;
    for (const template of files('internal/httpapi/pages', '.gohtml')) {
        const source = read(template);
        // A literal static path bypasses the content-addressed URL.
        if (/["'(]\/static\//.test(source)) invalid.push(`${template}:unversioned-static-path`);
        for (const [, asset] of source.matchAll(/\.Asset "([^"]+)"/g)) {
            references++;
            if (!exists(`static/${asset}`)) invalid.push(`${template}:${asset}`);
        }
    }
    assert.ok(references > 0);
    assert.deepEqual(invalid, []);
});

test('stylesheet asset references carry the current content hash', () => {
    const invalid = [];
    for (const stylesheet of files('static/css', '.css')) {
        for (const [, target] of read(stylesheet).matchAll(/url\(["']?([^"')]+)/g)) {
            if (/^(data:|#|https?:\/\/)/.test(target)) continue;
            const [relative, query] = target.split('?', 2);
            const asset = path.posix.normalize(path.posix.join('static/css', relative));
            const params = new URLSearchParams(query ?? '');
            if (query === undefined || [...params.keys()].join() !== 'v' || !exists(asset)) {
                invalid.push(`${stylesheet}:${target}`);
                continue;
            }
            const expected = crypto.createHash('sha256').update(fs.readFileSync(path.join(root, asset))).digest('hex').slice(0, 16);
            if (params.get('v') !== expected) invalid.push(`${stylesheet}:${target}`);
        }
    }
    assert.deepEqual(invalid, []);
});

test('authentication pages use the generated authentication translation bundle', () => {
    for (const name of ['login.gohtml', 'register.gohtml', 'change_password.gohtml']) {
        const source = read(`internal/httpapi/pages/${name}`);
        assert.ok(source.includes('$.Asset "js/i18n-auth.js"'), name);
        assert.equal(source.includes('$.Asset "js/i18n.js"'), false, name);
        assert.ok(source.includes('data-defer-theme-background'), name);
        assert.ok(source.includes('$.Asset "js/theme-preference.js"'), name);
    }
});

test('the authentication translation bundle stays within its page load budget', () => {
    const auth = size('static/js/i18n-auth.js');
    const full = files('static/js/i18n', '.js').reduce((sum, file) => sum + size(file), 0);
    assert.ok(auth < 100_000);
    assert.ok(auth < full * 0.2);
});

test('theme backgrounds have a small first load budget', () => {
    const names = [...read('static/css/style.css').matchAll(/images\/theme-backgrounds\/([^?")]+)/g)].map(match => match[1]);
    assert.equal(new Set(names).size, 10);
    for (const name of names) assert.ok(size(`static/images/theme-backgrounds/${name}`) < 150_000, name);
});

test('theme scenes have a small first load budget', () => {
    const source = files('static/css', '.css').map(read).join('\n');
    const names = [...source.matchAll(/images\/theme-scenes\/([^?")]+)/g)].map(match => match[1]);
    assert.equal(new Set(names).size, 10);
    assert.deepEqual([...new Set(names)].sort(), fs.readdirSync(path.join(root, 'static/images/theme-scenes')).sort());
    for (const name of names) assert.ok(size(`static/images/theme-scenes/${name}`) < 150_000, name);
});
