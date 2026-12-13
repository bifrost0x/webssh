const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

// A modal dialog at the end of the page is moved by Bitwarden and stops being
// modal; confirm-dialog.js has the details.
test('no script puts a modal dialog at the end of the page', () => {
    const directory = path.join(__dirname, '../../static/js');
    for (const file of fs.readdirSync(directory).filter(name => name.endsWith('.js'))) {
        const source = fs.readFileSync(path.join(directory, file), 'utf8');
        for (const [, name] of source.matchAll(/([\w.]+)\.showModal\(\)/g)) {
            assert.equal(new RegExp(`body\\.append(Child)?\\(${name.replaceAll('.', '\\.')}\\)`).test(source), false, `${file}: ${name}`);
        }
    }
});
