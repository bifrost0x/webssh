// Names with hidden or reordering characters are shown with marks, and only
// shown: what goes to the server is the true name.
const assert = require('node:assert/strict');
const test = require('node:test');

const { mark, markLines } = require('../../static/js/visible-text.js');
const char = code => String.fromCodePoint(code);

test('hidden and reordering characters get a visible mark', () => {
    assert.equal(mark(`inv${char(0x202e)}gpj.exe`), 'inv[U+202E]gpj.exe');
    assert.equal(mark(`pass${char(0x200b)}wd`), 'pass[U+200B]wd');
    for (const code of [0x00, 0x09, 0x0a, 0x1b, 0x7f, 0x9b, 0xad, 0x61c, 0x200e, 0x200f, 0x2028, 0x202a, 0x2066, 0x2069, 0xfeff, 0xe0041]) {
        assert.match(mark(`a${char(code)}b`), /^a\[U\+[0-9A-F]{4,5}\]b$/, code.toString(16));
    }
});

test('ordinary names in every script stay as they are', () => {
    const joined = [char(0x645) + char(0x6cc) + char(0x200c) + char(0x62e), char(0x1f468) + char(0x200d) + char(0x1f4bb), `${char(0x2764)}${char(0xfe0f)}`];
    for (const name of ['report 1.txt', 'Übersicht.pdf', '日本語.txt', 'עברית.txt', 'عربي.txt', ...joined]) {
        assert.equal(mark(name), name);
    }
    // Between plain letters a joiner only hides a difference.
    assert.equal(mark(`ad${char(0x200d)}min`), 'ad[U+200D]min');
});

test('messages keep their line breaks', () => {
    assert.equal(markLines(`one\ntwo${char(0x202e)}`), 'one\ntwo[U+202E]');
    assert.equal(mark(null), '');
});
