const test = require('node:test');
const assert = require('node:assert/strict');
const {KEYS, sequence, controlCharacter, chosen, stored} = require('../../static/js/terminal-key-row');

test('the key row sends what a keyboard sends', () => {
    assert.equal(sequence('esc'), '\x1b');
    assert.equal(sequence('tab'), '\t');
    assert.equal(sequence('up'), '\x1b[A');
    assert.equal(sequence('left', {application: true}), '\x1bOD');
    assert.equal(sequence('right', {application: true, ctrl: true}), '\x1b[1;5C');
    assert.equal(sequence('toString'), null);
    for (const character of ['/', '|', '-', '~']) assert.equal(sequence(character), character);
    assert.equal(sequence('/', {ctrl: true}), '\x1f');
    assert.equal(sequence('|', {ctrl: true}), '|');
});

test('Ctrl turns a typed character into its control character', () => {
    assert.equal(controlCharacter('c'), '\x03');
    assert.equal(controlCharacter('C'), '\x03');
    assert.equal(controlCharacter('['), '\x1b');
    assert.equal(controlCharacter(' '), '\0');
    assert.equal(controlCharacter('?'), '\x7f');
    for (const other of ['', '1', 'ä', 'cc', '\u{1F600}']) assert.equal(controlCharacter(other), null);
});

test('the keys of a full keyboard send what xterm expects', () => {
    const plain = {home: '\x1b[H', end: '\x1b[F', pageup: '\x1b[5~', pagedown: '\x1b[6~', delete: '\x1b[3~', f1: '\x1bOP', f4: '\x1bOS', f5: '\x1b[15~', f6: '\x1b[17~', f10: '\x1b[21~', f11: '\x1b[23~', f12: '\x1b[24~'};
    for (const [key, data] of Object.entries(plain)) assert.equal(sequence(key), data, key);
    assert.equal(sequence('home', {application: true}), '\x1bOH');
    assert.equal(sequence('delete', {application: true}), '\x1b[3~');
    assert.equal(sequence('end', {ctrl: true}), '\x1b[1;5F');
    assert.equal(sequence('f1', {ctrl: true}), '\x1b[1;5P');
    assert.equal(sequence('pageup', {ctrl: true}), '\x1b[5;5~');
    for (const {id} of KEYS) assert.equal(sequence(id) === null, ['ctrl', 'copy', 'paste'].includes(id), id);
});

test('the setting selects known keys in the order of the block', () => {
    const ids = value => chosen(value).map(key => key.id);
    const usual = ['esc', 'tab', 'ctrl', '/', '|', '-', '~', 'left', 'down', 'up', 'right', 'copy', 'paste'];
    assert.deepEqual(ids(null), usual);
    assert.deepEqual(ids(''), usual);
    assert.deepEqual(ids('f10,up,unknown,esc'), ['esc', 'up', 'f10']);
    assert.deepEqual(ids(stored([])), []);
    assert.deepEqual(ids(stored(usual)), usual);
});
