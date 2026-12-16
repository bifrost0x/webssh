const test = require('node:test');
const assert = require('node:assert/strict');
const {sequence, controlCharacter} = require('../../static/js/terminal-key-row');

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
