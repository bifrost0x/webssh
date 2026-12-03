// Security invariant of the vendored xterm build: the parser limit for
// control strings is reduced when the bundle is vendored (scripts/vendor.js).
const assert = require('node:assert/strict');
const test = require('node:test');
const {count, read} = require('./support/source-text');

test('the xterm control string parser limit is reduced deterministically', () => {
    const vendorScript = read('scripts/vendor.js');
    const vendored = read('static/vendor/xterm/xterm.js');
    assert.ok(vendorScript.includes("const parserLimit = 't.PAYLOAD_LIMIT=1e7'"));
    assert.ok(vendorScript.includes("const boundedParserLimit = 't.PAYLOAD_LIMIT=2e5'"));
    assert.equal(count(vendored, 't.PAYLOAD_LIMIT=2e5'), 1);
    assert.equal(vendored.includes('t.PAYLOAD_LIMIT=1e7'), false);
});
