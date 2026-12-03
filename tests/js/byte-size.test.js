const assert = require('node:assert/strict');
const test = require('node:test');
const {formatBytes} = require('../../static/js/byte-size');

test('byte counts use binary units with at most one decimal place', () => {
    const cases = [
        [1, '1 B'], [1023, '1023 B'], [1024, '1 KiB'], [1536, '1.5 KiB'], [1075, '1 KiB'],
        [1024 ** 2, '1 MiB'], [5 * 1024 ** 3, '5 GiB'], [2 ** 40, '1 TiB'], [3 * 2 ** 50, '3072 TiB'],
        ['2048', '2 KiB'],
    ];
    for (const [input, expected] of cases) assert.equal(formatBytes(input), expected, String(input));
});

test('missing, zero, negative and non-numeric sizes read as zero bytes', () => {
    for (const input of [0, undefined, null, NaN, -5, Infinity, 'large', {}]) {
        assert.equal(formatBytes(input), '0 B', String(input));
    }
});
