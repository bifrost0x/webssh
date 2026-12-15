const test = require('node:test');
const assert = require('node:assert/strict');
const {sections} = require('../../static/js/compact-hosts.js');
const {lastLines, swipeDirection} = require('../../static/js/compact-sessions.js');
const {pullResult} = require('../../static/js/compact-sheet.js');

test('favorites lead the host list and no host appears twice', () => {
    const host = (id, group = '', favorite = false) => ({id, group, favorite});
    const list = sections(
        [host('a', 'Cloud', true), host('b', 'Home'), host('c', 'Cloud'), host('d')],
        names => [...new Set(names)].sort(),
    );
    assert.deepEqual(list.map(section => [section.key, section.hosts.map(item => item.id)]), [
        ['favorites', ['a']], ['group:Cloud', ['c']], ['group:Home', ['b']], ['ungrouped', ['d']],
    ]);
    assert.deepEqual(sections([], names => names), []);
});

function buffer(lines, baseY = 0) {
    return {
        baseY, cursorY: lines.length - 1 - baseY,
        getLine: index => (index in lines ? {translateToString: () => lines[index]} : undefined),
    };
}

test('a session card shows the last written lines', () => {
    assert.deepEqual(lastLines(buffer(['one', 'two', '', 'three', '', '']), 3), ['two', '', 'three']);
    assert.deepEqual(lastLines(buffer(['1', '2', '3', '4', '5', '6'], 3), 2), ['5', '6']);
    assert.deepEqual(lastLines(buffer(['', ''])), []);
    assert.deepEqual(lastLines(undefined), []);
});

test('only a quick sideways movement away from the screen edge is a swipe', () => {
    const swipe = values => swipeDirection({startX: 200, startY: 300, endX: 90, endY: 310, duration: 200, width: 390, ...values});
    assert.equal(swipe(), 'left');
    assert.equal(swipe({endX: 320}), 'right');
    assert.equal(swipe({endX: 150}), null);
    assert.equal(swipe({endY: 400}), null);
    assert.equal(swipe({duration: 900}), null);
    assert.equal(swipe({startX: 10, endX: 200}), null);
    assert.equal(swipe({startX: 380}), null);
});

test('pulling the tool sheet grows it, shrinks it or closes it', () => {
    assert.equal(pullResult(-80, false), 'expanded');
    assert.equal(pullResult(20, false), 'normal');
    assert.equal(pullResult(20, true), 'expanded');
    assert.equal(pullResult(100, false), 'closed');
    assert.equal(pullResult(100, true), 'normal');
    assert.equal(pullResult(300, true), 'closed');
});
