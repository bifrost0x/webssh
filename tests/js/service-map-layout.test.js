const assert = require('node:assert/strict');
const test = require('node:test');
const Layout = require('../../static/js/service-map-layout.js');

const SPACES = [300, 700, 1090, 1700, 3000];
const apart = (boxes, name) => boxes.forEach((box, index) => {
    for (const other of boxes.slice(index + 1)) {
        const over = Math.min(box.left + box.width, other.left + other.width) - Math.max(box.left, other.left);
        const across = Math.min(box.top + box.height, other.top + other.height) - Math.max(box.top, other.top);
        assert.ok(over <= 0 || across <= 0, `${name}: ${JSON.stringify([box, other])}`);
    }
});
const within = (boxes, {width, height}, name) => boxes.forEach(box => {
    assert.ok(box.left >= 0 && box.top >= 0 && box.left + box.width <= width && box.top + box.height <= height, `${name}: ${JSON.stringify(box)}`);
});
const row = (entries, depth = 0, gap = true) => ({entries, depth, gap});

test('the flow keeps every card apart and inside, whatever stands in it', () => {
    let seed = 11;
    const random = limit => { seed = (seed * 48271) % 2147483647; return seed % limit; };
    for (let round = 0; round < 200; round += 1) {
        const rows = Array.from({length: random(30)}, () => row(Array.from({length: random(4)}, () => ['web', 'other', ''][random(3)]), random(5), Boolean(random(2))));
        const options = {gate: Boolean(random(2)), data: Boolean(random(2)), narrow: Boolean(random(2))};
        const plan = Layout.flow(rows, SPACES[random(SPACES.length)], options.narrow ? {narrow: true} : options);
        const cards = plan.rows.flatMap(item => [item.card, ...item.entries, ...(item.data ? [item.data] : [])]);
        apart(cards, `round ${round}`);
        within([...cards, ...plan.gates], plan, `round ${round}`);
        apart([...plan.gates, ...plan.rows.map(item => item.card)], `round ${round}: a web server`);
    }
});

test('an open port passes beside the web server', () => {
    const plan = Layout.flow([row(['web']), row(['']), row(['web', 'web']), row(['other'])], 1090, {gate: true, data: true});
    assert.deepEqual(plan.gates.map(gate => gate.id), ['web', 'web', 'other']);
    const port = plan.rows[1].entries[0].middle;
    assert.ok(plan.gates.every(gate => port < gate.top || port > gate.top + gate.height));
    // Neighbouring entries of one web server share its bar.
    assert.ok(plan.gates[1].height > Layout.ROW);
});

test('what belongs to a block is indented and its line ends at its edge', () => {
    const plan = Layout.flow([row([''], 0, false), row([], 1)], 1090, {gate: false, data: false});
    const [parent, child] = plan.rows.map(item => item.card);
    assert.ok(child.left > parent.left && child.top >= parent.top + parent.height);
    const [, x, y, toY, toX] = Layout.branch(parent, child).match(/^M([\d.]+) ([\d.]+)V([\d.]+)H([\d.]+)$/).map(Number);
    assert.deepEqual([y, toY, toX], [parent.top + parent.height, child.top + child.height / 2, child.left]);
    assert.ok(x > parent.left && x < child.left);
});

test('a line leaves and arrives level', () => {
    assert.equal(Layout.curve([10, 20], [90, 20]), 'M10 20H90');
    assert.equal(Layout.curve([10, 20], [90, 60]), 'M10 20C50 20 50 60 90 60');
});

test('the rings keep their entries apart and grow instead of overlapping', () => {
    for (const space of [700, 1090, 1700]) {
        for (const [outer, inner] of [[[], 0], [[1], 0], [[], 9], [[2, 1, 1, 3, 1], 4], [Array(60).fill(1), 50], [[40, 1, 1], 1], [Array(200).fill(2), 200]]) {
            const plan = Layout.rings(outer, inner, space, 700);
            const name = `${space}: ${outer.length} and ${inner}`;
            assert.deepEqual([plan.outer.length, plan.outer.map(item => item.entries.length), plan.inner.length], [outer.length, outer, inner], name);
            for (const side of [1, -1]) {
                const entries = plan.outer.filter(item => item.side === side).flatMap(item => item.entries).map(item => item.y).sort((a, b) => a - b);
                entries.slice(1).forEach((y, index) => assert.ok(y - entries[index] >= 29, `${name}: entries ${y - entries[index]}`));
            }
            for (const {side, entries, x, y, room} of plan.outer) {
                assert.ok(y > 0 && y < plan.height && room > 0, name);
                for (const entry of entries) {
                    assert.ok(entry.y > 0 && entry.y < plan.height, `${name}: ${entry.y}`);
                    assert.ok(side * (entry.x - x) > 0, `${name}: an entry stands outside of its block`);
                    assert.ok(entry.x - plan.label >= 0 && entry.x + plan.label <= plan.width, `${name}: the words of an entry fit`);
                }
            }
            for (const spot of plan.inner) assert.ok(Math.abs(spot.x - plan.cx) < plan.core.rx && Math.abs(spot.y - plan.cy) < plan.core.ry, `${name}: outside of the core`);
        }
    }
});
