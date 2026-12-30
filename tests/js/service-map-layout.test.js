const assert = require('node:assert/strict');
const test = require('node:test');
const Layout = require('../../static/js/service-map-layout.js');

const points = path => [...path.matchAll(/[ML]([\d.]+) ([\d.]+)/g)].map(([, x, y]) => [Number(x), Number(y)]);
const last = path => points(path).at(-1);
const bottom = (level, plan = Layout) => plan.LEVELS[level] + Layout.CARD;
const inside = ({left, width}, x) => x > left && x < left + width;

test('cards stand beside each other inside the drawing', () => {
    for (const count of [1, 2, 7]) {
        const {width, height} = Layout.size(count);
        for (let column = 0; column < count; column++) {
            const card = Layout.card(column);
            assert.ok(card.left >= Layout.GUTTER && card.left + card.width <= width, `${column} of ${count}`);
            if (column) assert.ok(card.left > Layout.card(column - 1).left + Layout.card(column - 1).width);
        }
        assert.ok(bottom(3) < height);
    }
    const wide = Layout.card(1, 3);
    assert.equal(wide.left, Layout.card(1).left);
    assert.equal(wide.left + wide.width, Layout.card(3).left + Layout.card(3).width);
});

test('a page takes as many columns as can be read in its width', () => {
    let before = 0;
    for (const space of [360, 700, 1040, 1350, 3000]) {
        const {good, most} = Layout.columnsFor(space);
        assert.ok(good >= Math.max(2, before) && most >= good && most <= 9, `${space}: ${good} to ${most}`);
        assert.ok(Layout.size(most).width * Layout.SMALLEST <= Math.max(space, Layout.size(2).width * Layout.SMALLEST), `${space} holds ${most}`);
        before = good;
    }
    assert.deepEqual(Layout.columnsFor(1040), {good: 6, most: 7});
});

test('a line runs from edge to edge without a gap', () => {
    for (const level of [0, 1, 2]) {
        const straight = points(Layout.drop(2, 2, level));
        assert.deepEqual(straight, [[Layout.middle(2), bottom(level)], [Layout.middle(2), Layout.LEVELS[level + 1]]]);
        assert.ok(straight[1][1] - straight[0][1] >= 60, 'long enough to be seen');
    }
    assert.deepEqual(last(Layout.inlet(1, 2)), [Layout.middle(1, 2), Layout.LEVELS[0]]);
});

test('lines that change the column stay between the levels and land on their card', () => {
    for (const [from, to] of [[0, 5], [5, 0], [2, 3]]) {
        for (let index = 0; index < 7; index++) {
            const way = points(Layout.drop(from, to, 1, index, 7));
            assert.ok(way.slice(1, -1).every(([, y]) => y > bottom(1) && y < Layout.LEVELS[2]));
            assert.ok(inside(Layout.card(to), way.at(-1)[0]) && way.at(-1)[0] !== Layout.middle(to));
            const wait = points(Layout.wait(from, to, index, 7));
            assert.ok(wait.slice(1, -1).every(([, y]) => y > bottom(2) && y < Layout.LEVELS[3]));
            assert.ok(inside(Layout.card(from), wait[0][0]) && inside(Layout.card(to), wait.at(-1)[0]));
        }
    }
});

test('no line lies on one that leads elsewhere', () => {
    const overlap = (one, two) => {
        const segments = way => way.slice(1).map((end, index) => [way[index], end]);
        return segments(points(one)).some(([a, b]) => segments(points(two)).some(([c, d]) => {
            const axis = a[1] === b[1] && c[1] === d[1] && a[1] === c[1] ? 0 : a[0] === b[0] && c[0] === d[0] && a[0] === c[0] ? 1 : -1;
            return axis >= 0 && Math.min(Math.max(a[axis], b[axis]), Math.max(c[axis], d[axis])) - Math.max(Math.min(a[axis], b[axis]), Math.min(c[axis], d[axis])) > 0;
        }));
    };
    // Every way to spread nine entries over up to four targets that repeat.
    let seed = 7;
    const next = limit => { seed = (seed * 48271) % 2147483647; return seed % limit; };
    for (let round = 0; round < 400; round++) {
        const targets = Array.from({length: 9}, () => next(2 + (round % 4)));
        const first = target => targets.indexOf(target);
        const lines = targets.map((key, from) => ({from, to: first(key), key})).filter(({from, to}) => from !== to);
        const lanes = Layout.lanes(lines);
        const drops = lines.map(({from, to, key}) => ({key, way: Layout.drop(from, to, 1, lanes.of(key), lanes.count)}));
        drops.push(...targets.map((key, column) => ({key, way: first(key) === column ? Layout.drop(column, column, 1) : null})).filter(({way}) => way));
        drops.push(...targets.map((key, column) => ({key: `past ${column}`, way: first(key) === column ? Layout.past(column) : null})).filter(({way}) => way));
        for (const one of drops) for (const two of drops) if (one.key !== two.key) assert.ok(!overlap(one.way, two.way), `${targets}: ${one.way} on ${two.way}`);
        const pairs = Array.from({length: 6}, () => [next(9), next(9)]).filter(([from, to]) => from !== to);
        const unique = [...new Set(pairs.map(String))].map(item => item.split(',').map(Number)).filter(([from, to], index, all) => !all.slice(0, index).some(([a, b]) => a === to && b === from));
        const waits = Layout.lanes(unique.map(([from, to], key) => ({from, to, key})));
        const ways = unique.map(([from, to], key) => Layout.wait(from, to, waits.of(key), waits.count));
        ways.forEach((one, index) => ways.slice(index + 1).forEach(two => assert.ok(!overlap(one, two), `${unique.join(' ')}: ${one} on ${two}`)));
    }
});

test('the way past the web server keeps to the space between the cards', () => {
    for (const column of [0, 3]) {
        const way = points(Layout.past(column));
        assert.ok(way[0][0] < Layout.card(column).left);
        if (column) assert.ok(way[0][0] > Layout.card(column - 1).left + Layout.card(column - 1).width);
        assert.ok(way[1][1] > bottom(1));
        assert.ok(inside(Layout.card(column), way.at(-1)[0]) && way.at(-1)[1] === Layout.LEVELS[2]);
    }
});

test('the way of a port ends on its container and spares the block of a web server', () => {
    for (const plan of [Layout, Layout.direct]) {
        assert.deepEqual(points(plan.port(2, false)), [[Layout.middle(2), bottom(0, plan)], [Layout.middle(2), plan.LEVELS[2]]]);
    }
    const way = points(Layout.port(2, true));
    assert.ok(inside(Layout.card(2), way.at(-1)[0]) && way.at(-1)[1] === Layout.LEVELS[2]);
    way.slice(1).forEach(([x, y], index) => {
        const [from, top] = way[index];
        const crosses = Math.max(y, top) > Layout.LEVELS[1] && Math.min(y, top) < bottom(1);
        if (crosses) assert.ok(x === from && !inside(Layout.card(2), x) && !inside(Layout.card(1), x));
    });
});

test('without a web server the containers follow the ports', () => {
    const {direct} = Layout;
    assert.ok(direct.LEVELS[2] > bottom(0, direct) && direct.LEVELS[3] > bottom(2, direct));
    assert.ok(direct.size(4).height < Layout.size(4).height && direct.size(4).width === Layout.size(4).width);
    assert.ok(points(direct.wait(0, 3, 6, 7)).slice(1, -1).every(([, y]) => y > bottom(2, direct) && y < direct.LEVELS[3]));
    assert.equal(last(direct.drop(1, 1, 2))[1], direct.LEVELS[3]);
});
