const test = require('node:test');
const assert = require('node:assert/strict');
const Layout = require('../../static/js/overview-layout.js');
const Model = require('../../static/js/overview-model.js');

const ids = layout => layout.filter(item => !item.hidden).map(item => item.id);

test('continue working defaults to the bottom and extends old layouts without changing their panels', () => {
    const panel = {id: 'continue', w: 12, h: null, hidden: false};
    assert.deepEqual(Layout.defaults().at(-1), panel);
    const legacy = Layout.defaults().filter(item => item.id !== 'continue');
    legacy[0] = {...legacy[0], w: 5, h: 30, hidden: true};
    assert.deepEqual(Layout.normalize(legacy), [...legacy, panel]);
});

test('a new panel joins a rearranged layout after its default predecessor, not at the end', () => {
    const panel = {id: 'shares', w: 4, h: null, hidden: false};
    const stored = Layout.defaults().filter(item => item.id !== 'shares').reverse();
    const layout = Layout.normalize(stored);
    assert.equal(layout.findIndex(item => item.id === 'shares'), stored.findIndex(item => item.id === 'activity') + 1);
    assert.deepEqual(layout.filter(item => item.id !== 'shares'), stored, 'the stored panels keep their order and values');
    assert.deepEqual(layout.find(item => item.id === 'shares'), panel);
});

test('continue working joins a rearranged layout after its default predecessor too', () => {
    const stored = Layout.defaults().filter(item => item.id !== 'continue').reverse();
    const layout = Layout.normalize(stored);
    assert.equal(layout.findIndex(item => item.id === 'continue'), stored.findIndex(item => item.id === 'shares') + 1);
    assert.deepEqual(layout.filter(item => item.id !== 'continue'), stored);
});

test('new panels without a stored predecessor start the layout and keep their default order', () => {
    const layout = Layout.normalize([{id: 'continue', w: 12}]);
    assert.deepEqual(layout.map(item => item.id), Layout.PANELS);
    const missingTwo = Layout.normalize(Layout.defaults().filter(item => !['automation', 'hosts'].includes(item.id)).reverse());
    const order = missingTwo.map(item => item.id);
    assert.deepEqual(order.slice(order.indexOf('agents'), order.indexOf('agents') + 3), ['agents', 'automation', 'hosts']);
});

test('agents sit directly below needs attention and join stored layouts there', () => {
    const defaults = Layout.defaults();
    const attention = defaults.findIndex(item => item.id === 'attention');
    assert.deepEqual(defaults[attention + 1], {id: 'agents', w: 4, h: null, hidden: false});
    const stored = Layout.defaults().filter(item => item.id !== 'agents');
    stored[0] = {...stored[0], w: 6};
    assert.deepEqual(Layout.normalize(stored), [...stored.slice(0, attention + 1), {id: 'agents', w: 4, h: null, hidden: false}, ...stored.slice(attention + 1)]);
});

test('network shares follow activity and join stored layouts there', () => {
    const panel = {id: 'shares', w: 4, h: null, hidden: false};
    const defaults = Layout.defaults();
    assert.deepEqual(defaults[defaults.findIndex(item => item.id === 'activity') + 1], panel);
    const stored = Layout.defaults().filter(item => item.id !== 'shares');
    stored[1] = {...stored[1], hidden: true};
    const activity = stored.findIndex(item => item.id === 'activity');
    assert.deepEqual(Layout.normalize(stored), [...stored.slice(0, activity + 1), panel, ...stored.slice(activity + 1)]);
});

test('moving ignores panels the page does not render', () => {
    const present = id => id !== 'agents';
    const layout = Layout.move(Layout.defaults(), 'hosts', -2, present);
    assert.deepEqual(ids(layout).filter(present).slice(0, 3), ['kpis', 'topology', 'hosts']);
    assert.deepEqual(ids(Layout.move(Layout.defaults(), 'automation', -1, present)).filter(present).slice(0, 4),
        ['kpis', 'topology', 'automation', 'attention']);
});

test('continue working uses the shared move, resize, hide and restore operations', () => {
    let layout = Layout.moveBefore(Layout.defaults(), 'continue', 'kpis');
    layout = Layout.resize(layout, 'continue', {w: 6, h: 40});
    layout = Layout.setHidden(layout, 'continue', true);
    assert.deepEqual(Layout.normalize(layout)[0], {id: 'continue', w: 6, h: 40, hidden: true});
    assert.equal(ids(Layout.setHidden(layout, 'continue', false))[0], 'continue');
});

test('a missing or foreign layout falls back to the default and keeps known values', () => {
    assert.deepEqual(Layout.normalize(null), Layout.defaults());
    const layout = Layout.normalize([{id: 'hosts', w: 40, h: 2}, {id: 'news', w: 6}, {id: 'hosts', w: 4}, null]);
    const hosts = layout.find(item => item.id === 'hosts');
    assert.equal(hosts.w, 12, 'width is clamped to the grid');
    assert.equal(hosts.h, 8, 'height is clamped to the minimum');
    assert.equal(layout.length, Layout.PANELS.length, 'unknown and duplicate panels are dropped, missing panels added');
    assert.ok(Layout.isDefault(Layout.defaults()));
});

test('moving skips hidden panels and stops at the ends', () => {
    let layout = Layout.setHidden(Layout.defaults(), 'attention', true);
    layout = Layout.move(layout, 'agents', -1);
    assert.deepEqual(ids(layout).slice(0, 3), ['kpis', 'agents', 'topology']);
    assert.deepEqual(ids(Layout.move(layout, 'kpis', -1)), ids(layout));
    const last = Layout.move(Layout.defaults(), 'platforms', 5);
    assert.equal(ids(last).at(-1), 'platforms');
    assert.deepEqual(ids(Layout.moveBefore(Layout.defaults(), 'activity', 'kpis'))[0], 'activity');
});

test('resizing clamps to the grid and an explicit null restores the content height', () => {
    let layout = Layout.resize(Layout.defaults(), 'hosts', {w: 1, h: 500});
    const hosts = () => layout.find(item => item.id === 'hosts');
    assert.deepEqual([hosts().w, hosts().h], [3, 160]);
    layout = Layout.resize(layout, 'hosts', {h: null});
    assert.equal(hosts().h, null);
    assert.equal(hosts().w, 3, 'width is untouched when only the height changes');
});

test('pointer positions snap to columns and rows', () => {
    // 12 columns of 80px with 20px gaps: 1180px.
    assert.equal(Layout.widthFromPointer(380, 1180, 20), 4);
    assert.equal(Layout.widthFromPointer(5000, 1180, 20), 12);
    assert.equal(Layout.widthFromPointer(10, 1180, 20), 3);
    assert.equal(Layout.heightFromPointer(300, 20), 40);
    assert.equal(Layout.rowsFor(100, 20), 15);
});

test('attention keys change with the situation they describe', () => {
    const a = Model.attentionKey({kind: 'host-keys', hostIds: ['b', 'a']});
    assert.equal(a, Model.attentionKey({kind: 'host-keys', hostIds: ['a', 'b']}), 'order does not matter');
    assert.notEqual(a, Model.attentionKey({kind: 'host-keys', hostIds: ['a', 'b', 'c']}), 'a new host shows the item again');
    assert.equal(Model.attentionKey({kind: 'run-failed', runId: 'r-1'}), 'run-failed:r-1');
    assert.match(Model.attentionKey({kind: 'schedule-review', name: 'Nightly <b>', status: 'unknown'}), /^schedule-review:[a-z0-9]+$/);
    for (const key of [a, Model.attentionKey({kind: 'unreachable', hostIds: ['x'.repeat(80)]})]) {
        assert.match(key, /^[a-z-]+:[A-Za-z0-9_.-]{1,64}$/, 'keys stay within what the server accepts');
    }
});

test('drag autoscroll travels the same distance across frame rates and bounds stalled frames', () => {
    for (const fps of [10, 12, 20, 30, 60, 120]) {
        const distance = Array.from({length:fps}, () => Layout.dragScrollDistance(1000 / fps)).reduce((a, b) => a + b, 0);
        assert.ok(Math.abs(distance - 840) < .001, `${fps} fps preserves elapsed-time speed`);
    }
    assert.ok(Math.abs(Layout.dragScrollDistance(1000 / 60) - 14) < .001);
    assert.equal(Layout.dragScrollDistance(5000), 84, 'a stalled or background frame cannot jump across the board');
    assert.equal(Layout.dragScrollDistance(0), 0);
    assert.equal(Layout.dragScrollDistance(-1), 0);
});

test('drag autoscroll speeds up while the pointer stays at the edge, so a long board stays reachable', () => {
    const travel = (fps, ms) => {
        let held = 0;
        let distance = 0;
        for (let frame = 0; frame < fps * ms / 1000; frame++) {
            distance += Layout.dragScrollDistance(1000 / fps, held);
            held += 1000 / fps;
        }
        return distance;
    };
    // Short holds stay close to the base speed for precise moves.
    assert.ok(travel(60, 250) < 300, 'a quarter second moves less than a panel');
    const held = travel(60, 2500);
    for (const fps of [10, 12, 20, 30, 120]) {
        assert.ok(Math.abs(travel(fps, 2500) - held) < .01, `${fps} fps travels as far as 60 fps`);
    }
    // A board of many hosts (several viewports) is crossed within 2.5 seconds;
    // at the base speed it would take seven.
    assert.ok(held > 5500, `2.5 seconds travel ${held}px`);
    const top = Layout.dragScrollDistance(1000 / 60, 60_000);
    assert.ok(Math.abs(top - 84) < .001, 'the speed is capped');
    assert.ok(Math.abs(Layout.dragScrollDistance(5000, 60_000) - 504) < .001, 'a stalled frame is bounded at the top speed too');
    assert.equal(Layout.dragScrollDistance(1000 / 60, -5), Layout.dragScrollDistance(1000 / 60), 'a negative hold counts as none');
});
