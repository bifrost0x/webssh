const test = require('node:test');
const assert = require('node:assert/strict');
const Model = require('../../static/js/overview-model.js');
const Plan = require('../../static/js/city-map-model.js');
const Layout = require('../../static/js/city-map-layout.js');

const host = (id, extra = {}) => ({id, name: id, host: `${id}.example.org`, port: 22, username: 'ops', ...extra});
const machines = (count, prefix) => Array.from({length: count}, (_, index) => ({vmid: 100 + index, name: `${prefix}-guest-${index}`,
    type: index % 4 ? 'lxc' : 'qemu', status: index % 9 === 8 ? 'stopped' : 'running', macs: [`bc:24:11:00:${prefix.length}0:${10 + index}`]}));
const pve = (id, count, extra = {}) => host(id, {username: 'root', detected_platform: 'proxmox', guests: {checked_at: 1, items: machines(count, id)}, ...extra});
const own = (count, prefix = 'srv', extra = {}) => Array.from({length: count}, (_, index) => host(`${prefix}-${index}`, extra));
const gate = id => ({id, name: id, host: `${id}.gate.example.org`, port: 22, username: 'ops'});
const names = item => (item.platform ? `${item.platform.node?.name || 'Direct servers'} · ${item.blocks.length}` : `${item.name} · Jump host`);
const cityOf = ({profiles, jumps = []}) => Layout.city(Plan.plan(Model.hosts({profiles, jumps, jumpsLoaded: true, socks: [], socksLoaded: true}), {jumps}));

const CASES = {
    'one server': {profiles: own(1)},
    'ten servers': {profiles: own(10)},
    'sixty servers': {profiles: own(60)},
    'small homelab': {profiles: [pve('pve', 8), ...own(4)]},
    'behind a jump host': {profiles: [pve('pve', 6), ...own(3), ...own(2, 'inner', {jump_host_id: 'j'}),
        host('pve-guest-1', {jump_host_id: 'j', detected_virt: 'lxc', network_cards: {macs: ['bc:24:11:00:30:11']}})], jumps: [gate('j')]},
    'jump host on the Proxmox host': {profiles: [pve('pve', 6), ...own(3), ...own(5, 'inner', {jump_host_id: 'pve-guest-1'}),
        host('pve-guest-2', {jump_host_id: 'pve-guest-1', detected_virt: 'lxc', network_cards: {macs: ['bc:24:11:00:30:12']}})], jumps: [gate('pve-guest-1')]},
    'missing route': {profiles: [pve('pve', 12), ...own(3), host('lost', {jump_host_id: 'gone'})]},
    'fifty-five': {profiles: [pve('pve-01', 24), pve('pve-02', 9), pve('dc', 11, {jump_host_id: 'j'}), ...own(11)], jumps: [gate('j')]},
    'ten districts': {profiles: [...Array.from({length: 7}, (_, index) => pve(`node-${index}`, 5 + index * 4, index > 4 ? {jump_host_id: 'j'} : {})), ...own(14),
        ...own(6, 'inner', {jump_host_id: 'j'}), ...own(4, 'far', {jump_host_id: 'k'})], jumps: [gate('j'), gate('k')]},
    'very large node': {profiles: [pve('pve', 140), ...own(30)]},
};

/** The ground a platform or building takes, in pixels of the ground plane. */
function groundOf(place, wide, deep) {
    const [x, y] = Layout.ground(place.x, place.y);
    const [w, d] = [wide * Layout.UNIT * place.scale / 2, deep * Layout.UNIT * place.scale / 2];
    return [x - w, y - d, x + w, y + d];
}
const overlap = (a, b, by = 1) => Math.min(a[2], b[2]) - Math.max(a[0], b[0]) > by && Math.min(a[3], b[3]) - Math.max(a[1], b[1]) > by;

function assertSound(drawing, map, label) {
    const rects = new Map([['core', groundOf(drawing.places.get('core'), 1.4, 1.4)]]);
    (drawing.gates || map.gates).forEach(item => rects.set(item.key, groundOf(drawing.places.get(item.key), 0.9, 1.1)));
    drawing.plates.forEach(plate => rects.set(plate.key, groundOf(drawing.places.get(plate.key), plate.wide, plate.rows + 0.5)));
    assert.ok(drawing.fits, `${label}: does not fit`);
    assert.equal(rects.size, drawing.places.size, `${label}: two things share a key`);
    const entries = [...rects];
    entries.forEach(([key, rect], index) => entries.slice(index + 1).forEach(([other, second]) => assert.ok(!overlap(rect, second), `${label}: ${key} stands on ${other}`)));
    drawing.plates.forEach(plate => {
        const place = drawing.places.get(plate.key);
        const half = (plate.wide + plate.rows + 0.5) / 2 * Layout.UNIT * place.scale;
        assert.ok(place.x - half * Layout.C30 >= -1 && place.x + half * Layout.C30 <= drawing.width + 1, `${label}: ${plate.key} leaves the panel sideways`);
        assert.ok(place.y - half / 2 >= -1 && place.y + half / 2 <= drawing.height + 1, `${label}: ${plate.key} leaves the panel`);
        assert.ok(plate.cols * plate.rows >= plate.blocks.length, `${label}: ${plate.key} is too small`);
    });
    // A street ends at its platform and crosses no other one.
    Object.entries(drawing.roads).forEach(([key, points]) => {
        assert.ok(points?.length >= 2, `${label}: ${key} has no street`);
        const ground = points.map(point => Layout.ground(point.x, point.y));
        ground.slice(1).forEach((point, index) => {
            const from = ground[index];
            assert.ok(Math.abs(point[0] - from[0]) < 1 || Math.abs(point[1] - from[1]) < 1, `${label}: ${key} leaves the axes`);
            const part = [Math.min(point[0], from[0]), Math.min(point[1], from[1]), Math.max(point[0], from[0]), Math.max(point[1], from[1])];
            rects.forEach((rect, other) => {
                // A jump host on another platform has an arch of its own in the narrow view.
                if (key.split('>').includes(other) || map.links.find(link => link.key === key)?.gate?.key === other) return;
                assert.ok(!overlap([part[0] - 4, part[1] - 4, part[2] + 4, part[3] + 4], rect), `${label}: ${key} crosses ${other}`);
            });
        });
    });
}

for (const [label, environment] of Object.entries(CASES)) {
    test(`everything has its own place: ${label}`, () => {
        for (const width of [320, 360, 440, 600, 700, 860, 1100, 1400]) {
            const map = cityOf(environment);
            const all = Layout.layout(map, {width, names});
            const servers = map.districts.flatMap(district => district.blocks);
            assertSound(all, map, `${label} ${width}`);
            assert.deepEqual(new Set(all.plates.flatMap(plate => plate.blocks)), new Set(servers));
            // Names are only left out where an area can be opened to read them.
            assert.equal(all.scale >= Layout.READABLE, !all.zoomable);
            if (!all.zoomable) continue;
            map.districts.forEach(district => {
                const opened = Layout.layout(map, {width, names, focus: district.key});
                assertSound(opened, map, `${label} ${width} ${district.key}`);
                const shown = opened.plates.filter(plate => plate.district === district);
                assert.deepEqual(shown.flatMap(plate => plate.blocks), district.blocks);
                shown.forEach(plate => assert.ok(opened.places.get(plate.key).scale >= Layout.READABLE, `${label} ${width}: names of ${district.key} are too small`));
            });
        }
    });
}

test('an environment with too many jump hosts or areas has no map', () => {
    const gates = count => ({profiles: Array.from({length: count}, (_, index) => own(2, `behind-${index}`, {jump_host_id: `j${index}`})).flat(),
        jumps: Array.from({length: count}, (_, index) => gate(`j${index}`))});
    const nodes = count => ({profiles: Array.from({length: count}, (_, index) => pve(`node-${index}`, 6))});
    for (const width of [300, 320, 440, 720, 860, 1080]) {
        const most = cityOf(gates(4));
        assertSound(Layout.layout(most, {width, names}), most, `four jump hosts ${width}`);
        assert.equal(Layout.layout(cityOf(gates(5)), {width, names}), null);
        assert.equal(Layout.layout(cityOf(nodes(13)), {width, names}), null);
        for (const count of [7, 8, 9, 10, 11, 12]) {
            const map = cityOf(nodes(count));
            [null, map.districts[0].key].forEach(focus => {
                const drawing = Layout.layout(map, {width, names, focus});
                assert.ok(drawing || count > 8, `${count} Proxmox hosts have no map at ${width}`);
                if (drawing) assertSound(drawing, map, `${count} Proxmox hosts ${width}`);
            });
        }
    }
});

test('an opened district stays where it was clicked and the others keep their direction', () => {
    const map = cityOf(CASES['fifty-five']);
    const all = Layout.layout(map, {width: 860, names});
    assert.equal(all.mode, 'overview');
    const angle = (drawing, key) => {
        const [core, place] = [drawing.places.get('core'), drawing.places.get(key)];
        return Math.atan2(place.y - core.y, place.x - core.x);
    };
    map.districts.forEach(({key}) => {
        const opened = Layout.layout(map, {width: 860, names, focus: key});
        assert.equal(opened.mode, 'open');
        assert.equal(opened.height, all.height);
        const [before, after] = [all.places.get(key), opened.places.get(key)];
        const plate = opened.plates.find(item => item.key === key);
        // The clicked point lies on the opened platform.
        const [x, y] = Layout.ground(before.x - after.x, before.y - after.y).map(value => Math.abs(value) / Layout.UNIT / after.scale);
        assert.ok(x <= plate.wide / 2 + 0.6 && y <= plate.rows / 2 + 0.85, `${key} moved away from the click`);
        map.districts.forEach(other => {
            const turn = Math.abs(angle(all, other.key) - angle(opened, other.key));
            assert.ok(Math.min(turn, 2 * Math.PI - turn) < Math.PI / 2, `${other.key} changed its side`);
        });
    });
});

test('a narrow panel shows the opened district alone, below WebSSH', () => {
    const map = cityOf(CASES['fifty-five']);
    const focus = map.districts.find(district => district.platform.gate).key;
    const opened = Layout.layout(map, {width: 340, names, focus});
    assert.equal(opened.mode, 'stack');
    assert.ok(opened.plates.every(plate => plate.district.key === focus));
    assert.deepEqual(opened.gates.map(item => item.name), ['j']);
    opened.plates.forEach(plate => assert.ok(opened.places.get(plate.key).y > opened.places.get('core').y));
});

test('the way leads over the streets that reach a server', () => {
    const map = cityOf(CASES['behind a jump host']);
    const node = map.districts.find(district => district.platform.node);
    const behind = node.blocks.find(block => block.gate);
    const direct = node.blocks.find(block => !block.gate);
    assert.deepEqual(Layout.wayTo(map, node, direct), ['core>node:pve']);
    assert.deepEqual(Layout.wayTo(map, node, behind), ['core>jump:j', 'jump:j>node:pve']);
    assert.deepEqual(Layout.wayTo(map, map.districts.find(district => district.key === 'behind:jump:j')), ['core>jump:j', 'jump:j>behind:jump:j']);
});

test('a jump host that is a machine starts its streets at the platform it stands on', () => {
    const map = cityOf(CASES['jump host on the Proxmox host']);
    assert.deepEqual(map.gates, []);
    assert.deepEqual(map.links.map(link => link.key), ['core>node:pve', 'node:pve>behind:jump:pve-guest-1', 'core>own']);
});

test('the way over a platform follows the lanes and never runs through another server', () => {
    const plate = {cols: 4, rows: 3, wide: 4.5};
    for (const from of [{side: 'y', sign: 1, at: 1}, {side: 'x', sign: -1, at: 0.5}, {col: 0, row: 2}]) {
        for (let col = 0; col < 4; col += 1) for (let row = 0; row < 3; row += 1) {
            if (from.col === col && from.row === row) continue;
            const points = Layout.lane(plate, from, {col, row});
            assert.deepEqual(points.at(-1), [col - 1.5, row - 1]);
            points.slice(1).forEach((point, index) => {
                const before = points[index];
                assert.ok(point[0] === before[0] || point[1] === before[1], 'a way has no slope');
                for (let step = 0; step <= 20; step += 1) {
                    const at = [0, 1].map(axis => before[axis] + (point[axis] - before[axis]) * step / 20);
                    const cell = [Math.floor(at[0] + 2), Math.floor(at[1] + 1.5)];
                    const inside = [at[0] + 2 - cell[0], at[1] + 1.5 - cell[1]].every(value => value > 0.12 && value < 0.88);
                    const end = (cell[0] === col && cell[1] === row) || (cell[0] === from.col && cell[1] === from.row);
                    assert.ok(!inside || end, 'a way runs through a server');
                }
            });
        }
    }
});
