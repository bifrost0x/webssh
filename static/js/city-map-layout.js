/* Placement of the city map. Pure functions, no DOM. Exported for tests.

   Everything stands on one ground plane whose two axes run along the slopes of
   the drawing. A platform is a rectangle on it, a street follows the axes, so
   two things that do not overlap on the ground never hide each other's place.

   layout() picks what fits the panel: the whole city with every name, small
   platforms as an overview, one opened platform among the small ones, or, in a
   narrow panel, the opened platform alone with its servers below each other. */
(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root?.document) root.CityMapLayout = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    const C30 = Math.cos(Math.PI / 6);
    // One server takes one unit of the ground at scale 1.
    const UNIT = 60;
    // Below this scale two neighbouring names no longer fit side by side.
    const READABLE = 0.8;
    // WebSSH has four sides for jump hosts. Arrangements that take more attempts than
    // this keep the page waiting for a drawing that is too small to read.
    const GATES = 4;
    const DISTRICTS = 12;
    const ATTEMPTS = 16;
    const HEIGHT = 490;
    const project = (x, y, z = 0) => [(x - y) * C30, (x + y) / 2 - z];
    const ground = (x, y) => [(x / C30 + 2 * y) / 2, (2 * y - x / C30) / 2];

    /** The grid of a platform: wider than deep, with as few empty places as possible. */
    function grid(count) {
        let cols = Math.max(1, Math.ceil(Math.sqrt(count)));
        let rows = Math.max(1, Math.ceil(count / cols));
        while (cols < 3 * (rows - 1) && (cols + 1) * (rows - 1) >= count) { cols += 1; rows -= 1; }
        return {cols, rows};
    }

    /** Districts, jump hosts with a place of their own and the streets between them. */
    function city(drawing) {
        // The platform behind a jump host and the jump host itself are two places.
        const platforms = drawing.platforms.map(item => (item.kind === 'gate' ? {...item, key: `behind:${item.key}`} : item));
        const {gates} = drawing;
        const homeOf = gate => {
            const node = gate.node || gate.machine?.node;
            return node ? platforms.find(item => item.node === node) : null;
        };
        // Where the street to something behind this gate begins; null on the platform of the gate itself.
        const source = (gate, platform) => {
            if (!gate) return 'core';
            const on = homeOf(gate);
            return on ? (on === platform ? null : on.key) : gate.key;
        };
        const parents = new Map();
        const leadsTo = (key, target) => {
            for (let at = key, steps = 0; at && steps < 20; at = parents.get(at), steps += 1) if (at === target) return true;
            return false;
        };
        platforms.forEach(item => {
            const from = source(item.gate, item) || 'core';
            parents.set(item.key, leadsTo(from, item.key) ? 'core' : from);
        });
        const links = [];
        const link = (from, to, gate, primary) => {
            const key = `${from}>${to}`;
            if (!links.some(item => item.key === key)) links.push({key, from, to, gate, primary});
        };
        const free = gates.filter(gate => !homeOf(gate));
        free.forEach(gate => { parents.set(gate.key, 'core'); link('core', gate.key, gate, true); });
        platforms.forEach(item => link(parents.get(item.key), item.key, item.gate, true));
        platforms.forEach(item => item.blocks.forEach(block => {
            if (block.isGate || block.missing || block.gate === item.gate) return;
            const from = source(block.gate, item);
            if (from && !leadsTo(from, item.key)) link(from, item.key, block.gate, false);
        }));
        // Tall machines stand at the back, what the jump host street leads to in front, and
        // switched off ones, which lie flat, where nothing covers their name.
        const rank = (block, item) => (block.guest && block.guest.status !== 'running' ? 4 : block.isGate ? 3 : block.gate && block.gate !== item.gate ? 2
            : block.guest?.type === 'qemu' ? 0 : 1);
        const districts = platforms.map(item => ({key: item.key, platform: item,
            blocks: [...item.blocks].sort((a, b) => rank(a, item) - rank(b, item))}));
        return {districts, gates: free, links, parents, source};
    }

    /** The streets from WebSSH to a block, or to the platform itself without one. */
    function wayTo(map, district, block = null) {
        const chain = key => {
            const found = map.links.find(link => link.primary && link.to === key);
            return found ? [...chain(found.from), found.key] : [];
        };
        const {platform} = district;
        if (block && !block.isGate && !block.missing && block.gate !== platform.gate) {
            const key = `${map.source(block.gate, platform)}>${district.key}`;
            const cross = map.links.find(link => link.key === key);
            if (cross) return [...chain(cross.from), cross.key];
        }
        return chain(district.key);
    }

    const DIRECTIONS = [[0, -1], [-1, 0], [0, 1], [1, 0]];
    /** Whether two rectangles come closer than `gap`. */
    const meet = (a, b, gap) => a[0] - gap < b[2] && a[2] + gap > b[0] && a[1] - gap < b[3] && a[3] + gap > b[1];
    const segment = (a, b) => [Math.min(a[0], b[0]), Math.min(a[1], b[1]), Math.max(a[0], b[0]), Math.max(a[1], b[1])];
    const rectOf = (item, at) => [at[0] - item.hw, at[1] - item.hd, at[0] + item.hw, at[1] + item.hd];
    /** Whether a label, a box of the drawing, touches something that stands on the ground. */
    function covers(box, rects) {
        for (let step = 0; step <= 4; step += 1) {
            // Houses rise above the ground they stand on.
            for (const y of [box[1], box[3], box[1] + 24, box[3] + 24]) {
                const [gx, gy] = ground(box[0] + (box[2] - box[0]) * step / 4, y);
                if (rects.some(rect => gx > rect[0] && gx < rect[2] && gy > rect[1] && gy < rect[3])) return true;
            }
        }
        return false;
    }
    const boxOf = (item, at) => {
        const [x, y] = project(at[0], at[1]);
        const wide = Math.max((item.hw + item.hd) * C30, item.label ? item.label / 2 : 0);
        const high = (item.hw + item.hd) / 2;
        return [x - wide, y - high - item.up, x + wide, y + high + item.down];
    };
    const labelOf = (item, at) => {
        const [x, y] = project(at[0], at[1]);
        const top = y + (item.hw + item.hd) / 2 + item.labelGap;
        return [x - item.label / 2, top, x + item.label / 2, top + 24];
    };
    // The building of WebSSH or of a jump host, and points along the name on the front of a platform.
    const towerOf = (item, at) => {
        const [x, y] = project(at[0], at[1]);
        return item.edge ? null : [x - 1.1 * item.hw, y - 1.3 * item.hw - 12, x + 1.1 * item.hw, y + 0.9 * item.hw];
    };
    const signOf = (item, at) => (item.sign ? [0.06, 0.25, 0.45, 0.65, 0.85].map(part => project(at[0] + item.hw * (2 * part - 1), at[1] + item.hd, -14 * item.sign)) : []);
    const inside = (points, box) => points.filter(([x, y]) => x > box[0] && x < box[2] && y > box[1] && y < box[3]).length;
    const touch = (a, b) => a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1];
    const around = boxes => boxes.reduce((all, box) => [Math.min(all[0], box[0]), Math.min(all[1], box[1]), Math.max(all[2], box[2]), Math.max(all[3], box[3])]);
    const strip = point => { const [x, y] = project(point[0], point[1]); return [x - 16, y - 12, x + 16, y + 12]; };
    const HARD = 1000;

    /**
     * Places `items` (the first one is WebSSH) one after the other at the end of
     * a street from their parent and keeps the best few arrangements. `cross`
     * are the further streets between items that are placed already.
     */
    function solve(items, cross, {width, height, gap, home = null, prefer = {}, beam = 14, lengths, crowd = 10}) {
        const index = new Map(items.map((item, number) => [item.key, number]));
        const crossAt = items.map((item, number) => cross.filter(link => index.has(link.from) && index.has(link.to)
            && Math.max(index.get(link.from), index.get(link.to)) === number));
        const size = box => {
            const [wide, high] = [box[2] - box[0], box[3] - box[1]];
            return 12 * (Math.max(0, wide - width) + Math.max(0, high - height)) + crowd * ((wide / width) ** 2 + (high / height) ** 2);
        };
        // How far the whole drawing has to move so that it stays inside, seen from the opened platform.
        const shift = (box, at) => {
            const move = (low, high, limit, wish) => (high - low > limit ? (limit - high - low) / 2
                : Math.min(Math.max(wish, -low), limit - high));
            return [move(box[0], box[2], width, at ? home.x - at[0] : (width - box[0] - box[2]) / 2),
                move(box[1], box[3], height, at ? home.y - at[1] : (height - box[1] - box[3]) / 2)];
        };
        const away = (box, spots) => {
            const place = home && spots[index.get(home.key)];
            if (!place) return 0;
            const at = project(place[0], place[1]);
            const [x, y] = shift(box, at);
            return 0.25 * Math.hypot(at[0] + x - home.x, at[1] + y - home.y);
        };
        /** The best street between two placed items: straight, or with one corner. */
        const connect = (from, to, spots, rects, streets) => {
            const [a, b] = [items[from], items[to]];
            const [at, goal] = [spots[from], spots[to]];
            let best = null;
            const offer = points => {
                const parts = points.slice(1).map((point, number) => segment(points[number], point));
                let cost = points.length > 2 ? 14 : 0;
                parts.forEach(part => {
                    cost += 0.08 * (part[2] - part[0] + part[3] - part[1]);
                    rects.forEach((rect, number) => { if (number !== from && number !== to && meet(part, rect, 12)) cost += HARD; });
                    streets.forEach(street => { if (meet(part, street.part, 10)) cost += 30; });
                });
                if (parts.slice(1).some(part => meet(part, rects[from], -1)) || parts.slice(0, -1).some(part => meet(part, rects[to], 2))) cost += HARD;
                if (!best || cost < best.cost) best = {cost, points};
            };
            DIRECTIONS.forEach(([dx, dy]) => (dx ? a.ys : a.xs).forEach(port => {
                const start = dx ? [at[0] + dx * a.edge * a.hw, at[1] + port] : [at[0] + port, at[1] + dy * a.edge * a.hd];
                DIRECTIONS.forEach(([ex, ey]) => {
                    if (dx === -ex && dy === -ey) return;
                    (ex ? b.ys : b.xs).forEach(lane => {
                        const end = ex ? [goal[0] - ex * b.hw, goal[1] + lane] : [goal[0] + lane, goal[1] - ey * b.hd];
                        const ahead = (end[0] - start[0]) * dx + (end[1] - start[1]) * dy;
                        if (ahead < 8) return;
                        if (dx === ex && dy === ey) {
                            if (Math.abs(dx ? end[1] - start[1] : end[0] - start[0]) < 1) offer([start, end]);
                        } else {
                            const corner = dx ? [end[0], start[1]] : [start[0], end[1]];
                            if ((end[0] - corner[0]) * ex + (end[1] - corner[1]) * ey >= 8) offer([start, corner, end]);
                        }
                    });
                });
            }));
            return best || {cost: 3 * HARD, points: [at, goal]};
        };

        /** The next platform of a district exactly below the one before it, so that a long row of them stays in a narrow panel. */
        const below = (at, parent, item, offer) => {
            const step = Math.min(parent.hw + item.hw, parent.hd + item.hd) + gap + 1;
            const spot = [at[0] + step, at[1] + step];
            for (const port of parent.ys) for (const lane of item.xs) {
                const turn = [spot[0] + lane, at[1] + port];
                if (turn[0] > at[0] + parent.hw + 14 && turn[1] < spot[1] - item.hd - 8) offer([[at[0] + parent.hw, turn[1]], turn, [turn[0], spot[1] - item.hd]], spot, 0);
            }
            for (const port of parent.xs) for (const lane of item.ys) {
                const turn = [at[0] + port, spot[1] + lane];
                if (turn[1] > at[1] + parent.hd + 14 && turn[0] < spot[0] - item.hw - 8) offer([[turn[0], at[1] + parent.hd], turn, [spot[0] - item.hw, turn[1]]], spot, 0);
            }
        };

        let states = [{spots: [[0, 0]], rects: [rectOf(items[0], [0, 0])], boxes: [labelOf(items[0], [0, 0])], towers: [towerOf(items[0], [0, 0])], signs: [], streets: [], roads: {}, hidden: 0,
            box: boxOf(items[0], [0, 0]), base: 0, cost: 0}];
        items.slice(1).forEach((item, offset) => {
            const number = offset + 1;
            const from = index.get(item.parent);
            const parent = items[from];
            const next = [];
            const steps = lengths(item, parent);
            let least = Infinity;
            const spread = crossAt[number].length ? 220 : 110;
            for (const state of states) {
                const at = state.spots[from];
                const offer = (points, spot, direction) => {
                    const rect = rectOf(item, spot);
                    const {rects, streets} = state;
                    for (let other = 0; other < rects.length; other += 1) if (meet(rect, rects[other], gap)) return;
                    for (let other = 0; other < streets.length; other += 1) if (meet(rect, streets[other].part, 14)) return;
                    // The cheap part of the cost first: most places are already too far away.
                    let cost = state.base + (points.length > 2 ? 14 : 0);
                    const wish = prefer[item.key];
                    if (wish) {
                        const [x, y] = project(spot[0] - state.spots[0][0], spot[1] - state.spots[0][1]);
                        cost += 45 * (1 - (x * wish[0] + y * wish[1]) / (Math.hypot(x, y) || 1));
                    } else cost += item.gate ? (direction === 3 ? 0 : 6) : direction * 1.5;
                    for (let step = 1; step < points.length; step += 1) cost += 0.08 * (Math.abs(points[step][0] - points[step - 1][0]) + Math.abs(points[step][1] - points[step - 1][1]));
                    if (cost > least + spread) return;
                    const box = boxOf(item, spot);
                    const all = around([state.box, box, ...(points.length > 2 ? [strip(points[1])] : [])]);
                    cost += size(all) + away(all, [...state.spots, spot]);
                    if (cost > least + spread) return;
                    const parts = points.slice(1).map((point, step) => segment(points[step], point));
                    for (let step = 0; step < parts.length; step += 1) {
                        for (let other = 0; other < rects.length; other += 1) if ((other !== from || step) && meet(parts[step], rects[other], 14)) return;
                        for (const street of streets) if (street.from !== from && meet(parts[step], street.part, 10)) cost += 30;
                    }
                    const label = item.label ? labelOf(item, spot) : null;
                    // Labels that stand on something else.
                    let hidden = state.boxes.filter(other => covers(other, [rect])).length;
                    if (label) {
                        hidden += Number(covers(label, rects)) + Number(state.boxes.some(other => touch(other, label)))
                            + Number(state.towers.some(other => touch(other, label)));
                    }
                    cost += 60 * hidden;
                    const tower = towerOf(item, spot);
                    const sign = signOf(item, spot);
                    if (sign.length) state.towers.forEach(other => { cost += 25 * inside(sign, other); });
                    // The name of WebSSH belongs to its own street and may touch a jump host on it.
                    if (tower) cost += 25 * inside(state.signs, tower) + (state.boxes.some((other, at) => at && touch(other, tower)) ? 60 : 0);
                    least = Math.min(least, cost);
                    next.push({state, spot, rect, hidden: state.hidden + hidden, box: all, label, tower, sign, points, parts, cost});
                };
                if (item.below) {
                    below(at, parent, item, offer);
                    continue;
                }
                DIRECTIONS.forEach(([dx, dy], direction) => {
                    for (const port of dx ? parent.ys : parent.xs) {
                        const start = dx ? [at[0] + dx * parent.edge * parent.hw, at[1] + port] : [at[0] + port, at[1] + dy * parent.edge * parent.hd];
                        const reach = dx ? parent.hw : parent.hd;
                        for (const length of steps) {
                            const turn = dx ? [at[0] + dx * (reach + length), at[1] + port] : [at[0] + port, at[1] + dy * (reach + length)];
                            for (const lane of dx ? item.ys : item.xs) {
                                offer([start, turn], dx ? [turn[0] + dx * item.hw, turn[1] - lane] : [turn[0] - lane, turn[1] + dy * item.hd], direction);
                            }
                            if (item.gate) continue;
                            DIRECTIONS.forEach(([ex, ey], second) => {
                                if (Boolean(ex) === Boolean(dx)) return;
                                for (const further of steps.length > 6 ? steps : steps.slice(0, 4)) {
                                    for (const lane of ex ? item.ys : item.xs) {
                                        const end = [turn[0] + ex * further, turn[1] + ey * further];
                                        offer([start, turn, end], ex ? [end[0] + ex * item.hw, end[1] - lane] : [end[0] - lane, end[1] + ey * item.hd], second);
                                    }
                                }
                            });
                        }
                    }
                });
            }
            next.sort((a, b) => a.cost - b.cost);
            // Streets between placed items are measured for the most promising arrangements only.
            const kept = next.slice(0, crossAt[number].length ? beam * 12 : beam).map(entry => {
                const {state} = entry;
                const result = {hidden: entry.hidden, spots: [...state.spots, entry.spot], rects: [...state.rects, entry.rect],
                    boxes: entry.label ? [...state.boxes, entry.label] : state.boxes, box: entry.box,
                    towers: entry.tower ? [...state.towers, entry.tower] : state.towers, signs: [...state.signs, ...entry.sign], base: entry.cost - size(entry.box) - away(entry.box, [...state.spots, entry.spot]), cost: entry.cost,
                    streets: [...state.streets, ...entry.parts.map(part => ({from, part}))],
                    roads: {...state.roads, [`${item.parent}>${item.key}`]: entry.points}};
                crossAt[number].forEach(link => {
                    const way = connect(index.get(link.from), index.get(link.to), result.spots, result.rects, result.streets);
                    result.roads[link.key] = way.points;
                    result.streets.push(...way.points.slice(1).map((point, step) => ({from: index.get(link.from), part: segment(way.points[step], point)})));
                    result.box = around([result.box, ...way.points.map(strip)]);
                    result.base += way.cost;
                    result.cost = result.base + size(result.box) + away(result.box, result.spots);
                });
                return result;
            });
            kept.sort((a, b) => a.cost - b.cost);
            states = kept.slice(0, beam);
        });
        const best = states[0];
        if (!best) return null;
        const place = home && best.spots[index.get(home.key)];
        const move = shift(best.box, place && project(place[0], place[1]));
        const screen = point => { const [x, y] = project(point[0], point[1]); return {x: x + move[0], y: y + move[1]}; };
        return {
            hidden: best.hidden,
            fits: best.base < HARD && best.box[2] - best.box[0] <= width + 1 && best.box[3] - best.box[1] <= height + 1,
            box: [best.box[0] + move[0], best.box[1] + move[1], best.box[2] + move[0], best.box[3] + move[1]],
            spots: new Map(items.map((item, number) => [item.key, screen(best.spots[number])])),
            roads: Object.fromEntries(Object.entries(best.roads).map(([key, points]) => [key, points.map(screen)])),
        };
    }

    const textWidth = text => Math.ceil(String(text).length * 7.3 + 22);
    const some = (list, most) => (list.length <= most ? list
        : Array.from({length: most}, (_, number) => list[Math.round(number * (list.length - 1) / (most - 1))]));
    const coreItem = scale => ({key: 'core', hw: 48 * scale, hd: 48 * scale, scale, edge: 0, xs: [0], ys: [0], up: 42 * scale, down: 30 * scale + 18, label: 76, labelGap: 14 * scale});
    const gateItem = (gate, scale, label) => ({key: gate.key, gate, parent: 'core', hw: 30 * scale, hd: 36 * scale, scale, edge: 0, xs: [0], ys: [0],
        up: 30 * scale, down: 40, label: textWidth(label), labelGap: 10 * scale + 4});
    function plateItem(key, parent, {cols, rows, wide}, scale, {label = 0, flag = false, ports = 5, below = false} = {}) {
        // Streets meet the lanes between the servers, so that the way goes on without a step.
        const lanes = count => some(Array.from({length: count + 1}, (_, number) => (number - count / 2) * UNIT * scale), ports);
        return {key, parent, hw: wide / 2 * UNIT * scale, hd: (rows + 0.5) / 2 * UNIT * scale, scale, cols, rows, edge: 1, below, sign: label ? 0 : scale,
            xs: lanes(cols), ys: lanes(rows), up: 30 * scale + (flag ? 30 : 0), down: 34 * scale + (label ? 28 : 4), label, labelGap: 22 * scale - 6};
    }
    const area = item => item.hw * item.hd;

    /** Parents before children, large platforms first. `first` and what it needs lead. */
    function ordered(items, first = null) {
        const byKey = new Map(items.map(item => [item.key, item]));
        const result = [byKey.get('core')];
        const add = item => {
            if (!item || result.includes(item)) return;
            add(byKey.get(item.parent));
            result.push(item);
        };
        if (first) add(byKey.get(first));
        // Jump hosts come early: what they lead to needs room around them.
        [...items].sort((a, b) => Number(Boolean(b.gate)) - Number(Boolean(a.gate)) || area(b) - area(a)).forEach(add);
        return result;
    }
    const crossLinks = map => map.links.filter(link => !link.primary);
    /** Street lengths to try; a jump host stands on the lanes of the platforms, so that its streets stay straight. */
    const lengthsFor = (shortest, unit, many = false) => (item, parent) => {
        if (!item.gate) return (many ? [1, 1.6, 2.5, 3.7, 5.2, 7, 9.5, 12.5] : [1, 1.35, 1.9, 2.7, 3.8, 5.2]).map(factor => shortest * factor);
        const reach = parent.hw + item.hw;
        const from = Math.ceil((reach + Math.max(shortest, 62)) / unit);
        return [0, 1, 2, 3, 4, 6].map(step => (from + step) * unit - reach);
    };
    /** A platform with its grid, at least as wide as the name on its front needs. */
    function plateOf(values, size, names) {
        const name = names(values.district).length - 3;
        return {...values, ...size, wide: Math.max(size.cols + 0.5, Math.min(2.7, name * 0.14 + (values.district.platform.node ? 0.9 : 0.5)))};
    }
    const plates = (map, names) => map.districts.map(district => plateOf({key: district.key, district, part: 0, blocks: district.blocks}, grid(district.blocks.length), names));
    const finish = (mode, solved, items, shown, extra = {}) => ({
        mode, fits: solved.fits, plates: shown, box: solved.box, roads: solved.roads,
        places: new Map(items.map(item => [item.key, {...solved.spots.get(item.key), scale: item.scale}])), ...extra,
    });

    function whole(map, names, {width, height}) {
        const shown = plates(map, names);
        // Nothing to try when the platforms alone take more than the panel has.
        for (const scale of [1, 0.93, 0.86, READABLE]) {
            const items = [coreItem(scale), ...map.gates.map(gate => gateItem(gate, scale, names(gate))),
                ...shown.map(plate => plateItem(plate.key, map.parents.get(plate.key), plate, scale))];
            const taken = items.reduce((sum, item) => sum + 4 * area(item) * C30, 0);
            if (taken > width * height * 0.62 || items.some(item => (item.hw + item.hd) * 2 * C30 > width)) continue;
            const solved = solve(ordered(items), crossLinks(map), {width: width - 16, height: height - 12, gap: 34 * scale, lengths: lengthsFor(52 * scale, UNIT * scale)});
            if (solved?.fits) return finish('whole', solved, items, shown, {scale, zoomable: false});
        }
        return null;
    }

    function overview(map, names, {width, height, flags, attempts = ATTEMPTS}) {
        const shown = plates(map, names);
        let left = attempts;
        let best = null;
        for (const scale of [0.5, 0.44, 0.39, 0.35, 0.31, 0.27, 0.23, 0.19]) {
            const hub = Math.max(0.46, Math.min(0.7, scale * 1.4));
            const items = [coreItem(hub), ...map.gates.map(gate => gateItem(gate, hub, names(gate))),
                ...shown.map(plate => plateItem(plate.key, map.parents.get(plate.key), plate, scale, {label: textWidth(names(plate.district)), flag: flags(plate.district), ports: 3}))];
            const taken = items.reduce((sum, item) => sum + 4 * area(item) * C30, 0);
            if (taken > width * height * 0.5 && scale > 0.19) continue;
            if (!left) break;
            left -= 1;
            const solved = solve(ordered(items), crossLinks(map), {width: width - 12, height: height - 10, gap: 20, beam: 10, lengths: lengthsFor(34, UNIT * scale, shown.length > 6)});
            if (!solved?.fits) continue;
            const result = finish('overview', solved, items, shown, {scale, zoomable: true, width, height});
            // A little smaller is better than a label on top of something else.
            if (!solved.hidden) return result;
            if (!best || solved.hidden < best.hidden) best = {hidden: solved.hidden, result};
        }
        if (best) return best.result;
        // Many areas in a narrow panel: draw for a wider one, so that everything gets a little smaller.
        return width < 560 && left ? overview(map, names, {width: Math.round(width * 1.15), height, flags, attempts: left}) : null;
    }

    /** The chosen platform grows where it stands, everything else makes room and keeps its direction. */
    function opened(map, names, {width, height, focus, flags, home}) {
        const shown = plates(map, names);
        const chosen = shown.find(plate => plate.key === focus);
        const core = home.places.get('core');
        const prefer = Object.fromEntries(shown.map(plate => {
            const at = home.places.get(plate.key);
            const [x, y] = [at.x - core.x, at.y - core.y];
            const length = Math.hypot(x, y) || 1;
            return [plate.key, [x / length, y / length]];
        }));
        const at = home.places.get(focus);
        const sum = (chosen.wide + chosen.rows + 0.5) * UNIT;
        // With many areas every attempt takes longer and only the small sizes have a chance.
        const many = shown.length > 6;
        for (const scale of many ? [1, READABLE] : [1.12, 1.04, 0.96, 0.88, READABLE]) {
            if (sum * C30 * scale > width - 150 || sum / 2 * scale > height - 60) continue;
            for (const small of many ? [0.24] : [0.36, 0.28, 0.2]) {
                const items = [coreItem(0.62), ...map.gates.map(gate => gateItem(gate, 0.6, names(gate))),
                    ...shown.map(plate => (plate === chosen ? plateItem(plate.key, map.parents.get(plate.key), plate, scale)
                        : plateItem(plate.key, map.parents.get(plate.key), plate, Math.min(small, home.scale), {label: textWidth(names(plate.district)), flag: flags(plate.district), ports: 3})))];
                const taken = items.reduce((total, item) => total + 4 * area(item) * C30, 0);
                if (taken > width * height * 0.62) continue;
                const solved = solve(ordered(items, focus), crossLinks(map), {width: width - 12, height: height - 10, gap: 20, beam: 10, prefer,
                    home: {key: focus, x: at.x, y: at.y}, lengths: lengthsFor(34, UNIT * Math.min(small, home.scale), many), crowd: 0});
                if (solved?.fits) return finish('open', solved, items, shown, {scale, zoomable: true});
                if (home.scale <= small) break;
            }
        }
        return null;
    }

    /** One district alone, on as many platforms as it takes to keep every name readable. */
    function stacked(map, names, {width, focus, zoomable}) {
        const district = map.districts.find(item => item.key === focus);
        const count = district.blocks.length;
        const room = Math.floor((width - 16) / (C30 * UNIT * READABLE)) - 1;
        const most = Math.max(2, Math.min(room, 16));
        const largest = {cols: Math.ceil(most / 2), rows: Math.floor(most / 2)};
        const capacity = largest.cols * largest.rows;
        const single = grid(count);
        const parts = single.cols + single.rows <= most ? [district.blocks]
            : Array.from({length: Math.ceil(count / capacity)}, (_, number) => district.blocks.slice(number * capacity, (number + 1) * capacity));
        const shown = parts.map((blocks, part) => {
            const natural = grid(blocks.length);
            return plateOf({key: part ? `${focus}#${part}` : focus, district, part, blocks}, natural.cols + natural.rows <= most ? natural : largest, names);
        });
        const widest = Math.max(...shown.map(plate => plate.wide + plate.rows + 0.5));
        const scale = Math.min(1.1, Math.max(READABLE, (width - 16) / (widest * C30 * UNIT)));
        // Streets that come from another platform start at the jump host they run through.
        const gates = new Map();
        const links = [];
        map.links.filter(link => link.to === focus).forEach(link => {
            if (link.from !== 'core') gates.set(link.gate.key, link.gate);
            links.push({...link, from: link.from === 'core' ? 'core' : link.gate.key, key: link.key});
        });
        const primary = links.find(link => link.primary);
        const hub = width < 560 ? 0.66 : 0.8;
        const items = [coreItem(hub), ...[...gates.values()].map(gate => gateItem(gate, hub, names(gate))),
            ...shown.map((plate, part) => plateItem(plate.key, part ? shown[part - 1].key : primary.from, plate, scale, {ports: 4, below: part > 0}))];
        const solved = solve(ordered(items), links.filter(link => !link.primary).map(link => ({...link, key: `${link.from}>${link.to}`})),
            {width: width - 8, height: 100000, gap: 16, beam: 12, crowd: 0,
                // WebSSH at the top, the platforms below it.
                prefer: Object.fromEntries(shown.map(plate => [plate.key, [0, 1]])), lengths: lengthsFor(30, UNIT * scale)});
        // Two jump hosts side by side may need more than a narrow panel has.
        if (!solved?.fits && width < 560) return stacked(map, names, {width: Math.round(width * 1.12), focus, zoomable});
        if (!solved?.fits) return null;
        // Streets keep the names the rest of the map knows them by.
        const roads = {};
        links.forEach(link => { roads[link.key] = solved.roads[`${link.from}>${link.to}`]; });
        gates.forEach(gate => {
            const known = map.links.find(link => link.primary && link.to === gate.key);
            roads[known ? known.key : `core>${gate.key}`] = solved.roads[`core>${gate.key}`];
        });
        shown.slice(1).forEach((plate, number) => { roads[`${shown[number].key}>${plate.key}`] = solved.roads[`${shown[number].key}>${plate.key}`]; });
        return finish('stack', {...solved, roads}, items, shown, {scale, zoomable, width, gates: [...gates.values()]});
    }

    /**
     * The drawing for a panel of this width. `focus` is the opened district,
     * `names(gateOrDistrict)` the text of its label, `flags(district)` whether
     * labels of single servers stand above it while it is small. Null when there
     * are too many areas or jump hosts for a map.
     */
    function layout(map, {width, focus = null, names = item => item.name || item.key, flags = () => false} = {}) {
        const height = width < 560 ? Math.min(HEIGHT, Math.max(380, Math.round(width * 1.25))) : HEIGHT;
        const options = {width, height, names, flags};
        let home = null;
        const trim = result => {
            if (!result) return null;
            // Only the height of the overview stays fixed, it must not jump when a district opens.
            if (result.mode === 'overview' || result.mode === 'open') return {...result, width: home.width, height: home.height};
            const top = result.box[1] - 8;
            const move = point => ({...point, y: point.y - top});
            return {...result, width: result.width || width, height: Math.ceil(result.box[3] - top + 10),
                places: new Map([...result.places].map(([key, place]) => [key, move(place)])),
                roads: Object.fromEntries(Object.entries(result.roads).map(([key, points]) => [key, points.map(move)]))};
        };
        if (map.gates.length > GATES || map.districts.length > DISTRICTS) return null;
        const all = whole(map, names, options);
        if (all) return trim(all);
        if (map.districts.length === 1) return trim(stacked(map, names, {width, focus: map.districts[0].key, zoomable: false}));
        // Opening a district starts from the overview, which stays the same for one map.
        if (map.home?.width !== width) map.home = {width, result: overview(map, names, options)};
        home = map.home.result;
        if (!home || !map.districts.some(district => district.key === focus)) return trim(home);
        // Beside a platform with readable names there is no room for the others in a narrow panel.
        return trim(width >= 560 && opened(map, names, {...options, focus, home}) || stacked(map, names, {width, focus, zoomable: true}) || home);
    }

    /**
     * The way over a platform along the lanes between the servers, as points in
     * units around its centre. An end is a server ({col, row}) or a point on the
     * edge ({side: 'x' or 'y', sign, at}).
     */
    function lane({cols, rows, wide = cols + 0.5}, from, to) {
        // Half steps: a lane where one coordinate is even, a server where both are odd.
        const start = end => ('col' in end ? [2 * end.col + 1, 2 * end.row + 1]
            : end.side === 'x' ? [end.sign > 0 ? 2 * cols : 0, Math.round((end.at + rows / 2) * 2)]
                : [Math.round((end.at + cols / 2) * 2), end.sign > 0 ? 2 * rows : 0]);
        const [a, b] = [start(from), start(to)];
        const goal = b.join();
        // The short piece from the edge to the first lane already has a direction.
        const heading = 'col' in from ? -1 : from.side === 'x' ? (from.sign > 0 ? 1 : 3) : (from.sign > 0 ? 0 : 2);
        const open = [{at: a, direction: heading, cost: 0, before: null}];
        const done = new Set();
        let end = null;
        while (open.length) {
            let least = 0;
            open.forEach((entry, number) => { if (entry.cost < open[least].cost) least = number; });
            const entry = open.splice(least, 1)[0];
            const id = `${entry.at.join()}:${entry.direction}`;
            if (done.has(id)) continue;
            done.add(id);
            if (entry.at.join() === goal) { end = entry; break; }
            DIRECTIONS.forEach(([dx, dy], direction) => {
                const at = [entry.at[0] + dx, entry.at[1] + dy];
                if (at[0] < 0 || at[1] < 0 || at[0] > 2 * cols || at[1] > 2 * rows) return;
                if (at[0] % 2 && at[1] % 2 && at.join() !== goal) return;
                open.push({at, direction, cost: entry.cost + 1 + (entry.direction >= 0 && entry.direction !== direction ? 1.2 : 0), before: entry});
            });
        }
        const points = [];
        for (let entry = end; entry; entry = entry.before) points.unshift([entry.at[0] / 2 - cols / 2, entry.at[1] / 2 - rows / 2]);
        const edge = (entry, point) => ('col' in entry ? [] : [entry.side === 'x' ? [entry.sign * wide / 2, point[1]] : [point[0], point[1] + entry.sign * 0.25]]);
        const line = [...edge(from, points[0]), ...points, ...edge(to, points.at(-1))];
        return line.filter((point, number) => !number || number === line.length - 1
            || Math.abs((point[0] - line[number - 1][0]) * (line[number + 1][1] - point[1]) - (point[1] - line[number - 1][1]) * (line[number + 1][0] - point[0])) > 0.001);
    }

    /** Where a street meets a platform, in the terms of lane(). */
    function entry(plate, place, point) {
        const [x, y] = ground(point.x - place.x, point.y - place.y).map(value => value / UNIT / place.scale);
        const [wide, deep] = [plate.wide / 2, (plate.rows + 0.5) / 2];
        return wide - Math.abs(x) < deep - Math.abs(y) ? {side: 'x', sign: Math.sign(x) || 1, at: y} : {side: 'y', sign: Math.sign(y) || 1, at: x};
    }

    return {C30, UNIT, READABLE, project, ground, city, wayTo, layout, lane, entry};
}));
