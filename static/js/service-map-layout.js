/* Geometry of the X-ray view: the flow from the entries to the data, and the
   rings around what stands inside. Both take any number of blocks and grow
   downwards, never into pages. Pure functions, no DOM. Exported for tests. */
(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root?.document) root.ServiceMapLayout = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    const EDGE = 20;
    const ROW = 46; // one row of the flow
    const PILL = 34;
    const CARD = 42;
    const TOP = 40; // the names of the columns
    const GATE = 32; // the width of a web server in the flow
    const LINE = 30; // the distance of two entries on the rings
    const DOT = 14;
    const INNER = {width: 116, height: 52};

    /** The columns of the flow. The narrow one shows entries and programs only. */
    function lanes(space, {gate, data, narrow}) {
        const width = Math.max(narrow ? 280 : 600, space);
        const room = width - 2 * EDGE;
        if (narrow) {
            const [side, whole] = [EDGE / 2, width - EDGE];
            const entry = Math.min(200, whole * 0.32);
            const card = Math.min(420, whole * 0.6);
            // Wide places keep the line short instead of stretching it.
            return {width, entry: {left: side, width: entry}, card: {left: Math.min(width - side - card, side + entry + 140), width: card}};
        }
        const wide = share => Math.min(300, room * share);
        const entry = {left: EDGE, width: wide(0.25)};
        const stored = data ? {left: width - EDGE - wide(0.21), width: wide(0.21)} : null;
        const card = {width: Math.min(320, room * 0.27)};
        const from = entry.left + entry.width;
        const to = stored ? stored.left : width - EDGE;
        card.left = stored ? from + (to - from - card.width) * (gate ? 0.6 : 0.5) : Math.min(from + room * 0.24, to - card.width);
        return {width, entry, card, data: stored, gate: gate ? {left: from + (card.left - from) * 0.42 - GATE / 2, width: GATE} : null};
    }

    /**
     * The flow. `rows` are the blocks in their order, each with the number of
     * its entries, its depth below the block it belongs to and the web servers
     * its entries come through (one per entry, empty for an open port).
     */
    function flow(rows, space, options) {
        const columns = lanes(space, options);
        const gates = [];
        let y = TOP;
        const placed = rows.map(row => {
            const count = Math.max(1, row.entries.length);
            const middle = y + count * ROW / 2;
            const indent = Math.min(3, row.depth) * 20;
            const entries = row.entries.map((gate, index) => {
                const at = y + (index + 0.5) * ROW;
                if (gate && columns.gate) {
                    const last = gates.at(-1);
                    if (last?.id === gate && at - last.to <= ROW * 1.5) last.to = at;
                    else gates.push({id: gate, from: at, to: at});
                }
                return {left: columns.entry.left, width: columns.entry.width, top: at - PILL / 2, height: PILL, middle: at};
            });
            y += count * ROW + (row.gap ? 14 : 0);
            return {middle, entries,
                card: {left: columns.card.left + indent, width: columns.card.width - indent, top: middle - CARD / 2, height: CARD},
                data: columns.data && {left: columns.data.left, width: columns.data.width, top: middle - PILL / 2, height: PILL}};
        });
        return {columns, rows: placed, width: columns.width, height: y + 16,
            gates: gates.map(({id, from, to}) => ({id, left: columns.gate.left, width: GATE, top: from - PILL / 2, height: to - from + PILL}))};
    }

    /** A line that leaves and arrives level. */
    const curve = ([x, y], [toX, toY]) => (y === toY ? `M${x} ${y}H${toX}` : `M${x} ${y}C${(x + toX) / 2} ${y} ${(x + toX) / 2} ${toY} ${toX} ${toY}`);
    /** Down the left side of a block to the one below that belongs to it. */
    const branch = (parent, child) => `M${parent.left + 9} ${parent.top + CARD}V${child.top + CARD / 2}H${child.left}`;

    /** Half the width of a ring at a height between -1 and 1: rounder than an ellipse, so labels find room. */
    const bow = at => (1 - Math.min(1, Math.abs(at)) ** 2.6) ** (1 / 2.6);

    /**
     * The rings. `outer` are the blocks with entries, as numbers of entries;
     * one without any is reached through a neighbour. They go down the right side and then down the left one. `inner` is the
     * number of the blocks inside.
     */
    function rings(entries, inner, space, room) {
        const outer = entries.map(count => Math.max(1, count));
        const width = Math.max(760, space);
        const label = Math.min(230, width * 0.19);
        const across = width / 2 - label - EDGE;
        const total = outer.reduce((sum, count) => sum + count, 0);
        const sides = [[], []];
        let taken = 0;
        outer.forEach((count, index) => {
            sides[taken * 2 < total ? 0 : 1].push({index, count});
            taken += count;
        });
        const sizes = sides.map(side => side.reduce((sum, {count}) => sum + count, 0));
        const core = across * 0.42;
        const perRow = Math.max(1, Math.floor(core * 1.8 / INNER.width));
        const lines = Math.ceil(inner / perRow);
        const coreHeight = Math.max(70, lines * INNER.height / 2 + 34);
        const height = Math.max(room / 2 - EDGE, coreHeight / 0.62, Math.max(...sizes) * LINE / 2 / 0.9, 170);
        const [cx, cy] = [width / 2, height + EDGE];
        const result = [];
        sides.forEach((side, turn) => {
            const sign = turn ? -1 : 1;
            const step = Math.min(72, height * 1.8 / Math.max(1, sizes[turn]));
            let at = -(sizes[turn] - 1) / 2 * step;
            for (const {index, count} of side) {
                const heights = Array.from({length: count}, (_, own) => at + own * step);
                at += count * step;
                const middle = (heights[0] + heights.at(-1)) / 2;
                const out = across * 0.8 * bow(middle / height);
                // Far above and below its block the ring is narrow; an entry still stands outside of it.
                const entry = heights.map(y => ({x: cx + sign * Math.max(across * bow(y / height), out + across * 0.1), y: cy + y}));
                const y = middle * 0.86;
                // Words beside a block end before what stands inside at the same height.
                const free = out - (Math.abs(y) < (lines + 1) * INNER.height / 2 ? Math.min(inner, perRow) * INNER.width / 2 : 0);
                result[index] = {side: sign, entries: entry.slice(0, entries[index]), x: cx + sign * out, y: cy + y, room: Math.max(60, Math.min(across * 0.5, free - DOT - 8))};
            }
        });
        const innerSpots = Array.from({length: inner}, (_, index) => {
            const line = Math.floor(index / perRow);
            const own = line === lines - 1 ? inner - line * perRow : perRow;
            return {x: cx + (index % perRow - (own - 1) / 2) * INNER.width, y: cy + (line - (lines - 1) / 2) * INNER.height + 6};
        });
        return {width, height: 2 * (height + EDGE), label, cx, cy, outer: result, inner: innerSpots,
            shell: {rx: across * 0.88, ry: height * 0.95}, core: {rx: core, ry: Math.max(coreHeight, height * 0.42)}};
    }

    return {ROW, PILL, CARD, DOT, INNER, flow, curve, branch, rings, bow};
}));
