/* Geometry of the service map: four plates above each other seen from the
   front, one column per entry. What belongs together stands in one column, so
   its lines run straight down. Pure functions, no DOM. Exported for tests. */
(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root?.document) root.ServiceMapLayout = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    const GUTTER = 130; // the names of the levels
    const COLUMN = 156;
    const GAP = 14;
    const CARD = 68;
    const SIGN = 26; // the strip with the name of a web server
    const NETWORK = 26; // the line all entries come from
    // The top of the cards of each level. Below the entries and the
    // containers there is room for lines that change the column.
    const FULL = [62, 202, 356, 514];
    // Without a web server its level is left out and the ports lead straight down.
    const DIRECT = [62, 202, 202, 360];
    const CLOSED = 230;
    const PLATE = 26; // what is seen of a plate below its cards
    const SMALLEST = 0.82; // the scale at which names can still be read

    const left = column => GUTTER + column * COLUMN + GAP / 2;
    const middle = (column, span = 1) => GUTTER + (column + span / 2) * COLUMN;
    const card = (column, span = 1) => ({left: left(column), width: span * COLUMN - GAP});
    const path = points => points.map(([x, y], index) => `${index ? 'L' : 'M'}${x} ${y}`).join('');

    /**
     * A height for every line that changes the column, so that none lies on
     * another. Lines with the same `key` lead to one block and share theirs.
     */
    function lanes(lines) {
        const groups = new Map();
        for (const {from, to, key} of lines) {
            const [low, high] = groups.get(key) || [from, from];
            groups.set(key, [Math.min(low, from, to), Math.max(high, from, to)]);
        }
        const taken = [];
        const lane = new Map();
        for (const [key, [low, high]] of [...groups].sort(([, a], [, b]) => a[0] - b[0] || a[1] - b[1])) {
            let index = taken.findIndex(end => end <= low);
            if (index < 0) index = taken.push(0) - 1;
            taken[index] = high;
            lane.set(key, index);
        }
        return {of: key => lane.get(key), count: taken.length};
    }
    const step = (room, count) => Math.min(9, room / Math.max(1, count - 1));

    const widthOf = columns => GUTTER + columns * COLUMN + 14;

    /** The lines between levels at the given heights. */
    function plan(LEVELS) {
        const bottom = level => LEVELS[level] + CARD;

        /** From the network to a domain. */
        const inlet = (column, span) => path([[middle(column, span), NETWORK], [middle(column, span), LEVELS[0]]]);

        /** From a card to the level below; to another column it crosses on a lane. */
        function drop(from, to, level, index = 0, count = 1) {
            const start = [middle(from), bottom(level)];
            const end = LEVELS[level + 1];
            if (from === to) return path([start, [middle(to), end]]);
            const y = bottom(level) + PLATE + 10 + index * step(26, count);
            // It lands beside the line of the column itself.
            const x = middle(to) + (from > to ? 1 : -1) * (26 + index * step(28, count));
            return path([start, [start[0], y], [x, y], [x, end]]);
        }

        /** Below the containers, from one that starts later to the one it waits for. */
        function wait(from, to, index = 0, count = 1) {
            const side = to > from ? 1 : -1;
            const y = bottom(2) + PLATE + 12 + index * step(42, count);
            const aside = side * (30 + index * step(32, count));
            const [start, end] = [middle(from) + aside, middle(to) - aside];
            return path([[start, bottom(2)], [start, y], [end, y], [end, bottom(2)]]);
        }

        /**
         * From an open port to its container. Under the block of a web server it
         * runs between the columns.
         */
        function port(column, covered) {
            const start = [middle(column), bottom(0)];
            if (!covered) return path([start, [middle(column), LEVELS[2]]]);
            const x = left(column) - GAP / 2;
            const turn = bottom(0) + PLATE + 14;
            const y = LEVELS[2] - 16;
            return path([start, [start[0], turn], [x, turn], [x, y], [x + 16, y], [x + 16, LEVELS[2]]]);
        }

        /** From the network to a container between the columns, past the web server. */
        function past(column) {
            const x = left(column) - GAP / 2;
            const y = LEVELS[2] - 16;
            return path([[x, NETWORK], [x, y], [x + 16, y], [x + 16, LEVELS[2]]]);
        }

        /** Without data the picture ends below the containers, with room for the lines between them. */
        const size = (columns, data = true) => ({width: widthOf(columns), height: data ? bottom(3) + PLATE + 8 : bottom(2) + PLATE + 62});
        return {LEVELS, inlet, drop, wait, port, past, size};
    }

    /** How many columns a page takes at a good size, and how many can still be read. */
    function columnsFor(space) {
        const at = scale => Math.max(2, Math.min(9, Math.floor((space / scale - widthOf(0)) / COLUMN)));
        return {good: Math.min(8, at(0.88)), most: at(SMALLEST)};
    }

    return {SMALLEST, columnsFor, COLUMN, CLOSED, CARD, SIGN, GUTTER, NETWORK, card, middle, lanes, ...plan(FULL), direct: plan(DIRECT)};
}));
