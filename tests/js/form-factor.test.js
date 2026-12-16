const test = require('node:test');
const assert = require('node:assert/strict');
const {QUERIES, create} = require('../../static/js/form-factor.js');

// A window that answers the layout queries for a size and a pointer.
function screen(width, height, coarse) {
    const state = {width, height, coarse};
    const matches = query => query.split(', ').some(part => part.split(' and ').every(condition => {
        const [, name, value] = condition.match(/^\((.+): (.+)\)$/);
        if (name === 'max-width') return state.width <= parseInt(value, 10);
        if (name === 'max-height') return state.height <= parseInt(value, 10);
        return name === 'pointer' && state.coarse === (value === 'coarse');
    }));
    const listeners = [];
    const events = [];
    const attributes = new Set();
    const win = {
        CustomEvent: class { constructor(type, {detail}) { Object.assign(this, {type, detail}); } },
        dispatchEvent: event => events.push(event.detail.form),
        matchMedia: query => ({get matches() { return matches(query); }, addEventListener: (_, listener) => listeners.push(listener)}),
        addEventListener: (name, listener) => { if (name === 'resize') listeners.push(listener); },
        document: {documentElement: {dataset: {}, toggleAttribute: (name, on) => (on ? attributes.add(name) : attributes.delete(name))}},
    };
    return {win, state, events, attributes, notify: () => listeners.forEach(listener => listener())};
}

test('every window gets one layout', () => {
    for (const [width, height, coarse, form] of [
        [390, 844, true, 'phone'], [844, 390, true, 'phone'], [700, 900, false, 'phone'],
        [1200, 500, false, 'laptop'], [820, 1180, true, 'tablet'], [1180, 820, true, 'tablet'],
        [1000, 800, false, 'tablet'], [1024, 700, false, 'laptop'], [1280, 720, false, 'laptop'],
        [1439, 900, false, 'laptop'], [1440, 900, false, 'desktop'], [1600, 1000, true, 'desktop'],
    ]) {
        assert.equal(create(screen(width, height, coarse).win).current(), form, `${width}x${height}`);
    }
    assert.deepEqual(QUERIES.map(([name]) => name), ['phone', 'tablet', 'laptop']);
});

test('the page carries the layout and follows a resized window', () => {
    const {win, state, events, attributes, notify} = screen(1440, 900, false);
    const factor = create(win);
    const page = win.document.documentElement;
    assert.equal(page.dataset.form, 'desktop');
    assert.equal(attributes.has('data-compact'), false);

    state.width = 800;
    // One resize can cross several queries; it is announced once.
    notify();
    assert.equal(page.dataset.form, 'tablet');
    assert.equal(attributes.has('data-compact'), true);
    assert.equal(factor.isCompact(), true);
    assert.deepEqual(events, ['desktop', 'tablet']);
});
