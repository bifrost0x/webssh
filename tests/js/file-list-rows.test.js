// A click or arrow key in a long file list writes only the rows whose state
// changes, and switches the active pane only when it is a different one.
const assert = require('node:assert/strict');
const test = require('node:test');
const { loadEscapeHtml } = require('./support/escape-html');

global.window = { escapeHtml: loadEscapeHtml(), ByteSize: require('../../static/js/byte-size') };
global.document = { getElementById: () => null };
require('../../static/js/file-workspace-state.js');
require('../../static/js/profile-launcher-utils.js');
require('../../static/js/file-directory-requests.js');
require('../../static/js/file-connections.js');
require('../../static/js/file-entry-text.js');
require('../../static/js/sftp-file-manager.js');
const SFTPFileManager = global.window.SFTPFileManager;

const ROWS = 1000;

function row(index, writes) {
    const attributes = new Map([['aria-selected', 'false']]);
    const classes = new Set();
    let tabIndex = -1;
    const checkbox = {
        text: 'check_box_outline_blank',
        get textContent() { return this.text; },
        set textContent(value) { writes.add(index); this.text = value; },
        checked: 'false',
        setAttribute(_name, value) { writes.add(index); this.checked = String(value); },
    };
    return {
        dataset: { index: String(index) },
        checkbox,
        get tabIndex() { return tabIndex; },
        set tabIndex(value) { writes.add(index); tabIndex = value; },
        classList: {
            toggle(name, force) { writes.add(index); if (force) classes.add(name); else classes.delete(name); },
            contains(name) { return classes.has(name); },
        },
        getAttribute(name) { return attributes.get(name) ?? null; },
        setAttribute(name, value) { writes.add(index); attributes.set(name, String(value)); },
        querySelector(selector) { return selector === '.fm-file-checkbox.material-icons' ? checkbox : null; },
        focus() { global.document.activeElement = this; },
    };
}

function list(count) {
    const writes = new Set();
    const rows = Array.from({ length: count }, (_, index) => row(index, writes));
    rows[0].tabIndex = 0;
    writes.clear();
    return {
        rows,
        writes,
        querySelector(selector) {
            const match = /^\.fm-file-item\[data-index="(-?\d+)"\]$/.exec(selector);
            return match ? rows.find(item => item.dataset.index === match[1]) || null : null;
        },
        querySelectorAll(selector) {
            if (selector === '.fm-file-item') return rows;
            if (selector === '.fm-file-item[tabindex="0"]') return rows.filter(item => item.tabIndex === 0);
            throw new Error(`unexpected selector ${selector}`);
        },
    };
}

function manager() {
    const lists = { fmLeftList: list(ROWS), fmRightList: list(ROWS) };
    global.document = { getElementById: id => lists[id] || null, activeElement: null };
    const instance = Object.create(SFTPFileManager.prototype);
    const switches = [];
    Object.assign(instance, {
        displayMode: 'modal',
        activePane: 'left',
        panes: {
            left: { files: Array.from({ length: ROWS }, (_, i) => ({ name: `f${i}` })), selected: new Set(), lastSelected: -1, focusedIndex: 0 },
            right: { files: Array.from({ length: ROWS }, (_, i) => ({ name: `g${i}` })), selected: new Set(), lastSelected: -1, focusedIndex: 0 },
        },
        setActivePane(pane) { switches.push(pane); this.activePane = pane; },
        updatePaneStatus() {},
    });
    return { instance, lists, switches };
}

const click = (overrides = {}) => ({ stopPropagation() {}, preventDefault() {}, ...overrides });
const focusable = rows => rows.filter(item => item.tabIndex === 0).map(item => Number(item.dataset.index));
const shown = rows => rows.map(item => [
    item.getAttribute('aria-selected'), item.classList.contains('selected'), item.checkbox.text, item.checkbox.checked,
]);

test('moving the focus writes only the old and the new row', () => {
    const { instance, lists } = manager();
    const { rows, writes } = lists.fmLeftList;
    assert.equal(instance.setPaneFocus('left', 500, false), true);
    assert.deepEqual([...writes].sort((a, b) => a - b), [0, 500]);
    assert.deepEqual(focusable(rows), [500]);
    writes.clear();
    instance.setPaneFocus('left', 500, false);
    assert.equal(writes.size, 0);
    // A row left focusable by an earlier render is cleared as well.
    rows[7].tabIndex = 0;
    writes.clear();
    instance.setPaneFocus('left', 9, true);
    assert.deepEqual([...writes].sort((a, b) => a - b), [7, 9, 500]);
    assert.deepEqual(focusable(rows), [9]);
    assert.equal(global.document.activeElement, rows[9]);
});

test('a selection change writes only the rows whose state changes', () => {
    const { instance, lists } = manager();
    const { rows, writes } = lists.fmLeftList;
    const state = instance.panes.left;
    state.selected = new Set([3, 4, 5]);
    instance.updateSelectionVisual('left');
    assert.deepEqual([...writes].sort((a, b) => a - b), [3, 4, 5]);
    writes.clear();
    state.selected = new Set([4, 6]);
    instance.updateSelectionVisual('left');
    assert.deepEqual([...writes].sort((a, b) => a - b), [3, 5, 6]);
    const expected = rows.map((_, i) => state.selected.has(i)
        ? ['true', true, 'check_box', 'true']
        : ['false', false, 'check_box_outline_blank', 'false']);
    assert.deepEqual(shown(rows), expected);
});

test('a click in the active pane keeps the pane, a click in the other pane switches it', () => {
    const { instance, lists, switches } = manager();
    instance.handleItemClick(click(), 'left', 10);
    instance.handleItemClick(click({ ctrlKey: true }), 'left', 12);
    assert.deepEqual(switches, []);
    assert.deepEqual([...instance.panes.left.selected], [10, 12]);
    assert.deepEqual(focusable(lists.fmLeftList.rows), [12]);

    instance.handleItemClick(click(), 'right', 3);
    assert.deepEqual(switches, ['right']);
    assert.equal(instance.activePane, 'right');
    assert.deepEqual(focusable(lists.fmRightList.rows), [3]);
});

test('an arrow key switches the pane only when it is a different one', () => {
    const { instance, lists, switches } = manager();
    const { rows } = lists.fmLeftList;
    const key = (name, target) => ({ key: name, target: { closest: () => target }, preventDefault() {} });
    instance.handlePaneKeydown(key('ArrowDown', rows[0]), 'left');
    instance.handlePaneKeydown(key('ArrowDown', rows[1]), 'left');
    assert.deepEqual(switches, []);
    assert.deepEqual(focusable(rows), [2]);
    instance.handlePaneKeydown(key('End', lists.fmRightList.rows[0]), 'right');
    assert.deepEqual(switches, ['right']);
    assert.deepEqual(focusable(lists.fmRightList.rows), [ROWS - 1]);
});
