const test = require('node:test');
const assert = require('node:assert/strict');
const {moveTarget, sync} = require('../../static/js/session-tab-keys.js');

function element(classes = [], children = []) {
    const attributes = {};
    const node = {
        children,
        classList: {contains: name => classes.includes(name)},
        attributes,
        setAttribute(name, value) { attributes[name] = String(value); },
        removeAttribute(name) { delete attributes[name]; },
        querySelector(selector) { return children.find(child => child.selector === selector) || null; },
        querySelectorAll(selector) { return selector === 'button' ? children.filter(child => child.button) : []; },
    };
    return node;
}

test('arrow keys, Home and End wrap around the tab row', () => {
    assert.equal(moveTarget('ArrowRight', 2, 3), 0);
    assert.equal(moveTarget('ArrowLeft', 0, 3), 2);
    assert.equal(moveTarget('Home', 2, 3), 0);
    assert.equal(moveTarget('End', 0, 3), 2);
    assert.equal(moveTarget('Enter', 0, 3), null);
    assert.equal(moveTarget('ArrowRight', 0, 0), null);
});

test('the active tab is the single tab stop and lists the actions it has', () => {
    const close = {...element(), selector: '.tab-close', button: true};
    const first = element(['session-tab'], [{selector: '.tab-close'}, {selector: '.tab-edit'}, {selector: '.tab-reconnect'}]);
    const active = element(['session-tab', 'active'], [{selector: '.tab-close'}]);
    const pending = element(['session-tab'], [close]);
    const list = element([], [first, active, pending]);
    sync(list);
    assert.deepEqual([first, active, pending].map(tab => tab.attributes.tabindex), ['-1', '0', '-1']);
    assert.deepEqual([first, active, pending].map(tab => tab.attributes['aria-selected']), ['false', 'true', 'false']);
    assert.equal(first.attributes.role, 'tab');
    assert.equal(first.attributes['aria-keyshortcuts'], 'Delete F2 F5');
    assert.equal(active.attributes['aria-keyshortcuts'], 'Delete');
    assert.equal(close.attributes.tabindex, '-1');
    // The tab the arrow keys moved to keeps the tab stop.
    sync(list, pending);
    assert.deepEqual([first, active, pending].map(tab => tab.attributes.tabindex), ['-1', '-1', '0']);
});

test('without an active tab the first tab is the tab stop', () => {
    const first = element(['session-tab']);
    const second = element(['session-tab']);
    sync(element([], [first, second]));
    assert.equal(first.attributes.tabindex, '0');
    assert.equal(second.attributes.tabindex, '-1');
});
