const assert = require('node:assert/strict');
const test = require('node:test');
const {between, read} = require('./support/source-text');

test('all primary dialogs use centered modal size classes', () => {
    const source = read('internal/httpapi/pages/index.gohtml');
    const expected = {
        connectionModal: 'modal-wide',
        profileManagementModal: 'modal-large',
        keyManagementModal: 'modal-wide',
        jumpHostManagementModal: 'modal-wide',
    };
    for (const [id, size] of Object.entries(expected)) {
        const tag = source.match(new RegExp(`<div class="([^"]*\\bmodal\\b[^"]*)" id="${id}"`));
        assert.ok(tag, `${id} is missing`);
        assert.ok(tag[1].split(/\s+/).includes(size), id);
    }
});

test('modal stylesheet centers every size', () => {
    const source = read('static/css/style.css');
    assert.ok(source.includes('align-items: center;'));
    assert.ok(source.includes('justify-content: center;'));
    assert.ok(source.includes('.modal-wide .modal-content'));
});

test('the modal manager restores the focus of the trigger', () => {
    const manager = between(read('static/js/app.js'), 'window.ModalManager = {', 'window.clearConnectionProfileState');
    assert.ok(manager.includes('previouslyFocused'));
    assert.ok(manager.includes('previouslyFocused.focus()'));
});

test('modal bodies scroll without hiding the header', () => {
    const source = read('static/css/style.css');
    const content = source.match(/\.modal-content\s*\{(.*?)\n\}/s);
    const body = source.match(/\.modal-body\s*\{(.*?)\n\}/s);
    assert.ok(content);
    for (const declaration of ['display: flex;', 'flex-direction: column;', 'overflow: hidden;']) assert.ok(content[1].includes(declaration), declaration);
    assert.ok(body);
    assert.ok(body[1].includes('overflow-y: auto;'));
});
