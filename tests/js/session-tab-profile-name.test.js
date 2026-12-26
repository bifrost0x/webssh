const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function setup(profiles) {
    const context = {document: {body: {dataset: {}}, createElement: () => ({className: '', textContent: ''})},
        window: {ProfileManager: {profiles}}};
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../../static/js/session-manager.js'), 'utf8')
        + '\n globalThis.manager = SessionManager;', context);
    const manager = context.manager;
    manager.sessions.s = {host: '192.0.2.10', port: 22, username: 'root', profileId: 'nas'};
    return manager;
}

function element() {
    return {children: [], title: '', replaceChildren() { this.children = []; }, appendChild(child) { this.children.push(child); }};
}

test('a saved host names the tab instead of its address', () => {
    const manager = setup([{id: 'nas', name: 'Storage box', host: '192.0.2.10', username: 'root'}]);
    assert.equal(manager.getDisplayLabel('s', 'root', '192.0.2.10'), 'Storage box');
});

test('a profile that no longer describes the endpoint does not rename the tab', () => {
    const manager = setup([{id: 'nas', name: 'Storage box', host: '192.0.2.99', username: 'root'}]);
    assert.equal(manager.getDisplayLabel('s', 'root', '192.0.2.10'), 'root@192.0.2.10');
});

test('a custom tab name still wins over the saved host name', () => {
    const manager = setup([{id: 'nas', name: 'Storage box', host: '192.0.2.10', username: 'root'}]);
    manager.sessions.s.displayName = 'Backups';
    assert.equal(manager.getDisplayLabel('s', 'root', '192.0.2.10'), 'Backups');
});

test('ad-hoc connections keep the address and user', () => {
    const manager = setup([]);
    manager.sessions.s.profileId = null;
    assert.equal(manager.getDisplayLabel('s', 'root', '192.0.2.10'), 'root@192.0.2.10');
});

test('the tab shows the saved name with the user and keeps the address as a tooltip', () => {
    const manager = setup([{id: 'nas', name: 'Storage box', host: '192.0.2.10', username: 'root'}]);
    const label = element();
    manager.renderTabLabelContent(label, 's');
    assert.deepEqual(label.children.map(child => child.textContent), ['Storage box', 'root']);
    assert.equal(label.title, 'root@192.0.2.10');
});
