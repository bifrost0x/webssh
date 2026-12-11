const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function element(tagName = 'div') {
    const classes = new Set();
    return {
        tagName: tagName.toUpperCase(), children: [], dataset: {}, attributes: {}, className: '', textContent: '', title: '',
        classList: {add: name => classes.add(name), remove: name => classes.delete(name), contains: name => classes.has(name)},
        appendChild(child) { this.children.push(child); return child; },
        insertBefore(child) { this.children.unshift(child); return child; },
        append(...nodes) { this.children.push(...nodes); },
        addEventListener() {}, querySelector: () => null,
        setAttribute(name, value) { this.attributes[name] = String(value); },
    };
}

function loadManager() {
    const elements = new Map();
    const context = {
        console,
        document: {
            body: {dataset: {}},
            createElement: element,
            getElementById(id) {
                if (!elements.has(id)) elements.set(id, element());
                return elements.get(id);
            },
        },
        TerminalManager: {createTerminal() {}, attachTerminal() {}, setupInputHandler() {}, seedRestoredOutput() {}, resyncRestoredOutput() {}},
        window: {},
        setTimeout: fn => fn(),
    };
    vm.createContext(context);
    vm.runInContext(`${fs.readFileSync(path.join(__dirname, '../../static/js/session-manager.js'), 'utf8')}
;globalThis.manager = SessionManager;`, context);
    const manager = context.manager;
    manager.renderTabLabelContent = () => {};
    manager.scrollTabIntoView = () => {};
    manager.updateSessionStatus = () => {};
    manager.hideReconnectOverlay = () => {};
    return {manager, elements, field: id => context.document.getElementById(id)};
}

const base = {host: 'srv.example', port: 22, username: 'dev'};

test('a session keeps the negotiated key exchange it was opened with', () => {
    const {manager} = loadManager();
    manager.createSession({...base, session_id: 'pq', key_exchange: 'mlkem768x25519-sha256', post_quantum: true});
    manager.createSession({...base, session_id: 'classic', key_exchange: 'curve25519-sha256', post_quantum: false});
    manager.createSession({...base, session_id: 'unknown'});
    assert.deepEqual(['pq', 'classic', 'unknown'].map(id => [manager.sessions[id].keyExchange, manager.sessions[id].postQuantum]),
        [['mlkem768x25519-sha256', true], ['curve25519-sha256', false], [null, false]]);
});

test('only a post-quantum session tab carries the shield badge, named with its method', () => {
    const {manager, field} = loadManager();
    manager.createSession({...base, session_id: 'pq', key_exchange: 'mlkem768x25519-sha256', post_quantum: true});
    manager.createSession({...base, session_id: 'classic', key_exchange: 'curve25519-sha256', post_quantum: false});
    const badges = field('sessionTabs').children.map(tab => tab.children
        .filter(child => /tab-pq-badge/.test(child.className))
        .map(child => ({icon: child.textContent, title: child.title, hidden: child.attributes['aria-hidden']})));
    const title = 'Post-quantum key exchange: mlkem768x25519-sha256';
    // The glyph is decorative; the tab's accessible name carries the status.
    assert.deepEqual(badges, [[{icon: 'shield', title, hidden: 'true'}], []]);
});

test('a restored session keeps its post-quantum status after a page reload', () => {
    const {manager} = loadManager();
    manager.assignSessionToPane = () => {};
    manager.resolvePaneForNewSession = () => null;
    manager.restoreSession({...base, session_id: 'r', key_exchange: 'mlkem768x25519-sha256', post_quantum: true});
    assert.equal(manager.sessions.r.postQuantum, true);
    assert.equal(manager.sessions.r.keyExchange, 'mlkem768x25519-sha256');
});

test('assistive technology hears the post-quantum status of a tab', () => {
    const {manager} = loadManager();
    manager.profileNameFor = () => null;
    assert.equal(manager.tabAccessibleName({username: 'dev', host: 'srv.example', postQuantum: true, keyExchange: 'mlkem768x25519-sha256'}),
        'dev@srv.example, Post-quantum key exchange: mlkem768x25519-sha256');
    assert.equal(manager.tabAccessibleName({username: 'dev', host: 'srv.example', postQuantum: false}), 'dev@srv.example');
});

test('a classical session tab carries a quiet notice; gateway and unknown sessions none', () => {
    const {manager, field} = loadManager();
    manager.createSession({...base, session_id: 'pq', key_exchange: 'mlkem768x25519-sha256', post_quantum: true});
    manager.createSession({...base, session_id: 'classic', key_exchange: 'curve25519-sha256', post_quantum: false});
    manager.createSession({...base, session_id: 'jump', key_exchange: 'mlkem768x25519-sha256', post_quantum: false});
    manager.createSession({...base, session_id: 'gateway'});
    const notices = field('sessionTabs').children.map(tab => tab.children
        .filter(child => /tab-kex-notice/.test(child.className))
        .map(child => ({icon: child.textContent, title: child.title, hidden: child.attributes['aria-hidden']})));
    assert.deepEqual(notices, [
        [],
        [{icon: 'gpp_maybe', hidden: 'true',
            title: 'Classical key exchange: curve25519-sha256. Recorded traffic could be decrypted later by a quantum computer; the server may need an update.'}],
        [{icon: 'gpp_maybe', hidden: 'true', title: 'A jump host uses a classical key exchange; this session is not post-quantum on every hop.'}],
        [],
    ]);
});

test('assistive technology hears the classical key exchange of a tab', () => {
    const {manager} = loadManager();
    manager.profileNameFor = () => null;
    assert.equal(manager.tabAccessibleName({username: 'dev', host: 'srv.example', postQuantum: false, keyExchange: 'curve25519-sha256'}),
        'dev@srv.example, Classical key exchange: curve25519-sha256. Recorded traffic could be decrypted later by a quantum computer; the server may need an update.');
    assert.equal(manager.tabAccessibleName({username: 'dev', host: 'srv.example', postQuantum: false, keyExchange: null}), 'dev@srv.example');
});

test('the notice follows a language change', () => {
    const {manager, elements, field} = loadManager();
    manager.createSession({...base, session_id: 'classic', key_exchange: 'curve25519-sha256', post_quantum: false});
    const tab = field('sessionTabs').children[0];
    elements.set('tab-classic', tab);
    const notice = tab.children.find(child => /tab-kex-notice/.test(child.className));
    tab.querySelector = selector => (selector.includes('.tab-kex-notice') ? notice : null);
    manager.postQuantumLabel = () => 'Klassischer Schlüsselaustausch';
    manager.refreshPostQuantumLabels();
    assert.equal(notice.title, 'Klassischer Schlüsselaustausch');
    assert.match(tab.attributes['aria-label'], /Klassischer Schlüsselaustausch$/);
});
