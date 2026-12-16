const test = require('node:test');
const assert = require('node:assert/strict');
const {createController} = require('../../static/js/mobile-app-shell.js');

function classList() {
    const values = new Set();
    return {
        add(...names) { names.forEach(name => values.add(name)); },
        remove(...names) { names.forEach(name => values.delete(name)); },
        toggle(name, force) {
            const enabled = force === undefined ? !values.has(name) : Boolean(force);
            if (enabled) values.add(name);
            else values.delete(name);
            return enabled;
        },
        contains(name) { return values.has(name); },
    };
}

function element(id = '', focusState = null) {
    const listeners = new Map();
    const attributes = new Map();
    return {
        id,
        hidden: false,
        disabled: false,
        isConnected: true,
        firstElementChild: {textContent: ''},
        replaceChildren(...nodes) { this.children = nodes; },
        toggleAttribute(name, on) { if (on) attributes.set(name, ''); else attributes.delete(name); },
        hasAttribute(name) { return attributes.has(name); },
        children: [],
        dataset: {},
        classList: classList(),
        addEventListener(name, listener) { listeners.set(name, listener); },
        removeEventListener(name, listener) {
            if (listeners.get(name) === listener) listeners.delete(name);
        },
        dispatch(name, event = {}) {
            listeners.get(name)?.({currentTarget: this, preventDefault() {}, ...event});
        },
        setAttribute(name, value) { attributes.set(name, String(value)); },
        removeAttribute(name) { attributes.delete(name); },
        getAttribute(name) { return attributes.get(name) ?? null; },
        click() { this.clicks = (this.clicks || 0) + 1; },
        focus() {
            this.focused = true;
            if (focusState) focusState.activeElement = this;
        },
        contains(target) { return this === target || this.children.includes(target); },
        querySelector() { return this.children[0] || null; },
        querySelectorAll() { return this.children; },
    };
}

const IDS = [
    'headerButtons', 'mobileMoreBtn', 'mobileCommandToggle', 'mobileInputCloseBtn', 'mobileInput',
    'mobileSessionSummary', 'mobileSessionSummaryLabel', 'mobileSessionSummaryState',
    'compactColumn', 'compactTitle', 'compactHost', 'compactHosts', 'compactSessions', 'compactSearch', 'compactAdd',
    'compactBack', 'compactFiles', 'compactCommands', 'compactSessionMenu', 'compactDots', 'compactSessionCount',
    'compactHostBack', 'compactMoreTitle', 'compactMonitorAction', 'compactReconnectAction', 'compactCloseAction',
    'mobileBroadcastAction', 'mobileSearchAction', 'mobileTranscriptAction',
    'overviewNavBtn', 'fileTransferBtn', 'contextFilesTab', 'contextCommandsTab', 'contextDiagnosticsTab',
];

function fixture({form = 'phone', primary = 'workspaces', sessions = ['one', 'two']} = {}) {
    const focusState = {activeElement: null};
    const elements = Object.fromEntries(IDS.map(id => [id, element(id, focusState)]));
    elements.mobileSessionSummaryState.parentElement = element('status', focusState);
    const dock = Object.fromEntries(['hosts', 'sessions', 'files', 'more'].map(view => {
        const button = view === 'more' ? elements.mobileMoreBtn : element(`dock-${view}`, focusState);
        button.dataset.mobileView = view;
        return [view, button];
    }));
    const body = element('body', focusState);
    body.dataset.primaryWorkspace = primary;
    const events = () => {
        const listeners = new Map();
        return {
            addEventListener(name, listener) { listeners.set(name, listener); },
            removeEventListener(name) { listeners.delete(name); },
            emit(name, event = {}) { listeners.get(name)?.({preventDefault() {}, ...event}); },
        };
    };
    const documentRef = {
        ...events(), body,
        get activeElement() { return focusState.activeElement; },
        createElement: () => element('', focusState),
        getElementById: id => elements[id] || null,
        querySelector: () => null,
        querySelectorAll: selector => (selector === '[data-mobile-view]' ? Object.values(dock) : []),
    };
    const open = Object.fromEntries(sessions.map(id => [id, {id, host: `${id}.example`, username: 'ops', connected: true}]));
    const calls = [];
    const sessionManager = {
        active: sessions[0] || null,
        pendingConnections: {},
        getActiveSession() { return this.active; },
        getWorkspaceSession() { return this.active; },
        getSession: id => open[id] || null,
        getAllSessions: () => Object.values(open),
        getTabOrderedSessionIds: () => Object.keys(open),
        getDisplayLabel: id => `Name ${id}`,
        keyExchangeStatus: session => (session?.postQuantum ? {text: 'Post-quantum'} : null),
        switchSession: id => calls.push(['switch', id]),
        requestCloseSession: id => calls.push(['close', id]),
    };
    let swipe = null;
    let shown = true;
    const windowRef = {
        ...events(),
        FormFactor: {value: form, current() { return this.value; }, isCompact() { return ['phone', 'tablet'].includes(this.value); }},
        CompactHosts: {create: () => ({
            renderList: () => calls.push(['hosts']), renderHost: id => { calls.push(['host', id]); return id !== 'gone'; },
            setAttention() {}, newHost: () => calls.push(['new-host']),
        })},
        CompactSessions: {
            create: () => ({render() {}, setVisible(value) { shown = value; }, ids: () => Object.keys(open)}),
            bindSwipe(win, target, listener) { swipe = listener; },
        },
        primaryWorkspaceController: {showWorkspaces: () => calls.push(['workspaces'])},
        openDefaultConnectionModal: () => calls.push(['connect']),
        requestAnimationFrame: callback => callback(),
        i18n: {t: (key, fallback) => fallback},
    };
    elements.terminalsContainer = element('terminalsContainer');
    const controller = createController({
        window: windowRef, document: documentRef, sessionManager,
        terminalManager: {fitAndSyncVisibleTerminals: () => calls.push(['fit'])},
    }).init();
    const showView = view => windowRef.emit('primary-workspace-change', {detail: {view}});
    return {
        body, calls, controller, dock, documentRef, elements, open, sessionManager, showView, windowRef,
        swipe: direction => swipe(direction), previewsVisible: () => shown,
    };
}

test('a phone starts on its hosts and opens the Overview only on request', () => {
    const {controller, body, dock, elements, showView} = fixture({primary: 'overview', sessions: []});
    assert.deepEqual(controller.getState(), {commandOpen: false, moreOpen: false, page: 'hosts', view: 'page'});
    assert.equal(body.dataset.compactView, 'page');
    assert.equal(dock.hosts.getAttribute('aria-current'), 'page');

    elements.overviewNavBtn.dispatch('click');
    showView('overview');
    assert.equal(controller.getState().view, 'view');
    showView('overview');
    assert.equal(controller.getState().view, 'page');
});

test('the dock shows one page at a time and marks it', () => {
    const {controller, dock, elements, showView} = fixture();
    showView('workspaces');
    assert.equal(controller.getState().view, 'terminal');

    dock.sessions.dispatch('click');
    assert.equal(controller.getState().page, 'sessions');
    assert.equal(elements.compactSearch.hidden, true);
    dock.files.dispatch('click');
    assert.equal(elements.fileTransferBtn.clicks, 1);
    showView('files');
    const marked = Object.keys(dock).filter(name => dock[name].getAttribute('aria-current') === 'page');
    assert.deepEqual(marked, ['files']);
});

test('the bar names the session, its state and its key exchange', () => {
    const {elements, open, sessionManager, windowRef} = fixture();
    assert.equal(elements.mobileSessionSummaryLabel.textContent, 'Name one');
    assert.equal(elements.mobileSessionSummaryState.textContent, 'Connected');
    assert.equal(elements.compactSessionCount.textContent, '2');
    assert.equal(elements.compactDots.children.length, 2);

    open.one.postQuantum = true;
    windowRef.emit('session-workspace-change');
    assert.equal(elements.mobileSessionSummaryState.textContent, 'Connected · Post-quantum');

    open.one.connected = false;
    windowRef.emit('session-workspace-change');
    assert.equal(elements.mobileSessionSummary.dataset.state, 'disconnected');
    assert.equal(elements.compactReconnectAction.hidden, false);

    sessionManager.pendingConnections.r1 = {label: 'nas'};
    windowRef.emit('connection-pending-change');
    assert.equal(elements.mobileSessionSummaryLabel.textContent, 'nas');
    assert.equal(elements.mobileSessionSummary.dataset.state, 'connecting');
});

test('without a session the bar offers a connection and its actions are off', () => {
    const {calls, elements} = fixture({sessions: []});
    assert.equal(elements.mobileCommandToggle.disabled, true);
    assert.equal(elements.compactCloseAction.disabled, true);
    assert.equal(elements.compactSessionCount.hidden, true);
    elements.mobileSessionSummary.dispatch('click');
    assert.deepEqual(calls.at(-1), ['connect']);
});

test('the command input opens and closes from its key', () => {
    const {body, elements} = fixture();
    elements.mobileCommandToggle.dispatch('click');
    assert.equal(body.classList.contains('mobile-command-open'), true);
    assert.equal(elements.mobileCommandToggle.getAttribute('aria-expanded'), 'true');
    assert.equal(elements.mobileInput.focused, true);
    elements.mobileInputCloseBtn.dispatch('click');
    assert.equal(body.classList.contains('mobile-command-open'), false);
});

test('the More page takes the focus and gives it back on Escape', () => {
    const {controller, dock, documentRef, elements} = fixture();
    dock.more.dispatch('click');
    assert.equal(controller.getState().view, 'more');
    assert.equal(elements.headerButtons.classList.contains('is-open'), true);
    assert.equal(documentRef.activeElement, elements.compactMoreTitle);
    documentRef.emit('keydown', {key: 'Escape'});
    assert.equal(elements.headerButtons.classList.contains('is-open'), false);
    assert.equal(documentRef.activeElement, dock.more);
});

test('the bar opens the session tools as far as they are available', () => {
    const {calls, documentRef, elements} = fixture();
    elements.compactFiles.dispatch('click');
    assert.equal(elements.contextFilesTab.clicks, 1);
    assert.deepEqual(calls.at(-1), ['workspaces']);
    elements.contextFilesTab.disabled = true;
    documentRef.emit('workspace-context-availability-change');
    assert.equal(elements.compactFiles.disabled, true);
    assert.equal(elements.compactCommands.disabled, false);
});

test('a swipe switches to the neighbouring session and stops at the ends', () => {
    const {calls, showView, swipe} = fixture();
    const switches = () => calls.filter(([name]) => name === 'switch');
    swipe('left');
    assert.deepEqual(switches(), []);
    showView('workspaces');
    swipe('left');
    swipe('right');
    assert.deepEqual(switches(), [['switch', 'two']]);
});

test('the host page falls back to the list when its host is gone', () => {
    const {controller} = fixture();
    controller.showPage('host', {host: 'pve'});
    assert.equal(controller.getState().page, 'host');
    controller.showPage('host', {host: 'gone'});
    assert.equal(controller.getState().page, 'hosts');
});

test('a tablet shows the list beside the terminal and can hide it', () => {
    const {body, calls, controller, dock, elements, previewsVisible, showView} = fixture({form: 'tablet'});
    assert.equal(controller.getState().view, 'terminal');
    assert.equal(previewsVisible(), true);
    assert.equal(dock.sessions.getAttribute('aria-current'), 'page');
    calls.length = 0;
    elements.compactBack.dispatch('click');
    assert.equal(body.classList.contains('compact-column-hidden'), true);
    assert.deepEqual(calls, [['fit']]);
    showView('files');
    assert.equal(body.classList.contains('compact-column-hidden'), false);
    const marked = Object.keys(dock).filter(name => dock[name].getAttribute('aria-current') === 'page');
    assert.deepEqual(marked, ['files']);
});

test('a window that becomes narrow keeps the view it showed', () => {
    const {controller, windowRef} = fixture({form: 'desktop', primary: 'overview'});
    windowRef.FormFactor.value = 'phone';
    windowRef.emit('form-factor-change');
    assert.equal(controller.getState().view, 'view');
});

test('a laptop keeps the desktop views', () => {
    const {body, controller, dock, elements, windowRef} = fixture();
    dock.more.dispatch('click');
    windowRef.FormFactor.value = 'laptop';
    windowRef.emit('form-factor-change');
    assert.equal(controller.getState().view, null);
    assert.equal(controller.getState().moreOpen, false);
    assert.equal('compactView' in body.dataset, false);
    assert.equal(elements.compactColumn.hidden, true);
    elements.mobileCommandToggle.dispatch('click');
    assert.equal(body.classList.contains('mobile-command-open'), false);
});

test('a view opened by a direct link before the start stays in front', () => {
    assert.equal(fixture({primary: 'hosts'}).controller.getState().view, 'view');
    assert.equal(fixture({form: 'tablet', primary: 'automation'}).controller.getState().view, 'view');
    assert.equal(fixture({primary: 'overview'}).controller.getState().view, 'page');
});
