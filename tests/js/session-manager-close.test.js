const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function createElement(tagName = 'div') {
    const classes = new Set();
    const listeners = new Map();
    const element = {
        tagName: tagName.toUpperCase(),
        children: [],
        parentNode: null,
        dataset: {},
        attributes: {},
        hidden: false,
        textContent: '',
        className: '',
        classList: {
            add(...values) { values.forEach(value => classes.add(value)); },
            remove(...values) { values.forEach(value => classes.delete(value)); },
            contains(value) { return classes.has(value); },
            toggle(value, force) {
                const next = force === undefined ? !classes.has(value) : Boolean(force);
                if (next) classes.add(value);
                else classes.delete(value);
                return next;
            },
        },
        appendChild(child) {
            child.parentNode?.removeChild?.(child);
            child.parentNode = this;
            this.children.push(child);
            return child;
        },
        removeChild(child) {
            this.children = this.children.filter(candidate => candidate !== child);
            child.parentNode = null;
        },
        remove() { this.parentNode?.removeChild?.(this); },
        addEventListener(type, handler) { listeners.set(type, handler); },
        click() {
            listeners.get('click')?.({
                target: this,
                stopPropagation() {},
            });
        },
        pressKey(key) {
            if (this.tagName === 'BUTTON' && ['Enter', ' '].includes(key)) {
                this.click();
            }
        },
        setAttribute(name, value) {
            this.attributes[name] = String(value);
        },
        querySelector(selector) {
            return this.querySelectorAll(selector)[0] || null;
        },
        querySelectorAll(selector) {
            const matches = [];
            const visit = node => {
                const classNames = String(node.className || '').split(/\s+/).filter(Boolean);
                const matchesSelector = selector.startsWith('.')
                    ? classNames.includes(selector.slice(1))
                    : node.tagName === selector.toUpperCase();
                if (matchesSelector) matches.push(node);
                node.children.forEach(visit);
            };
            this.children.forEach(visit);
            return matches;
        },
    };
    return element;
}

function loadSessionManager(
    confirmSessionClose,
    disconnectSessionAction,
    connectionHistoryScope = '',
) {
    const source = fs.readFileSync(
        path.join(__dirname, '..', '..', 'static', 'js', 'session-manager.js'),
        'utf8',
    );
    const elements = new Map();
    const body = createElement('body');
    body.dataset = {
        confirmSessionClose: String(confirmSessionClose),
        disconnectSessionAction: disconnectSessionAction || '',
        connectionHistoryScope,
    };
    const stored = new Map();
    const localStorage = {
        get length() { return stored.size; },
        key(index) { return Array.from(stored.keys())[index] ?? null; },
        getItem(key) { return stored.has(key) ? stored.get(key) : null; },
        setItem(key, value) { stored.set(String(key), String(value)); },
        removeItem(key) { stored.delete(String(key)); },
    };
    const context = {
        console,
        localStorage,
        setTimeout,
        clearTimeout,
        document: {
            body,
            createElement,
            getElementById(id) {
                if (elements.has(id)) return elements.get(id);
                const findById = node => {
                    if (node.id === id) return node;
                    for (const child of node.children || []) {
                        const match = findById(child);
                        if (match) return match;
                    }
                    return null;
                };
                for (const root of elements.values()) {
                    const match = findById(root);
                    if (match) return match;
                }
                return null;
            },
        },
        TerminalManager: {
            destroyTerminal() {},
            resyncRestoredOutput() {},
            seedRestoredOutput() {},
        },
        CustomEvent: class CustomEvent {
            constructor(type, options) {
                this.type = type;
                this.detail = options?.detail;
            }
        },
        window: {
            dispatchEvent(event) {
                const listeners = this.listeners?.get(event.type) || [];
                listeners.forEach(listener => listener(event));
                return true;
            },
            addEventListener(type, listener) {
                this.listeners = this.listeners || new Map();
                this.listeners.set(type, [...(this.listeners.get(type) || []), listener]);
            },
        },
    };
    context.window.window = context.window;
    context.window.CustomEvent = context.CustomEvent;
    vm.createContext(context);
    vm.runInContext(`${source}\n;globalThis.__SessionManager = SessionManager;`, context);
    return {
        manager: context.__SessionManager,
        context,
        localStorage,
        createElement,
        registerElement(id, element) {
            element.id = id;
            elements.set(id, element);
            return element;
        },
    };
}

test('account-scoped aliases stay isolated and survive account switching', () => {
    const {
        manager, context, localStorage,
    } = loadSessionManager(false, 'retry', 'account-b-scope');
    localStorage.setItem('sessionDisplayNames', JSON.stringify({leak: 'legacy'}));
    localStorage.setItem(
        'sessionDisplayNames:account-a-scope',
        JSON.stringify({target: 'Customer A production'}),
    );
    localStorage.setItem('sessionDisplayNames:activeScope', 'account-a-scope');

    manager.initializeDisplayNameStorage();

    assert.equal(localStorage.getItem('sessionDisplayNames'), null);
    assert.equal(
        localStorage.getItem('sessionDisplayNames:account-a-scope'),
        JSON.stringify({target: 'Customer A production'}),
    );

    manager.writeDisplayNames({target: 'Customer B production'});
    assert.deepEqual(JSON.parse(JSON.stringify(manager.readDisplayNames())), {
        target: 'Customer B production',
    });

    context.document.body.dataset.connectionHistoryScope = 'account-a-scope';
    manager.initializeDisplayNameStorage();
    assert.equal(
        localStorage.getItem('sessionDisplayNames:account-b-scope'),
        JSON.stringify({target: 'Customer B production'}),
    );
    assert.deepEqual(JSON.parse(JSON.stringify(manager.readDisplayNames())), {
        target: 'Customer A production',
    });
});

test('explicit logout retains namespaced convenience data', () => {
    const {manager, localStorage} = loadSessionManager(
        false, 'retry', 'account-a-scope'
    );
    localStorage.setItem(
        'sessionDisplayNames:account-a-scope',
        JSON.stringify({target: 'Sensitive alias'}),
    );
    localStorage.setItem(
        'recentConnections:account-a-scope',
        JSON.stringify([{host: 'target'}]),
    );
    localStorage.setItem('sessionDisplayNames:activeScope', 'account-a-scope');

    manager.clearScopedBrowserStorage();

    assert.equal(
        localStorage.getItem('sessionDisplayNames:account-a-scope'),
        JSON.stringify({target: 'Sensitive alias'}),
    );
    assert.equal(
        localStorage.getItem('recentConnections:account-a-scope'),
        JSON.stringify([{host: 'target'}]),
    );
    assert.equal(
        localStorage.getItem('sessionDisplayNames:activeScope'),
        null,
    );
});

test('connection launcher stages replacement without unassigning the live session', () => {
    const {
        manager, context, createElement, registerElement,
    } = loadSessionManager(false, 'retry');
    const terminalsContainer = registerElement('terminalsContainer', createElement());
    const pane = createElement();
    const terminal = registerElement('terminal-session-a', createElement());
    pane.appendChild(terminal);
    manager.sessions = {
        'session-a': {
            id: 'session-a',
            terminalId: 'terminal-session-a',
        },
    };
    manager.paneAssignments = ['session-a'];
    const rendered = [];
    const activated = [];
    let searchClosed = 0;
    context.window.TerminalSearch = {
        isOpen: true,
        close() { searchClosed += 1; },
    };
    manager.renderPane = paneIndex => rendered.push(paneIndex);
    manager.setActivePane = paneIndex => activated.push(paneIndex);

    assert.equal(manager.showConnectionLauncher(0), true);

    assert.deepEqual(manager.paneAssignments, ['session-a']);
    assert.equal(manager.connectionLauncherSessions.get(0), 'session-a');
    assert.equal(terminal.parentNode, terminalsContainer);
    assert.equal(terminal.classList.contains('unassigned'), true);
    assert.equal(manager.sessions['session-a'].id, 'session-a');
    assert.equal(searchClosed, 1);
    assert.deepEqual(rendered, [0]);
    assert.deepEqual(activated, [0]);

    assert.equal(manager.restoreConnectionLauncher(0), true);
    assert.equal(manager.connectionLauncherSessions.has(0), false);
    assert.deepEqual(manager.paneAssignments, ['session-a']);
    assert.deepEqual(rendered, [0, 0]);
    assert.deepEqual(activated, [0, 0]);
});

test('connection launcher rejects a pane outside the current layout', () => {
    const {manager} = loadSessionManager(false, 'retry');
    manager.paneAssignments = [null];

    assert.equal(manager.showConnectionLauncher(1), false);
    assert.deepEqual(manager.paneAssignments, [null]);
});

test('pending close requests cancellation and waits for acknowledgement', () => {
    const {
        manager, context, registerElement,
    } = loadSessionManager(false, 'retry');
    const sessionTabs = registerElement('sessionTabs', createElement());
    const cancellationRequests = [];
    context.window.addEventListener('ssh-connection-cancel-requested', event => {
        cancellationRequests.push(event.detail.requestId);
    });

    manager.createPendingConnection('request-a', 'a.example', 'alice', 22);
    manager.createPendingConnection('request-b', 'b.example', 'bob', 2222);

    const requestATab = sessionTabs.children.find(
        child => child.dataset.pendingId === 'request-a'
    );
    const requestAClose = requestATab.querySelector('.tab-close');
    assert.equal(requestAClose.tagName, 'BUTTON');
    assert.equal(requestAClose.type, 'button');

    requestAClose.click();

    assert.deepEqual(cancellationRequests, ['request-a']);
    assert.deepEqual(
        JSON.parse(JSON.stringify(manager.pendingConnections['request-a'])),
        {
            host: 'a.example',
            username: 'alice',
            port: 22,
            label: 'alice@a.example',
        },
    );
    assert.deepEqual(
        JSON.parse(JSON.stringify(manager.pendingConnections['request-b'])),
        {
            host: 'b.example',
            username: 'bob',
            port: 2222,
            label: 'bob@b.example',
        },
    );
    assert.equal(
        sessionTabs.children.some(child => child.dataset.pendingId === 'request-a'),
        true,
    );
    assert.equal(
        sessionTabs.children.some(child => child.dataset.pendingId === 'request-b'),
        true,
    );

    manager.clearPendingConnection('request-a');
    assert.equal(manager.pendingConnections['request-a'], undefined);
    assert.equal(
        sessionTabs.children.some(child => child.dataset.pendingId === 'request-a'),
        false,
    );
});

test('pending connection close supports native keyboard activation', () => {
    const {
        manager, context, registerElement,
    } = loadSessionManager(false, 'retry');
    const sessionTabs = registerElement('sessionTabs', createElement());
    const cancellationRequests = [];
    context.window.addEventListener('ssh-connection-cancel-requested', event => {
        cancellationRequests.push(event.detail.requestId);
    });

    manager.createPendingConnection('request-enter', 'enter.example', 'alice', 22);
    manager.createPendingConnection('request-space', 'space.example', 'bob', 22);
    manager.createPendingConnection('request-other', 'other.example', 'carol', 22);

    const closeFor = requestId => sessionTabs.children.find(
        child => child.dataset.pendingId === requestId
    ).querySelector('.tab-close');
    closeFor('request-enter').pressKey('Enter');
    closeFor('request-space').pressKey(' ');

    assert.deepEqual(cancellationRequests, ['request-enter', 'request-space']);
    assert.notEqual(manager.pendingConnections['request-enter'], undefined);
    assert.notEqual(manager.pendingConnections['request-space'], undefined);
    assert.deepEqual(
        JSON.parse(JSON.stringify(manager.pendingConnections['request-other'])),
        {
            host: 'other.example',
            username: 'carol',
            port: 22,
            label: 'carol@other.example',
        },
    );
    assert.equal(
        sessionTabs.children.some(
            child => child.dataset.pendingId === 'request-other'
        ),
        true,
    );

    manager.clearPendingConnection('request-enter');
    manager.clearPendingConnection('request-space');
    assert.equal(manager.pendingConnections['request-enter'], undefined);
    assert.equal(manager.pendingConnections['request-space'], undefined);
});

test('workspace notifications retain the staged session as the active context', () => {
    const {manager, context} = loadSessionManager(false, 'retry');
    manager.sessions = {'session-a': {id: 'session-a'}};
    manager.paneAssignments = ['session-a'];
    manager.activePaneIndex = 0;
    manager.activeSessionId = 'session-a';
    manager.connectionLauncherSessions.set(0, 'session-a');
    let detail = null;
    context.window.addEventListener('session-workspace-change', event => {
        detail = event.detail;
    });

    manager.notifyWorkspaceChange();

    assert.deepEqual(JSON.parse(JSON.stringify(detail)), {
        layout: 1,
        sessionId: 'session-a',
    });
});

test('successful assignment commits a staged pane replacement', () => {
    const {manager} = loadSessionManager(false, 'retry');
    manager.sessions = {
        'session-a': {id: 'session-a', terminalId: 'terminal-session-a'},
        'session-b': {id: 'session-b', terminalId: 'terminal-session-b'},
    };
    manager.paneAssignments = ['session-a'];
    manager.connectionLauncherSessions.set(0, 'session-a');
    const rendered = [];
    const activated = [];
    manager.renderPane = paneIndex => rendered.push(paneIndex);
    manager.setActivePane = paneIndex => activated.push(paneIndex);

    manager.assignSessionToPane('session-b', 0);

    assert.deepEqual(manager.paneAssignments, ['session-b']);
    assert.equal(manager.connectionLauncherSessions.has(0), false);
    assert.deepEqual(rendered, [0]);
    assert.deepEqual(activated, [0]);
});

function prepareSession(manager) {
    manager.sessions = {
        sessionA: { username: 'alice', host: 'example.test' },
    };
    manager.getDisplayLabel = () => 'alice@example.test';
}

test('enabled close confirmation asks and respects cancellation', async () => {
    const { manager, context } = loadSessionManager(true);
    prepareSession(manager);
    let confirmCalls = 0;
    let closeCalls = 0;
    context.window.WebSSHConfirm = {
        ask: async () => {
            confirmCalls += 1;
            return false;
        },
    };
    manager.closeSession = () => { closeCalls += 1; };

    await manager.requestCloseSession('sessionA');

    assert.equal(confirmCalls, 1);
    assert.equal(closeCalls, 0);
});

test('missing close confirmation preference defaults to disabled', () => {
    const { manager } = loadSessionManager();

    assert.equal(manager.confirmSessionClose, false);
});

test('missing disconnect preference keeps the backward-compatible retry behavior', () => {
    const { manager } = loadSessionManager();

    assert.equal(manager.disconnectSessionAction, 'retry');
});

test('disabled close confirmation closes directly without calling confirm', () => {
    const { manager, context } = loadSessionManager(false);
    prepareSession(manager);
    let confirmCalls = 0;
    let closeCalls = 0;
    context.window.WebSSHConfirm = {
        ask: async () => {
            confirmCalls += 1;
            return true;
        },
    };
    manager.closeSession = () => { closeCalls += 1; };

    manager.requestCloseSession('sessionA');

    assert.equal(confirmCalls, 0);
    assert.equal(closeCalls, 1);
});

test('emits a session-removed event exactly once for each actual UI removal', () => {
    const { manager, context } = loadSessionManager();
    prepareSession(manager);
    manager.paneAssignments = [];
    manager.updateSessionMeta = () => {};
    manager.notifyWorkspaceChange = () => {};
    const removedIds = [];
    const cancelledInput = [];
    context.window.SSHInput = {cancelSession: id => cancelledInput.push(id)};
    context.window.addEventListener('session-removed', event => removedIds.push(event.detail.sessionId));

    manager.removeSessionUI('sessionA');
    assert.deepEqual(removedIds, ['sessionA']);
    assert.deepEqual(cancelledInput, ['sessionA']);
    manager.removeSessionUI('missing-session');
    assert.deepEqual(removedIds, ['sessionA']);
});

test('close disconnect preference removes a normal disconnected tab and switches away', () => {
    const { manager } = loadSessionManager(false, 'close');
    prepareSession(manager);
    const calls = [];
    manager.showReconnectOverlay = id => calls.push(['overlay', id]);
    manager.removeSessionUI = id => calls.push(['remove', id]);
    manager.notifyWorkspaceChange = () => calls.push(['workspace']);

    manager.updateSessionStatus('sessionA', 'disconnected');

    assert.deepEqual(calls, [['remove', 'sessionA']]);
});

test('close disconnect preference preserves persistent reconnect candidates', () => {
    const { manager } = loadSessionManager(false, 'close');
    prepareSession(manager);
    manager.sessions.sessionA.isPersistentCandidate = true;
    const calls = [];
    manager.showReconnectOverlay = id => calls.push(['overlay', id]);
    manager.removeSessionUI = id => calls.push(['remove', id]);
    manager.notifyWorkspaceChange = () => calls.push(['workspace']);

    manager.updateSessionStatus('sessionA', 'disconnected');

    assert.deepEqual(calls, [['overlay', 'sessionA'], ['workspace']]);
});

test('close disconnect preference preserves live tmux sessions', () => {
    const { manager } = loadSessionManager(false, 'close');
    prepareSession(manager);
    manager.sessions.sessionA.useTmux = true;
    manager.sessions.sessionA.tmuxSessionName = 'webssh-alice';
    const calls = [];
    manager.showReconnectOverlay = id => calls.push(['overlay', id]);
    manager.removeSessionUI = id => calls.push(['remove', id]);
    manager.notifyWorkspaceChange = () => calls.push(['workspace']);

    manager.updateSessionStatus('sessionA', 'disconnected');

    assert.deepEqual(calls, [['overlay', 'sessionA'], ['workspace']]);
});

test('retry overlay closes the server session when the user dismisses the tab', () => {
    const {
        manager, registerElement, createElement: makeElement,
    } = loadSessionManager(false, 'retry');
    const terminal = registerElement('terminal-sessionA', makeElement('div'));
    manager.sessions = {
        sessionA: {
            username: 'alice',
            host: 'example.test',
            terminalId: 'terminal-sessionA',
            connected: false,
        },
    };
    const closed = [];
    manager.closeSession = id => closed.push(id);

    manager.showReconnectOverlay('sessionA');

    const buttons = terminal.querySelectorAll('button');
    assert.deepEqual(buttons.map(button => button.children.map(part => part.textContent)), [['Retry', 'R'], ['Close tab', 'Enter']]);
    buttons[1].click();
    assert.deepEqual(closed, ['sessionA']);
});

test('seeds restored output before creating and attaching the terminal', () => {
    const { manager, context } = loadSessionManager();
    const calls = [];
    context.TerminalManager.seedRestoredOutput = (sessionId, output, sequence) => {
        calls.push(['seed', sessionId, output, sequence]);
    };
    manager.createSession = data => {
        calls.push([
            'create',
            data.session_id,
            data.restored,
            data.use_tmux,
            data.tmux_session_name,
        ]);
        return data.session_id;
    };
    manager.getFirstEmptyPaneIndex = () => 0;
    manager.assignSessionToPane = sessionId => calls.push(['assign', sessionId]);

    manager.restoreSession({
        session_id: 'restored',
        host: 'switch.test',
        port: 22,
        username: 'admin',
        buffered_output: 'switch# ',
        output_sequence: 14,
        use_tmux: true,
        tmux_session_name: 'webssh_admin_switch',
    });

    assert.deepEqual(calls, [
        ['seed', 'restored', 'switch# ', 14],
        ['create', 'restored', true, true, 'webssh_admin_switch'],
        ['assign', 'restored'],
    ]);
});

test('resyncs an existing restored session without recreating its tab', () => {
    const { manager, context } = loadSessionManager();
    const calls = [];
    manager.sessions.restored = {id: 'restored', connected: true};
    context.TerminalManager.resyncRestoredOutput = (
        sessionId, output, sequence
    ) => calls.push(['resync', sessionId, output, sequence]);
    manager.createSession = () => calls.push(['create']);

    manager.restoreSession({
        session_id: 'restored',
        buffered_output: 'switch# ',
        output_sequence: 14,
    });

    assert.deepEqual(calls, [
        ['resync', 'restored', 'switch# ', 14],
    ]);
});


test('restoring an existing disconnected session updates workspace consumers', () => {
    const { manager, context } = loadSessionManager();
    manager.sessions.restored = {id: 'restored', connected: false};
    context.TerminalManager.resyncRestoredOutput = () => {};
    const changes = [];
    manager.updateSessionStatus = (id, status) => {
        manager.sessions[id].connected = status === 'connected';
        changes.push([id, status]);
    };
    manager.restoreSession({session_id: 'restored', file_source: {id: 'sftp-session:restored'}});
    assert.equal(manager.sessions.restored.connected, true);
    assert.deepEqual(changes, [['restored', 'connected']]);
});

test('a session the tailnet block ended names the reason in its overlay', () => {
    const {
        manager, registerElement, createElement: makeElement,
    } = loadSessionManager(false, 'retry');
    const ended = registerElement('terminal-sessionA', makeElement('div'));
    const dropped = registerElement('terminal-sessionB', makeElement('div'));
    manager.sessions = {
        sessionA: {username: 'alice', host: 'ts-node', terminalId: 'terminal-sessionA', connected: true},
        sessionB: {username: 'alice', host: 'other', terminalId: 'terminal-sessionB', connected: true},
    };
    manager.updateSessionStatus('sessionA', 'disconnected', 'This host is on the tailnet and requires Tailscale SSH');
    manager.updateSessionStatus('sessionB', 'disconnected', 'Connection closed');
    const text = container => container.querySelectorAll('p').map(p => p.textContent);
    assert.deepEqual(text(ended), ['This host is on the tailnet and requires Tailscale SSH. Connect with Tailscale SSH.']);
    assert.equal(ended.querySelectorAll('p')[0].dataset.i18n, 'session.closedTailnet');
    assert.deepEqual(text(dropped), ['Reconnect to resume your work.']);
});

function prepareTmuxSession(manager) {
    manager.sessions = {
        sessionA: {
            username: 'alice', host: 'example.test', port: 2222, connected: true, useTmux: true,
            tmuxSessionName: 'webssh_alice_0a0b0c0d', keyId: 'key-1', authType: 'key', displayName: 'Build',
        },
    };
    manager.getDisplayLabel = () => 'Build';
}

test('closing a tmux tab asks whether to detach or end and keeps the choice when asked to', async () => {
    const { manager, context } = loadSessionManager(false);
    prepareTmuxSession(manager);
    assert.equal(manager.tmuxCloseAction, 'ask');
    let question = null;
    context.window.WebSSHConfirm = {
        choose: async options => { question = options; return {value: 'detach', remember: true}; },
        ask: async () => { throw new Error('the plain question is not used for tmux'); },
    };
    const saved = [];
    context.window.WebSSHHttp = {send: async (url, options) => { saved.push([url, options.body]); return {ok: true}; }};
    const detached = [];
    const closed = [];
    manager.detachSession = id => detached.push(id);
    manager.closeSession = id => closed.push(id);

    await manager.requestCloseSession('sessionA');

    assert.deepEqual(JSON.parse(JSON.stringify(question.choices.map(choice => choice.value))), [null, 'end', 'detach']);
    assert.equal(question.focus, 'detach');
    assert.ok(question.remember);
    assert.deepEqual(detached, ['sessionA']);
    assert.deepEqual(closed, []);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(JSON.parse(JSON.stringify(saved)), [['/api/account/preferences', {tmux_close_action: 'detach'}]]);
    assert.equal(manager.tmuxCloseAction, 'detach');
    assert.equal(context.document.body.dataset.tmuxCloseAction, 'detach');
});

test('a cancelled tmux question closes nothing and stores nothing', async () => {
    const { manager, context } = loadSessionManager(false);
    prepareTmuxSession(manager);
    context.window.WebSSHConfirm = {choose: async () => ({value: null, remember: true})};
    context.window.WebSSHHttp = {send: async () => { throw new Error('nothing to store'); }};
    manager.detachSession = () => { throw new Error('detached'); };
    manager.closeSession = () => { throw new Error('closed'); };

    await manager.requestCloseSession('sessionA');

    assert.equal(manager.tmuxCloseAction, 'ask');
});

test('a remembered tmux choice applies without the question', async () => {
    const { manager, context } = loadSessionManager(false);
    prepareTmuxSession(manager);
    manager.tmuxCloseAction = 'end';
    context.window.WebSSHConfirm = {choose: async () => { throw new Error('asked again'); }};
    const closed = [];
    manager.closeSession = id => closed.push(id);
    manager.detachSession = () => { throw new Error('detached'); };

    await manager.requestCloseSession('sessionA');

    assert.deepEqual(closed, ['sessionA']);
});

test('a reconnect candidate closes without the tmux question', async () => {
    const { manager, context } = loadSessionManager(false);
    prepareTmuxSession(manager);
    Object.assign(manager.sessions.sessionA, {connected: false, isPersistentCandidate: true});
    context.window.WebSSHConfirm = {choose: async () => { throw new Error('asked'); }};
    const closed = [];
    manager.closeSession = id => closed.push(id);

    await manager.requestCloseSession('sessionA');

    assert.deepEqual(closed, ['sessionA']);
});

test('closing a reconnect tab removes its offer and names the tmux session', () => {
    const { manager, context } = loadSessionManager(false);
    prepareTmuxSession(manager);
    Object.assign(manager.sessions.sessionA, {connected: false, isPersistentCandidate: true});
    const emitted = [];
    const notices = [];
    context.window.socket = {emit: (event, data, ack) => emitted.push([event, {...data}, ack])};
    context.window.showNotification = (...args) => notices.push(args);

    manager.closeSession('sessionA');

    assert.equal(manager.sessions.sessionA, undefined);
    assert.deepEqual(emitted.map(([event, data]) => [event, data]), [['ssh_disconnect', {session_id: 'sessionA', forget: true}]]);
    const returned = [];
    manager.showPersistentSessionTab = offer => returned.push(offer.session_id);
    emitted[0][2]({success: false, code: 'not_found'});
    assert.deepEqual([notices, returned], [[], []]);
    emitted[0][2]({success: false, code: 'unavailable'});
    assert.deepEqual(returned, ['sessionA']);
    assert.equal(notices.shift()[1], 'warning');
    emitted[0][2]({success: true});
    assert.equal(notices.length, 1);
    assert.match(notices[0][0], /tmux kill-session -t webssh_alice_0a0b0c0d$/);
    assert.deepEqual(notices[0].slice(1), ['info', 10000]);
});

test('a session under Continue working is removed only after a question, and comes back if that fails', async () => {
    const setup = answer => {
        const { manager, context } = loadSessionManager(false);
        const run = {manager, emitted: [], notices: [], questions: []};
        manager.detachedSessions = {kept: {session_id: 'kept', host: 'h', port: 22, username: 'ops', display_name: 'Build', tmux_session_name: 'webssh_b'}};
        context.window.socket = {emit: (event, data, ack) => run.emitted.push([event, {...data}, ack])};
        context.window.showNotification = (...args) => run.notices.push(args);
        context.window.WebSSHConfirm = {ask: async question => { run.questions.push(question); return answer(manager); }};
        return run;
    };
    const ids = manager => [...manager.getDetachedSessions()].map(offer => offer.session_id);

    const cancelled = setup(() => false);
    assert.equal(await cancelled.manager.removeDetached('kept'), false);
    assert.match(cancelled.questions[0].title, /"Build"/);
    assert.deepEqual([cancelled.emitted, ids(cancelled.manager)], [[], ['kept']]);

    const run = setup(() => true);
    assert.equal(await run.manager.removeDetached('kept'), true);
    assert.deepEqual(run.emitted.map(([event, data]) => [event, data]), [['ssh_disconnect', {session_id: 'kept', forget: true}]]);
    assert.deepEqual(ids(run.manager), []);
    run.emitted[0][2]({success: false, code: 'not_found'});
    assert.deepEqual([ids(run.manager), run.notices], [[], []]);
    run.emitted[0][2]({success: true});
    assert.match(run.notices.pop()[0], /tmux kill-session -t webssh_b$/);
    run.emitted[0][2]({success: false, code: 'unavailable'});
    assert.deepEqual(ids(run.manager), ['kept']);
    assert.equal(run.notices.pop()[1], 'warning');

    // Another browser resumed and dropped it while the question was open.
    const renewed = setup(manager => {
        const offer = manager.detachedSessions.kept;
        manager.detachedSessions = {renewed: {...offer, session_id: 'renewed'}};
        return true;
    });
    assert.equal(await renewed.manager.removeDetached('kept'), true);
    assert.equal(renewed.emitted[0][1].session_id, 'renewed');

    // Resumed meanwhile: nothing is left to remove.
    const resumed = setup(manager => { manager.detachedSessions = {}; return true; });
    assert.equal(await resumed.manager.removeDetached('kept'), false);
    assert.deepEqual(resumed.emitted, []);
});

test('End tmux removes the offer when the connection dropped during the question', async () => {
    const { manager, context } = loadSessionManager(false);
    prepareTmuxSession(manager);
    const emitted = [];
    context.window.socket = {emit: (event, data) => emitted.push({...data})};
    context.window.WebSSHConfirm = {choose: async () => {
        manager.sessions.sessionA.connected = false;
        return {value: 'end', remember: false};
    }};

    await manager.requestCloseSession('sessionA');

    assert.deepEqual(emitted, [{session_id: 'sessionA', forget: true}]);
});

test('closing a tmux tab whose connection dropped keeps the session on offer', () => {
    const { manager, context } = loadSessionManager(false);
    prepareTmuxSession(manager);
    manager.sessions.sessionA.connected = false;
    const emitted = [];
    context.window.socket = {emit: (event, data) => emitted.push([event, {...data}])};

    manager.closeSession('sessionA');

    assert.deepEqual(emitted, [['ssh_disconnect', {session_id: 'sessionA'}]]);
});

const probe = {session_id: 'sessionA'};
const detach = {session_id: 'sessionA', detach: true};

test('a dropped tmux tab asks whether to keep or remove it, from every way to close it', async () => {
    for (const close of [
        manager => manager.requestCloseSession('sessionA'),
        manager => manager.closeEndedSession('sessionA'),
    ]) {
        for (const [answer, sent, kept] of [
            ['keep', [probe, detach], 1],
            ['remove', [probe, {session_id: 'sessionA', forget: true}], 0],
            [null, [probe], 0],
        ]) {
            const { manager, context } = loadSessionManager(false);
            prepareTmuxSession(manager);
            manager.sessions.sessionA.connected = false;
            manager.removeSessionUI = id => { delete manager.sessions[id]; };
            let question = null;
            context.window.WebSSHConfirm = {choose: async options => { question = options; return answer; }};
            const notices = [];
            context.window.showNotification = (_text, kind) => notices.push(kind);
            const emitted = [];
            context.window.socket = {emit: (event, data, ack) => {
                emitted.push({...data});
                setImmediate(ack, {success: true});
            }};

            await close(manager);
            await new Promise(resolve => setImmediate(resolve));

            assert.deepEqual([...question.choices].map(choice => choice.value), [null, 'remove', 'keep']);
            assert.equal(question.focus, 'keep');
            assert.equal(question.remember, undefined);
            assert.deepEqual(emitted, sent);
            assert.equal(manager.getDetachedSessions().length, kept);
            assert.equal(notices.includes('warning'), false);
            assert.equal(Boolean(manager.sessions.sessionA), answer === null);
        }
    }
});

test('the remembered tmux choice answers for a dropped tab as well', async () => {
    for (const [action, sent, questions] of [['detach', [probe, detach], 0], ['end', [probe], 1]]) {
        const { manager, context } = loadSessionManager(false);
        prepareTmuxSession(manager);
        manager.sessions.sessionA.connected = false;
        manager.tmuxCloseAction = action;
        let asked = 0;
        context.window.WebSSHConfirm = {choose: async () => { asked += 1; return null; }};
        const emitted = [];
        context.window.socket = {emit: (event, data, ack) => { emitted.push({...data}); setImmediate(ack, {success: true}); }};
        await manager.closeEndedSession('sessionA');
        assert.deepEqual(emitted, sent);
        assert.equal(asked, questions, 'tmux cannot be ended without a connection');
    }
});

test('a tab whose tmux ended with it closes without a question and is not offered', async () => {
    const { manager, context } = loadSessionManager(false);
    prepareTmuxSession(manager);
    manager.sessions.sessionA.connected = false;
    context.window.WebSSHConfirm = {choose: async () => { throw new Error('asked'); }};
    const notices = [];
    context.window.showNotification = (...args) => notices.push(args);
    context.window.socket = {emit: (event, data, ack) => ack && setImmediate(ack, {success: false, code: 'not_found'})};
    // A second Enter while the server is asked changes nothing.
    await Promise.all([manager.closeEndedSession('sessionA'), manager.closeEndedSession('sessionA')]);
    assert.equal(manager.sessions.sessionA, undefined);
    assert.deepEqual([manager.getDetachedSessions().length, notices.length], [0, 0]);

    // It ended between the question and the answer.
    prepareTmuxSession(manager);
    manager.sessions.sessionA.connected = false;
    manager.detachSession('sessionA');
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual([manager.getDetachedSessions().length, notices.length], [0, 0]);
});

test('a session that came back during the question stays open', async () => {
    const { manager, context } = loadSessionManager(false);
    prepareTmuxSession(manager);
    manager.sessions.sessionA.connected = false;
    context.window.socket = {emit: (event, data, ack) => {
        assert.deepEqual({...data}, probe);
        setImmediate(ack, {success: true});
    }};
    context.window.WebSSHConfirm = {choose: async () => { manager.sessions.sessionA.connected = true; return 'remove'; }};
    await manager.requestCloseSession('sessionA');
    assert.ok(manager.sessions.sessionA);
});

test('a detached session waits under Continue working once the server confirmed', () => {
    const { manager, context } = loadSessionManager(false);
    prepareTmuxSession(manager);
    const emitted = [];
    context.window.socket = {emit: (event, data, ack) => emitted.push({event, data, ack})};
    manager.removeSessionUI = id => { delete manager.sessions[id]; };
    const changes = [];
    manager.notifyWorkspaceChange = () => changes.push(true);

    manager.detachSession('sessionA');

    assert.equal(emitted.length, 1);
    assert.deepEqual(JSON.parse(JSON.stringify(emitted[0].data)), {session_id: 'sessionA', detach: true});
    assert.equal(manager.getDetachedSessions().length, 0);
    emitted[0].ack({success: true});
    const [offer] = manager.getDetachedSessions();
    assert.equal(offer.session_id, 'sessionA');
    assert.equal(offer.tmux_session_name, 'webssh_alice_0a0b0c0d');
    assert.equal(offer.key_id, 'key-1');
    assert.equal(offer.port, 2222);
    assert.equal(changes.length, 1);

    const reopened = [];
    manager.showPersistentSessionTab = data => { manager.forgetDetached(data.session_id); reopened.push(data.session_id); };
    manager.requestReconnect = id => reopened.push(`reconnect:${id}`);
    manager.resumeDetached('sessionA');
    assert.deepEqual(reopened, ['sessionA', 'reconnect:sessionA']);
    assert.equal(manager.getDetachedSessions().length, 0);
});

test('a refused detach is not offered under Continue working', () => {
    const { manager, context } = loadSessionManager(false);
    prepareTmuxSession(manager);
    let ack = null;
    context.window.socket = {emit: (event, data, callback) => { ack = callback; }};
    manager.removeSessionUI = id => { delete manager.sessions[id]; };

    const notes = [];
    context.window.showNotification = (text, kind) => notes.push(kind);

    manager.detachSession('sessionA');
    ack({success: false, error: 'Session not found.'});

    assert.equal(manager.getDetachedSessions().length, 0);
    assert.deepEqual(notes, ['warning']);
});

test('a detach without an answer or without a connection is reported once', async () => {
    const { manager, context } = loadSessionManager(false);
    prepareTmuxSession(manager);
    let ack = null;
    context.window.socket = {emit: (event, data, callback) => { ack = callback; }};
    manager.removeSessionUI = id => { delete manager.sessions[id]; };
    manager.detachAckTimeoutMs = 1;
    const notes = [];
    context.window.showNotification = (text, kind) => notes.push(kind);

    manager.detachSession('sessionA');
    await new Promise(resolve => setTimeout(resolve, 20));
    ack({success: true});
    assert.deepEqual(notes, ['warning']);
    assert.equal(manager.getDetachedSessions().length, 1, 'a late confirmation still offers the session');
    manager.forgetDetached('sessionA');

    prepareTmuxSession(manager);
    delete context.window.socket;
    manager.detachSession('sessionA');
    assert.deepEqual(notes, ['warning', 'warning']);
});

test('a dropped tab the server still holds gets the question of a connected one', async () => {
    const { manager, context } = loadSessionManager(false);
    prepareTmuxSession(manager);
    manager.sessions.sessionA.connected = false;
    let values = null;
    context.window.WebSSHConfirm = {choose: async options => { values = options.choices.map(choice => choice.value); return null; }};
    const emitted = [];
    context.window.socket = {emit: (event, data, ack) => { emitted.push(event); setImmediate(ack, {success: true, live: true}); }};
    await manager.requestCloseSession('sessionA');
    assert.deepEqual([...values], [null, 'end', 'detach']);
    assert.deepEqual(emitted, ['tmux_resumable'], 'asking and cancelling changes nothing on the server');
    assert.ok(manager.sessions.sessionA);
});

test('reconnecting a connected tmux tab leaves tmux running and resumes it', async () => {
    const { manager, context } = loadSessionManager(false);
    prepareTmuxSession(manager);
    context.window.WebSSHConfirm = {ask: async () => true};
    manager.reconnectPlan = () => ({mode: 'direct', reason: 'key', route: {proxyJump: null, socksProxy: null}});
    context.window.SessionReconnectPlan = require('../../static/js/session-reconnect-plan.js');
    context.setTimeout = run => run();
    context.window.showNotification = () => {};
    const emitted = [];
    context.window.socket = {emit: (event, data) => emitted.push([event, {...data}])};
    await manager.requestReconnect('sessionA');
    assert.deepEqual(emitted[0], ['ssh_disconnect', {session_id: 'sessionA', detach: true}]);
    assert.equal(emitted[1][0], 'ssh_connect');
    assert.equal(emitted[1][1].reconnect_tmux_name, 'webssh_alice_0a0b0c0d');

    // tmux still runs: a failed attempt brings its tab back.
    const offers = [];
    manager.showPersistentSessionTab = offer => offers.push(offer.tmux_session_name);
    manager.returnOffer(emitted[1][1].client_request_id);
    assert.deepEqual(offers, ['webssh_alice_0a0b0c0d']);

    // Without tmux the old connection is closed as before.
    prepareTmuxSession(manager);
    Object.assign(manager.sessions.sessionA, {useTmux: false, tmuxSessionName: null});
    emitted.length = 0;
    await manager.requestReconnect('sessionA');
    assert.deepEqual(emitted[0], ['ssh_disconnect', {session_id: 'sessionA'}]);
    offers.length = 0;
    manager.returnOffer(emitted[1][1].client_request_id);
    assert.deepEqual(offers, []);
});

test('an offer the new connection did not resume waits under Continue working', () => {
    for (const [result, kept] of [
        [{tmux_session_name: 'webssh_a'}, []],
        [{tmux_session_name: 'webssh_a', tmux_recreated: true}, []],
        [{tmux_session_name: 'webssh_b', tmux_recreated: true}, []],
        [{tmux_session_name: 'webssh_b'}, ['old']],
        [{}, ['old']],
    ]) {
        const { manager } = loadSessionManager(false);
        manager.takenOffers.set('req', {session_id: 'old', host: 'example.test', port: 22, username: 'alice', tmux_session_name: 'webssh_a'});
        manager.offerAccepted('req', result);
        assert.deepEqual([...manager.getDetachedSessions()].map(item => item.session_id), kept);
        assert.equal(manager.takenOffers.size, 0);
    }
});

test('a dropped tab closed with a key keeps the focus on the tabs, whatever the server answers', async () => {
    for (const [live, action] of [[true, 'detach'], [true, 'end'], [false, 'detach']]) {
        const { manager, context } = loadSessionManager(false);
        prepareTmuxSession(manager);
        manager.sessions.sessionA.connected = false;
        manager.tmuxCloseAction = action;
        context.window.WebSSHConfirm = {choose: async () => 'keep'};
        context.window.socket = {emit: (event, data, ack) => ack && setImmediate(ack, {success: true, live})};
        const focus = [];
        manager.removeSessionUI = (id, options) => { focus.push(options.focusTab); delete manager.sessions[id]; };
        await manager.closeEndedSession('sessionA', {focusTab: true});
        assert.deepEqual(focus, [true], `${live} ${action}`);
    }
});

test('a session kept under Continue working stays there when the server offers it again', () => {
    const { manager } = loadSessionManager(false);
    const offer = (id, name) => ({session_id: id, host: 'example.test', port: 22, username: 'alice', tmux_session_name: name});
    const shown = [];
    manager.showPersistentSessionTab = data => shown.push(data.session_id);
    manager.detachedSessions = {old: offer('old', 'webssh_a')};
    manager.offerPersistentSession(offer('old', 'webssh_a'));
    assert.deepEqual([shown, [...manager.getDetachedSessions()].map(item => item.session_id)], [[], ['old']]);
    // Another browser resumed it in between, which gave it a new id.
    manager.offerPersistentSession(offer('new', 'webssh_a'));
    assert.deepEqual([shown, [...manager.getDetachedSessions()].map(item => item.session_id)], [[], ['new']]);
    manager.offerPersistentSession(offer('other', 'webssh_b'));
    assert.deepEqual(shown, ['other']);
});
