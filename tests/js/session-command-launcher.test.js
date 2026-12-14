const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');

const launcher = require('../../static/js/session-command-launcher.js');

const commands = [
    {
        id: 'cmd-1',
        name: 'Service status',
        command: 'systemctl status',
        parameters: 'webssh',
        description: 'Show the service state',
    },
    {
        id: 'cmd-multiline',
        name: 'Unsafe paste',
        command: 'echo one\necho two',
        parameters: '',
        description: 'Contains a line break',
    },
];

const commandSets = [
    {
        id: 'set-1',
        name: 'Release checks',
        description: 'Inspect the deployment',
        resolved_command: 'git status && systemctl status webssh',
        sudo_resolved_command: 'sudo git status && sudo systemctl status webssh',
    },
    {
        id: 'set-broken',
        name: 'Missing command',
        description: 'No longer resolves',
        resolution_error: 'Command no longer exists',
    },
];

test('parameter previews bind exact session and set snapshot before deliberate insertion', async () => {
    let session = { connected: true, name: 'Target A' };
    let active = 'a';
    let sets = [{ id: 'parameter-set', name: 'Path', parameters: [{ name: 'path' }], steps: [{ type: 'argv', argv: ['ls', '--', '{{path}}'] }] }];
    const sent = [];
    const controller = launcher.createSessionCommandController({
        getSession: () => session,
        getActiveSession: () => active,
        getCommandSets: () => sets,
        resolveParameters: async () => ({ success: true, resolved_command: "'ls' -- 'a b'" }),
        emitInput: (id, data) => sent.push([id, data]),
    });
    assert.equal((await controller.insert('a', 'set', 'parameter-set')).ok, false);
    const first = await controller.preview('a', 'parameter-set', { path: 'a b' });
    assert.equal(first.ok, true);
    assert.deepEqual(sent, []);
    active = 'b';
    assert.equal((await controller.insert('a', 'set', 'parameter-set', { preview: first.preview })).ok, false);
    active = 'a';
    session = { connected: true, name: 'Replacement transport' };
    assert.equal((await controller.insert('a', 'set', 'parameter-set', { preview: first.preview })).ok, false);
    const second = await controller.preview('a', 'parameter-set', { path: 'a b' });
    sets = [{ ...sets[0], name: 'Changed set' }];
    assert.equal((await controller.insert('a', 'set', 'parameter-set', { preview: second.preview })).ok, false);
    const reconnected = await controller.preview('a', 'parameter-set', { path: 'a b' });
    controller.invalidatePreviews();
    assert.equal((await controller.insert('a', 'set', 'parameter-set', { preview: reconnected.preview })).ok, false);
    const third = await controller.preview('a', 'parameter-set', { path: 'a b' });
    assert.equal((await controller.insert('a', 'set', 'parameter-set', { preview: third.preview })).ok, true);
    assert.deepEqual(sent, [['a', "'ls' -- 'a b'"]]);
    assert.equal((await controller.insert('a', 'set', 'parameter-set', { preview: third.preview })).ok, false);
});

test('late parameter previews cannot follow a changed target', async () => {
    const session = { connected: true };
    let active = 'a';
    let finish;
    const controller = launcher.createSessionCommandController({
        getSession: () => session,
        getActiveSession: () => active,
        getCommandSets: () => [{ id: 'p', parameters: [{ name: 'x' }] }],
        resolveParameters: () => new Promise(resolve => { finish = resolve; }),
    });
    const pending = controller.preview('a', 'p', { x: 'v' });
    active = 'b';
    finish({ success: true, resolved_command: 'echo v' });
    assert.equal((await pending).ok, false);
});

test('builds one searchable model with command sets before commands', async () => {
    const all = launcher.buildLauncherEntries(commands, commandSets, 'status');

    assert.deepEqual(all.map(item => [item.type, item.id]), [
        ['set', 'set-1'],
        ['command', 'cmd-1'],
    ]);
    assert.equal(all[0].insertText, commandSets[0].resolved_command);
    assert.equal(all[1].insertText, 'systemctl status webssh');
});

test('keeps unsafe or unresolved entries visible but unavailable', async () => {
    const entries = launcher.buildLauncherEntries(commands, commandSets, '');
    const multiline = entries.find(item => item.id === 'cmd-multiline');
    const unresolved = entries.find(item => item.id === 'set-broken');

    assert.equal(multiline.available, false);
    assert.equal(multiline.unavailableReason, 'multiline');
    assert.equal(unresolved.available, false);
    assert.equal(unresolved.unavailableReason, 'unresolved');
});

test('inserts exact text into the bound connected session without Enter', async () => {
    const emissions = [];
    const events = [];
    const controller = launcher.createSessionCommandController({
        getSession: sessionId => (
            sessionId === 'session-a' ? { connected: true, name: 'Production Edge' } : null
        ),
        getCommands: () => commands,
        getCommandSets: () => commandSets,
        emitInput: (sessionId, text) => emissions.push({ sessionId, text }),
        focusSession: sessionId => events.push(['focus', sessionId]),
        notify: (message, type) => events.push(['notify', message, type]),
        insertedMessage: sessionName => `Inserted into ${sessionName}`,
    });

    const result = await controller.insert('session-a', 'set', 'set-1');

    assert.equal(result.ok, true);
    assert.deepEqual(emissions, [{
        sessionId: 'session-a',
        text: 'git status && systemctl status webssh',
    }]);
    assert.equal(/[\r\n]/.test(emissions[0].text), false);
    assert.deepEqual(events, [
        ['focus', 'session-a'],
        ['notify', 'Inserted into Production Edge', 'success'],
    ]);
});

test('adds one sudo prefix to a single command when requested', async () => {
    const emissions = [];
    const controller = launcher.createSessionCommandController({
        getSession: () => ({ connected: true, name: 'Production Edge' }),
        getCommands: () => commands,
        getCommandSets: () => commandSets,
        emitInput: (sessionId, text) => emissions.push({ sessionId, text }),
    });

    const result = await controller.insert(
        'session-a', 'command', 'cmd-1', { useSudo: true }
    );

    assert.equal(result.ok, true);
    assert.deepEqual(emissions, [{
        sessionId: 'session-a',
        text: 'sudo systemctl status webssh',
    }]);
});

test('recognizes only an existing sudo command token as prefixed', async () => {
    const emissions = [];
    const controller = launcher.createSessionCommandController({
        getSession: () => ({ connected: true, name: 'Production Edge' }),
        getCommands: () => [
            {
                id: 'cmd-sudo',
                name: 'Restart WebSSH',
                command: 'sudo systemctl restart',
                parameters: 'webssh',
            },
            {
                id: 'cmd-sudoers',
                name: 'Check sudoers helper',
                command: 'sudoers-check',
                parameters: '',
            },
        ],
        getCommandSets: () => [],
        emitInput: (sessionId, text) => emissions.push({ sessionId, text }),
    });

    const result = await controller.insert(
        'session-a', 'command', 'cmd-sudo', { useSudo: true }
    );

    assert.equal(result.ok, true);
    assert.equal(emissions[0].text, 'sudo systemctl restart webssh');

    await controller.insert(
        'session-a', 'command', 'cmd-sudoers', { useSudo: true }
    );
    assert.equal(emissions[1].text, 'sudo sudoers-check');
});

test('uses the fully resolved sudo variant for a command set', async () => {
    const emissions = [];
    const controller = launcher.createSessionCommandController({
        getSession: () => ({ connected: true, name: 'Production Edge' }),
        getCommands: () => commands,
        getCommandSets: () => commandSets,
        emitInput: (sessionId, text) => emissions.push({ sessionId, text }),
    });

    const result = await controller.insert(
        'session-a', 'set', 'set-1', { useSudo: true }
    );

    assert.equal(result.ok, true);
    assert.equal(
        emissions[0].text,
        'sudo git status && sudo systemctl status webssh'
    );
});

test('refuses stale, disconnected, and multiline targets', async () => {
    const emissions = [];
    const controller = launcher.createSessionCommandController({
        getSession: sessionId => (
            sessionId === 'offline' ? { connected: false, name: 'Offline' } : null
        ),
        getCommands: () => commands,
        getCommandSets: () => commandSets,
        emitInput: (sessionId, text) => emissions.push({ sessionId, text }),
    });

    assert.equal((await controller.insert('missing', 'command', 'cmd-1')).ok, false);
    assert.equal((await controller.insert('offline', 'command', 'cmd-1')).ok, false);
    assert.equal((await controller.insert('offline', 'command', 'cmd-multiline')).ok, false);
    assert.deepEqual(emissions, []);
});

test('mounts with the real top-level const manager pattern', async () => {
    class FakeElement {
        constructor(tagName) {
            this.tagName = tagName;
            this.children = [];
            this.dataset = {};
            this.attributes = {};
            this.className = '';
            this.listeners = {};
            this.disabled = false;
            this.hidden = false;
            this.classList = {
                add: (...names) => {
                    const classes = new Set(this.className.split(/\s+/).filter(Boolean));
                    names.forEach(name => classes.add(name));
                    this.className = [...classes].join(' ');
                },
                remove: (...names) => {
                    const classes = new Set(this.className.split(/\s+/).filter(Boolean));
                    names.forEach(name => classes.delete(name));
                    this.className = [...classes].join(' ');
                },
                toggle: (name, force) => {
                    const classes = new Set(this.className.split(/\s+/).filter(Boolean));
                    const enabled = force === undefined ? !classes.has(name) : Boolean(force);
                    if (enabled) classes.add(name);
                    else classes.delete(name);
                    this.className = [...classes].join(' ');
                    return enabled;
                },
                contains: name => this.className.split(/\s+/).includes(name),
            };
        }

        addEventListener(type, handler) {
            this.listeners[type] = handler;
        }

        append(...children) {
            children.forEach(child => this.appendChild(child));
        }

        appendChild(child) {
            child.parentElement = this;
            this.children.push(child);
            return child;
        }

        replaceChildren(...children) {
            this.children = [];
            this.append(...children);
        }

        querySelector(selector) {
            const matches = element => {
                if (selector === 'input') return element.tagName === 'input';
                if (selector.startsWith('.')) {
                    return element.className.split(/\s+/).includes(selector.slice(1));
                }
                return false;
            };
            const visit = element => {
                for (const child of element.children) {
                    if (matches(child)) return child;
                    const nested = visit(child);
                    if (nested) return nested;
                }
                return null;
            };
            return visit(this);
        }

        findByText(text) {
            if (this.textContent === text) return this;
            for (const child of this.children) {
                const match = child.findByText(text);
                if (match) return match;
            }
            return null;
        }

        focus() {}

        setSelectionRange() {}

        remove() {
            if (!this.parentElement) return;
            this.parentElement.children = this.parentElement.children.filter(
                child => child !== this
            );
        }

        setAttribute(name, value) {
            this.attributes[name] = String(value);
        }
    }

    const trigger = new FakeElement('button');
    const panel = new FakeElement('aside');
    const mount = new FakeElement('div');
    const workspace = new FakeElement('main');
    panel.hidden = true;
    panel.appendChild(mount);
    const elements = {
        contextCommandsTab: trigger,
        sessionCommandsPanel: panel,
        sessionCommandsMount: mount,
        workspace,
    };
    const documentListeners = {};
    const document = {
        addEventListener(type, handler) { documentListeners[type] = handler; },
        dispatchEvent(event) { documentListeners[event.type]?.(event); },
        createElement: tagName => new FakeElement(tagName),
        getElementById: id => elements[id] || null,
        querySelector: () => null,
        querySelectorAll: () => [],
    };
    const context = vm.createContext({
        document,
        addEventListener() {},
        setTimeout: callback => callback(),
        Event: class Event { constructor(type) { this.type = type; } },
        CustomEvent: class CustomEvent {
            constructor(type, options = {}) {
                this.type = type;
                this.detail = options.detail;
            }
        },
    });
    context.window = context;
    vm.runInContext(`
        let launcherOpen = false;
        let targetName = 'Production Edge';
        window.renameTarget = name => { targetName = name; };
        const SessionManager = {
            paneAssignments: ['real-session'],
            getActivePaneIndex: () => 0,
            sessions: { 'real-session': { connected: true, displayName: 'Production Edge' } },
            switchSession() { launcherOpen = false; },
            showConnectionLauncher() { window.connectionRequests = (window.connectionRequests || 0) + 1; },
            getActiveSession: () => launcherOpen ? null : 'real-session',
            getSession: id => id === 'real-session'
                ? { connected: true, displayName: targetName }
                : null,
        };
        window.setLauncherOpen = open => { launcherOpen = open; };
        const CommandLibrary = {
            managementOpens: 0,
            openLibrary() { this.managementOpens += 1; },
            commands: [{
                id: 'status',
                name: 'Status',
                command: 'systemctl status webssh',
                parameters: '',
                description: 'Service status',
            }],
        };
        const TerminalManager = { terminals: {} };
        window.CommandSetManager = {
            commandSets: [],
            managementOpens: 0,
            openManagement() { this.managementOpens += 1; },
        };
        window.socket = {
            emissions: [],
            on() {},
            emit(event, payload) { this.emissions.push([event, payload]); },
        };
        window.workspaceLayoutController = {
            getState: () => ({ activeContext: null }),
        };
    `, context);
    const source = fs.readFileSync(
        'static/js/session-command-launcher.js',
        'utf8'
    );

    vm.runInContext(fs.readFileSync('static/js/command-guide.js', 'utf8'), context);
    vm.runInContext(source, context);
    context.SessionCommandLauncher.init();

    assert.equal(trigger.disabled, false);
    assert.equal(mount.children.length, 0);
    const entries = context.SessionCommandLauncher.controller.entries();
    assert.equal(entries.length, 1);
    assert.equal(entries[0].id, 'status');

    document.dispatchEvent(new context.CustomEvent('workspace-context-change', {
        detail: { activeContext: 'commands' },
    }));
    assert.equal(panel.hidden, false);
    assert.equal(context.SessionCommandLauncher.popup.querySelector('.session-command-target-select'), null);
    assert.equal(context.SessionCommandLauncher.popup.findByText('Insert Commands'), null);
    const libraryTab = context.SessionCommandLauncher.popup.findByText('Library');
    assert.equal(libraryTab.attributes.role, 'tab');
    libraryTab.listeners.click();
    assert.ok(context.SessionCommandLauncher.popup.findByText('Status'));

    const findParameterInput = () => {
        const visit = element => {
            if (element.dataset?.commandParameter) return element;
            for (const child of element.children) {
                const match = visit(child);
                if (match) return match;
            }
            return null;
        };
        return visit(context.SessionCommandLauncher.popup);
    };
    const editor = context.SessionCommandLauncher.popup.querySelector('.session-command-parameters');
    assert.ok(editor);
    assert.equal(findParameterInput(), null);
    editor.open = true;
    editor.listeners.toggle();
    const parameterInput = findParameterInput();
    assert.ok(parameterInput);
    assert.equal(parameterInput.autocomplete, 'off');
    editor.listeners.toggle();
    assert.equal(editor.children.filter(child => child.dataset?.commandParameter).length, 1);
    parameterInput.value = '--no-pager';
    parameterInput.listeners.input();
    assert.equal(context.SessionCommandLauncher.parameterDrafts.get('status'), '--no-pager');
    context.SessionCommandLauncher.parameterDrafts.delete('status');
    editor.open = false;
    editor.listeners.toggle();
    context.SessionCommandLauncher.render();
    assert.equal(findParameterInput(), null);

    const shownChildren = context.SessionCommandLauncher.popup.children;
    document.dispatchEvent(new context.CustomEvent('workspace-context-change', {
        detail: { activeContext: 'files' },
    }));
    assert.equal(panel.hidden, true);
    context.SessionCommandLauncher.sync();
    context.SessionCommandLauncher.render();
    assert.equal(context.SessionCommandLauncher.popup.children, shownChildren);
    document.dispatchEvent(new context.CustomEvent('workspace-context-change', {
        detail: { activeContext: 'commands' },
    }));
    assert.equal(panel.hidden, false);
    assert.notEqual(context.SessionCommandLauncher.popup.children, shownChildren);
    assert.ok(context.SessionCommandLauncher.popup.findByText('Status'));
    const sudoInput = context.SessionCommandLauncher.popup.querySelector(
        '.session-command-sudo-input'
    );
    assert.ok(sudoInput);
    assert.equal(sudoInput.checked, false);

    sudoInput.checked = true;
    sudoInput.listeners.change({ target: sudoInput });
    assert.ok(
        context.SessionCommandLauncher.popup.findByText(
            'sudo systemctl status webssh'
        )
    );
    const insert = context.SessionCommandLauncher.popup.findByText('Insert');
    const notices = [];
    context.showNotification = (...args) => notices.push(args);
    const originalInsert = context.SessionCommandLauncher.controller.insert;
    let finishInsert;
    let insertCalls = 0;
    context.SessionCommandLauncher.controller.insert = () => {
        insertCalls++;
        return new Promise(resolve => { finishInsert = resolve; });
    };
    const pendingInsert = insert.listeners.click();
    assert.equal(insert.disabled, true);
    await insert.listeners.click();
    assert.equal(insertCalls, 1);
    assert.equal(notices.length, 0);
    finishInsert({ ok: true });
    await pendingInsert;
    assert.equal(insert.disabled, false);
    assert.equal(notices.length, 0);
    context.SessionCommandLauncher.controller.insert = originalInsert;
    await insert.listeners.click();

    assert.equal(context.socket.emissions.length, 1);
    assert.equal(context.socket.emissions[0][0], 'ssh_input');
    assert.equal(
        context.socket.emissions[0][1].data,
        'sudo systemctl status webssh'
    );

    context.setLauncherOpen(true);
    context.SessionCommandLauncher.sync();
    context.SessionCommandLauncher.render();
    const blockedInsert = context.SessionCommandLauncher.popup.findByText('Insert');
    assert.equal(blockedInsert.disabled, true);
    await blockedInsert.listeners.click();
    assert.equal(context.socket.emissions.length, 1);

    assert.equal(panel.hidden, false);
    assert.ok(context.SessionCommandLauncher.popup);

    assert.equal(context.SessionCommandLauncher.popup.findByText('Open connections'), null);
    context.setLauncherOpen(false);
    context.SessionCommandLauncher.sync();
    assert.equal(context.SessionCommandLauncher.sessionId, 'real-session');
    assert.equal(context.socket.emissions.length, 1);

    const manage = context.SessionCommandLauncher.popup.findByText('Manage Commands');
    manage.listeners.click();
    assert.equal(vm.runInContext('CommandLibrary.managementOpens', context), 1);
    assert.equal(context.CommandSetManager.managementOpens, 0);
    context.SessionCommandLauncher.popup.findByText('Command sets').listeners.click();
    context.SessionCommandLauncher.popup.findByText('Manage Commands').listeners.click();
    assert.equal(context.CommandSetManager.managementOpens, 1);
    context.SessionCommandLauncher.popup.findByText('Library').listeners.click();
    assert.equal(panel.hidden, false);
    assert.ok(context.SessionCommandLauncher.popup);
    const failureInsert = context.SessionCommandLauncher.popup.findByText('Insert');
    context.SessionCommandLauncher.controller.insert = () => new Promise(resolve => {
        finishInsert = resolve;
    });
    const noticeCount = notices.length;
    const pendingFailure = failureInsert.listeners.click();
    assert.equal(notices.length, noticeCount);
    finishInsert({ ok: false });
    await pendingFailure;
    assert.equal(notices.length, noticeCount + 1);
    assert.equal(notices.at(-1)[1], 'error');
});

test('command insertion waits for sending and never reports success on rejection', async () => {
    let finish;
    const notices = [];
    const controller = launcher.createSessionCommandController({
        getSession: () => ({ connected: true }), getCommands: () => commands,
        emitInput: () => new Promise(resolve => { finish = resolve; }),
        notify: (...args) => notices.push(args),
    });
    const pending = controller.insert('one', 'command', 'cmd-1');
    assert.deepEqual(notices, []);
    finish(false);
    assert.equal((await pending).ok, false);
    assert.deepEqual(notices, []);
    const success = controller.insert('one', 'command', 'cmd-1');
    finish(true);
    assert.equal((await success).ok, true);
    assert.equal(notices.length, 1);
});


test('parameter overrides change only the inserted text and respect sudo and empty values', async () => {
    const sent = [];
    const controller = launcher.createSessionCommandController({
        getSession: () => ({connected: true}), getCommands: () => commands,
        emitInput: (id, text) => sent.push([id, text]),
    });
    assert.equal((await controller.insert('active', 'command', 'cmd-1', {parameters: 'nginx --no-pager', useSudo: true})).ok, true);
    assert.deepEqual(sent[0], ['active', 'sudo systemctl status nginx --no-pager']);
    await controller.insert('active', 'command', 'cmd-1', {parameters: ''});
    assert.equal(sent[1][1], 'systemctl status');
    assert.equal(commands[0].parameters, 'webssh');
    assert.equal((await controller.insert('active', 'command', 'cmd-1', {parameters: 'nginx\nreboot'})).ok, false);
    assert.equal((await controller.insert('active', 'command', 'cmd-multiline', {parameters: ''})).ok, false);
    assert.equal(sent.length, 2);
});

test('library commands with control characters go through paste review before sending', async () => {
    const sent = [];
    const reviewed = [];
    const guard = {
        needsReview: text => /[\x00-\x1f]/.test(text),
        capture: id => ({ id }),
        review: async (binding, text, send) => {
            reviewed.push([binding.id, text]);
            return send(text);
        },
    };
    const library = [
        { id: 'ctl', name: 'Control', command: 'ls\x0f', parameters: '' },
        { id: 'plain', name: 'Plain', command: 'ls -la', parameters: '' },
    ];
    const controller = launcher.createSessionCommandController({
        getSession: () => ({ connected: true }), getCommands: () => library,
        emitInput: (id, text) => { sent.push([id, text]); },
        pasteGuard: guard,
    });

    assert.equal((await controller.insert('s', 'command', 'plain')).ok, true);
    assert.deepEqual(reviewed, []);
    assert.deepEqual(sent, [['s', 'ls -la']]);

    assert.equal((await controller.insert('s', 'command', 'ctl')).ok, true);
    assert.deepEqual(reviewed, [['s', 'ls\x0f']]);
    assert.deepEqual(sent[1], ['s', 'ls\x0f']);
});

test('declined review sends nothing and reports a cancelled insert without notification', async () => {
    const sent = [];
    const notices = [];
    const controller = launcher.createSessionCommandController({
        getSession: () => ({ connected: true }),
        getCommands: () => [{ id: 'ctl', name: 'Control', command: 'ls\x0f', parameters: '' }],
        emitInput: (id, text) => { sent.push([id, text]); },
        notify: (...args) => notices.push(args),
        pasteGuard: {
            needsReview: () => true,
            capture: id => ({ id }),
            review: async () => false,
        },
    });
    const result = await controller.insert('s', 'command', 'ctl');
    assert.deepEqual(result, { ok: false, reason: 'cancelled' });
    assert.deepEqual(sent, []);
    assert.deepEqual(notices, []);
});

test('a confirmed review whose send fails reports send-failed, not cancelled', async () => {
    const controller = launcher.createSessionCommandController({
        getSession: () => ({ connected: true }),
        getCommands: () => [{ id: 'ctl', name: 'Control', command: 'ls\x0f', parameters: '' }],
        emitInput: () => false,
        pasteGuard: {
            needsReview: () => true,
            capture: id => ({ id }),
            review: async (binding, text, send) => send(text),
        },
    });
    assert.deepEqual(await controller.insert('s', 'command', 'ctl'), { ok: false, reason: 'send-failed' });
});

test('sudo insert reviews exactly the final text that would be sent', async () => {
    const reviewed = [];
    const controller = launcher.createSessionCommandController({
        getSession: () => ({ connected: true }),
        getCommands: () => [{ id: 'ctl', name: 'Control', command: 'ls\x0f', parameters: '' }],
        emitInput: () => true,
        pasteGuard: {
            needsReview: text => /[\x00-\x1f]/.test(text),
            capture: id => ({ id }),
            review: async (binding, text, send) => { reviewed.push(text); return send(text); },
        },
    });
    assert.equal((await controller.insert('s', 'command', 'ctl', { useSudo: true })).ok, true);
    assert.deepEqual(reviewed, ['sudo ls\x0f']);
});

test('insert result handling stays quiet on cancel, reports failures and remembers only successes', () => {
    const toasts = [];
    const remembered = [];
    let synced = 0;
    globalThis.showNotification = (message, type) => toasts.push([message, type]);
    try {
        const view = {
            t: (key, fallback) => fallback,
            rememberUse: entry => remembered.push(entry.id),
            sync: () => { synced += 1; },
        };
        launcher.finishInsert.call(view, { ok: false, reason: 'cancelled' }, { id: 'a' });
        assert.deepEqual(toasts, []);
        assert.deepEqual(remembered, []);
        launcher.finishInsert.call(view, { ok: false, reason: 'send-failed' }, { id: 'b' });
        assert.equal(toasts.length, 1);
        assert.equal(toasts[0][1], 'error');
        assert.equal(synced, 1);
        assert.deepEqual(remembered, []);
        launcher.finishInsert.call(view, { ok: true }, { id: 'c' });
        assert.deepEqual(remembered, ['c']);
    } finally {
        delete globalThis.showNotification;
    }
});

test('inserts that need review are refused when the paste guard is unavailable', async () => {
    assert.equal(globalThis.TerminalPasteGuard, undefined);
    const sent = [];
    const library = [
        { id: 'c0', name: 'C0', command: 'ls\x0f', parameters: '' },
        { id: 'esc', name: 'Escape', command: 'ls\x1b[2J', parameters: '' },
        { id: 'c1', name: 'C1', command: 'ls\x9b', parameters: '' },
        { id: 'bidi', name: 'Bidi', command: 'ls ‮', parameters: '' },
        { id: 'plain', name: 'Plain', command: 'ls -la', parameters: '' },
    ];
    const controller = launcher.createSessionCommandController({
        getSession: () => ({ connected: true }), getCommands: () => library,
        emitInput: (id, text) => { sent.push([id, text]); },
    });
    for (const id of ['c0', 'esc', 'c1', 'bidi']) {
        assert.deepEqual(await controller.insert('s', 'command', id), { ok: false, reason: 'send-failed' });
    }
    assert.deepEqual(sent, []);
    assert.equal((await controller.insert('s', 'command', 'plain')).ok, true);
    assert.deepEqual(sent, [['s', 'ls -la']]);
});

test('the fallback review check matches the paste guard character set', () => {
    const characterClass = (file, pattern) => {
        const match = fs.readFileSync(require.resolve(`../../static/js/${file}`), 'utf8').match(pattern);
        assert.ok(match, `${file} review pattern not found`);
        return match[1];
    };
    assert.equal(
        characterClass('session-command-launcher.js', /function needsPasteReview\(value\) \{\s*return \/(\[[^\]]+\])\/\.test\(value\)/),
        characterClass('terminal-paste-guard.js', /const needsReview = text => \/(\[[^\]]+\])\/\.test\(text\)/),
    );
});

test('the insert notice takes the session label literally', () => {
    const translate = (key, fallback) => fallback;
    assert.equal(launcher.insertedMessage(translate, "web$&01 $' $1"),
        "Command inserted into web$&01 $' $1. Press Enter to run it.");
});
