const test = require('node:test');
const assert = require('node:assert/strict');

global.window = {addEventListener() {}, visualViewport: null};
global.document = {};
global.navigator = {};

require('../../static/js/terminal-manager.js');
const TerminalManager = global.window.TerminalManager;

// A terminal whose element has a layout box only while `laidOut` is true,
// as xterm's element inside a display:none workspace has none.
function fakeTerminal() {
    const writes = [];
    const writeCallbacks = [];
    const terminal = {
        laidOut: false,
        clears: 0,
        writes,
        writeCallbacks,
        buffer: {active: {viewportY: 0, baseY: 0}},
        element: {
            dataset: {},
            addEventListener() {},
            closest: () => null,
            getClientRects: () => (terminal.laidOut ? [{width: 640, height: 384}] : []),
        },
        open() {},
        clear() { terminal.clears += 1; },
        write(data, callback) {
            writes.push(data);
            writeCallbacks.push(callback);
        },
        scrollToBottom() {},
        dispose() {},
    };
    return terminal;
}

async function withAttachEnvironment(run) {
    const saved = {
        getElementById: global.document.getElementById,
        requestAnimationFrame: global.requestAnimationFrame,
        ResizeObserver: global.window.ResizeObserver,
        setupScrollbar: TerminalManager.setupScrollbar,
        observeContainerResize: TerminalManager.observeContainerResize,
        fitTerminal: TerminalManager.fitTerminal,
        registerOsc52ClipboardHandler: TerminalManager.registerOsc52ClipboardHandler,
        consoleError: console.error,
    };
    const observers = [];
    const fits = [];
    const clipboardActivations = [];
    try {
        Object.assign(TerminalManager, {
            terminals: {}, sessionTerminals: {}, pendingOutput: {}, pendingOutputSizes: {},
            terminalReady: {}, transcripts: {}, transcriptSizes: {}, clipboardDisposers: {},
            osc52ClipboardAllowed: {}, terminalWriteCallbacks: {}, backgroundWrites: {},
            deferredReplayDisposers: {},
        });
        console.error = () => {};
        global.document.getElementById = () => ({appendChild() {}});
        global.requestAnimationFrame = callback => callback();
        global.window.ResizeObserver = class {
            constructor(callback) {
                this.callback = callback;
                this.targets = [];
                this.connected = true;
                observers.push(this);
            }
            observe(target) { this.targets.push(target); }
            disconnect() { this.connected = false; }
        };
        TerminalManager.setupScrollbar = () => {};
        TerminalManager.observeContainerResize = () => {};
        TerminalManager.fitTerminal = sessionId => fits.push(sessionId);
        TerminalManager.registerOsc52ClipboardHandler = target => {
            clipboardActivations.push(target);
            return {dispose() {}};
        };
        await run({observers, fits, clipboardActivations});
    } finally {
        global.document.getElementById = saved.getElementById;
        global.requestAnimationFrame = saved.requestAnimationFrame;
        if (saved.ResizeObserver === undefined) delete global.window.ResizeObserver;
        else global.window.ResizeObserver = saved.ResizeObserver;
        TerminalManager.setupScrollbar = saved.setupScrollbar;
        TerminalManager.observeContainerResize = saved.observeContainerResize;
        TerminalManager.fitTerminal = saved.fitTerminal;
        TerminalManager.registerOsc52ClipboardHandler = saved.registerOsc52ClipboardHandler;
        console.error = saved.consoleError;
    }
}

const attachSettled = () => new Promise(resolve => setTimeout(resolve, 80));

function attach(sessionId, terminal) {
    TerminalManager.terminals[sessionId] = terminal;
    TerminalManager.sessionTerminals[sessionId] = [sessionId];
    TerminalManager.osc52ClipboardAllowed[sessionId] = true;
    assert.equal(TerminalManager.attachTerminal(sessionId, 'terminal-container'), true);
}

test('a terminal without a layout replays only once it is laid out, in order', async () => {
    await withAttachEnvironment(async ({observers, fits, clipboardActivations}) => {
        const terminal = fakeTerminal();
        const accepted = [];
        TerminalManager.seedRestoredOutput('hidden', 'restored history\r\n', 4);
        attach('hidden', terminal);
        TerminalManager.writeOutput('hidden', 'during attach ', 5, () => accepted.push(5));
        await attachSettled();

        // Nothing reaches xterm while it cannot measure glyphs, and the held
        // output is acknowledged so the server keeps its flow-control credit.
        assert.deepEqual(terminal.writes, []);
        assert.equal(TerminalManager.terminalReady.hidden, false);
        assert.deepEqual(accepted, [5]);
        TerminalManager.writeOutput('hidden', 'while hidden', 6, () => accepted.push(6));
        assert.deepEqual(accepted, [5, 6]);
        assert.deepEqual(terminal.writes, []);

        assert.equal(observers.length, 1);
        assert.deepEqual(observers[0].targets, [terminal.element]);
        observers[0].callback();
        assert.deepEqual(terminal.writes, [], 'still no layout box');

        terminal.laidOut = true;
        const fitsBefore = fits.length;
        observers[0].callback();
        assert.equal(observers[0].connected, false);
        assert.equal(fits.length, fitsBefore + 1, 'fitted before the replay');
        assert.equal(TerminalManager.terminalReady.hidden, true);
        assert.equal(terminal.clears, 1);
        const replay = ['restored history\r\n', 'during attach ', 'while hidden'];
        assert.deepEqual(terminal.writes, replay);
        assert.deepEqual(clipboardActivations, []);

        // Live output after the replay follows it.
        TerminalManager.writeOutput('hidden', ' live', 7, () => accepted.push(7));
        assert.deepEqual(terminal.writes, [...replay, ' live']);
        terminal.writeCallbacks.slice(0, replay.length).forEach(callback => callback());
        assert.deepEqual(clipboardActivations, [terminal]);
        terminal.writeCallbacks[replay.length]();
        assert.deepEqual(accepted, [5, 6, 7]);
        observers[0].callback();
        assert.equal(terminal.writes.length, replay.length + 1, 'a later resize does not replay again');
    });
});

test('a laid-out terminal replays at attach without waiting', async () => {
    await withAttachEnvironment(async ({observers}) => {
        const terminal = fakeTerminal();
        terminal.laidOut = true;
        const accepted = [];
        TerminalManager.seedRestoredOutput('visible', 'history', 1);
        attach('visible', terminal);
        TerminalManager.writeOutput('visible', ' more', 2, () => accepted.push(2));
        await attachSettled();

        assert.equal(observers.length, 0);
        assert.deepEqual(terminal.writes, ['history', ' more']);
        assert.deepEqual(accepted, []);
        terminal.writeCallbacks.forEach(callback => callback());
        assert.deepEqual(accepted, [2]);
    });
});

test('closing a terminal that waits for a layout stops waiting', async () => {
    await withAttachEnvironment(async ({observers}) => {
        const terminal = fakeTerminal();
        TerminalManager.seedRestoredOutput('closed', 'history', 1);
        attach('closed', terminal);
        await attachSettled();
        assert.equal(observers.length, 1);

        TerminalManager.destroyTerminal('closed');
        assert.equal(observers[0].connected, false);
        assert.equal(TerminalManager.deferredReplayDisposers.closed, undefined);
        terminal.laidOut = true;
        observers[0].callback();
        assert.deepEqual(terminal.writes, []);
    });
});
