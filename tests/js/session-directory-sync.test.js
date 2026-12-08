const assert = require('node:assert/strict');
const test = require('node:test');
const sync = require('../../static/js/session-directory-sync.js');

function harness(options = {}) {
    const requests = [], sent = [], moves = [], blocked = [], timers = new Map();
    const delays = new Map();
    let seq = 0, ready = true, version = 0, source = 'sftp-session:a';
    const indicator = {hidden: true};
    const inputListeners = {};
    const checkbox = {
        checked: false,
        disabled: true,
        addEventListener(type, listener) { inputListeners[type] = listener; },
    };
    const panel = {dataset: {}};
    const manager = {
        panes: {left: {path: '/old'}},
        isEmbeddedOpen: () => true,
        getPaneSourceId: () => source,
        navigatePaneTo(pane, path, options) {
            moves.push([pane, path, options]); manager.panes.left.path = path;
        },
    };
    const controller = sync.createController({
        socket: {emit(event, data, callback) { requests.push({event, data, callback}); }},
        manager, indicator, input: checkbox, panel,
        canSend: () => ready, inputVersion: () => version,
        sendInput: (...args) => sent.push(args),
        onNavigationBlocked: reason => blocked.push(reason), ...options,
        setTimeout(fn, delay) {timers.set(++seq, fn); delays.set(seq, delay); return seq;},
        clearTimeout(id) {timers.delete(id);},
    });
    controller.setContext('a', true);
    function reply(index, path='/tmp', shell_ready=true, shell='bash', extra={}) {
        requests[index].callback({success:true, directory:{path, shell_ready, shell_id:'42', shell, ...extra}});
    }
    return {controller, requests, sent, moves, blocked, timers, delays, indicator, checkbox, panel, reply, manager,
        ready(value) {ready=value;}, input() {version++;}, source(id) {source=`sftp-session:${id}`;},
        toggle(value) {checkbox.checked = value; inputListeners.change();}};
}

test('personal setting off leaves folder navigation independent', () => {
    const h=harness({enabledByDefault: false});
    assert.equal(h.requests.length,0);
    assert.equal(h.controller.navigate('a','/tmp'),false);
    assert.equal(h.indicator.hidden, false);
    assert.equal(h.checkbox.checked, false);
    assert.equal(h.panel.dataset.directorySyncEnabled, 'false');
});

test('a Herdr session never probes or writes and shows the switch as unavailable', () => {
    const states = [];
    const h = harness({unsupported: id => id === 'a', onAvailability: value => states.push(value)});
    assert.equal(h.requests.length, 0);
    assert.equal(h.indicator.hidden, false);
    assert.equal(h.checkbox.checked, false);
    assert.equal(h.checkbox.disabled, true);
    assert.equal(h.panel.dataset.directorySyncEnabled, 'false');
    assert.equal(h.controller.isUnsupported(), true);
    assert.equal(states.at(-1), true);
    // Folder clicks browse Files on their own; nothing reaches the terminal.
    assert.equal(h.controller.navigate('a', '/tmp'), false);
    assert.equal(h.controller.setEnabled(true), false);
    h.controller.observe('a', '/srv');
    assert.deepEqual([h.requests, h.sent, h.moves], [[], [], []]);
    // Another session in the same workspace keeps folder sync.
    h.source('b'); h.controller.setContext('b', true);
    assert.equal(h.checkbox.disabled, false);
    assert.equal(h.checkbox.checked, true);
    assert.equal(states.at(-1), false);
    assert.equal(h.requests.length, 1);
});

test('a server answer of unsupported writes nothing into the terminal', () => {
    const h = harness();
    h.requests[0].callback({success: false, directory: null, reason: 'unsupported'});
    h.controller.navigate('a', '/tmp');
    h.requests[1].callback({success: false, directory: null, reason: 'unsupported'});
    assert.deepEqual(h.sent, []);
    assert.deepEqual(h.moves, [['left', '/tmp', {directorySync: true}]]);
});

test('a terminal that cannot follow leaves Files free to open every folder, with one notice', () => {
    const h = harness();
    h.requests[0].callback({success: false, directory: null, reason: 'unsupported'});
    for (const folder of ['/srv', '/srv/app', '/']) {
        h.controller.navigate('a', folder);
        h.requests.at(-1).callback({success: false, directory: null, reason: 'unsupported'});
        assert.equal(h.manager.panes.left.path, folder);
    }
    assert.deepEqual(h.sent, []);
    assert.deepEqual(h.blocked, ['unavailable']);
});

test('Files keeps its own folder until the terminal moves, by probe and by OSC 7', () => {
    for (const mode of ['probe', 'osc']) {
        let clock = 1000;
        const h = harness({now: () => clock}); h.reply(0, '/home');
        h.controller.navigate('a', '/srv'); h.reply(1, '/home', false);
        assert.equal(h.manager.panes.left.path, '/srv');
        const report = path => {
            clock += 20000;
            if (mode === 'osc') h.controller.observe('a', path);
            else { Array.from(h.timers.values()).at(-1)(); h.reply(h.requests.length - 1, path); }
        };
        report('/home'); report('/home');
        assert.equal(h.manager.panes.left.path, '/srv');
        report('/var');
        assert.equal(h.manager.panes.left.path, '/var');
        report('/home');
        assert.equal(h.manager.panes.left.path, '/home');
        assert.deepEqual(h.sent, []);
        h.controller.dispose();
    }
});

test('switching folder sync on again returns to the terminal folder', () => {
    const h = harness(); h.reply(0, '/home');
    h.controller.navigate('a', '/srv'); h.reply(1, '/home', false);
    h.toggle(false); h.toggle(true);
    h.reply(h.requests.length - 1, '/home');
    assert.equal(h.manager.panes.left.path, '/home');
});

test('a folder wanted in one session is never opened in another', () => {
    const h = harness(); h.reply(0, '/home');
    h.controller.navigate('a', '/srv');
    h.source('b'); h.controller.setContext('b', true);
    h.reply(1, '/home', false);
    assert.deepEqual(h.moves.map(move => move[1]), ['/home']);
});

test('a path the shell or the sync refuses does not stay in the path field', () => {
    const restored = [];
    const h = harness(); h.reply(0, '/home');
    h.manager.restorePathInput = (pane, path) => restored.push([pane, path]);
    h.controller.navigate('a', 'relative');
    h.controller.navigate('a', '/missing'); h.reply(1, '/home');
    h.controller.navigate('a', '/too-early');
    for (let index = 2; index < 5; index++) {
        Array.from(h.timers.values()).at(-1)();
        h.reply(index, '/home');
    }
    assert.deepEqual(restored, [['left', 'relative'], ['left', '/too-early'], ['left', '/missing']]);
    assert.deepEqual(h.blocked, ['pending']);
    assert.equal(h.manager.panes.left.path, '/home');
});

test('personal setting on checks the per-session switch and follows automatically', () => {
    const h = harness({});
    assert.equal(h.requests.length, 1);
    h.reply(0);
    assert.deepEqual(h.moves, [['left', '/tmp', {directorySync:true}]]);
    assert.deepEqual(h.sent, []);
    assert.equal(h.indicator.hidden, false);
    assert.equal(h.checkbox.checked, true);
    assert.equal(h.panel.dataset.directorySyncEnabled, 'true');
    h.source('b'); h.controller.setContext('b', true);
    assert.equal(h.requests.length, 2);
});

test('the panel switch overrides the default for each session', () => {
    const h = harness({enabledByDefault: false});
    h.toggle(true);
    assert.equal(h.checkbox.checked, true);
    assert.equal(h.requests.length, 1);
    h.toggle(false);
    assert.equal(h.checkbox.checked, false);
    assert.equal(h.controller.navigate('a', '/tmp'), false);
    h.source('b'); h.controller.setContext('b', true);
    assert.equal(h.checkbox.checked, false);
    h.toggle(true);
    assert.equal(h.requests.length, 2);
    h.source('a'); h.controller.setContext('a', true);
    assert.equal(h.checkbox.checked, false);
});

test('default on starts after the embedded source finishes mounting', () => {
    const h = harness({});
    h.reply(0);
    h.source('loading'); h.controller.setContext('b', true);
    assert.equal(h.requests.length, 1);
    h.source('b'); h.controller.setContext('b', true);
    assert.equal(h.requests.length, 2);
    h.controller.setContext('b', true);
    assert.equal(h.requests.length, 2);
});

test('folder navigation probes again and targets exactly its SSH session', () => {
    const h=harness();h.reply(0);
    h.controller.navigate('a',"/tmp/O'Brien $HOME");
    assert.equal(h.sent.length,0);h.reply(1);
    assert.deepEqual(h.sent,[['a',"cd -- '/tmp/O'\\''Brien $HOME'\r"]]);
    assert.equal(h.manager.panes.left.path,'/tmp');
});

test('busy foreground application or concurrent typing prevents terminal input', () => {
    for (const mode of ['busy','typing','dirty']) {
        const h=harness();h.reply(0);
        if(mode==='dirty') h.ready(false);
        h.controller.navigate('a','/elsewhere');
        if(mode==='typing') h.input();
        h.reply(1,'/tmp',mode!=='busy');
        assert.deepEqual(h.sent,[]);
        assert.deepEqual(h.blocked,['prompt']);
    }
});

test('hide, session switch and source changes invalidate late replies', () => {
    for(const mode of ['hide','switch','source']) {
        const h=harness();h.reply(0);
        h.controller.navigate('a','/elsewhere');
        if(mode==='hide') h.controller.setContext('a',false);
        if(mode==='switch') {h.source('b');h.controller.setContext('b',true);}
        if(mode==='source') h.source('other');
        h.reply(1);
        assert.deepEqual(h.sent,[]);
    }
});

test('superseded folder requests do not send stale cd', () => {
    const h=harness();h.reply(0);
    h.controller.navigate('a','/first');h.controller.navigate('a','/second');
    assert.equal(h.requests.length, 2);
    h.reply(1);assert.deepEqual(h.sent,[]);h.reply(2);
    assert.deepEqual(h.sent,[['a',"cd -- '/second'\r"]]);
});

test('paths reject relative, control and oversized input and quote metacharacters', () => {
    for(const value of ['relative','/tmp\nwhoami','/tmp\r', '/\x1b[31m', '/\x85', '/'+ 'é'.repeat(4096)]) {
        assert.equal(sync.cdCommand(value),null);
    }
    assert.equal(sync.cdCommand('/tmp/$(touch nope); *'),"cd -- '/tmp/$(touch nope); *'\r");
    assert.equal(
        sync.cdCommand("/tmp/back\\slash'quoted; touch nope", 'fish'),
        "cd -- '/tmp/back\\\\slash\\'quoted; touch nope'\r",
    );
});

test('OSC 7 accepts encoded absolute paths and keeps the host informational', () => {
    assert.deepEqual(sync.parseOsc7('file://server.example/srv/My%20Files/%23release'), {
        host: 'server.example', path: '/srv/My Files/#release',
    });
    assert.deepEqual(sync.parseOsc7('file://foreign-host/tmp'), {
        host: 'foreign-host', path: '/tmp',
    });
    for (const value of [
        'https://server.example/tmp',
        'file://user@server.example/tmp',
        'file://server.example/tmp?query=1',
        'file://server.example/%ZZ',
        'file://server.example/tmp%0Awhoami',
    ]) assert.equal(sync.parseOsc7(value), null);
});

test('fresh OSC 7 locations move Files without writing to the terminal', () => {
    const h = harness();
    h.controller.observe('a', '/srv/app', 'remote-hostname');
    assert.deepEqual(h.moves, [['left', '/srv/app', {directorySync: true}]]);
    assert.deepEqual(h.sent, []);
    assert.equal(h.controller.getDirectory().path, '/srv/app');
    h.controller.observe('other', '/wrong-session');
    assert.equal(h.moves.length, 1);
    h.controller.dispose();
});

test('rapid OSC 7 updates are coalesced to the newest path', () => {
    let clock = 1000;
    const h = harness({now: () => clock, oscFollowInterval: 300});
    h.controller.observe('a', '/one');
    clock += 10;
    h.controller.observe('a', '/two');
    h.controller.observe('a', '/three');
    assert.deepEqual(h.moves.map(move => move[1]), ['/one']);
    const pending = Array.from(h.timers.values()).at(-1);
    clock += 300;
    pending();
    assert.deepEqual(h.moves.map(move => move[1]), ['/one', '/three']);
    h.controller.dispose();
});

test('OSC 7 ignores transcript replay and alternate-screen applications', () => {
    const h = harness();
    let osc;
    const terminal = {
        parser: {
            registerCsiHandler() { return {dispose() {}}; },
            registerOscHandler(id, handler) { assert.equal(id, 7); osc = handler; return {dispose() {}}; },
        },
        onData() { return {dispose() {}}; },
        buffer: {active: {type: 'normal'}},
        modes: {bracketedPasteMode: true},
    };
    const tracked = sync.trackTerminal('a', terminal);
    osc('file://host/live');
    assert.deepEqual(h.moves, [['left', '/live', {directorySync: true}]]);
    sync.beginReplay('a');
    osc('file://host/replayed');
    sync.endReplay('a');
    terminal.buffer.active.type = 'alternate';
    osc('file://host/editor');
    assert.equal(h.moves.length, 1);
    tracked.dispose();
    h.controller.dispose();
});

test('prompt tracking starts conservatively and pauses on typed input and alternate screen', () => {
    let mode, onData;
    const terminal={parser:{registerCsiHandler(_id,fn){mode=fn;}},onData(fn){onData=fn;},buffer:{active:{type:'normal'}},modes:{bracketedPasteMode:true}};
    sync.trackTerminal('tracked',terminal);
    assert.equal(sync.canSend('tracked'),false);
    assert.equal(mode([2004]),false);assert.equal(sync.canSend('tracked'),true);
    onData('echo unfinished');assert.equal(sync.canSend('tracked'),false);
    mode([2004]);terminal.buffer.active.type='alternate';assert.equal(sync.canSend('tracked'),false);
});

test('replayed prompt history stays unsafe until a new live prompt boundary', () => {
    let mode;
    const terminal = {
        parser: {registerCsiHandler(_id, fn) { mode = fn; }},
        onData() {},
        buffer: {active: {type: 'normal'}},
        modes: {bracketedPasteMode: true},
    };
    sync.trackTerminal('restored', terminal);
    sync.beginReplay('restored');
    mode([2004]);
    sync.endReplay('restored');
    assert.equal(sync.canSend('restored'), false);
    mode([2004]);
    assert.equal(sync.canSend('restored'), true);
});

test('terminal colour replies preserve readiness but never clear actual input', () => {
    let mode;
    const terminal = {
        parser: {registerCsiHandler(_id, handler) {mode = handler;}}, onData() {},
        buffer: {active: {type: 'normal'}}, modes: {bracketedPasteMode: true},
    };
    const tracked = sync.trackTerminal('colours', terminal);
    const replies = ['\x1b[?1;2c', '\x1b[>0;276;0c',
        '\x1b]10;rgb:ffff/ffff/ffff\x1b\\', '\x1b]11;rgb:0000/0000/0000\x1b\\',
        '\x1b]12;rgb:FF/80/00\x07'];
    try {
        for (const reply of replies) {
            mode([2004]); sync.noteInput('colours', reply);
            assert.equal(sync.canSend('colours'), true);
            sync.noteInput('colours', 'unfinished'); sync.noteInput('colours', reply);
            assert.equal(sync.canSend('colours'), false);
        }
        // Partial/malformed replies, pasted escape strings and any additional
        // user text or Enter must remain input, even if they contain a reply.
        for (const data of ['\x1b]11;rgb:0000/0000/0000', '\x1b]11;rgb:gg/00/00\x07',
            'text' + replies[2], replies[2] + 'text', replies[2] + '\n', replies[2] + '\r',
            '\x1b[200~' + replies[2] + '\x1b[201~']) {
            mode([2004]); sync.noteInput('colours', data);
            assert.equal(sync.canSend('colours'), false);
        }
    } finally { tracked.dispose(); }
});

test('unsupported probes never move Files or write to the shell', () => {
    const h=harness();
    h.requests[0].callback({success:false,reason:'unsupported'});
    assert.deepEqual(h.moves,[]);assert.deepEqual(h.sent,[]);
});

test('a late read-only poll cannot undo a newer folder navigation', () => {
    const h=harness();
    h.controller.navigate('a','/wanted');
    assert.equal(h.requests.length,1);
    h.reply(0,'/stale');assert.deepEqual(h.moves,[]);
    h.reply(1,'/actual');
    assert.deepEqual(h.sent,[['a',"cd -- '/wanted'\r"]]);
});

test('typing while a navigation waits for a background probe cancels the intent', () => {
    const h = harness();
    h.controller.navigate('a', '/wanted');
    h.input();
    h.reply(0);
    assert.equal(h.requests.length, 1);
    assert.deepEqual(h.sent, []);
    assert.deepEqual(h.blocked, ['prompt']);
});

test('OSC locations cannot swallow a folder click during its fresh probe', () => {
    const h = harness(); h.reply(0);
    h.controller.navigate('a', '/wanted');
    h.controller.observe('a', '/tmp');
    h.reply(1);
    assert.deepEqual(h.sent, [['a', "cd -- '/wanted'\r"]]);
});

test('recent OSC data does not delay acknowledgement of an explicit cd by 15 seconds', () => {
    const h = harness({now: () => 1000});
    h.controller.observe('a', '/tmp');
    h.controller.navigate('a', '/wanted');
    h.reply(1);
    assert.equal(Array.from(h.delays.values()).at(-1), 350);
    assert.deepEqual(h.sent, [['a', "cd -- '/wanted'\r"]]);
});

test('an unavailable navigation probe reports the problem without sending delayed input', () => {
    const h = harness(); h.reply(0);
    h.controller.navigate('a', '/wanted');
    h.requests[1].callback({success: false, reason: 'unsupported'});
    assert.deepEqual(h.blocked, ['unavailable']);
    Array.from(h.timers.values()).at(-1)();
    h.reply(2);
    assert.deepEqual(h.sent, []);
});

test('a lost acknowledgement expires instead of blocking every future folder action', () => {
    const h = harness(); h.reply(0);
    h.controller.navigate('a', '/wanted'); h.reply(1);
    Array.from(h.timers.values()).at(-1)(); // Verification probe.
    Array.from(h.timers.values()).at(-1)(); // Its response timeout.
    assert.deepEqual(h.blocked, ['unavailable']);
    h.controller.navigate('a', '/retry');
    assert.equal(h.requests.length, 4);
    h.reply(2, '/late'); // Timed-out reply cannot affect the new request.
    assert.equal(h.sent.length, 1);
    h.reply(3);
    assert.equal(h.sent.length, 2);
});

test('ordinary shells wait for a live prompt after a synchronized directory change', () => {
    let mode;
    const terminal = {
        parser: {registerCsiHandler(_id, handler) {mode = handler;}},
        onData() {}, buffer: {active: {type: 'normal'}},
        modes: {bracketedPasteMode: true},
    };
    const tracked = sync.trackTerminal('a', terminal);
    mode([2004]);
    const sent = [];
    const h = harness({canSend: sync.canSend, inputVersion: undefined,
        sendInput(id, command) {sent.push([id, command]); sync.noteInput(id, command);}});
    try {
        h.reply(0);
        h.controller.navigate('a', '/first');
        h.reply(1);
        assert.equal(sent.length, 1);
        // A prompt hook can still be running after the shell has changed cwd.
        Array.from(h.timers.values()).at(-1)();
        h.reply(2, '/first');
        assert.equal(sync.canSend('a'), false);
        h.controller.navigate('a', '/second');
        assert.equal(h.requests.length, 3);
        assert.equal(sent.length, 1);
        assert.deepEqual(h.blocked, ['pending']);
        // Only a fresh live DEC 2004 prompt signal permits the next command.
        mode([2004]);
        Array.from(h.timers.values()).at(-1)();
        h.reply(3, '/first');
        assert.equal(sync.canSend('a'), true);
        h.controller.navigate('a', '/second');
        h.reply(4, '/first');
        assert.deepEqual(sent.map(entry => entry[1]), ["cd -- '/first'\r", "cd -- '/second'\r"]);
    } finally {
        h.controller.dispose(); tracked.dispose();
    }
});

test('legacy tmux requires integration even after a fresh mode-enable signal', () => {
    let mode, line;
    const terminal = {
        parser: {registerCsiHandler(_id, handler) {mode = handler;}},
        onData() {}, onLineFeed(handler) {line = handler;},
        buffer: {active: {type: 'alternate'}}, modes: {bracketedPasteMode: true},
    };
    const pane = {tmux: true, shell_ready: true};
    const tracked = sync.trackTerminal('legacy', terminal);
    try {
        assert.equal(sync.canSend('legacy', pane), false);
        mode([2004]);
        sync.noteInput('legacy', 'cd /tmp');
        line();
        assert.equal(sync.canSend('legacy', pane), false);
        sync.noteInput('legacy', '\r');
        assert.equal(sync.canSend('legacy', pane), false);
        line();
        assert.equal(sync.canSend('legacy', pane), false);
        mode([2004]);
        assert.equal(sync.canSend('legacy', pane), false);
        assert.equal(sync.canSend('legacy', {...pane, shell_ready: false}), false);
        terminal.modes.bracketedPasteMode = false;
        assert.equal(sync.canSend('legacy', pane), false);
        terminal.modes.bracketedPasteMode = true;
        sync.noteInput('legacy', 'unfinished');
        assert.equal(sync.canSend('legacy', pane), false);
        sync.noteInput('legacy', '\r'); line();
        sync.beginReplay('legacy'); sync.endReplay('legacy');
        assert.equal(sync.canSend('legacy', pane), false);
        sync.noteInput('legacy', '\x1b[200~paste');
        sync.noteInput('legacy', '\r'); line();
        assert.equal(sync.canSend('legacy', pane), false);
        sync.noteInput('legacy', '\x1b[201~');
        assert.equal(sync.canSend('legacy', pane), false);
    } finally { tracked.dispose(); }
});

for (const submit of ['\r', '\n', '\x03']) {
test(`tmux does not treat submission ${JSON.stringify(submit)} and output as a prompt boundary`, () => {
    let mode, line;
    const terminal = {
        parser: {registerCsiHandler(_id, handler) {mode = handler;}},
        onData() {}, onLineFeed(handler) {line = handler;},
        buffer: {active: {type: 'alternate'}}, modes: {bracketedPasteMode: true},
    };
    const pane = {tmux: true, shell_ready: true, bracketed_paste: true};
    const tracked = sync.trackTerminal('manual', terminal);
    try {
        assert.equal(sync.canSend('manual', pane), false); // Unknown reconnect state.
        mode([2004]);
        sync.noteInput('manual', 'pwd');
        line(); // Echo or wrapping a partial input is not a submitted command.
        assert.equal(sync.canSend('manual', pane), false);
        sync.noteInput('manual', submit);
        assert.equal(sync.canSend('manual', pane), false); // No response yet.
        line();
        assert.equal(sync.canSend('manual', {...pane, shell_ready: false}), false);
        assert.equal(sync.canSend('manual', {...pane, bracketed_paste: false}), false);
        assert.equal(sync.canSend('manual', {...pane, bracketed_paste: undefined}), false);
        assert.equal(sync.canSend('manual', {...pane, tmux: false}), false);
        assert.equal(sync.canSend('manual', pane), false); // No new outer DEC 2004.
        sync.noteInput('manual', 'next unfinished');
        assert.equal(sync.canSend('manual', pane), false);
        sync.noteInput('manual', submit);
        sync.beginReplay('manual'); line(); sync.endReplay('manual');
        assert.equal(sync.canSend('manual', pane), false);
        sync.noteInput('manual', submit); line();
        assert.equal(sync.canSend('manual', pane), false); // Output cannot recover after replay.
        mode([2004]);
        assert.equal(sync.canSend('manual', pane), false);
        sync.noteInput('manual', '\x1b[200~paste');
        sync.noteInput('manual', '\r'); line();
        assert.equal(sync.canSend('manual', pane), false);
        sync.noteInput('manual', '\x1b[201~'); line();
        assert.equal(sync.canSend('manual', pane), false);
    } finally { tracked.dispose(); }
});
}

for (const bracketed_paste of [undefined, true]) {
for (const command of ['echo "', 'echo \\', 'cat <<EOF']) {
test(`tmux (${bracketed_paste}) never writes a directory command into continuation input ${JSON.stringify(command)}`, () => {
    let mode, line;
    const terminal = {
        parser: {registerCsiHandler(_id, handler) {mode = handler;}},
        onData() {}, onLineFeed(handler) {line = handler;},
        buffer: {active: {type: 'alternate'}}, modes: {bracketedPasteMode: true},
    };
    const tracked = sync.trackTerminal('a', terminal);
    const pane = {tmux: true, bracketed_paste};
    const h = harness({canSend: sync.canSend, inputVersion: undefined});
    try {
        mode([2004]); h.reply(0, '/tmp', true, 'bash', pane);
        // Keyboard text and Enter arrive as separate events. Combining them
        // would hide the unsafe submitted-line recovery path.
        sync.noteInput('a', command);
        sync.noteInput('a', '\r');
        line(); // Bash prints CRLF and PS2 while still collecting the command.
        h.controller.navigate('a', '/wanted');
        h.reply(1, '/tmp', true, 'bash', pane);
        assert.deepEqual(h.sent, []);
        assert.deepEqual(h.blocked, ['prompt']);
    } finally { h.controller.dispose(); tracked.dispose(); }
});
}
}

for (const bracketed_paste of [undefined, true]) {
test(`tmux (${bracketed_paste}) submission output invalidates navigation probes started before it`, () => {
    let mode, line;
    const terminal = {
        parser: {registerCsiHandler(_id, handler) {mode = handler;}},
        onData() {}, onLineFeed(handler) {line = handler;},
        buffer: {active: {type: 'alternate'}}, modes: {bracketedPasteMode: true},
    };
    const tracked = sync.trackTerminal('a', terminal);
    const pane = {tmux: true, bracketed_paste};
    const h = harness({canSend: sync.canSend, inputVersion: undefined});
    try {
        mode([2004]); h.reply(0, '/tmp', true, 'bash', pane);
        sync.noteInput('a', 'pwd'); sync.noteInput('a', '\r');
        h.controller.navigate('a', '/wanted');
        line();
        h.reply(1, '/tmp', true, 'bash', pane);
        assert.deepEqual(h.sent, []);
        assert.deepEqual(h.blocked, ['prompt']);
        mode([2004]);
        h.controller.navigate('a', '/wanted');
        h.reply(2, '/tmp', true, 'bash', pane);
        assert.deepEqual(h.sent, []);
    } finally { h.controller.dispose(); tracked.dispose(); }
});
}

test('integrated tmux requires a new primary prompt for every submitted line', () => {
    let mode, line;
    const terminal = {parser: {registerCsiHandler(_id, fn) {mode=fn;}}, onData() {},
        onLineFeed(fn) {line=fn;}, modes:{bracketedPasteMode:true}, buffer:{active:{type:'alternate'}}};
    const tracked=sync.trackTerminal('integrated', terminal);
    const pane=(generation, phase='p')=>({tmux:true, shell_ready:true, shell_id:'42',
        prompt:{generation,phase}});
    try {
        mode([2004]);
        sync.observePrompt('integrated', pane(1));
        assert.equal(sync.canSend('integrated', pane(1)), false);
        sync.noteInput('integrated','\r'); line();
        sync.observePrompt('integrated',pane(2));
        assert.equal(sync.canSend('integrated',pane(2)),true);
        sync.noteInput('integrated','cat <<EOF'); sync.noteInput('integrated','\r'); line();
        sync.observePrompt('integrated',pane(3,'c')); mode([2004]);
        assert.equal(sync.canSend('integrated',pane(3,'c')),false);
        sync.noteInput('integrated','EOF'); sync.noteInput('integrated','\r'); line();
        sync.observePrompt('integrated',pane(4));
        assert.equal(sync.canSend('integrated',pane(4)),true);
        // Two fast submissions must not be acknowledged by the first prompt.
        sync.noteInput('integrated','pwd\r'); line();
        sync.noteInput('integrated','echo "'); sync.noteInput('integrated','\r'); line();
        sync.observePrompt('integrated',pane(5));
        assert.equal(sync.canSend('integrated',pane(5)),false);
        sync.observePrompt('integrated',pane(6,'c'));
        assert.equal(sync.canSend('integrated',pane(6,'c')),false);
        sync.beginReplay('integrated'); sync.endReplay('integrated');
        sync.observePrompt('integrated',pane(7));
        assert.equal(sync.canSend('integrated',pane(7)),false);
    } finally {tracked.dispose();}
});


test('fragmented multiline paste cannot borrow an earlier primary prompt', () => {
    let line, localInput;
    const terminal={parser:{registerCsiHandler(){}},onData(fn){localInput=fn;},
        onLineFeed(fn){line=fn;},modes:{bracketedPasteMode:true},buffer:{active:{type:'alternate'}}};
    const tracked=sync.trackTerminal('paste-integration',terminal);
    const pane=generation=>({tmux:true,shell_ready:true,shell_id:'42',prompt:{generation,phase:'p'}});
    try {
        sync.observePrompt('paste-integration',pane(1));
        sync.noteInput('paste-integration','\r'); localInput('\r'); line();
        sync.observePrompt('paste-integration',pane(2));
        assert.equal(sync.canSend('paste-integration',pane(2)),true); // No double count through onData.
        sync.noteInput('paste-integration','\x1b[200~');
        sync.noteInput('paste-integration','pwd\ncat <<EOF');
        sync.noteInput('paste-integration','\x1b[201~');
        sync.noteInput('paste-integration','\r'); line();
        sync.observePrompt('paste-integration',pane(3));
        assert.equal(sync.canSend('paste-integration',pane(3)),false);
    } finally {tracked.dispose();}
});

function promptTerminal() {
    let mode, onData;
    const screen = {row: 4, x: 7, text: 'user:~$'};
    const terminal = {
        parser: {registerCsiHandler(_id, fn) { mode = fn; }},
        onData(fn) { onData = fn; },
        modes: {bracketedPasteMode: true},
        buffer: {active: {type: 'normal', baseY: 0, get cursorY() { return screen.row; }, get cursorX() { return screen.x; },
            getLine: row => (row === screen.row ? {translateToString: () => screen.text} : null)}},
    };
    return {terminal, screen, prompt: () => mode([2004]), type: data => onData(data)};
}

test('after a reload only the server can confirm an empty prompt, and only while nothing was typed here', () => {
    const t = promptTerminal();
    sync.trackTerminal('reloaded', t.terminal);
    sync.beginReplay('reloaded');
    t.prompt();
    sync.endReplay('reloaded');
    assert.equal(sync.canSend('reloaded', {input_idle: false}), false);
    assert.equal(sync.canSend('reloaded', {}), false);
    assert.equal(sync.canSend('reloaded', {input_idle: true}), true);
    // A key typed here may still be on its way to the server: its view no longer decides.
    t.type('x');
    assert.equal(sync.canSend('reloaded', {input_idle: true}), false);
});

test('typing and erasing back to the empty prompt resumes folder sync after a quiet moment', () => {
    const t = promptTerminal();
    const realNow = Date.now;
    let now = 1_000_000;
    Date.now = () => now;
    try {
        sync.trackTerminal('erased', t.terminal);
        t.prompt();
        assert.equal(sync.canSend('erased'), true);
        t.type('l');
        t.screen.x = 8; t.screen.text = 'user:~$ l';
        now += 2000;
        assert.equal(sync.canSend('erased'), false, 'the line still holds input');
        t.type('\x7f');
        // The shell erases with real spaces, which stay on the line.
        t.screen.x = 7; t.screen.text = 'user:~$  ';
        assert.equal(sync.canSend('erased'), false, 'a key this recent may still be echoing');
        now += 1000;
        assert.equal(sync.canSend('erased'), true);
        // The cursor moved elsewhere on the line: not an empty prompt.
        t.screen.x = 3;
        assert.equal(sync.canSend('erased'), false);
        // A submitted line needs the next real prompt.
        t.screen.x = 7;
        sync.noteInput('erased', '\r');
        assert.equal(sync.canSend('erased'), false);
    } finally {
        Date.now = realNow;
    }
});
