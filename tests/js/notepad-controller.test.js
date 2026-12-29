const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');
const {create} = require('../../static/js/notepad-controller');

function harness(options = {}) {
    const timers = new Map();
    const handlers = {};
    const requests = [];
    const state = {text: '', status: ''};
    let next = 0;
    const socket = {connected: true, on: (name, handler) => { handlers[name] = handler; },
        emit: (name, payload, ack) => requests.push({name, payload, ack})};
    const controller = create({...options, socket, read: () => state.text,
        write: value => { state.text = value; }, status: value => { state.status = value; },
        setTimeout: (fn, ms) => { const id = ++next; timers.set(id, {fn, ms}); return id; },
        clearTimeout: id => timers.delete(id)});
    return {controller, state, socket, requests,
        edit(text) { state.text = text; controller.changed(); },
        disconnect() { socket.connected = false; handlers.disconnect(); },
        tick(ms) { for (const [id, timer] of [...timers]) if (timer.ms === ms) {timers.delete(id); timer.fn();} },
    };
}

test('waits for successful persistence acknowledgement before saying saved', () => {
    const h = harness();
    h.edit('note'); h.tick(300);
    assert.equal(h.state.status, 'saving');
    assert.equal(h.controller.hasUnsaved(), true);
    h.requests[0].ack({success: false});
    assert.equal(h.state.status, 'failed');
    assert.equal(h.controller.hasUnsaved(), true);
    h.tick(300); h.tick(10000);
    assert.equal(h.requests.length, 1);
    h.edit('retry'); h.tick(300); h.requests[1].ack({success: true});
    assert.equal(h.state.status, 'saved');
    assert.equal(h.controller.hasUnsaved(), false);
});

test('keeps offline edits through reconnect reads and ignores stale acknowledgements', () => {
    const h = harness();
    h.edit('first'); h.tick(300); h.disconnect();
    h.edit('offline'); h.tick(300);
    assert.equal(h.requests.length, 1);
    assert.equal(h.state.status, 'offline');
    h.controller.receive('old server note');
    assert.equal(h.state.text, 'offline');
    h.socket.connected = true; h.controller.reconnect();
    h.requests[0].ack({success: true});
    assert.equal(h.controller.hasUnsaved(), true);
    assert.equal(h.requests[1].payload.text, 'offline');
    h.requests[1].ack({success: true});
    h.controller.receive('late old read');
    assert.equal(h.state.text, 'offline');
    assert.equal(h.state.status, 'saved');
});

test('serializes edits made while a save is pending', () => {
    const h = harness();
    h.edit('one'); h.tick(300); h.edit('two'); h.tick(300);
    assert.equal(h.requests.length, 1);
    h.requests[0].ack({success: true});
    assert.equal(h.requests.length, 2);
    assert.equal(h.requests[1].payload.text, 'two');
    assert.equal(h.state.status, 'saving');
    h.requests[1].ack({success: true});
    assert.equal(h.state.status, 'saved');
});

test('timeout leaves the note dirty and late acknowledgement cannot clear newer edits', () => {
    const h = harness();
    h.edit('one'); h.tick(300); h.tick(10000);
    assert.equal(h.state.status, 'failed');
    h.edit('two'); h.tick(300); h.requests[0].ack({success: true});
    assert.equal(h.controller.hasUnsaved(), true);
    assert.equal(h.state.status, 'saving');
});

for (const outcome of ['failure', 'timeout']) {
    test(`saves queued edits after ${outcome} without retrying an unchanged revision`, () => {
        const h = harness();
        h.edit('one'); h.tick(300);
        h.edit('two'); h.tick(300);
        h.edit('latest'); h.tick(300);
        assert.equal(h.requests.length, 1);
        if (outcome === 'failure') h.requests[0].ack({success: false});
        else h.tick(10000);
        assert.equal(h.requests.length, 2);
        assert.equal(h.requests[1].payload.text, 'latest');
        assert.equal(h.state.status, 'saving');
        assert.equal(h.controller.hasUnsaved(), true);
        h.requests[0].ack({success: true});
        assert.equal(h.controller.hasUnsaved(), true);
        h.requests[1].ack({success: true});
        assert.equal(h.state.status, 'saved');
        assert.equal(h.controller.hasUnsaved(), false);
        h.tick(300); h.tick(10000);
        assert.equal(h.requests.length, 2);
    });
}

test('does not automatically retry a timed out unchanged revision', () => {
    const h = harness();
    h.edit('one'); h.tick(300); h.tick(10000);
    h.tick(300); h.tick(10000);
    assert.equal(h.requests.length, 1);
    assert.equal(h.state.status, 'failed');
    assert.equal(h.controller.hasUnsaved(), true);
});

test('checks the server character limit without rejecting valid non-BMP text', () => {
    const h = harness();
    h.edit('😀'.repeat(100001)); h.tick(300);
    assert.equal(h.requests.length, 0);
    assert.equal(h.state.status, 'tooLarge');
    h.edit('😀'.repeat(100000)); h.tick(300);
    assert.equal(h.requests.length, 1);
});

test('manual retry preserves the text and serializes repeated requests', () => {
    const h = harness();
    h.edit('unchanged note'); h.tick(300);
    h.requests[0].ack({success:false});
    h.controller.retry(); h.controller.retry();
    assert.equal(h.requests.length,2);
    assert.equal(h.requests[1].payload.text,'unchanged note');
    assert.equal(h.state.text,'unchanged note');
    h.requests[1].ack({success:true});
    h.controller.retry();
    assert.equal(h.requests.length,2);
    assert.equal(h.controller.hasUnsaved(),false);
});

test('retry after timeout ignores the old acknowledgement and waits while offline', () => {
    const h = harness();
    h.edit('retain me'); h.tick(300); h.tick(10000);
    h.disconnect(); h.controller.retry();
    assert.equal(h.requests.length,1);
    assert.equal(h.state.status,'offline');
    h.socket.connected=true; h.controller.reconnect();
    h.requests[0].ack({success:true});
    assert.equal(h.controller.hasUnsaved(),true);
    assert.equal(h.state.status,'saving');
    h.requests[1].ack({success:true});
    assert.equal(h.controller.hasUnsaved(),false);
});

test('saves against the revision of the text it shows and keeps the draft on a conflict', () => {
    const h = harness();
    h.controller.receive('stored', 4);
    assert.equal(h.state.text, 'stored');
    h.edit('stored + mine'); h.tick(300);
    assert.deepEqual(h.requests[0].payload, {text: 'stored + mine', revision: 4});
    h.requests[0].ack({success: true, revision: 5});
    h.edit('stored + mine + more'); h.tick(300);
    assert.deepEqual(h.requests[1].payload, {text: 'stored + mine + more', revision: 5});
    h.requests[1].ack({success: false, code: 'EDIT_CONFLICT'});
    assert.equal(h.state.status, 'conflict');
    assert.equal(h.state.text, 'stored + mine + more');
    assert.equal(h.controller.hasUnsaved(), true);
    // Autosave, reconnects and retries send nothing while the conflict is open.
    h.edit('stored + mine + even more'); h.tick(300);
    h.controller.retry(); h.controller.reconnect();
    assert.equal(h.requests.length, 2);
    assert.equal(h.state.status, 'conflict');
    // A reconnect read does not replace the draft or move its base.
    h.controller.receive('from another page', 9);
    assert.equal(h.state.text, 'stored + mine + even more');
    assert.equal(h.controller.hasUnsaved(), true);
});

test('discard loads the stored note and its revision', () => {
    const h = harness();
    h.controller.receive('stored', 1);
    h.edit('mine'); h.tick(300);
    h.requests[0].ack({success: false, code: 'EDIT_CONFLICT'});
    h.controller.discard();
    assert.equal(h.requests[1].name, 'get_notepad');
    assert.equal(h.state.text, 'mine', 'the draft stays until the stored note arrives');
    h.controller.receive('from another page', 2);
    assert.equal(h.state.text, 'from another page');
    assert.equal(h.state.status, 'saved');
    assert.equal(h.controller.hasUnsaved(), false);
    h.edit('from another page + mine'); h.tick(300);
    assert.deepEqual(h.requests[2].payload, {text: 'from another page + mine', revision: 2});
});

test('a read whose text is not applied does not change the base revision', () => {
    const h = harness();
    h.controller.receive('stored', 3);
    h.edit('mine'); h.disconnect();
    h.controller.receive('newer elsewhere', 7);
    h.socket.connected = true; h.controller.reconnect();
    assert.deepEqual(h.requests.map(request => request.payload), [{text: 'mine', revision: 3}]);
    assert.equal(h.state.text, 'mine');
});

test('a late answer to its own timed out save does not end in a conflict', () => {
    const h = harness();
    h.controller.receive('', 0);
    h.edit('one'); h.tick(300); h.tick(10000);
    assert.equal(h.state.status, 'failed');
    h.controller.retry();
    assert.deepEqual(h.requests[1].payload, {text: 'one', revision: 0});
    h.requests[0].ack({success: true, revision: 1});
    h.requests[1].ack({success: false, code: 'EDIT_CONFLICT'});
    assert.deepEqual(h.requests[2].payload, {text: 'one', revision: 1});
    h.requests[2].ack({success: true, revision: 2});
    assert.equal(h.state.status, 'saved');
    assert.equal(h.controller.hasUnsaved(), false);
});

test('a late answer to its own timed out clear does not end in a conflict', () => {
    const h = harness();
    h.controller.receive('note', 5);
    h.edit(''); h.tick(300); h.tick(10000);
    assert.equal(h.state.status, 'failed');
    h.controller.retry();
    assert.deepEqual(h.requests[1].payload, {text: '', revision: 5});
    h.requests[0].ack({success: true, revision: 0});
    h.requests[1].ack({success: false, code: 'EDIT_CONFLICT'});
    assert.deepEqual(h.requests[2].payload, {text: '', revision: 0});
    h.requests[2].ack({success: true, revision: 0});
    assert.equal(h.state.status, 'saved');
    assert.equal(h.controller.hasUnsaved(), false);
});

test('saves without a revision when the server does not send one', () => {
    const h = harness();
    h.controller.receive('stored');
    h.edit('mine'); h.tick(300);
    assert.deepEqual(h.requests[0].payload, {text: 'mine'});
});

test('retries once without revision when the server refuses the member, for that connection', () => {
    const h = harness();
    h.controller.receive('stored', 2);
    h.edit('mine'); h.tick(300);
    assert.deepEqual(h.requests[0].payload, {text: 'mine', revision: 2});
    // The answer of a server that rejects unknown members.
    h.requests[0].ack({success: false, code: 'invalid_request', error: 'invalid payload'});
    assert.deepEqual(h.requests[1].payload, {text: 'mine'});
    assert.equal(h.state.text, 'mine');
    assert.equal(h.state.status, 'saving');
    h.requests[1].ack({success: true});
    assert.equal(h.state.status, 'saved');
    assert.equal(h.controller.hasUnsaved(), false);
    h.edit('mine, later'); h.tick(300);
    assert.deepEqual(h.requests[2].payload, {text: 'mine, later'});
    h.requests[2].ack({success: false, code: 'invalid_request', error: 'invalid payload'});
    assert.equal(h.requests.length, 3, 'a save without revision is not retried');
    assert.equal(h.state.status, 'failed');
    assert.equal(h.state.text, 'mine, later');
    // A new connection may reach an updated server again.
    h.disconnect(); h.socket.connected = true;
    h.controller.receive('mine, later', 6);
    h.controller.reconnect();
    assert.deepEqual(h.requests[3].payload, {text: 'mine, later'}, 'the base of an unapplied read is not taken');
});

test('a draft written before the first read never replaces an unseen note', () => {
    const h = harness({readFirst: true});
    h.edit('typed early'); h.tick(300);
    assert.deepEqual(h.requests.map(request => request.name), ['get_notepad']);
    h.controller.receive('from another page', 7);
    assert.equal(h.state.status, 'conflict');
    assert.equal(h.state.text, 'typed early');
    h.edit('typed early, more'); h.tick(300);
    assert.equal(h.requests.length, 1);
    h.controller.discard();
    h.controller.receive('from another page', 7);
    assert.equal(h.state.text, 'from another page');
    assert.equal(h.state.status, 'saved');
});

test('a draft written before the first read is saved when no note is stored', () => {
    const h = harness({readFirst: true});
    h.controller.load();
    h.edit('first note'); h.tick(300);
    assert.equal(h.requests.length, 1, 'the save waits for the read that is under way');
    h.controller.receive('', 0);
    assert.deepEqual(h.requests[1].payload, {text: 'first note', revision: 0});
    h.requests[1].ack({success: true, revision: 1});
    assert.equal(h.state.status, 'saved');
});

test('an unanswered first read ends as a failed save that can be retried', () => {
    const h = harness({readFirst: true});
    h.edit('draft'); h.tick(300); h.tick(10000);
    assert.equal(h.state.status, 'failed');
    h.controller.retry();
    assert.deepEqual(h.requests.map(request => request.name), ['get_notepad', 'get_notepad']);
    h.disconnect();
    h.socket.connected = true; h.controller.load(); h.controller.reconnect();
    assert.equal(h.requests.length, 3);
});

test('a resumed draft is saved against the revision it was based on', () => {
    const h = harness({readFirst: true});
    h.controller.resume(4);
    h.edit('stored + mine');
    h.controller.load(); h.controller.reconnect();
    assert.deepEqual(h.requests[1].payload, {text: 'stored + mine', revision: 4});
    h.controller.receive('from another page', 5);
    h.requests[1].ack({success: false, code: 'EDIT_CONFLICT'});
    assert.equal(h.state.status, 'conflict');
    assert.equal(h.state.text, 'stored + mine');
});

test('a draft that was stored before a new sign-in is no conflict with itself', () => {
    const h = harness({readFirst: true});
    h.controller.resume(4);
    h.edit('mine');
    h.controller.load(); h.controller.reconnect();
    h.controller.receive('mine', 5);
    h.requests[1].ack({success: false, code: 'EDIT_CONFLICT'});
    assert.deepEqual(h.requests[2].payload, {text: 'mine', revision: 5});
    h.requests[2].ack({success: true, revision: 5});
    assert.equal(h.state.status, 'saved');
});

test('a save whose answer was lost with the connection is no conflict with itself', () => {
    const h = harness();
    h.controller.receive('', 0);
    h.edit('mine'); h.tick(300); h.disconnect();
    h.socket.connected = true; h.controller.reconnect();
    h.requests[1].ack({success: false, code: 'EDIT_CONFLICT'});
    assert.equal(h.state.status, 'conflict');
    h.controller.receive('mine', 1);
    assert.deepEqual(h.requests[2].payload, {text: 'mine', revision: 1});
    h.requests[2].ack({success: true, revision: 1});
    assert.equal(h.state.status, 'saved');
    // A read sent earlier that arrives late does not take the base back.
    h.edit('more'); h.tick(300); h.requests[3].ack({success: true, revision: 2});
    h.edit('mine'); h.tick(300); h.requests[4].ack({success: true, revision: 3});
    h.controller.receive('mine', 1);
    h.edit('last'); h.tick(300);
    assert.deepEqual(h.requests[5].payload, {text: 'last', revision: 3});
});

test('the page reads the stored note before it saves', () => {
    const source = fs.readFileSync(require.resolve('../../static/js/app.js'), 'utf8').replace(/\r\n/g, '\n');
    const start = source.indexOf('    function setupNotepad() {');
    const setup = source.slice(start, source.indexOf('\n    }\n', start) + 6);
    const events = [];
    const note = {value: '', listeners: {}, addEventListener(name, fn) { this.listeners[name] = fn; }};
    const window = {NotepadController: {create: options => create({...options, setTimeout: fn => fn(), clearTimeout() {}})},
        socket: {connected: true, on() {}, emit: name => events.push(name)}, i18n: {t: key => key}, addEventListener() {}};
    vm.runInNewContext(`${setup}\nsetupNotepad();`, {window,
        document: {getElementById: id => (id === 'sessionNotepad' ? note : null)}});
    note.value = 'typed early';
    note.listeners.input();
    assert.ok(events.includes('get_notepad'));
    assert.ok(!events.includes('save_notepad'));
});
