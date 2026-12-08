// The page gives up a connection that looks open but brings nothing, and
// only then: a hidden or sleeping page, a slow answer and a server that
// cannot end the old connection must not cause a reconnect.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const {loadShim, connected, tick, FakeWebSocket, ROOT} = require('./support/realtime-harness.js');

// A page with a clock the test drives. sleep() moves the time without
// running timers, as a suspended device does.
function page() {
    let now = 1_000_000;
    let nextId = 1;
    const timers = new Map();
    const target = new EventTarget();
    const doc = new EventTarget();
    doc.visibilityState = 'visible';
    const context = {
        document: doc,
        Date: {now: () => now},
        setTimeout: (fn, delay) => { timers.set(nextId, {fn, at: now + delay}); return nextId++; },
        clearTimeout: id => timers.delete(id),
        addEventListener: target.addEventListener.bind(target),
    };
    context.window = context;
    vm.createContext(context);
    vm.runInContext(fs.readFileSync(path.join(ROOT, 'static/js/realtime-heartbeat.js'), 'utf8'), context);
    const state = {probes: 0, lost: 0, large: false};
    const heartbeat = context.WebSSHRealtimeHeartbeat.create({
        probe: () => { state.probes += 1; },
        lost: () => { state.lost += 1; heartbeat.stop(); },
        largeAnswer: () => state.large,
    });
    return {
        heartbeat, state,
        run(seconds) {
            const end = now + seconds * 1000;
            for (;;) {
                const due = [...timers].filter(([, timer]) => timer.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
                if (!due) break;
                timers.delete(due[0]);
                now = Math.max(now, due[1].at);
                due[1].fn();
            }
            now = Math.max(now, end);
        },
        sleep(seconds) { now += seconds * 1000; },
        online() { target.dispatchEvent(new Event('online')); },
        show(visible) {
            doc.visibilityState = visible ? 'visible' : 'hidden';
            doc.dispatchEvent(new Event('visibilitychange'));
        },
    };
}

test('a quiet connection is asked and given up without an answer', () => {
    const p = page();
    p.heartbeat.start();
    p.run(24);
    assert.equal(p.state.probes, 0);
    p.run(2);
    assert.equal(p.state.probes, 1);
    p.run(13);
    assert.equal(p.state.lost, 0, 'the server itself allows 10 s');
    p.run(2);
    assert.equal(p.state.lost, 1);
});

test('input without any frame is checked soon, echoed input is not', () => {
    const p = page();
    p.heartbeat.start();
    p.heartbeat.input();
    p.heartbeat.frame();
    p.run(5);
    assert.equal(p.state.probes, 0);
    p.heartbeat.input();
    p.run(2);
    p.heartbeat.input();
    assert.equal(p.heartbeat.unanswered, true);
    p.run(1.5);
    assert.equal(p.state.probes, 1, 'more typing does not postpone the check');
    p.run(15);
    assert.equal(p.state.lost, 1);
});

test('any frame keeps the connection, however late the answer is', () => {
    const p = page();
    p.heartbeat.start();
    for (let i = 0; i < 20; i += 1) {
        p.heartbeat.input();
        p.run(14);
        p.heartbeat.frame();
        assert.equal(p.heartbeat.unanswered, false);
    }
    assert.equal(p.state.lost, 0);
});

test('a large file answer gets more time', () => {
    const p = page();
    p.heartbeat.start();
    p.state.large = true;
    p.heartbeat.input();
    p.run(45);
    assert.equal(p.state.lost, 0);
    p.run(5);
    assert.equal(p.state.lost, 1);
});

test('a hidden page decides nothing and asks once when it is visible again', () => {
    const p = page();
    p.heartbeat.start();
    p.heartbeat.input();
    p.run(10);
    assert.equal(p.state.probes, 1);
    p.show(false);
    p.heartbeat.input();
    p.run(3600);
    assert.deepEqual([p.state.probes, p.state.lost], [1, 0]);
    p.show(true);
    assert.equal(p.state.probes, 2);
    p.run(14);
    assert.equal(p.state.lost, 0, 'the full waiting time starts again');
    p.heartbeat.frame();
    p.run(20);
    assert.equal(p.state.lost, 0);
});

test('a connection opened in a hidden page is checked once it is shown', () => {
    const p = page();
    p.show(false);
    p.heartbeat.start();
    p.run(600);
    assert.equal(p.state.probes, 0);
    p.show(true);
    assert.equal(p.state.probes, 1);
});

test('time spent asleep or throttled does not count', () => {
    const p = page();
    p.heartbeat.start();
    p.heartbeat.input();
    p.run(16);
    for (let i = 0; i < 5; i += 1) {
        p.sleep(60);
        p.run(0);
        assert.equal(p.state.lost, 0);
    }
    p.run(14);
    assert.equal(p.state.lost, 0);
    p.run(2);
    assert.equal(p.state.lost, 1);
});

test('coming back online asks at once', () => {
    const p = page();
    p.heartbeat.start();
    p.run(5);
    p.online();
    assert.equal(p.state.probes, 1);
});

const FAST = {heartbeat: {quiet: 20, afterInput: 10, step: 10, steps: 2, late: 10000}, reconnectionDelay: 1};

function hello(ws, id, extra = {replaces: true}) {
    ws.accept();
    ws.serverSend('hello', {user: {username: 'alice'}, schema: 1, restorable: [], connection_id: id, ...extra});
}

test('the page leaves a dead connection and names it on the next one', async () => {
    const window = loadShim();
    const socket = window.io({autoConnect: false, randomizationFactor: 0, ...FAST});
    const reasons = [];
    socket.on('disconnect', reason => reasons.push(reason));
    socket.connect();
    const first = FakeWebSocket.instances.at(-1);
    assert.equal(first.url, 'ws://webssh.test/ws');
    hello(first, 'conn/1');
    first.close = () => {}; // a dead path: no close event follows
    await tick(120);
    assert.ok(first.requests('session.keepalive').at(-1).id, 'the request asks for an answer');
    assert.deepEqual(reasons, ['transport close']);
    const second = FakeWebSocket.instances.at(-1);
    assert.equal(second.url, 'ws://webssh.test/ws?replaces=conn%2F1');

    // An attempt without hello keeps the name.
    second.serverClose(1006);
    await tick(30);
    const third = FakeWebSocket.instances.at(-1);
    assert.equal(third.url, 'ws://webssh.test/ws?replaces=conn%2F1');
    hello(third, 'conn-3');
    first.output(1, 1, 'late');
    assert.equal(socket.id, 'conn-3');
    socket.disconnect();
});

test('without the takeover on the server a quiet connection is kept', async () => {
    const window = loadShim();
    const socket = window.io({autoConnect: false, randomizationFactor: 0, ...FAST});
    socket.connect();
    const ws = FakeWebSocket.instances.at(-1);
    hello(ws, 'conn-1', {});
    await tick(120);
    assert.equal(socket.connected, true);
    assert.equal(ws.requests('session.keepalive').length, 0);
    socket.disconnect();
});

test('the next connect says whether the last input is uncertain', async () => {
    const window = loadShim();
    const {socket, ws} = await connected(window);
    const seen = [];
    socket.on('connect', () => seen.push(socket.inputUncertain));
    socket.emit('ssh_connect', {host: 'h', port: 22, username: 'u', password: 'p', client_request_id: 'r1'});
    ws.reply(ws.lastRequest('terminal.open').id, {session_id: 's1', info: {session_id: 's1'}});
    await tick();
    socket.emit('ssh_input', {session_id: 's1', data: 'ls\r'});
    ws.serverClose(1006);
    await tick(30);
    const next = FakeWebSocket.instances.at(-1);
    next.hello();
    assert.deepEqual(seen, [true]);
    next.serverClose(1006);
    await tick(30);
    FakeWebSocket.instances.at(-1).hello();
    assert.deepEqual(seen, [true, false]);
    socket.disconnect();
});
