// After the server restarted (or ended a session while the page was
// disconnected), the hello of the new connection no longer lists the
// session. The page must learn that the tab has no stream behind it;
// otherwise it keeps showing it as connected and drops every keystroke.
const assert = require('node:assert/strict');
const test = require('node:test');
const {loadShim, connected, tick, FakeWebSocket} = require('./support/realtime-harness.js');

const INFO = {
    session_id: 'sess-1', host: 'h.test', port: 22, username: 'u', auth_type: 'password',
    key_id: '', profile_id: '', via_jump: '', jump_host_id: '', socks_proxy_id: '', via_socks: false,
    reconnect_route_known: true, use_tmux: false, tmux_session_name: '', display_name: '',
    last_seq: 0,
};

async function openTerminal(socket, ws, id) {
    socket.emit('ssh_connect', {host: 'h.test', port: '22', username: 'u', auth_type: 'password', password: 'pw', client_request_id: `req_${id}`});
    const open = ws.requests('terminal.open').at(-1);
    ws.reply(open.id, {session_id: id, info: {...INFO, session_id: id}});
    await tick();
}

test('a session missing from the hello after a reconnect is reported as disconnected', async () => {
    const window = loadShim();
    const {socket, ws} = await connected(window);
    const ended = [];
    const codes = [];
    socket.on('ssh_disconnected', data => { ended.push(data.session_id); codes.push(data.reason_code); });
    socket.emit('ssh_connect', {host: 'h.test', port: '22', username: 'u', auth_type: 'password', password: 'pw', client_request_id: 'req_1'});
    const open = ws.requests('terminal.open').at(-1);
    ws.reply(open.id, {session_id: 'sess-1', info: INFO});
    await tick();

    // The server restarts: the connection drops, the page reconnects and
    // the new server knows no session.
    ws.close(1006, '');
    await tick(50);
    const next = FakeWebSocket.instances.at(-1);
    assert.notEqual(next, ws, 'the page reconnects');
    next.hello([]);
    await tick(60);

    const acks = [];
    socket.emit('ssh_input', {session_id: 'sess-1', data: 'ls\n'}, r => acks.push(r));
    await tick();
    assert.deepEqual(ended, ['sess-1'], 'the tab must not stay connected without a server session');
    assert.deepEqual(codes, ['not_restored'], 'the page can name the reason in its language');
    socket.disconnect();
});

test('a session listed in the hello is reattached and not reported', async () => {
    const window = loadShim();
    const {socket, ws} = await connected(window);
    const ended = [];
    socket.on('ssh_disconnected', data => ended.push(data.session_id));
    await openTerminal(socket, ws, 'sess-1');
    await openTerminal(socket, ws, 'sess-2');

    ws.close(1006, '');
    await tick(50);
    const next = FakeWebSocket.instances.at(-1);
    next.hello([{...INFO, session_id: 'sess-1'}]);
    await tick();
    const attach = next.requests('terminal.attach').at(-1);
    assert.equal(attach.p.session_id, 'sess-1');
    next.reply(attach.id, {ch: attach.p.ch, session_id: 'sess-1', seq: 0, full: true});
    await tick(60);
    assert.deepEqual(ended, ['sess-2']);

    // The reattached session is reported only if a later hello misses it.
    next.close(1006, '');
    await tick(50);
    FakeWebSocket.instances.at(-1).hello([]);
    await tick(60);
    assert.deepEqual(ended, ['sess-2', 'sess-1']);
    socket.disconnect();
});

test('a session closed before the connection dropped is not reported again', async () => {
    const window = loadShim();
    const {socket, ws} = await connected(window);
    const ended = [];
    socket.on('ssh_disconnected', data => ended.push(data.session_id));
    await openTerminal(socket, ws, 'sess-1');
    ws.serverSend('terminal.closed', {session_id: 'sess-1', reason: 'Connection closed'});
    await tick();
    assert.deepEqual(ended, ['sess-1']);

    ws.close(1006, '');
    await tick(50);
    FakeWebSocket.instances.at(-1).hello([]);
    await tick(60);
    assert.deepEqual(ended, ['sess-1']);
    socket.disconnect();
});
