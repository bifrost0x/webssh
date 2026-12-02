// Drives the native service for tests/native/check.sh over HTTP and the
// realtime endpoint, as a browser behind a TLS proxy would: signs in,
// opens an SSH terminal and runs a command in it, opens a Quick SFTP
// connection and creates a file. Node's own fetch and WebSocket only.
//
//   node tests/native/drive.mjs
//
// Environment: BASE (http://address:port), PUBLIC_HOST (the name of
// CORS_ORIGINS), ADMIN, PASSWORD, TARGET_HOST, TARGET_USER,
// TARGET_PASSWORD, TARGET_FINGERPRINT (SHA256:... of the target's host key),
// EXPECT_PROMPT (1: the host key is new, 0: it was trusted before),
// FILE_NAME (created in the target user's home).
import wire from '../../static/js/realtime-wire.js';

const env = name => {
    const v = process.env[name];
    if (!v) throw new Error(`${name} is not set`);
    return v;
};
const BASE = env('BASE');
const PUBLIC_HOST = env('PUBLIC_HOST');
const proxied = { 'X-Forwarded-Proto': 'https', 'X-Forwarded-Host': PUBLIC_HOST, Origin: `https://${PUBLIC_HOST}` };

let failed = 0;
const check = (name, ok, detail = '') => {
    console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${ok || !detail ? '' : ` (${detail})`}`);
    if (!ok) failed++;
    return ok;
};

const cookies = new Map();
const cookieHeader = () => [...cookies].map(([k, v]) => `${k}=${v}`).join('; ');

async function request(path, { method = 'GET', form, csrf } = {}) {
    const headers = { ...proxied, Cookie: cookieHeader() };
    let body;
    if (form) {
        headers['Content-Type'] = 'application/x-www-form-urlencoded';
        body = new URLSearchParams(form).toString();
    }
    if (csrf) headers['X-CSRFToken'] = csrf;
    const res = await fetch(BASE + path, { method, headers, body, redirect: 'manual' });
    for (const c of res.headers.getSetCookie()) {
        const [pair] = c.split(';');
        const i = pair.indexOf('=');
        cookies.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
    }
    return res;
}

async function pageToken(path) {
    const res = await request(path);
    const html = await res.text();
    const m = html.match(/name="csrf-token" content="([^"]+)"/) || html.match(/name="csrf_token" value="([^"]+)"/);
    if (!m) throw new Error(`no CSRF token on ${path} (${res.status})`);
    return m[1];
}

async function login() {
    const csrf = await pageToken('/login');
    const res = await request('/login', { method: 'POST', csrf,
        form: { username: env('ADMIN'), password: env('PASSWORD'), csrf_token: csrf } });
    if (res.status !== 302 && res.status !== 303) throw new Error(`sign-in answered ${res.status}`);
    await pageToken('/');
}

// One realtime connection: requests with results, events by type, and the
// output of terminal channels.
class Realtime {
    constructor() {
        this.pending = new Map();
        this.waiters = [];
        this.events = [];
        this.output = new Map();
        this.next = 0;
    }

    open() {
        const url = BASE.replace(/^http/, 'ws') + '/ws';
        this.ws = new WebSocket(url, { protocols: [wire.SUBPROTOCOL], headers: { ...proxied, Cookie: cookieHeader() } });
        this.ws.binaryType = 'arraybuffer';
        this.ws.onmessage = event => this.receive(event.data);
        this.closed = new Promise(resolve => { this.ws.onclose = e => resolve(e); });
        return this.event('hello', () => true, 15_000);
    }

    receive(data) {
        if (typeof data !== 'string') {
            const frame = wire.decodeFrame(data);
            if (!frame) return;
            const text = (this.output.get(frame.channel) || '') + Buffer.from(frame.data).toString('utf8');
            this.output.set(frame.channel, text);
            this.ws.send(wire.encodeAck(frame.channel, frame.seq));
            this.wake();
            return;
        }
        const msg = wire.decodeEnvelope(data);
        if (!msg) return;
        if (msg.type === 'result' && this.pending.has(msg.id)) {
            this.pending.get(msg.id)(msg.payload);
            this.pending.delete(msg.id);
            return;
        }
        this.events.push(msg);
        this.onEvent?.(msg);
        this.wake();
    }

    wake() {
        for (const w of [...this.waiters]) w();
    }

    until(test, within, what) {
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                this.waiters = this.waiters.filter(w => w !== poll);
                reject(new Error(`timed out waiting for ${what}`));
            }, within);
            const poll = () => {
                const value = test();
                if (value === undefined) return;
                clearTimeout(timer);
                this.waiters = this.waiters.filter(w => w !== poll);
                resolve(value);
            };
            this.waiters.push(poll);
            poll();
        });
    }

    event(type, match, within = 30_000) {
        return this.until(() => this.events.find(e => e.type === type && match(e.payload))?.payload, within, type);
    }

    request(type, payload, within = 60_000) {
        const id = `n${++this.next}`;
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error(`no result for ${type}`)), within);
            this.pending.set(id, result => { clearTimeout(timer); resolve(result); });
            this.ws.send(wire.encodeEnvelope(type, payload, id));
        });
    }

    send(type, payload) {
        this.ws.send(wire.encodeEnvelope(type, payload, `n${++this.next}`));
    }
}

const target = () => ({ host: env('TARGET_HOST'), port: 22, username: env('TARGET_USER'),
    auth_type: 'password', password: env('TARGET_PASSWORD') });

async function main() {
    await login();
    check('sign-in through the proxy headers', cookies.size > 0);

    const rt = new Realtime();
    const hello = await rt.open();
    check('the realtime connection says hello', hello?.user?.username === env('ADMIN'), JSON.stringify(hello));

    // Host key prompts are answered only for the expected key.
    const prompts = [];
    rt.onEvent = msg => {
        if (msg.type === 'prompt.host_key') {
            prompts.push(msg.payload);
            rt.send('prompt.answer', { prompt_id: msg.payload.prompt_id, kind: 'host_key',
                accepted: msg.payload.fingerprint === env('TARGET_FINGERPRINT') });
        } else if (msg.type === 'prompt.banner') {
            rt.send('prompt.answer', { prompt_id: msg.payload.prompt_id, kind: 'banner', accepted: true });
        }
    };

    const opened = await rt.request('terminal.open', { ch: 1, request_id: 'native-terminal', cols: 80, rows: 24, target: target() });
    check('the SSH terminal opens', opened.ok === true, JSON.stringify(opened.err));
    // The first connection asks to trust the key; it is kept in DATA_DIR,
    // so after a restart no prompt appears.
    const expected = Number(env('EXPECT_PROMPT'));
    check(expected ? 'the host key prompt shows the key of the target' : 'the trusted host key was kept',
        prompts.length === expected && prompts.every(p => p.fingerprint === env('TARGET_FINGERPRINT')), JSON.stringify(prompts));
    const sessionId = opened.p?.session_id || opened.p?.info?.session_id;
    if (opened.ok) {
        const marker = `native-${process.pid}`;
        rt.ws.send(wire.encodeInput(1, 1, new TextEncoder().encode(`echo "$(id -un)-${marker}"\n`), false));
        const seen = await rt.until(() => (rt.output.get(1) || '').includes(`${env('TARGET_USER')}-${marker}`) || undefined,
            20_000, 'terminal output').catch(() => false);
        check('a command runs in the terminal', seen === true, JSON.stringify((rt.output.get(1) || '').slice(-300)));
        const closed = await rt.request('terminal.close', { session_id: sessionId });
        check('the terminal closes', closed.ok === true, JSON.stringify(closed.err));
    }

    const quick = await rt.request('files.quick.open', { ...target(), client_request_id: 'native-sftp' });
    check('the Quick SFTP connection opens', quick.ok === true, JSON.stringify(quick.err));
    if (quick.ok) {
        const source = quick.p.file_source.source_id;
        const home = await rt.request('files.home', { source_id: source, request_id: 'native-home' });
        const dir = home.p?.path || `/home/${env('TARGET_USER')}`;
        const created = await rt.request('files.create', { source_id: source, request_id: 'native-create',
            parent_path: dir, name: env('FILE_NAME') });
        check('a file is created over SFTP', created.ok === true, JSON.stringify(created.err));
        const closed = await rt.request('files.quick.close', { connection_id: quick.p.connection_id });
        check('the Quick SFTP connection closes', closed.ok === true, JSON.stringify(closed.err));
    }
    rt.ws.close();
}

try {
    await main();
} catch (e) {
    check('the driver ran to the end', false, e.message);
}
process.exit(failed ? 1 : 0);
