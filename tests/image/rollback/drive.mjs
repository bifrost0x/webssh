// Drives one release over HTTP for tests/image/rollback.sh: signs in,
// creates or checks the data of the round trip and runs automation. It
// uses only Node's own fetch, so the check needs no browser.
//
//   node drive.mjs <phase> <state.json>
//
// Environment: BASE (http://127.0.0.1:port), ADMIN, PASSWORD, TARGET_HOST,
// TARGET_USER, TARGET_PASSWORD, TARGET_KEY (host key line without host).
import { readFileSync, writeFileSync, existsSync } from 'node:fs';

const [phase, stateFile] = process.argv.slice(2);
const env = name => {
    const v = process.env[name];
    if (!v) throw new Error(`${name} is not set`);
    return v;
};
const BASE = env('BASE');
const state = existsSync(stateFile) ? JSON.parse(readFileSync(stateFile, 'utf8')) : {};
const save = () => writeFileSync(stateFile, JSON.stringify(state, null, 2));

let failed = 0;
const check = (name, ok, detail = '') => {
    console.log(`${ok ? 'PASS' : 'FAIL'} ${phase}: ${name}${ok || !detail ? '' : ` (${detail})`}`);
    if (!ok) failed++;
};
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

// The browser of this check: cookies, the CSRF token of the page, and the
// headers a TLS proxy in front of WebSSH would add (TRUSTED_PROXIES=1).
const cookies = new Map();
let csrf = '';
const origin = new URL(BASE);
const proxied = { 'X-Forwarded-Proto': 'https', 'X-Forwarded-Host': origin.host, Origin: `https://${origin.host}` };

async function request(path, { method = 'GET', body, form, headers = {} } = {}) {
    const h = { ...proxied, ...headers, Cookie: [...cookies].map(([k, v]) => `${k}=${v}`).join('; ') };
    if (method !== 'GET') h['X-CSRFToken'] = csrf;
    let payload;
    if (form) {
        h['Content-Type'] = 'application/x-www-form-urlencoded';
        payload = new URLSearchParams(form).toString();
    } else if (body !== undefined) {
        h['Content-Type'] = 'application/json';
        payload = JSON.stringify(body);
    }
    const res = await fetch(BASE + path, { method, headers: h, body: payload, redirect: 'manual' });
    for (const c of res.headers.getSetCookie()) {
        const [pair] = c.split(';');
        const i = pair.indexOf('=');
        cookies.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
    }
    return res;
}

class APIError extends Error {
    constructor(path, status, body) {
        super(`${path}: ${status} ${JSON.stringify(body)}`);
        this.status = status;
        this.code = body?.code || body?.error?.code || body?.error_code;
        this.body = body;
    }
}

async function api(path, options = {}) {
    const res = await request(path, options);
    const text = await res.text();
    let body = {};
    try { body = text ? JSON.parse(text) : {}; } catch { body = { text }; }
    if (!res.ok) throw new APIError(path, res.status, body);
    return body;
}

async function pageToken(path) {
    const html = await (await request(path)).text();
    const m = html.match(/name="csrf-token" content="([^"]+)"/) || html.match(/name="csrf_token" value="([^"]+)"/);
    if (!m) throw new Error(`no CSRF token on ${path}`);
    return m[1];
}

async function login() {
    csrf = await pageToken('/login');
    const res = await request('/login', { method: 'POST', form: { username: env('ADMIN'), password: env('PASSWORD'), csrf_token: csrf } });
    if (res.status !== 302 && res.status !== 303) throw new Error(`sign-in answered ${res.status}`);
    csrf = await pageToken('/');
}

// The account confirmation of the pages (security-ui.js): an intent for
// action and target, proven with the account password.
async function stepUp(action, target) {
    const created = await api('/api/account/step-up/intents', { method: 'POST', body: { action, target } });
    if (created.grant) return { 'X-WebSSH-Step-Up': created.grant };
    if (!created.methods?.includes('password')) throw new Error(`no password step-up for ${action}: ${JSON.stringify(created)}`);
    const proved = await api('/api/account/step-up/password', { method: 'POST', body: { intent: created.intent, password: env('PASSWORD') } });
    return { 'X-WebSSH-Step-Up': proved.grant };
}

async function adminStepUp(action, target) {
    const proved = await api('/api/step-up/password', { method: 'POST', body: { action, target, password: env('PASSWORD') } });
    return { 'X-WebSSH-Step-Up': proved.grant };
}

// A credential mutation as native-credentials.js sends it.
async function credentials(method, path, payload) {
    const intent = await api('/api/credentials/intents', { method: 'POST', body: { operation: 'native', mutation: { method, ...payload } } });
    const body = { ...payload, intent: intent.intent };
    try {
        return await api(path, { method: 'POST', body });
    } catch (e) {
        if (e.code !== 'step_up_required') throw e;
        return api(path, { method: 'POST', body, headers: await stepUp('credentials.vault', intent.intent) });
    }
}

function hostPayload(extra = {}) {
    return { name: 'Rollback target', host: env('TARGET_HOST'), port: 22, username: env('TARGET_USER'), auth_type: 'password',
        group: 'Rollback', ...extra };
}

async function saveRunbook(name, command, timeout = 60) {
    const out = await api('/api/automation/runbooks', { method: 'POST', body: { name, stop_on_error: true,
        steps: [{ name: 'step', command, timeout, sudo: false }] } });
    return out.runbook.id;
}

async function startRun(bookID) {
    const preview = await api('/api/automation/preview', { method: 'POST', body: { runbook_id: bookID, profile_ids: [state.profile], groups: [] } });
    const body = { intent: preview.intent, confirmation: preview.confirmation };
    const out = await api('/api/automation/start', { method: 'POST', body, headers: await stepUp('automation.run', preview.intent) });
    return { id: out.run.id, preview };
}

async function runs() { return (await api('/api/automation/runs')).runs; }

async function waitRun(id, done, within = 90_000) {
    const end = Date.now() + within;
    let r;
    while (Date.now() < end) {
        r = (await runs()).find(x => x.id === id);
        if (r && done(r)) return r;
        await sleep(1000);
    }
    return r;
}

const finished = r => ['succeeded', 'failed', 'cancelled', 'unknown'].includes(r.status) && r.finished_at;
const step = r => r?.targets?.[0]?.steps?.[0];
const detached = ['systemd', 'systemd-user', 'setsid'];

async function profile() {
    const st = await api('/api/automation/state');
    return st.profiles?.find(p => p.id === state.profile);
}

async function schedules() { return (await api('/api/automation/schedules')).schedules || []; }

// The data that exists after the first start of the previous release.
async function seedOld() {
    // Saved passwords are an administrator switch (AUTOMATION_ENABLED sets automation).
    await api('/admin/api/settings', { method: 'POST', body: { credentials_enabled: true },
        headers: await adminStepUp('settings.update', 'global') });
    const created = await credentials('create_for_resource', '/api/credentials/create-for-resource', {
        resource_kind: 'ssh', resource: hostPayload(), name: 'Rollback password', username: env('TARGET_USER'),
        password: env('TARGET_PASSWORD'), confirm_target: true });
    state.profile = created.resource.id;
    check('a saved host with a saved password', Boolean(state.profile));
    const entry = `${env('TARGET_HOST')} ${env('TARGET_KEY')}`;
    await api('/admin/api/host-keys', { method: 'POST', body: { entry }, headers: await adminStepUp('host_key.global_add', 'global') });
    state.book = await saveRunbook('Rollback check', 'id -un');
    const { id } = await startRun(state.book);
    const r = await waitRun(id, finished);
    check('a run succeeds', r?.status === 'succeeded' && step(r)?.stdout === `${env('TARGET_USER')}\n`, JSON.stringify(r));
    state.oldRun = id;
    const preview = await api('/api/automation/schedules/preview', { method: 'POST', body: { runbook_id: state.book,
        profile_ids: [state.profile], groups: [], cron: '17 3 * * *', timezone: 'UTC' } });
    await api('/api/automation/schedules', { method: 'POST', body: { intent: preview.intent, confirmation: preview.confirmation },
        headers: await stepUp('automation.schedule', preview.intent) });
    const list = await schedules();
    state.schedule = list[0]?.id;
    check('a schedule is enabled', list.length === 1 && Boolean(state.schedule), JSON.stringify(list));
}

async function checkKept(label) {
    const all = await runs();
    for (const id of [state.oldRun, state.newRun, state.longRun].filter(Boolean)) {
        check(`${label}: run ${id} is in the history`, all.some(r => r.id === id));
    }
    const p = await profile();
    check(`${label}: the saved host is there`, Boolean(p), JSON.stringify(p));
    const list = await schedules();
    check(`${label}: the schedule is there`, list.some(s => s.id === state.schedule), JSON.stringify(list));
    return { all, p };
}

// The candidate on the data of the previous release: a detached run, the
// mark "runs WebSSH", and a long step left on the host at the stop.
async function upgrade() {
    await checkKept('after the upgrade');
    const book = await saveRunbook('Detached check', 'echo detached');
    const { id } = await startRun(book);
    const r = await waitRun(id, finished);
    check('a run in the new mode succeeds as a detached job', r?.status === 'succeeded' && detached.includes(step(r)?.execution),
        JSON.stringify(step(r)));
    state.newRun = id;
    state.execution = step(r)?.execution;
    const st = await api('/api/credentials/state');
    const res = st.profiles?.find(p => p.id === state.profile || p.resource_id === state.profile);
    const credentialID = res?.credential_id;
    const marked = await credentials('assign', '/api/credentials/assign', { resource_id: res?.resource_id ?? state.profile,
        credential_id: credentialID, confirm_target: true, target: hostPayload(), resource: { ...hostPayload({ runs_webssh: true }), id: state.profile } });
    check('the host is marked as running WebSSH', marked.resource?.runs_webssh === true, JSON.stringify(marked.resource));
    check('the review shows the mark', (await profile())?.runs_webssh === true);
    const longBook = await saveRunbook('Left on the host', 'sleep 20; echo late', 120);
    const long = await startRun(longBook);
    state.longRun = long.id;
    const running = await waitRun(long.id, x => step(x)?.status === 'running' && detached.includes(step(x)?.execution), 30_000);
    check('the long step runs as a job on the host', Boolean(running), JSON.stringify(step(running)));
}

// The previous release on the data of the candidate.
async function rollback() {
    const { all } = await checkKept('after the way back');
    const nr = all.find(r => r.id === state.newRun);
    check('the detached run reads as a plain record', nr?.status === 'succeeded' && step(nr)?.stdout === 'detached\n', JSON.stringify(nr));
    const lr = all.find(r => r.id === state.longRun);
    check('the run left on the host is recorded as interrupted', lr && ['unknown', 'running'].includes(lr.status), JSON.stringify(lr));
    // An edit by the previous release keeps the field it does not know.
    const st = await api('/api/credentials/state');
    const res = st.profiles?.find(p => p.id === state.profile || p.resource_id === state.profile);
    // The answer is the record as stored, with the members the release
    // does not know.
    const edited = await credentials('assign', '/api/credentials/assign', { resource_id: res?.resource_id ?? state.profile,
        credential_id: res?.credential_id, confirm_target: true, target: hostPayload(),
        resource: { ...hostPayload({ name: 'Rollback target (edited)' }), id: state.profile } });
    check('the edit by the previous release keeps the mark', edited.resource?.name === 'Rollback target (edited)' &&
        edited.resource?.runs_webssh === true, JSON.stringify(edited.resource));
    const { id } = await startRun(state.book);
    const r = await waitRun(id, finished);
    check('the previous release runs automation on the data', r?.status === 'succeeded' && step(r)?.stdout === `${env('TARGET_USER')}\n`,
        JSON.stringify(r));
    state.backRun = id;
}

// The candidate again: what it added is still there, the job left on the
// host is collected.
async function again() {
    await checkKept('after the second upgrade');
    const p = await profile();
    check('the mark is kept', p?.runs_webssh === true, JSON.stringify(p));
    const lr = await waitRun(state.longRun, x => step(x)?.recovered === true, 120_000);
    check('the job left on the host is collected after the return', step(lr)?.status === 'succeeded' && step(lr)?.stdout === 'late\n',
        JSON.stringify(step(lr)));
    const nr = (await runs()).find(r => r.id === state.newRun);
    check('the detached run keeps its execution', step(nr)?.execution === state.execution, JSON.stringify(step(nr)));
    const br = (await runs()).find(r => r.id === state.backRun);
    check('the run of the previous release is kept', br?.status === 'succeeded');
    const { id } = await startRun(state.book);
    const r = await waitRun(id, finished);
    check('the candidate runs again', r?.status === 'succeeded', JSON.stringify(r));
}

const phases = { seed: seedOld, upgrade, rollback, again };
try {
    if (!phases[phase]) throw new Error(`unknown phase ${phase}`);
    await login();
    await phases[phase]();
} catch (e) {
    check('no error', false, e.stack || String(e));
}
save();
process.exit(failed ? 1 : 0);
