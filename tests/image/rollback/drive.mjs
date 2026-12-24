// Drives one release over HTTP for tests/image/rollback.sh: signs in,
// creates or checks the data of the round trip and runs automation. It
// uses only Node's own fetch, so the check needs no browser.
//
//   node drive.mjs <phase> <state.json>
//
// Environment: BASE (http://127.0.0.1:port), ADMIN and PASSWORD (the
// account of the phase), TARGET_HOST, TARGET_USER, TARGET_PASSWORD,
// TARGET_KEY (host key line without host), BACKUP_FILE (the archive the
// web backup writes or the web restore reads).
import { readFileSync, writeFileSync, existsSync } from 'node:fs';

const [phase, stateFile] = process.argv.slice(2);
const env = name => {
    const v = process.env[name];
    if (!v) throw new Error(`${name} is not set`);
    return v;
};
const BASE = env('BASE');
const all = existsSync(stateFile) ? JSON.parse(readFileSync(stateFile, 'utf8')) : {};
// What one account created, by account.
const state = (all[env('ADMIN')] ??= {});
const save = () => writeFileSync(stateFile, JSON.stringify(all, null, 2));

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
    } else if (body instanceof Uint8Array) {
        h['Content-Type'] = 'application/zip';
        payload = body;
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
    if (options.raw) {
        if (!res.ok) throw new APIError(path, res.status, await res.text());
        return Buffer.from(await res.arrayBuffer());
    }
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

// startRun starts a reviewed run; while a scheduled run of the account
// holds its slot, it tries again.
async function startRun(bookID) {
    const end = Date.now() + 120_000;
    for (;;) {
        const preview = await api('/api/automation/preview', { method: 'POST', body: { runbook_id: bookID, profile_ids: [state.profile], groups: [] } });
        const body = { intent: preview.intent, confirmation: preview.confirmation };
        try {
            const out = await api('/api/automation/start', { method: 'POST', body, headers: await stepUp('automation.run', preview.intent) });
            return { id: out.run.id, preview };
        } catch (e) {
            if (!['busy', 'run_active'].includes(e.code) || Date.now() > end) throw e;
            await sleep(3000);
        }
    }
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

async function addSchedule(cron) {
    const preview = await api('/api/automation/schedules/preview', { method: 'POST', body: { runbook_id: state.book,
        profile_ids: [state.profile], groups: [], cron, timezone: 'UTC' } });
    const before = new Set((await schedules()).map(x => x.id));
    await api('/api/automation/schedules', { method: 'POST', body: { intent: preview.intent, confirmation: preview.confirmation },
        headers: await stepUp('automation.schedule', preview.intent) });
    return (await schedules()).find(x => !before.has(x.id))?.id;
}

// waitScheduled waits for a run of the due schedule that this release
// started and that ended well.
async function waitScheduled(label) {
    const seen = new Set((await runs()).map(r => r.id));
    const end = Date.now() + 150_000;
    let r;
    while (Date.now() < end && !r) {
        r = (await runs()).find(x => !seen.has(x.id) && x.schedule_id === state.dueSchedule && x.status === 'succeeded');
        if (!r) await sleep(3000);
    }
    check(`${label}: the due schedule runs`, Boolean(r) && step(r)?.stdout === `${env('TARGET_USER')}\n`, JSON.stringify(r));
}

async function hostOf() {
    const st = await api('/api/credentials/state');
    return st.profiles?.find(p => p.id === state.profile || p.resource_id === state.profile);
}

// editHost saves the host as the host editor does for a host with an
// assigned password: the record and its assignment in one request.
async function editHost(extra) {
    const res = await hostOf();
    return credentials('assign', '/api/credentials/assign', { resource_id: res?.resource_id ?? state.profile,
        credential_id: res?.credential_id, confirm_target: true, target: hostPayload(),
        resource: { ...hostPayload(extra), id: state.profile } });
}

async function createHost() {
    const created = await credentials('create_for_resource', '/api/credentials/create-for-resource', {
        resource_kind: 'ssh', resource: hostPayload(), name: 'Rollback password', username: env('TARGET_USER'),
        password: env('TARGET_PASSWORD'), confirm_target: true });
    state.profile = created.resource.id;
    check('a saved host with a saved password', Boolean(state.profile));
}

// The data that exists after the first start of the previous release.
async function seed() {
    await api('/api/account/preferences', { method: 'POST', body: { theme: 'retro' } });
    // Saved passwords are an administrator switch (AUTOMATION_ENABLED sets automation).
    await api('/admin/api/settings', { method: 'POST', body: { credentials_enabled: true },
        headers: await adminStepUp('settings.update', 'global') });
    await createHost();
    const entry = `${env('TARGET_HOST')} ${env('TARGET_KEY')}`;
    await api('/admin/api/host-keys', { method: 'POST', body: { entry }, headers: await adminStepUp('host_key.global_add', 'global') });
    state.book = await saveRunbook('Rollback check', 'id -un');
    const { id } = await startRun(state.book);
    const r = await waitRun(id, finished);
    check('a run succeeds', r?.status === 'succeeded' && step(r)?.stdout === `${env('TARGET_USER')}\n`, JSON.stringify(r));
    state.runs = [id];
    state.schedule = await addSchedule('17 3 * * *');
    check('a schedule is enabled', Boolean(state.schedule));
}

// The second account: its own host and password.
async function seedOther() {
    // 3.5.8 moved accounts off this theme once; choosing it again is final.
    await api('/api/account/preferences', { method: 'POST', body: { theme: 'glass' } });
    await createHost();
    state.book = await saveRunbook('Other check', 'id -un');
    const { id } = await startRun(state.book);
    const r = await waitRun(id, finished);
    check('a run of the second account succeeds', r?.status === 'succeeded', JSON.stringify(r));
    state.runs = [id];
}

async function checkKept(label) {
    const list = await runs();
    for (const id of state.runs ?? []) {
        check(`${label}: run ${id} is in the history`, list.some(r => r.id === id));
    }
    for (const id of state.deleted ?? []) {
        check(`${label}: deleted run ${id} stays deleted`, !list.some(r => r.id === id));
    }
    const p = await profile();
    check(`${label}: the saved host is there`, Boolean(p), JSON.stringify(p));
    const sched = await schedules();
    for (const id of [state.schedule, state.dueSchedule].filter(Boolean)) {
        check(`${label}: schedule ${id} is there`, sched.some(s => s.id === id), JSON.stringify(sched));
    }
    return { list, p };
}

// The candidate on the data of the previous release: a detached run, the
// mark "runs WebSSH", a due schedule, a web backup, and a long step that
// is still on the host when the container stops.
async function upgrade() {
    await checkKept('after the upgrade');
    const book = await saveRunbook('Detached check', 'echo detached');
    const { id } = await startRun(book);
    const r = await waitRun(id, finished);
    check('a run in the new mode succeeds as a detached job', r?.status === 'succeeded' && detached.includes(step(r)?.execution),
        JSON.stringify(step(r)));
    state.newRun = id;
    state.runs.push(id);
    state.execution = step(r)?.execution;
    const marked = await editHost({ runs_webssh: true });
    check('the host is marked as running WebSSH', marked.resource?.runs_webssh === true, JSON.stringify(marked.resource));
    check('the review shows the mark', (await profile())?.runs_webssh === true);
    state.dueSchedule = await addSchedule('* * * * *');
    check('a due schedule is enabled', Boolean(state.dueSchedule));
    await waitScheduled('the candidate');
    const op = await api('/admin/api/backups', { method: 'POST', headers: await adminStepUp('backup.create', 'new') });
    let rec = op;
    for (let i = 0; i < 120 && !['ready', 'failed'].includes(rec.status); i++) {
        await sleep(1000);
        rec = await api(`/admin/api/backups/${op.operation_id}`);
    }
    const tar = rec.status === 'ready' ? await api(`/admin/api/backups/${op.operation_id}/download`, { method: 'POST', raw: true,
        headers: { Accept: 'application/x-tar', ...await adminStepUp('backup.download', op.operation_id) } }) : null;
    if (tar) writeFileSync(env('BACKUP_FILE'), tar);
    state.webBackupRuns = [...state.runs];
    check('the candidate writes a web backup', tar?.length > 0, JSON.stringify(rec));
    const longBook = await saveRunbook('Left on the host', 'sleep 25; echo late', 120);
    const long = await startRun(longBook);
    state.longRun = long.id;
    state.runs.push(long.id);
    const running = await waitRun(long.id, x => step(x)?.status === 'running' && detached.includes(step(x)?.execution), 30_000);
    check('the long step runs as a job on the host', Boolean(running), JSON.stringify(step(running)));
}

// The second account leaves a job on the host too; it is collected later.
async function upgradeOther() {
    check('Glass Ops chosen in the previous release is kept', (await bodyTag()).includes('data-theme="glass"'));
    await api('/api/account/preferences', { method: 'POST', body: { theme: 'letterpress' } });
    check('a theme of the candidate is in use', (await bodyTag()).includes('data-theme="letterpress"'));
    await checkKept('the second account after the upgrade');
    const book = await saveRunbook('Other left on the host', 'sleep 25; echo other', 120);
    const long = await startRun(book);
    state.longRun = long.id;
    state.runs.push(long.id);
    const running = await waitRun(long.id, x => step(x)?.status === 'running' && detached.includes(step(x)?.execution), 30_000);
    check('the second account\'s long step runs as a job on the host', Boolean(running), JSON.stringify(step(running)));
}

// The previous release collects the step left on the host.
const collected = (r, out) => r?.status === 'succeeded' && step(r)?.recovered === true && step(r)?.stdout === out;

// leftBehind ID OUT: waits until the previous release has collected the
// step of the run left on the host. The candidate already records the run
// as interrupted when it stops, so only a collected step shows that the
// previous release read the job.
async function leftBehind(label, id, out) {
    const r = await waitRun(id, x => collected(x, out), 150_000);
    check(`${label} is collected`, collected(r, out), JSON.stringify(r));
}

// The previous release leaves a step of its own on the host: the server
// stops while it runs (rollback.sh), and hold-delete tries to delete the
// run before the step ends. The previous release refuses (run_active), and
// the candidate collects the job with its run. The step outlives the restart
// in round 3; rollback.sh waits for its end before round 4.
async function hold() {
    const book = await saveRunbook('Held by the previous release', 'sleep 30; echo held', 150);
    const { id } = await startRun(book);
    state.heldRun = id;
    state.runs.push(id);
    const running = await waitRun(id, x => step(x)?.status === 'running' && detached.includes(step(x)?.execution), 30_000);
    check('the previous release runs the step as a job on the host', Boolean(running), JSON.stringify(step(running)));
}

async function holdDelete() {
    const r = await waitRun(state.heldRun, finished, 30_000);
    check('the held run reads as ended after the restart', Boolean(r && finished(r)) && !collected(r, 'held\n'), JSON.stringify(r));
    let refused;
    try {
        await api(`/api/automation/runs/${encodeURIComponent(state.heldRun)}`, { method: 'DELETE' });
    } catch (e) {
        refused = e;
    }
    check('the previous release keeps the held run while its job is open', refused?.status === 409 && refused?.code === 'run_active',
        refused ? refused.message : 'deleted');
    check('the held run stays in the history', (await runs()).some(x => x.id === state.heldRun));
}

// The previous release on the data of the candidate.
async function rollback() {
    const { list } = await checkKept('after the way back');
    const nr = list.find(r => r.id === state.newRun);
    check('the detached run reads as a plain record', nr?.status === 'succeeded' && step(nr)?.stdout === 'detached\n', JSON.stringify(nr));
    await leftBehind('the run left on the host', state.longRun, 'late\n');
    // The answer is the record as stored, with the members the release
    // does not know.
    const edited = await editHost({ name: 'Rollback target (edited)' });
    check('the edit by the previous release keeps the mark', edited.resource?.name === 'Rollback target (edited)' &&
        edited.resource?.runs_webssh === true, JSON.stringify(edited.resource));
    const exported = JSON.stringify(await api('/api/profiles/exchange'));
    check('the previous release exports the hosts', exported.includes('Rollback target (edited)'), exported.slice(0, 300));
    await waitScheduled('the previous release');
    const { id } = await startRun(state.book);
    const r = await waitRun(id, finished);
    check('the previous release runs automation on the data', r?.status === 'succeeded' && step(r)?.stdout === `${env('TARGET_USER')}\n`,
        JSON.stringify(r));
    // It deletes the run left on the host, whose step it collected, and the
    // detached run.
    for (const del of [state.longRun, state.newRun]) {
        await api(`/api/automation/runs/${encodeURIComponent(del)}`, { method: 'DELETE' });
    }
    state.deleted = [state.longRun, state.newRun];
    state.runs = state.runs.filter(x => !state.deleted.includes(x)).concat(id);
    const after = await runs();
    check('the previous release deletes runs', !after.some(x => state.deleted.includes(x.id)));
}

async function rollbackOther() {
    await api('/api/account/preferences', { method: 'POST', body: { start_page: 'overview' } });
    check('the theme chosen in the candidate is kept', (await bodyTag()).includes('data-theme="letterpress"'));
    await checkKept('the second account after the way back');
    await leftBehind('its run left on the host', state.longRun, 'other\n');
}

// The candidate again: what it added is still there, the job of the
// second account is collected, the job of the deleted run is cleared.
async function again() {
    await checkKept('after the second upgrade');
    const p = await profile();
    check('the mark is kept', p?.runs_webssh === true, JSON.stringify(p));
    await waitScheduled('the candidate again');
    const { id } = await startRun(state.book);
    const r = await waitRun(id, finished);
    check('the candidate runs again', r?.status === 'succeeded', JSON.stringify(r));
    state.runs.push(id);
    if (state.heldRun) {
        const hr = await waitRun(state.heldRun, x => collected(x, 'held\n'), 150_000);
        check('the job of the held run is collected with its run', collected(hr, 'held\n'), JSON.stringify(step(hr)));
    }
}

async function againOther() {
    check('the theme of the candidate is in use again', (await bodyTag()).includes('data-theme="letterpress"'));
    await checkKept('the second account after the second upgrade');
    const lr = await waitRun(state.longRun, x => step(x)?.recovered === true, 150_000);
    check('the job left on the host is collected after the return', step(lr)?.status === 'succeeded' && step(lr)?.stdout === 'other\n',
        JSON.stringify(step(lr)));
}

// The previous release restores a backup of the candidate in the browser
// flow: upload, check, prepare, restore. The server restarts afterwards.
async function webRestore() {
    const archive = readFileSync(env('BACKUP_FILE'));
    const op = await api('/admin/api/backups/upload', { method: 'POST', body: new Uint8Array(archive),
        headers: { Accept: 'application/json', ...await adminStepUp('backup.upload', 'upload') } });
    let rec = op;
    for (let i = 0; i < 120 && !['verified', 'failed'].includes(rec.status); i++) {
        await sleep(1000);
        rec = await api(`/admin/api/backups/${op.operation_id}`);
    }
    check('the previous release accepts the backup of the candidate', rec.status === 'verified', JSON.stringify(rec));
    const prepared = await api(`/admin/api/backups/${op.operation_id}/restore/prepare`, { method: 'POST',
        body: { acknowledge_sensitive_restore: true }, headers: await adminStepUp('backup.restore_prepare', op.operation_id) });
    await api(`/admin/api/backups/${op.operation_id}/restore`, { method: 'POST', body: { confirmation_token: prepared.confirmation_token,
        confirmation_phrase: 'RESTORE', confirm_destructive_restore: true }, headers: await adminStepUp('backup.restore', op.operation_id) });
    check('the previous release starts the restore', true);
}

// After a restore of an export by the previous release: hosts, runs and
// schedules of the archive are there (saved passwords are not part of an
// export).
async function restored() {
    if (!process.env.EXPECT_RESTORE) {
        await checkKept('after the restore');
        return;
    }
    const st = await api('/admin/api/backups/restore/status');
    check('the restore succeeded', st.state === 'succeeded', JSON.stringify(st));
    // The web backup holds the runs up to its creation.
    const runsNow = state.runs;
    state.runs = state.webBackupRuns ?? [];
    try { await checkKept('after the web restore'); } finally { state.runs = runsNow; }
}

// The local source of the round trip, as the administration page shows
// it: ready, not blocked or unverified.
async function localSource() {
    const out = await api('/admin/api/local-sources');
    const share = out.sources?.find(src => src.id === 'share');
    check('the local source is ready', share?.state === 'ready', JSON.stringify(out.sources));
}

// A custom theme (3.5.4). Colours and id are fixed, so every phase can look
// for them on the page.
const themeColors = ['background', 'surface', 'panel', 'border', 'text', 'text_secondary', 'accent', 'success', 'warning', 'danger',
    'term_background', 'term_foreground', 'term_cursor', 'term_selection',
    ...['', 'bright_'].flatMap(tone => ['black', 'red', 'green', 'yellow', 'blue', 'magenta', 'cyan', 'white'].map(name => `term_${tone}${name}`))];

async function bodyTag() {
    return (await (await request('/')).text()).match(/<body [^>]*>/)?.[0] || '';
}

// The click on a host in the overview map and the network shares panel:
// the previous release keeps the setting and drops the panel it does not
// know when it reads the layout.
async function overviewPage() {
    const html = await (await request('/')).text();
    const panels = JSON.parse(html.match(/<script[^>]+id="overviewPreferences"[^>]*>([^<]+)<\/script>/)?.[1] || '{}').panels;
    return { hostClick: html.match(/data-host-click="([a-z]+)"/)?.[1] ?? null, panels: (panels || []).map(item => item.id) };
}

// A shared host (3.6.3): the previous release does not know the switch and
// the share, and keeps both.
async function shareHost() {
    await api('/admin/api/settings', { method: 'POST', body: { host_sharing_enabled: true },
        headers: await adminStepUp('settings.update', 'global') });
    const out = await api('/api/host-shares', { method: 'POST', body: { host_id: state.profile, username: env('SHARE_WITH'), days: 0 },
        headers: await stepUp('host.share', `${state.profile}:${env('SHARE_WITH')}`) });
    state.share = out.share.id;
    check('the host is shared', out.share.state === 'active', JSON.stringify(out));
}

const sharesLayout = [{ id: 'shares', w: 6, h: null, hidden: false }, { id: 'hosts', w: 6, h: null, hidden: false }];

async function themeSave() {
    check('a theme chosen in the previous release is kept', (await bodyTag()).includes('data-theme="retro"'));
    const colors = Object.fromEntries(themeColors.map(name => [name, '#123456']));
    await api('/api/account/themes/rollback01', { method: 'PUT', body: { name: 'Rollback', base: 'noir', colors } });
    const body = await bodyTag();
    check('the custom theme is in use', body.includes('data-theme="noir"') && body.includes('rollback01'), body);
    // The remembered answer for closing a tmux tab (3.5.6).
    await api('/api/account/preferences', { method: 'POST', body: { tmux_close_action: 'detach' } });
    check('the tmux close answer is remembered', (await bodyTag()).includes('data-tmux-close-action="detach"'));
    await api('/api/account/preferences', { method: 'POST', body: { overview_host_click: 'connect' } });
    await api('/api/overview/preferences', { method: 'PUT', body: { panels: sharesLayout } });
    const overview = await overviewPage();
    check('the host click and the shares panel are stored', overview.hostClick === 'connect' &&
        overview.panels.join() === 'shares,hosts', JSON.stringify(overview));
    await shareHost();
}

async function themeBack() {
    const body = await bodyTag();
    check('the custom theme stays in use', body.includes('data-theme="noir"') && body.includes('rollback01'), body);
    await api('/api/account/preferences', { method: 'POST', body: { start_page: 'overview' } });
    await api('/admin/api/settings', { method: 'POST', body: { support_links_enabled: false },
        headers: await adminStepUp('settings.update', 'global') });
    check('settings can still be changed', true);
    const overview = await overviewPage();
    check('the previous release keeps the shares panel', overview.panels.join() === 'shares,hosts', JSON.stringify(overview));
    await api('/api/overview/preferences', { method: 'PUT', body: { panels: [{ id: 'hosts', w: 8, h: null, hidden: false }] } });
    check('the previous release can still arrange its panels', (await overviewPage()).panels.join() === 'hosts');
}

async function themeAgain() {
    const body = await bodyTag();
    check('the custom theme is in use again', body.includes('data-theme="noir"') && body.includes('rollback01'), body);
    check('the tmux close answer is remembered again', body.includes('data-tmux-close-action="detach"'), body);
    const overview = await overviewPage();
    check('the host click is remembered again', overview.hostClick === 'connect', JSON.stringify(overview));
    const shares = await api('/api/host-shares');
    check('the host is still shared', shares.enabled === true && shares.given.length === 1 && shares.given[0].id === state.share &&
        shares.given[0].state === 'active', JSON.stringify(shares));
}

// The post-quantum requirement, on a copy of the data: the global switch
// and the saved host's opt-in. The target (Debian 12, OpenSSH 9.2) has no
// hybrid key exchange, so the candidate refuses it; the previous release
// does not know the requirement, keeps the stored values and connects.
async function adminSettings() { return api('/admin/api/settings'); }

async function runOutcome() {
    const { id } = await startRun(state.book);
    return waitRun(id, finished);
}

async function pqSave() {
    const out = await api('/admin/api/settings', { method: 'POST', body: { ssh_require_post_quantum: true },
        headers: await adminStepUp('settings.update', 'global') });
    check('the post-quantum requirement is on', out.ssh_require_post_quantum === true, JSON.stringify(out));
    const marked = await editHost({ require_post_quantum: true });
    check('the host requires the post-quantum key exchange', marked.resource?.require_post_quantum === true,
        JSON.stringify(marked.resource));
    const r = await runOutcome();
    check('the candidate does not connect to the classical host', r?.status === 'failed', JSON.stringify(r));
}

async function pqBack() {
    const settings = await adminSettings();
    check('the previous release shows its settings', typeof settings.herdr_enabled === 'boolean', JSON.stringify(settings));
    const edited = await editHost({ name: 'Rollback target (edited)' });
    check('the edit by the previous release keeps the requirement', edited.resource?.name === 'Rollback target (edited)' &&
        edited.resource?.require_post_quantum === true, JSON.stringify(edited.resource));
    const r = await runOutcome();
    check('the previous release refuses the classical host as well', r?.status === 'failed', JSON.stringify(r));
}

async function pqAgain() {
    const settings = await adminSettings();
    check('the requirement is still on', settings.ssh_require_post_quantum === true, JSON.stringify(settings));
    const kept = await editHost({ name: 'Rollback target' });
    check('the host still requires it', kept.resource?.require_post_quantum === true, JSON.stringify(kept.resource));
    const r = await runOutcome();
    check('the candidate refuses the classical host again', r?.status === 'failed', JSON.stringify(r));
}

const phases = { 'theme-save': themeSave, 'pq-save': pqSave, 'pq-back': pqBack, 'pq-again': pqAgain, 'theme-back': themeBack, 'theme-again': themeAgain,
    seed, 'seed-other': seedOther, upgrade, 'upgrade-other': upgradeOther, rollback, 'rollback-other': rollbackOther,
    again, 'again-other': againOther, hold, 'hold-delete': holdDelete, 'web-restore': webRestore, restored,
    'local-source': localSource };
try {
    if (!phases[phase]) throw new Error(`unknown phase ${phase}`);
    await login();
    await phases[phase]();
} catch (e) {
    check('no error', false, e.stack || String(e));
}
save();
process.exit(failed ? 1 : 0);
