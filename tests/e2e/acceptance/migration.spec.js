// Acceptance: a DATA_DIR that the Python release 3.3.1 wrote through its
// own interface is taken over at the first start of the server under test.
// The DATA_DIR is checked in (tests/golden/fixture/lab/datadir-browser.tar):
// an administrator with password and TOTP, an uploaded SSH key, two saved
// hosts on the lab's ssh-modern and the host key accepted on the first
// connection.
const {execFileSync} = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const {test, expect} = require('playwright/test');
const {backendFromDataDir, removeScratch, scratchRoot, attachLogOnFailure, repoRoot} = require('./backend');
const {loadLab} = require('./lab');
const ui = require('./ui');

test.describe.configure({mode: 'serial'});

const fixtureDir = path.join(repoRoot, 'tests', 'golden', 'fixture', 'lab');
const facts = JSON.parse(fs.readFileSync(path.join(fixtureDir, 'datadir-browser.json'), 'utf8'));

// Paths of DATA_DIR that are not legacy data: the Go directory and runtime
// state.
const notLegacy = name => ['go', 'logs', 'tmp', '.access-revocations', '.ldap-revocation-fences'].includes(name)
    || name.startsWith('.webssh-ready-');

function legacyListing(dataDir) {
    const listing = {};
    const walk = (directory, prefix) => {
        for (const entry of fs.readdirSync(directory, {withFileTypes: true})) {
            if (!prefix && notLegacy(entry.name)) continue;
            const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
            const full = path.join(directory, entry.name);
            if (entry.isDirectory()) walk(full, relative);
            else listing[relative] = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
        }
    };
    walk(dataDir, '');
    return listing;
}

const hostKeyKinds = {'ssh-ed25519': 'ed25519', 'ecdsa-sha2-nistp256': 'ecdsa', 'ssh-rsa': 'rsa'};

// The lab makes new host keys on every start; the fixture holds the key of
// the run it was written in. The accepted key of ssh-modern becomes the
// running lab's, with the host pattern and key type 3.3 wrote.
// The fixture stays as 3.3.1 wrote it, so its saved hosts and known_hosts
// name ssh-modern at the default binding of tests/lab/lab.env.
const recordedModern = '127.0.0.1:12201';

function trustRunningLab(dataDir, lab) {
    const modern = lab.service('ssh-modern');
    const published = `${modern.host}:${modern.port}`;
    if (published !== recordedModern) {
        throw new Error(`lab service ssh-modern is at ${published}, the fixture was written against ${recordedModern}: `
            + 'restore LAB_BIND and LAB_PORT_SSH_MODERN in tests/lab/lab.env');
    }
    const pattern = `[${modern.host}]:${modern.port}`;
    const file = path.join(dataDir, 'users', 'user_1', 'known_hosts');
    const lines = fs.readFileSync(file, 'utf8').trimEnd().split('\n').map(line => {
        const [host, type] = line.split(' ');
        if (host !== pattern || !hostKeyKinds[type]) throw new Error(`known_hosts of the fixture: unexpected line ${line}`);
        return `${host} ${lab.hostKey('ssh-modern', hostKeyKinds[type])}`;
    });
    fs.writeFileSync(file, `${lines.join('\n')}\n`, {mode: 0o600});
}

let backend;
let before;

test.beforeAll(async () => {
    const lab = loadLab();
    const extracted = scratchRoot('fixture');
    try {
        execFileSync('tar', ['-xf', path.join(fixtureDir, facts.archive), '-C', extracted]);
        trustRunningLab(path.join(extracted, 'data'), lab);
        backend = backendFromDataDir('migrated', path.join(extracted, 'data'));
    } finally {
        removeScratch(extracted);
    }
    before = legacyListing(backend.dataDir);
    await backend.start();
});

test.afterAll(async () => {
    await backend?.dispose();
});

test.afterEach(async ({}, testInfo) => attachLogOnFailure(testInfo, backend));

test('the previous password and TOTP sign in, and hosts, key and host key are there', async ({browser}) => {
    const lab = loadLab();
    const context = await browser.newContext({baseURL: backend.baseURL});
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));

    const firstSignIn = await ui.signIn(page, facts.username, facts.password, {totpSecret: facts.totp_secret, usedSteps: new Set()});
    // The taken-over account sees its upgrade notice once.
    expect(firstSignIn.upgradeNotice).toBe(true);

    await ui.openHosts(page);
    await expect(ui.hostRow(page, facts.hosts.key)).toBeVisible();
    await expect(ui.hostRow(page, facts.hosts.password)).toBeVisible();
    await ui.hostRow(page, facts.hosts.key).click();
    await expect(page.locator('#profileEditorUsername')).toHaveValue(facts.ssh_users.key);
    await expect(page.locator('#profileEditorAuthType')).toHaveValue('key');
    await expect(page.locator('#profileEditorKeySelect option:checked')).toContainText(facts.key_name);
    await page.reload();
    expect((await ui.dismissTour(page)).upgradeNotice).toBe(false);

    await ui.watchHostKeyPrompts(page);
    const session = await ui.connectSavedHost(page, facts.hosts.key);
    expect(await ui.hostKeyPrompts(page)).toEqual([]);
    await ui.shellRoundTrip(page, session, 'migrated');
    await expect.poll(() => ui.terminalText(page, session)).toMatch(/ssh-modern/);
    await ui.closeSessionTab(page, session);
    expect(lab.fingerprints('ssh-modern').length).toBeGreaterThan(0);
    expect(errors).toEqual([]);
    await context.close();
});

test('the migration report records the taken-over data and what stays in place', async () => {
    const goDirectory = path.join(backend.dataDir, 'go');
    const reports = fs.readdirSync(goDirectory).filter(name => /^migration-report-.+\.json$/.test(name));
    expect(reports).toHaveLength(1);
    const file = path.join(goDirectory, reports[0]);
    expect(fs.statSync(file).mode & 0o777).toBe(0o600);
    const report = JSON.parse(fs.readFileSync(file, 'utf8'));
    expect(report).toMatchObject({format: 'webssh-migration-report', version: 1, result: 'completed', error: null});
    expect(report.legacy_untouched.equal).toBe(true);

    const written = Object.fromEntries(report.entities.map(entry => [entry.entity, entry.written]));
    // E01 account, E08 TOTP, E19 hosts, E23 key; the accepted host key is
    // per user (E24) in the Python release.
    expect(written.E01).toBeGreaterThanOrEqual(1);
    expect(written.E08).toBeGreaterThanOrEqual(1);
    expect(written.E19).toBeGreaterThanOrEqual(2);
    expect(written.E23).toBeGreaterThanOrEqual(1);
    expect((written.E24 || 0) + (written.E17 || 0)).toBeGreaterThanOrEqual(1);

    const kinds = entity => report.coverage.filter(entry => entry.entity === entity).map(entry => entry.kind);
    for (const entity of ['E01', 'E08', 'E19', 'E23']) expect(kinds(entity), entity).toContain('step');
    // Pending entities are entities (E..) or additions (A..) of the
    // specification. An entity migrated in part (a step that leaves the
    // rest for a later phase) is a step and pending at once; one that is
    // only pending writes nothing.
    for (const pending of report.pending) {
        expect(pending.entity).toMatch(/^[EA]\d+$/);
        expect(pending.phase).toMatch(/\S/);
        expect(pending.count).toBeGreaterThanOrEqual(0);
        expect(kinds(pending.entity), pending.entity).toContain('keep_in_place_pending');
        if (!kinds(pending.entity).includes('step')) expect(written[pending.entity] ?? 0, pending.entity).toBe(0);
    }
    // The report never carries secrets of the fixture account.
    const text = fs.readFileSync(file, 'utf8');
    for (const secret of [facts.password, facts.totp_secret]) expect(text).not.toContain(secret);
});

test('the legacy data is left unchanged', async () => {
    expect(legacyListing(backend.dataDir)).toEqual(before);
});
