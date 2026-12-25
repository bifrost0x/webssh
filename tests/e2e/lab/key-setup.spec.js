// Acceptance: a saved host moves from password to key sign-in. The page
// starts it, the server adds the key to the account on the host, tests it
// and changes the saved host only then. Checked against real servers: a
// host behind a jump host with one saved and one typed password, a legacy
// server that needs an RSA key, and a server that refuses keys, where
// nothing may stay behind.
const {test, expect} = require('playwright/test');
const {freshBackend, attachLogOnFailure} = require('../acceptance/backend');
const {loadLab} = require('../acceptance/lab');
const {startHttpsProxy} = require('./https-proxy');
const ui = require('../acceptance/ui');

const admin = {username: 'switchadmin', password: 'Switch-admin-password-7'};

let backend;
let proxy;
let lab;

test.beforeAll(async () => {
    lab = loadLab();
    backend = freshBackend('keysetup');
    // Saved passwords need HTTPS.
    proxy = await startHttpsProxy(backend.root, () => backend.port);
    const result = await backend.createAdmin(admin.username, admin.password);
    expect(result.code, result.output).toBe(0);
    await backend.start({
        TRUSTED_PROXIES: '1',
        TRUSTED_PROXY_CIDRS: '127.0.0.1/32',
        CORS_ORIGINS: `http://127.0.0.1:${backend.port},http://localhost:${backend.port},${proxy.url}`,
    });
});

test.afterAll(async () => {
    await proxy?.close();
    await backend?.dispose();
});

test.afterEach(async ({}, testInfo) => attachLogOnFailure(testInfo, backend));

async function open(browser) {
    const context = await browser.newContext({baseURL: proxy.url, ignoreHTTPSErrors: true});
    const page = await context.newPage();
    await ui.signIn(page, admin.username, admin.password);
    return page;
}

async function startWizard(page, name) {
    await ui.openHosts(page);
    await ui.hostRow(page, name).click();
    await page.locator('#profileDetailView .key-setup-offer [data-key-setup]').click();
    const wizard = page.locator('#keySetupModal');
    await wizard.getByRole('button', {name: "Let's go"}).click();
    await expect(wizard).toHaveAttribute('data-page', 'prepare');
    return wizard;
}

// The session that start opens.
async function openedBy(page, start) {
    const before = await ui.sessionIds(page);
    await start();
    let opened = [];
    await expect.poll(async () => {
        opened = (await ui.sessionIds(page)).filter(id => !before.includes(id));
        return opened.length;
    }, {timeout: 30_000}).toBe(1);
    return opened[0];
}

const profile = (page, name) => page.evaluate(wanted => window.ProfileManager.profiles.find(item => item.name === wanted), name);
const keyCount = async page => (await page.evaluate(() => window.ProfileManager.keys)).length;

test('a host behind a jump host switches to a new key and connects without a password', async ({browser}) => {
    const page = await open(browser);
    const bastion = lab.service('ssh-bastion');
    const inner = lab.service('ssh-inner');

    await test.step('the host has a saved password, its jump host has none', async () => {
        await page.goto('/settings#ssh-rules');
        await page.locator('#settingCredentials').check();
        await ui.answerStepUp(page, admin.password, {timeout: 10_000});
        await expect(page.locator('#settingCredentials')).toBeEnabled();
        await page.goto('/');
        await ui.dismissTour(page);
        await ui.createJumpHost(page, {name: 'Switch bastion', host: bastion.host, port: bastion.port, username: 'pwuser'});
        await ui.openHosts(page);
        await page.locator('#newProfileBtn').click();
        await ui.fillHostEditor(page, {name: 'Switch inner', host: inner.internal_host, port: inner.internal_port,
            username: 'switchuser', auth: 'password', jumpHost: 'Switch bastion'});
        await page.locator('#profileEditorCredential').selectOption('__new');
        await page.locator('#profileEditorCredentialName').fill('Lab switchuser');
        await page.locator('#profileEditorCredentialPassword').fill(lab.password('ssh-inner', 'switchuser'));
        await page.locator('#profileEditorForm').getByRole('button', {name: 'Save', exact: true}).click();
        await ui.answerStepUp(page, admin.password);
        await expect(ui.hostRow(page, 'Switch inner')).toBeVisible();
    });

    const wizard = await startWizard(page, 'Switch inner');
    await test.step('only the password that is not saved is asked for', async () => {
        await expect(wizard.locator('input[type="password"]')).toHaveCount(1);
        await wizard.locator('#keySetup_jump_password').fill(lab.password('ssh-bastion', 'pwuser'));
        await wizard.getByRole('button', {name: 'Switch now'}).click();
        await ui.answerStepUp(page, admin.password);
        // The keys of both hosts are asked for above the wizard.
        await ui.acceptHostKey(page, lab.fingerprints('ssh-bastion'));
        await ui.acceptHostKey(page, lab.fingerprints('ssh-inner'));
        await expect(wizard).toHaveAttribute('data-page', 'done', {timeout: 30_000});
        await expect(wizard).toContainText('Switch inner now signs in with an SSH key');
        expect(await profile(page, 'Switch inner')).toMatchObject({auth_type: 'key'});
    });

    await test.step('the saved password is deleted on request', async () => {
        await wizard.getByRole('button', {name: 'Delete saved password'}).click();
        await ui.answerStepUp(page, admin.password);
        await expect(wizard).toContainText('The saved password is deleted.');
        await wizard.locator('.modal-footer').getByRole('button', {name: 'Close'}).click();
        await expect(wizard).toBeHidden();
        await expect(page.locator('#profileDetailView [data-key-setup]')).toHaveCount(0);
    });

    await test.step('the host opens with the key; only the jump host needs its password', async () => {
        await page.locator('#profileDetailView [data-profile-action="connect"]').click();
        await expect(page.locator('#connectionModal')).toHaveClass(/show/);
        await expect(page.locator('#passwordInput')).toBeHidden();
        await page.locator('#jumpHostPasswordInput').fill(lab.password('ssh-bastion', 'pwuser'));
        const session = await openedBy(page, () => page.locator('#connectBtn').click());
        await ui.shellRoundTrip(page, session, 'switch-inner');
    });
    await page.context().close();
});

test('a legacy server gets an RSA key', async ({browser}) => {
    const page = await open(browser);
    const legacy = lab.service('ssh-legacy');
    await ui.openHosts(page);
    await page.locator('#newProfileBtn').click();
    await ui.fillHostEditor(page, {name: 'Switch legacy', host: legacy.host, port: legacy.port, username: 'legacyuser', auth: 'password'});
    await page.locator('#profileAdvancedSettingsCard > summary').click();
    await page.locator('#profileEditorLegacyAlgorithms').check();
    await page.locator('#profileEditorForm').getByRole('button', {name: 'Save', exact: true}).click();
    const wizard = await startWizard(page, 'Switch legacy');
    await wizard.locator('#keySetup_password').fill(lab.password('ssh-legacy', 'legacyuser'));
    await wizard.getByRole('button', {name: 'Switch now'}).click();
    await ui.answerStepUp(page, admin.password);
    await ui.acceptHostKey(page);
    await expect(wizard).toHaveAttribute('data-page', 'done', {timeout: 30_000});
    const session = await openedBy(page, () => wizard.locator('.modal-footer').getByRole('button', {name: 'Connect'}).click());
    await ui.shellRoundTrip(page, session, 'switch-legacy');
    await page.context().close();
});

test('a server that refuses keys keeps the password host and gets its file back', async ({browser}) => {
    const page = await open(browser);
    const sudo = lab.service('ssh-sudo');
    const password = lab.password('ssh-sudo', 'sudouser');
    await ui.createHost(page, {name: 'Switch refused', host: sudo.host, port: sudo.port, username: 'sudouser', auth: 'password'});
    const keys = await keyCount(page);
    const wizard = await startWizard(page, 'Switch refused');
    await wizard.locator('#keySetup_password').fill(password);
    await wizard.getByRole('button', {name: 'Switch now'}).click();
    await ui.answerStepUp(page, admin.password);
    await ui.acceptHostKey(page);
    await expect(wizard.getByRole('alert')).toContainText('The host does not let you in with the key alone', {timeout: 30_000});
    await expect(wizard).toContainText('it still signs in with the password');
    await wizard.locator('.modal-footer').getByRole('button', {name: 'Close'}).click();
    expect(await profile(page, 'Switch refused')).toMatchObject({auth_type: 'password'});
    await expect.poll(() => keyCount(page)).toBe(keys);
    const session = await ui.connectSavedHost(page, 'Switch refused', {password});
    await ui.showSession(page, session);
    await page.locator(`#terminal-${session} .xterm-helper-textarea`).focus();
    await page.keyboard.type('echo lines-$(cat ~/.ssh/authorized_keys | wc -c)\n');
    await expect.poll(() => ui.terminalText(page, session), {timeout: 15_000}).toContain('lines-0');
    await page.context().close();
});
