// Acceptance: a saved password of an SMB share against the lab's Samba. The
// share is saved with a password chosen in its dialog and opens again with
// one click, also after a reload; a changed destination asks again. Saved
// passwords need HTTPS (https-proxy.js), and SMB the end-to-end build (see
// smb.spec.js).
const {test, expect} = require('playwright/test');
const {freshBackend, attachLogOnFailure} = require('../acceptance/backend');
const {loadLab} = require('../acceptance/lab');
const {startHttpsProxy} = require('./https-proxy');
const ui = require('../acceptance/ui');
const {newSmbShare} = require('../helpers');

const admin = {username: 'smbvault', password: 'Vault-admin-password-7'};

let backend;
let proxy;
let samba;
let user;
let password;

test.beforeAll(async () => {
    const lab = loadLab();
    samba = lab.service('samba');
    user = samba.users.find(item => item.username === 'smbuser');
    password = lab.secret(user.password_file);
    backend = freshBackend('smbvault', {build: 'e2e'});
    proxy = await startHttpsProxy(backend.root, () => backend.port);
    const result = await backend.createAdmin(admin.username, admin.password);
    expect(result.code, result.output).toBe(0);
    await backend.start({
        TRUSTED_PROXIES: '1', TRUSTED_PROXY_CIDRS: '127.0.0.1/32',
        CORS_ORIGINS: `http://127.0.0.1:${backend.port},http://localhost:${backend.port},${proxy.url}`,
        SMB_ENABLED: 'true', SMB_ALLOWED_TARGETS: samba.host, WEBSSH_E2E_SMB_PORT: String(samba.port),
        SMB_CONNECT_RATELIMIT: '100 per minute',
    });
});

test.afterAll(async () => {
    await proxy?.close();
    await backend?.dispose();
});

test.afterEach(async ({}, testInfo) => attachLogOnFailure(testInfo, backend));

const modal = page => page.locator('#smbSourceModal');
const choice = page => page.locator('#smbCredentialExisting');
const shareRow = (page, name) => page.locator('#shellGroups [data-overview-key^="place:smb-saved:"]').filter({hasText: name});

async function openNewShare(page, share) {
    await page.evaluate(() => openFileManager());
    await newSmbShare(page).click();
    await expect(modal(page)).toHaveClass(/show/);
    await page.locator('#smbSourceHost').fill(samba.host);
    await page.locator('#smbSourceShare').fill(share);
    await page.locator('#smbSourceDomain').fill(user.domain);
    await page.locator('#smbSourceUsername').fill(user.username);
}

const closeFiles = page => page.locator('.fm-source-tab-close').first().click();

test('a saved share keeps the saved password chosen for it and opens with one click', async ({browser}) => {
    const context = await browser.newContext({baseURL: proxy.url, ignoreHTTPSErrors: true});
    const page = await context.newPage();
    await ui.signIn(page, admin.username, admin.password);
    await page.goto('/settings#ssh-rules');
    const enabled = page.locator('#settingCredentials');
    await expect(enabled).toBeEnabled();
    if (!await enabled.isChecked()) {
        await enabled.check();
        await ui.answerStepUp(page, admin.password, {timeout: 10_000});
    }
    await expect(enabled).toBeChecked();
    await page.goto('/');
    await ui.dismissTour(page);
    const created = page.evaluate(([name, username, secret]) => window.NativeCredentials
        .mutate('create', {name, username, password: secret}).then(() => true), ['NAS login', user.username, password]);
    await ui.answerStepUp(page, admin.password);
    expect(await created).toBe(true);

    await test.step('an unsaved share connects once with the chosen password', async () => {
        await openNewShare(page, 'Plain');
        await expect(modal(page).getByRole('button', {name: 'Use saved password'})).toHaveCount(0);
        await choice(page).selectOption({label: 'NAS login'});
        await page.locator('#smbSourceConnect').click();
        await ui.answerStepUp(page, admin.password, {timeout: 1500});
        await expect(modal(page)).not.toHaveClass(/show/);
        await expect(page.locator('#fmLeftTabs')).toContainText('Plain');
        await closeFiles(page);
        expect(await page.evaluate(async () => (await window.NativeCredentials.load()).credentials[0].uses.length)).toBe(0);
    });

    await test.step('the next new share starts without a chosen password', async () => {
        await openNewShare(page, 'Plain');
        await expect(choice(page)).toHaveValue('');
    });

    await test.step('saving keeps the chosen password with the share', async () => {
        await choice(page).selectOption({label: 'NAS login'});
        await page.locator('#smbSourceName').fill('NAS plain');
        await page.locator('#smbSourceSave').click();
        await expect(page.locator('#smbSourceStatus')).toContainText('saved');
        await expect(page.locator('#smbSourceSaved')).toContainText('NAS plain');
        await page.locator('#smbSourceClose').click();
    });

    await test.step('one click opens it after a reload', async () => {
        await page.reload();
        await ui.dismissTour(page);
        await page.evaluate(() => openFileManager());
        await shareRow(page, 'NAS plain').click();
        await expect(page.locator('#fmLeftTabs')).toContainText('Plain');
        await expect(modal(page)).not.toHaveClass(/show/);
        await closeFiles(page);
    });

    await test.step('the overview opens it with one click as well, before Files was opened', async () => {
        await page.reload();
        await ui.dismissTour(page);
        await page.locator('#overviewNavBtn').click();
        const row = page.locator('#odShares').getByRole('button', {name: 'Connect NAS plain'});
        await expect(row).toContainText('Saved');
        await row.click();
        await expect(page.locator('#fmLeftTabs')).toContainText('Plain');
        await expect(modal(page)).not.toHaveClass(/show/);
        await closeFiles(page);
    });

    await test.step('its dialog shows the assigned password', async () => {
        await newSmbShare(page).click();
        await page.locator('#smbSourceSaved').selectOption({index: 1});
        await expect(choice(page).locator('option:checked')).toHaveText('NAS login');
    });

    await test.step('a changed destination is not saved with the password unasked', async () => {
        await page.locator('#smbSourceShare').fill('Secure');
        await page.locator('#smbSourceSave').click();
        const question = page.locator('dialog.credential-question[open]');
        await expect(question).toContainText('Secure');
        await question.locator('.btn-secondary').click();
        expect(await page.evaluate(() => window.sftpFileManager.savedSmbShares[0].share)).toBe('Plain');
    });

    await test.step('choosing manual entry and saving removes the assignment', async () => {
        await page.locator('#smbSourceShare').fill('Plain');
        await choice(page).selectOption('');
        await page.locator('#smbSourceSave').click();
        await expect(page.locator('#smbSourceStatus')).toContainText('saved');
        expect(await page.evaluate(async () => (await window.NativeCredentials.load()).credentials[0].uses.length)).toBe(0);
    });

    await test.step('a saved share without password remembers the one it connects with', async () => {
        await choice(page).selectOption({label: 'NAS login'});
        await page.locator('#smbSourceConnect').click();
        await expect(page.locator('#fmLeftTabs')).toContainText('Plain');
        await closeFiles(page);
        await shareRow(page, 'NAS plain').click();
        await expect(page.locator('#fmLeftTabs')).toContainText('Plain');
        await expect(modal(page)).not.toHaveClass(/show/);
    });

    await context.close();
});
