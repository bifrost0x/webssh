// Acceptance: Quick SFTP to a saved host behind a jump host that signs in
// with a password, on a plain HTTP installation (the homelab profile)
// against the test lab's ssh-bastion and ssh-inner. No saved password can
// be used there, so the form asks for the jump host password and says why;
// the first connection asks to trust the host keys of both hops like the
// terminal and ends with a browsable source.
const {test, expect} = require('playwright/test');
const {freshBackend, attachLogOnFailure} = require('../acceptance/backend');
const {loadLab} = require('../acceptance/lab');
const ui = require('../acceptance/ui');

const admin = {username: 'quickadmin', password: 'Quick-admin-password-5'};

let backend;
let lab;

test.beforeAll(async () => {
    lab = loadLab();
    backend = freshBackend('quick-jump');
    const result = await backend.createAdmin(admin.username, admin.password);
    expect(result.code, result.output).toBe(0);
    await backend.start();
});

test.afterAll(async () => {
    await backend?.dispose();
});

test.afterEach(async ({}, testInfo) => attachLogOnFailure(testInfo, backend));

test('Quick SFTP through a password jump host asks for its password and both host keys', async ({browser}) => {
    const context = await browser.newContext({baseURL: backend.baseURL});
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await ui.signIn(page, admin.username, admin.password);

    const bastion = lab.service('ssh-bastion');
    const inner = lab.service('ssh-inner');
    const password = lab.password('ssh-bastion', 'pwuser');
    await ui.createJumpHost(page, {name: 'Lab bastion', host: bastion.host, port: bastion.port, username: 'pwuser'});
    await ui.createHost(page, {
        name: 'Lab inner', host: inner.internal_host, port: inner.internal_port, username: 'pwuser',
        auth: 'password', jumpHost: 'Lab bastion',
    });
    await page.keyboard.press('Escape');

    await page.evaluate(() => openFileManager());
    await page.evaluate(() => window.sftpFileManager.openSourceLauncher('left'));
    await page.locator('.fm-source-row').filter({hasText: 'Lab inner'}).click();
    const form = page.locator('#fmQuickConnectModal');
    await expect(form).toBeVisible();
    await expect(page.locator('#fmQcHost')).toHaveValue(inner.internal_host);
    await expect(page.locator('#fmQcJumpLabel')).toHaveText('Password for jump host Lab bastion');
    await expect(page.locator('#fmQcJumpHint')).toContainText('Saved passwords need HTTPS');
    await expect(page.locator('#fmQcJumpSave')).toBeHidden();

    await page.locator('#fmQcPassword').fill(password);
    await page.locator('#fmQcConnectBtn').click();
    await expect(page.locator('.notification').filter({hasText: 'Enter the password of jump host Lab bastion.'})).toBeVisible();

    await ui.watchHostKeyPrompts(page);
    await page.locator('#fmQcJumpPassword').fill(password);
    await page.locator('#fmQcConnectBtn').click();
    for (const service of ['ssh-bastion', 'ssh-inner']) {
        const prompt = page.locator('#sshHostKeyModal');
        await expect(prompt).toBeVisible({timeout: 20_000});
        const shown = await page.locator('#sshHostKeyFingerprint').textContent();
        expect(lab.fingerprints(service).some(value => shown.includes(value)), shown).toBe(true);
        await page.locator('#sshHostKeyAccept').click();
        await expect(prompt).toBeHidden();
    }
    expect((await ui.hostKeyPrompts(page)).map(prompt => prompt.context)).toEqual(['jump_host', 'target']);
    await expect(form).toBeHidden({timeout: 20_000});
    await expect.poll(() => page.evaluate(() => window.sftpFileManager.panes.left.source?.sourceId || ''))
        .toMatch(/^sftp-quick:/);

    expect(errors).toEqual([]);
    await context.close();
});
