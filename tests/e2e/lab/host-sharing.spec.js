// Acceptance: an account opens the saved host of another account. The
// host sits behind a jump host and signs in with a key only its owner has;
// the recipient gets a shell and the files without seeing any of it, and
// loses the session as soon as the owner stops sharing.
const {test, expect} = require('playwright/test');
const {freshBackend, attachLogOnFailure} = require('../acceptance/backend');
const {loadLab} = require('../acceptance/lab');
const ui = require('../acceptance/ui');

const owner = {username: 'shareowner', password: 'Share-owner-password-7'};
const guest = {username: 'shareguest', password: 'Share-guest-password-7'};

let backend;
let lab;

test.beforeAll(async () => {
    lab = loadLab();
    backend = freshBackend('sharing');
});

test.afterAll(async () => {
    await backend?.dispose();
});

test.afterEach(async ({}, testInfo) => attachLogOnFailure(testInfo, backend));

test('a shared host opens with the key and the route of its owner and closes with the share', async ({browser}) => {
    for (const account of [owner, guest]) {
        const result = await backend.createAdmin(account.username, account.password);
        expect(result.code, result.output).toBe(0);
    }
    await backend.start();
    const open = async account => {
        const context = await browser.newContext({baseURL: backend.baseURL});
        const page = await context.newPage();
        await ui.signIn(page, account.username, account.password);
        return page;
    };
    const own = await open(owner);

    await test.step('the owner saves the host and accepts its keys', async () => {
        const bastion = lab.service('ssh-bastion');
        const inner = lab.service('ssh-inner');
        await ui.uploadKey(own, {name: 'Lab ed25519', content: lab.clientKey('ed25519'), password: owner.password});
        await ui.createJumpHost(own, {name: 'Lab bastion', host: bastion.host, port: bastion.port, username: 'keyuser', key: 'Lab ed25519'});
        await ui.createHost(own, {name: 'Lab inner', host: inner.internal_host, port: inner.internal_port, username: 'keyuser',
            auth: 'key', key: 'Lab ed25519', jumpHost: 'Lab bastion'});
        const session = await ui.connectSavedHost(own, 'Lab inner', {acceptHostKeys: 2});
        await ui.closeSessionTab(own, session);
    });

    await test.step('the administration allows sharing', async () => {
        await own.goto('/settings#host-sharing');
        await expect(own.locator('#settingHostSharing')).toBeEnabled();
        await own.locator('#settingHostSharing').check();
        await ui.answerStepUp(own, owner.password, {timeout: 10_000});
        await expect.poll(async () => (await (await own.request.get('/admin/api/settings')).json()).host_sharing_enabled).toBe(true);
        await own.goto('/');
        await ui.dismissTour(own);
    });

    const dialog = own.locator('.host-share-dialog');
    await test.step('the owner shares the host', async () => {
        await ui.openHosts(own);
        await ui.hostRow(own, 'Lab inner').click();
        await own.locator('#profileDetailView [data-profile-action="share"]').click();
        await own.locator('#hostShareAccount').fill(guest.username);
        await dialog.getByRole('button', {name: 'Share', exact: true}).click();
        const question = own.locator('.credential-question');
        await question.locator('input').fill(owner.password);
        await question.getByRole('button', {name: 'Confirm'}).click();
        await expect(dialog.locator('li')).toContainText(guest.username);
    });

    const other = await open(guest);
    let session;
    await test.step('the other account opens it without a key, a password or a question', async () => {
        expect(await other.evaluate(() => window.ProfileManager.profiles.length)).toBe(0);
        await ui.watchHostKeyPrompts(other);
        // Without a host of its own the account finds the way in the empty overview.
        await other.locator('#overviewSharedHosts').click();
        const card = other.locator('#profileManagementList .is-shared');
        await expect(card).toContainText('Lab inner');
        await expect(card).toContainText(`Shared by ${owner.username}`);
        await card.getByRole('button', {name: 'Connect Lab inner'}).click();
        await expect.poll(() => ui.sessionIds(other), {timeout: 30_000}).toHaveLength(1);
        [session] = await ui.sessionIds(other);
        await ui.shellRoundTrip(other, session, 'shared');
        expect(await ui.hostKeyPrompts(other)).toEqual([]);
        expect(await other.evaluate(() => [window.ProfileManager.keys.length, window.JumpHostManager.jumpHosts.length])).toEqual([0, 0]);
    });

    await test.step('the session comes back after a reload', async () => {
        await other.reload();
        await expect.poll(() => ui.sessionIds(other)).toContain(session);
        await ui.shellRoundTrip(other, session, 'again');
    });

    await test.step('the session ends with the share', async () => {
        await dialog.getByRole('button', {name: `Stop sharing with ${guest.username}`}).click();
        await own.locator('.confirm-dialog').getByRole('button', {name: 'Stop sharing', exact: true}).click();
        await expect(dialog.locator('li')).toHaveCount(0);
        await expect.poll(() => other.evaluate(id => SessionManager.getSession(id)?.connected === true, session)).toBe(false);
        await ui.openHosts(other);
        await expect(other.locator('#profileManagementList .is-shared')).toHaveCount(0);
    });
});
