const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

async function openUsers(page) {
    await login(page, 'e2e_admin', {workspace: false});
    await page.goto('/admin');
    const row = page.locator('#adminUsersBody tr[data-username="e2e_user"]');
    await expect(row).toBeVisible();
    return row;
}

async function chooseAction(row, action) {
    await row.locator('summary').click();
    await row.locator(`[data-act="${action}"]`).click();
}

test('account actions name the account and what locking ends', async ({page}) => {
    const row = await openUsers(page);
    await chooseAction(row, 'lock');
    await expect(page.locator('#stepUpPurpose')).toContainText('Lock: e2e_user');
    await expect(page.locator('#stepUpPurpose')).toContainText('ends the account\'s SSH sessions');
    await page.locator('#stepUpCancelButton').click();
    await chooseAction(row, 'promote');
    await expect(page.locator('#stepUpPurpose')).toHaveText('Promote: e2e_user');
    await page.locator('#stepUpCancelButton').click();
    await expect(row).toHaveAttribute('data-locked', 'false');
});

test('locking without a password dialog is confirmed first', async ({page}) => {
    const row = await openUsers(page);
    let locked = 0;
    await page.route('**/api/step-up/intents', route => route.fulfill({json: {method: 'recent', grant: 'fixture-grant'}}));
    await page.route('**/admin/api/users/*/lock', route => { locked += 1; return route.fulfill({json: {ok: true}}); });
    await chooseAction(row, 'lock');
    const dialog = page.getByRole('dialog').filter({hasText: 'Lock: e2e_user'});
    await dialog.getByRole('button', {name: 'Cancel', exact: true}).click();
    await expect(dialog).toHaveCount(0);
    expect(locked).toBe(0);
    await chooseAction(row, 'lock');
    await dialog.getByRole('button', {name: 'Continue', exact: true}).click();
    await expect.poll(() => locked).toBe(1);
});

test('account forms report mistakes before asking for the password', async ({page}) => {
    const row = await openUsers(page);
    const notice = page.locator('.notification').last();
    await page.locator('#adminAddUserBtn').click();
    await page.locator('#newUsername').fill('ab');
    await page.locator('#newPassword').fill('long enough');
    await page.locator('#submitNewUser').click();
    await expect(notice).toContainText('3-32 characters');
    await page.locator('#newUsername').fill('valid_name');
    await page.locator('#newPassword').fill('short');
    await page.locator('#submitNewUser').click();
    await expect(notice).toContainText('Minimum 8 characters');
    await expect(page.locator('#stepUpModal')).toBeHidden();
    await page.locator('#closeAddUser').click();

    await chooseAction(row, 'recovery');
    await page.locator('#securityActionConfirmation').fill('e2e_admin');
    await page.locator('#submitSecurityAction').click();
    await expect(notice).toContainText('Type "e2e_user" to confirm');
    await expect(page.locator('#stepUpModal')).toBeHidden();
});

test('new recovery codes stay open until they are saved', async ({page}) => {
    const row = await openUsers(page);
    await page.route('**/admin/api/users/*/recovery', route => route.fulfill({json: {codes: ['fixture-one', 'fixture-two']}}));
    await chooseAction(row, 'recovery');
    await expect(page.locator('#securityActionHint')).toContainText('not the password');
    await page.locator('#securityActionConfirmation').fill('e2e_user');
    await page.locator('#submitSecurityAction').click();
    await page.locator('#stepUpPassword').fill('browser-password');
    await page.locator('#stepUpSubmit').click();
    await expect(page.locator('#securityActionResult')).toHaveValue('fixture-one\nfixture-two');
    await page.keyboard.press('Escape');
    await page.mouse.click(5, 5);
    await expect(page.locator('#securityActionResult')).toBeVisible();
    const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', {name: 'Download codes'}).click()]);
    expect(download.suggestedFilename()).toBe('webssh-recovery-codes.txt');
    await page.locator('#securityActionCodesSaved').click();
    await expect(page.locator('#securityActionModal')).toBeHidden();
});

test.describe('west of UTC', () => {
    test.use({timezoneId: 'America/New_York'});
    test('account times are shown in the time zone of the browser', async ({page}) => {
        await page.route('**/admin/api/users', async route => {
            const response = await route.fetch();
            const data = await response.json();
            data.users.find(user => user.username === 'e2e_user').last_login = '2026-01-10T08:31:56.123456';
            await route.fulfill({response, json: data});
        });
        const row = await openUsers(page);
        await expect(row).toContainText('3:31:56');
    });
});

test('a wrong account password is asked for again in place', async ({page}) => {
    await login(page, 'e2e_user', {workspace: false});
    await page.goto('/security');
    await page.locator('[data-account-section="recovery"]').click();
    await page.locator('#recoveryGenerateBtn').click();
    await page.locator('#securityConfirmationPassword').fill('not the password');
    await page.locator('#securityConfirmationSubmit').click();
    await expect(page.locator('#securityConfirmationError')).toContainText('Wrong password');
    await page.locator('#securityConfirmationPassword').fill('browser-password');
    await page.locator('#securityConfirmationSubmit').click();
    await expect(page.locator('#recoveryCodes')).toContainText('not be shown again');
    await expect(page.getByRole('button', {name: 'Copy codes'})).toBeVisible();
    await expect(page.locator('#recoveryCodesMfaOff')).toBeVisible();
});
