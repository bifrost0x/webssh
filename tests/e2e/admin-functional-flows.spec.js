const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests, answerConfirm, reviewScreenshot} = require('./helpers');

async function reauthenticate(page) {
    await expect(page.locator('#stepUpModal')).toBeVisible();
    await page.locator('#stepUpPassword').fill('browser-password');
    await page.locator('#stepUpSubmit').click();
    await expect(page.locator('#stepUpModal')).not.toBeVisible();
}

for (const width of [1536, 390]) {
    test(`user creation, role changes, locking and deletion work at ${width}px`, async ({page}) => {
        await page.setViewportSize({width, height: 960});
        await login(page);
        await page.goto('/admin');
        const username = `functional_user_${width}`;
        await page.locator('#adminAddUserBtn').click();
        await page.locator('#newUsername').fill(username);
        await page.locator('#newPassword').fill('Isolated-browser-test-42!');
        await page.locator('#submitNewUser').click();
        await reauthenticate(page);
        const row = page.locator(`#adminUsersBody tr[data-username="${username}"]`);
        await expect(row).toHaveAttribute('data-role', 'user');
        await page.locator('#adminUserSearch').fill(username);
        for (const [action, attribute, value] of [
            ['promote', 'data-role', 'admin'],
            ['demote', 'data-role', 'user'],
            ['lock', 'data-locked', 'true'],
            ['unlock', 'data-locked', 'false'],
        ]) {
            await row.locator('summary').click();
            await row.locator(`[data-act="${action}"]`).click();
            await reauthenticate(page);
            await expect(row).toHaveAttribute(attribute, value);
        }
        await page.reload();
        await expect(row).toHaveAttribute('data-role', 'user');
        await expect(row).toHaveAttribute('data-locked', 'false');
        // Filter again so the row does not sit below the fold: scrolling it
        // into view would close the fixed action menu right after it opens.
        await page.locator('#adminUserSearch').fill(username);
        await row.locator('summary').click();
        await row.locator('[data-act="delete"]').click();
        await answerConfirm(page, false);
        await expect(row).toHaveCount(1);
        await expect(page.locator('#stepUpModal')).not.toBeVisible();
        await row.locator('summary').click();
        await row.locator('[data-act="delete"]').click();
        await answerConfirm(page);
        await reauthenticate(page);
        await expect(row).toHaveCount(0);
        await page.reload();
        await expect(row).toHaveCount(0);
        await assertNoExternalRequests(page);
    });
}

for (const width of [1536, 390, 3440]) {
    test(`backup creation, verification and restore cancellation work at ${width}px`, async ({page}, testInfo) => {
        test.setTimeout(60_000);
        page.setDefaultTimeout(10_000);
        await page.setViewportSize({width, height: 960});
        await login(page);
        await page.goto('/settings#backup');
        await expect(page.locator('#tab-backup [data-i18n="backup.sensitiveWarning"]')).toContainText('exclude saved remote passwords and SSH keys');
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
        await page.locator('#backupCreateBtn').click();
        if (width === 1536) {
            // Exercise keyboard submission in this real backup round trip rather
            // than creating a fourth backup against the three-per-hour limit.
            const input = page.locator('#stepUpPassword');
            await expect(input).toBeFocused();
            await input.press('Enter');
            await expect(page.locator('#stepUpModal')).toBeVisible();
            let creations = 0;
            page.on('request', request => {
                if (request.method() === 'POST' && new URL(request.url()).pathname === '/admin/api/backups') creations++;
            });
            await input.fill('browser-password');
            await input.press('Enter');
            await expect(page.locator('#stepUpModal')).not.toBeVisible();
            await expect(page.locator('#backupDownloadBtn')).toBeEnabled({timeout: 20_000});
            expect(creations).toBe(1);
        } else {
            await reauthenticate(page);
        }
        await expect(page.locator('#backupDownloadBtn')).toBeEnabled({timeout: 20_000});
        const downloading = page.waitForEvent('download');
        await page.locator('#backupDownloadBtn').click();
        await reauthenticate(page);
        const download = await downloading;
        expect(download.suggestedFilename()).toMatch(/^webssh-backup-\d{8}T\d{6}Z\.tar$/);
        await expect(page.locator('#backupDownloadBtn')).toBeDisabled();
        await page.locator('#backupUploadFile').setInputFiles(await download.path());
        await page.locator('#backupUploadBtn').click();
        await reauthenticate(page);
        await expect(page.locator('#backupCompatible')).toHaveText('Yes', {timeout: 20_000});
        await expect(page.locator('#backupRestoreBtn')).toBeEnabled();
        await page.locator('#backupRestoreBtn').click();
        await expect(page.locator('#restoreFirstConfirmModal')).toBeVisible();
        await expect(page.locator('#restoreFirstConfirmModal')).toContainText('SSH keys');
        await expect(page.locator('#restoreFirstConfirmModal')).toHaveCSS('opacity', '1');
        await reviewScreenshot(page, {path: testInfo.outputPath(`restore-policy-${width}.png`)});
        await page.locator('#restoreFirstAcknowledge').check();
        await page.locator('#restoreFirstContinue').click();
        await reauthenticate(page);
        await expect(page.locator('#restoreSecondConfirmModal')).toBeVisible();
        await page.locator('#restoreSecondCancel').click();
        await expect(page.locator('#restoreSecondConfirmModal')).not.toBeVisible();
        await page.goto('/admin');
        await expect(page.locator('#adminUsersBody')).toContainText('e2e_admin');
        await assertNoExternalRequests(page);
    });
}

test('resetting MFA asks in an in-app dialog for the username and still requires step-up', async ({page}) => {
    const native = [];
    page.on('dialog', async dialog => { native.push(dialog.type()); await dialog.dismiss(); });
    const username = 'mfa_reset_dialog_user';
    // The action is offered for accounts with MFA; this fresh account is shown
    // as one so the shared seeded MFA accounts stay untouched.
    await page.route('**/admin/api/users', async route => {
        if (route.request().method() !== 'GET') return route.fallback();
        const response = await route.fetch();
        const data = await response.json();
        for (const user of data.users || []) if (user.username === username) user.mfa_enabled = true;
        await route.fulfill({response, json: data});
    });
    await login(page);
    await page.goto('/admin');
    await page.locator('#adminAddUserBtn').click();
    await page.locator('#newUsername').fill(username);
    await page.locator('#newPassword').fill('Isolated-browser-test-42!');
    await page.locator('#submitNewUser').click();
    await reauthenticate(page);
    const row = page.locator(`#adminUsersBody tr[data-username="${username}"]`);
    await page.locator('#adminUserSearch').fill(username);
    let resets = 0;
    page.on('request', request => {
        if (request.method() === 'DELETE' && /\/admin\/api\/users\/\d+\/mfa$/.test(new URL(request.url()).pathname)) resets++;
    });

    await row.locator('summary').click();
    await row.locator('[data-act="mfa-reset"]').click();
    const dialog = page.getByRole('dialog', {name: `Reset MFA for ${username}?`});
    await expect(dialog).toBeVisible();
    const field = dialog.getByLabel('Username');
    await expect(field).toBeFocused();
    const confirm = dialog.getByRole('button', {name: 'Reset MFA', exact: true});
    await expect(confirm).toBeDisabled();
    await field.fill(`${username}x`);
    await expect(confirm).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
    await expect(page.locator('#stepUpModal')).not.toBeVisible();
    expect(resets).toBe(0);

    await row.locator('summary').click();
    await row.locator('[data-act="mfa-reset"]').click();
    await expect(dialog).toBeVisible();
    await dialog.getByLabel('Username').fill(username);
    await dialog.getByRole('button', {name: 'Reset MFA', exact: true}).click();
    await expect(dialog).toHaveCount(0);
    await reauthenticate(page);
    await expect.poll(() => resets).toBe(1);
    await expect(page.locator('.notification-success').filter({hasText: 'Done'})).toBeVisible();
    expect(native).toEqual([]);

    await row.locator('summary').click();
    await row.locator('[data-act="delete"]').click();
    await answerConfirm(page);
    await reauthenticate(page);
    await expect(row).toHaveCount(0);
});

test('admin dates follow the interface language, not the browser locale', async ({page}) => {
    await login(page);
    await page.goto('/admin');
    const created = page.locator('#adminUsersBody tr[data-username="e2e_admin"] td').nth(4);
    // Playwright's browser runs in en-US.
    await expect(created).toHaveText(/^\d{1,2}\/\d{1,2}\/\d{4}, \d{1,2}:\d{2}:\d{2}\s?[AP]M$/);
    await page.evaluate(() => window.i18n.setLanguage('de'));
    await expect(created).toHaveText(/^\d{1,2}\.\d{1,2}\.\d{4}, \d{2}:\d{2}:\d{2}$/);
    await page.evaluate(() => window.i18n.setLanguage('en'));
});

test('second-factor dates follow the interface language', async ({page}) => {
    await page.route('**/api/totp/authenticators', route => route.request().method() === 'GET'
        ? route.fulfill({json: {authenticators: [{id: 'totp-1', label: 'Phone', created_at: '2026-12-01T05:13:42Z'}]}})
        : route.fallback());
    await login(page);
    await page.goto('/settings#factors');
    const created = page.locator('#totpList time');
    await expect(created).toHaveText(/[AP]M$/);
    await page.evaluate(() => window.i18n.setLanguage('de'));
    await expect(created).toHaveText(/^\d{1,2}\.\d{1,2}\.2026, \d{2}:\d{2}:42$/);
    await page.evaluate(() => window.i18n.setLanguage('en'));
});
