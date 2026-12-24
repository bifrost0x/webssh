const {test, expect} = require('playwright/test');
const {login, openSettings, assertNoExternalRequests} = require('./helpers');

const PAGES = {
    'security-overview': [[null, '#authenticationSessionDurationSelect'], ['factors', '#totpAddBtn'],
        ['recovery', '[data-account-panel="recovery"]'], ['password', '[data-account-panel="password"]']],
    authentication: [[null, '#settingRegistration'], ['sign-in-protection', '#signInProtectionSave'], ['github', '#githubAuthClientId']],
    'ssh-rules': [[null, '#settingTailnetRestriction'], ['host-trust', '[data-settings-panel="host-trust"]'],
        ['key-exchange', '[data-settings-panel="key-exchange"]'], ['host-sharing', '#settingHostSharing']],
};
const entry = name => `.settings-center-navigation [data-account-section="${name}"],.settings-center-navigation [data-settings-section="${name}"]`;

test('pages that belong together share one entry and a row of tabs', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await page.goto('/settings');
    for (const [owner, tabs] of Object.entries(PAGES)) {
        await page.locator(entry(owner)).click();
        const row = page.locator(`.settings-subtabs[data-subtabs-of="${owner}"]`);
        await expect(page.locator('.settings-subtabs:visible')).toHaveCount(1);
        await expect(row.locator('button')).toHaveCount(tabs.length);
        for (const [name, control] of [...tabs.slice(1), tabs[0]]) {
            const tab = name ? row.locator(`[data-account-section="${name}"],[data-settings-section="${name}"]`)
                : row.locator('[data-subtab-first]');
            await tab.focus();
            await page.keyboard.press('Enter');
            await expect(page.locator(control)).toBeVisible();
            await expect(tab).toHaveAttribute('aria-current', 'page');
            await expect(row.locator('[aria-current="page"]')).toHaveCount(1);
            await expect(page.locator(entry(owner))).toHaveAttribute('aria-current', 'page');
            expect(new URL(page.url()).hash).toBe(`#${name || owner}`);
        }
    }
    await openSettings(page, 'preferences');
    await expect(page.locator('.settings-subtabs:visible')).toHaveCount(0);
    await assertNoExternalRequests(page);
});

test('links to pages that were merged still open their settings', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    for (const [hash, control] of [['registration', '#settingRegistration'], ['retention', '#auditRetention'],
        ['password', '[data-account-panel="password"]'], ['host-trust', '[data-settings-panel="host-trust"]']]) {
        await page.goto(`/settings#${hash}`);
        await page.reload();
        await expect(page.locator(control), hash).toBeVisible();
    }
});

test('every page can be chosen from the list on a phone', async ({page}) => {
    await page.setViewportSize({width: 390, height: 844});
    await login(page, 'e2e_admin', {workspace: false});
    await page.goto('/settings');
    const select = page.locator('#settingsMobileSection');
    for (const [owner, tabs] of Object.entries(PAGES)) {
        for (const [name, control] of tabs) {
            await select.selectOption(name || owner);
            await expect(page.locator(control)).toBeVisible();
            await expect(select).toHaveValue(name || owner);
        }
    }
    await expect(page.locator('.settings-subtabs:visible')).toHaveCount(0);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test('switches keep their shape on a phone', async ({page}) => {
    await page.setViewportSize({width: 390, height: 844});
    await login(page, 'e2e_admin', {workspace: false});
    await page.goto('/settings#preferences');
    const box = await page.locator('#copyOnSelectInput').boundingBox();
    expect([box.width, box.height]).toEqual([38, 22]);
});

test('the audit page shows the stored number of files and keeps an unsaved entry', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await page.route('**/admin/api/audit?**', route => route.fulfill({json: {backup_count: 17, offset: 0, total: 0, items: []}}));
    await page.goto('/settings#audit');
    const field = page.locator('#auditRetention');
    await expect(field).toHaveValue('17');
    await field.fill('23');
    await openSettings(page, 'users');
    // The page opens after the address has changed; leaving before that would be undone.
    await expect(page.locator('#tab-users')).toBeVisible();
    const loaded = page.waitForResponse('**/admin/api/audit?**');
    await openSettings(page, 'audit');
    await loaded;
    await expect(field).toHaveValue('23');
});
