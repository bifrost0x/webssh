const {test, expect} = require('playwright/test');
const {openView, login, assertNoExternalRequests, filePlace} = require('./helpers');

for (const width of [390, 1440]) {
    test(`cancelling a host file connection returns keyboard focus to Files at ${width}px`, async ({page}) => {
        await page.setViewportSize({width, height: 800});
        await login(page, 'e2e_admin', {workspace: false});
        await openView(page, 'files');
        const choose = page.locator('#fmLeftList .fm-empty-source-cta');
        // A phone chooses in a dialog, a large screen in the host list beside the files.
        const search = page.locator(width < 1024 ? '#fmSourceSearch' : '#shellHostFilter');
        await choose.click();
        await expect(search).toBeFocused();
        await search.fill('Password review');
        await filePlace(page, 'profile:password-review').click();
        await expect(page.locator('#connectionModal')).toBeVisible();
        await expect(page.locator('#hostInput')).toHaveValue('password.local');
        await expect(page.locator('#passwordInput')).toBeFocused();
        await page.keyboard.press('Escape');
        await expect(page.locator('#connectionModal')).toBeHidden();
        await expect.poll(() => page.evaluate(() => Boolean(document.activeElement.closest('#sftpFileManager, #shellGroups')))).toBe(true);
        await choose.focus();
        await page.keyboard.press('Enter');
        await expect(search).toBeFocused();
        await assertNoExternalRequests(page);
    });
}
