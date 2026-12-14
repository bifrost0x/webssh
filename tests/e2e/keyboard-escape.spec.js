const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

test('Escape closes the account menu and returns to its button', async ({page}) => {
    await login(page);
    const button = page.locator('#accountBtnHeader');
    await button.focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('#accountDropdownHeader')).toHaveClass(/show/);
    await page.keyboard.press('Escape');
    await expect(page.locator('#accountDropdownHeader')).not.toHaveClass(/show/);
    await expect(button).toHaveAttribute('aria-expanded', 'false');
    await expect(button).toBeFocused();
});

test('Escape leaves a new host editor and focus returns to New host', async ({page}) => {
    await page.setViewportSize({width: 1280, height: 900});
    await login(page);
    await page.locator('#manageProfilesBtn').click();
    await page.locator('#newProfileBtn').click();
    await expect(page.locator('#profileEditorName')).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(page.locator('#profileEditorName')).toBeHidden();
    await expect(page.locator('#newProfileBtn')).toBeFocused();

    await page.locator('#newProfileBtn').click();
    await page.locator('#cancelProfileEditorBtn').click();
    await expect(page.locator('#newProfileBtn')).toBeFocused();
});
