const {test, expect} = require('playwright/test');
const {login} = require('./helpers');

async function openAddUser(page) {
    await page.goto('/settings#users');
    await page.locator('#adminAddUserBtn').click();
    await expect(page.locator('#addUserModal')).toHaveClass(/show/);
}

async function refuseShortName(page) {
    await page.locator('#newUsername').fill('a');
    await page.locator('#submitNewUser').click();
}

// Administration errors behave like those of the main page: they stay long
// enough to be read, wait while the pointer is on them and can be closed.
test('administration error toasts wait under the pointer and can be closed', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await page.clock.install();
    await openAddUser(page);
    const container = page.locator('#notificationContainer');
    await expect(container).not.toHaveAttribute('aria-live');

    await refuseShortName(page);
    const toast = container.locator('.notification-error');
    await expect(toast).toHaveCount(1);
    await expect(toast).toHaveAttribute('role', 'alert');
    await toast.hover();
    await page.clock.runFor(10_000);
    await expect(toast).toBeVisible();
    await page.mouse.move(5, 5);
    await page.clock.runFor(5_000);
    await expect(toast).toBeVisible();
    await page.clock.runFor(4_000);
    await expect(toast).toHaveCount(0);

    await refuseShortName(page);
    await expect(toast).toHaveCount(1);
    await toast.getByRole('button', {name: 'Dismiss notification'}).click();
    await page.clock.runFor(500);
    await expect(toast).toHaveCount(0);
});

test('administration toasts are limited to four, two on narrow screens', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await openAddUser(page);
    await page.locator('#newUsername').fill('a');
    // Clicked by script: on a phone the toasts cover the dialog.
    const submit = () => page.locator('#submitNewUser').evaluate(button => button.click());
    const toasts = page.locator('#notificationContainer .notification:not(.fade-out)');
    for (let i = 0; i < 6; i++) await submit();
    await expect(toasts).toHaveCount(4);

    await page.setViewportSize({width: 390, height: 844});
    await submit();
    await expect(toasts).toHaveCount(2);
});

test('Tab stays inside the Add User dialog', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await openAddUser(page);
    const dialog = page.locator('#addUserModal');
    await page.locator('#submitNewUser').focus();
    await page.keyboard.press('Tab');
    await expect(page.locator('#closeAddUser')).toBeFocused();
    await page.keyboard.press('Shift+Tab');
    await expect(page.locator('#submitNewUser')).toBeFocused();
    for (let i = 0; i < 7; i++) {
        await page.keyboard.press('Tab');
        expect(await dialog.evaluate(node => node.contains(document.activeElement))).toBe(true);
    }
    await page.keyboard.press('Escape');
    await expect(dialog).not.toHaveClass(/show/);
    await expect(page.locator('#adminAddUserBtn')).toBeFocused();
});
