const {test, expect} = require('playwright/test');
const {login} = require('./helpers');

// Deleting the last passkey of an account that requires MFA is refused by
// the server after the step-up. The page knows it from the security state
// and says so before it asks for a confirmation or a step-up. The account
// state is simulated, so the seed account stays unchanged.
test('the last passkey of an MFA account is refused before the step-up', async ({page}) => {
    await login(page, 'e2e_user', {workspace: false});
    const state = {mfa_enabled: true, passkey_count: 1, totp_count: 0, total: 1, can_enable_mfa: false, can_disable_mfa: true};
    await page.route('**/api/account/security-state', route => route.fulfill({json: state}));
    await page.route('**/api/webauthn/credentials', route => route.fulfill({
        json: {credentials: [{id: 41, name: 'Only passkey', created_at: '2026-11-01T10:00:00'}]},
    }));
    const stepUps = [];
    page.on('request', request => {
        if (request.url().includes('/step-up/')) stepUps.push(request.url());
    });
    const dialogs = [];
    page.on('dialog', dialog => {
        dialogs.push(dialog.message());
        dialog.dismiss();
    });
    await page.goto('/security');
    await page.locator('[data-account-section="factors"]').click();
    const row = page.locator('#passkeyList .security-factor-row', {hasText: 'Only passkey'});
    await expect(row).toBeVisible();
    await row.getByRole('button', {name: 'Delete Only passkey'}).click();
    await expect(page.locator('.notification-error', {hasText: 'Add a replacement factor or disable MFA first.'})).toHaveCount(1);
    await expect(page.locator('#securityConfirmationModal')).not.toHaveClass(/show/);
    expect(dialogs).toEqual([]);
    expect(stepUps).toEqual([]);

    // With a second factor the deletion goes on to the confirmation.
    state.totp_count = 1;
    state.total = 2;
    await page.reload();
    await page.locator('[data-account-section="factors"]').click();
    await page.locator('#passkeyList').getByRole('button', {name: 'Delete Only passkey'}).click();
    await expect.poll(async () => dialogs.length + await page.getByRole('dialog').count() + await page.getByRole('alertdialog').count())
        .toBeGreaterThan(0);
    await expect(page.locator('.notification-error')).toHaveCount(0);
});
