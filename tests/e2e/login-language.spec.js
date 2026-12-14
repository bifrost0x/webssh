const {test, expect} = require('playwright/test');
const {assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

test.describe('German browser', () => {
    test.use({locale: 'de-DE'});

    test('the sign-in page follows the browser language until one is chosen', async ({page}) => {
        await page.goto('/login');
        await expect(page.locator('#langBtn')).toContainText('DE');
        await expect(page.locator('button[type="submit"].btn-primary')).toHaveText('Anmelden');
        await page.locator('#langBtn').click();
        await page.locator('[data-language-code="en"]').click();
        await page.reload();
        await expect(page.locator('#langBtn')).toContainText('EN');
    });
});

test('an unsupported browser language falls back to English', async ({browser}) => {
    const context = await browser.newContext({locale: 'pt-BR'});
    const page = await context.newPage();
    await page.goto('/login');
    await expect(page.locator('#langBtn')).toContainText('EN');
    await context.close();
});
