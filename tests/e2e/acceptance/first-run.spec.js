// Acceptance: the first visit of a new installation (backend.js). The
// registration says that it creates the administrator, and the tour after
// it shows plain settings without asking for a confirmation.
const {test, expect} = require('playwright/test');
const {freshBackend, attachLogOnFailure} = require('./backend');

let backend;

test.beforeAll(async () => {
    backend = freshBackend('first-run');
    await backend.start();
});

test.afterAll(async () => {
    await backend?.dispose();
});

test.afterEach(async ({}, testInfo) => attachLogOnFailure(testInfo, backend));

test('the first visit creates the administrator account', async ({browser}) => {
    const context = await browser.newContext({baseURL: backend.baseURL});
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));

    await page.goto('/');
    await expect(page).toHaveURL(/\/register$/);
    await expect(page.locator('h1').last()).toHaveText('Create the administrator account');
    await expect(page.locator('.auth-header')).toContainText('The first account becomes the administrator');
    await expect(page.getByText('Please log in to access this page.')).toHaveCount(0);
    await expect(page.locator('.auth-footer')).toHaveCount(0);
    await page.locator('#langBtn').click();
    await page.locator('#langDropdown').getByText('Deutsch').click();
    await expect(page.locator('h1').last()).toHaveText('Administratorkonto erstellen');

    await page.locator('#username').fill('firstadmin');
    await page.locator('#password').fill('First-admin-password-7');
    await page.locator('#confirm_password').fill('First-admin-password-7');
    await page.locator('#submitBtn').click();
    await expect(page).toHaveURL(/\/$/);

    // The registration is closed now: the page is the ordinary sign-in again.
    const other = await browser.newContext({baseURL: backend.baseURL});
    const visitor = await other.newPage();
    await visitor.goto('/register');
    await expect(visitor).toHaveURL(/\/login$/);
    await other.close();

    const tour = page.locator('.intro-tour');
    await expect(tour).toBeVisible();
    for (let step = 0; step < 7; step++) await tour.locator('footer .btn-primary').click();
    await expect(tour.locator('dl').first()).not.toContainText('BOOTSTRAP_REGISTRATION_ENABLED');
    await expect(tour.locator('input[type="checkbox"]')).toHaveCount(0);
    await tour.locator('footer .btn-primary').click();
    await expect(tour).toHaveCount(0);
    expect(errors).toEqual([]);
    await context.close();
});
