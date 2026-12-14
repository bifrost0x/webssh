const {test, expect} = require('playwright/test');
const {login, setPageTransport, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

const refusals = page => {
    const seen = {requests: [], errors: []};
    page.on('request', request => {
        const path = new URL(request.url()).pathname;
        if (/^\/api\/(credentials|automation)\//.test(path)) seen.requests.push(path);
    });
    page.on('console', message => { if (message.type() === 'error') seen.errors.push(message.text()); });
    return seen;
};

// Over plain HTTP the server refuses saved passwords; the page knows it and
// shows the same notice without asking.
test('saved passwords are not requested over plain HTTP', async ({page}) => {
    const seen = refusals(page);
    await login(page, 'e2e_admin', {workspace: false});
    await expect(page.locator('body')).toHaveAttribute('data-reached-over-https', 'false');
    await page.evaluate(() => window.openConnectionAssetManager('passwords'));
    await expect(page.locator('#credentialManagementView [role="status"]')).toContainText('requires HTTPS');
    await page.waitForTimeout(500);
    expect(seen.requests.filter(path => path.startsWith('/api/credentials'))).toEqual([]);
    expect(seen.errors.filter(text => text.includes('403'))).toEqual([]);
});

// Automation's own check passes on loopback in the e2e server; a page that
// fails it shows the HTTPS notice without asking the automation routes.
test('automation is not requested when the page failed its HTTPS check', async ({page}) => {
    await setPageTransport(page, {automationSecure: false});
    const seen = refusals(page);
    await login(page, 'e2e_admin', {workspace: false});
    await expect(page.locator('body')).toHaveAttribute('data-automation-secure', 'false');
    await page.locator('#automationNavBtn').click();
    await expect(page.locator('#automationNativeView')).toContainText('Automation requires HTTPS');
    await page.locator('#overviewNavBtn').click();
    await expect(page.locator('#odNextRun')).toHaveText('Automation data is unavailable right now.');
    await page.waitForTimeout(500);
    expect(seen.requests.filter(path => path.startsWith('/api/automation'))).toEqual([]);
    expect(seen.errors.filter(text => text.includes('403'))).toEqual([]);
});

// The loopback exception still lets automation ask its routes.
test('automation is requested when the page passed its HTTPS check', async ({page}) => {
    const seen = refusals(page);
    await login(page, 'e2e_admin', {workspace: false});
    await expect(page.locator('body')).toHaveAttribute('data-automation-secure', 'true');
    await page.locator('#automationNavBtn').click();
    await expect.poll(() => seen.requests.filter(path => path === '/api/automation/state').length).toBeGreaterThan(0);
});
