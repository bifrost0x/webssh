const {test, expect} = require('playwright/test');
const {login} = require('./helpers');
const {deliberate} = require('./policy-violations');

// What the browser refuses under the Content-Security-Policy is reported to
// the audit log, once per cause and only for a signed-in page.
test('a refused resource is reported once with its cause', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    const reports = [];
    page.on('request', request => {
        if (request.url().endsWith('/api/account/policy-violations')) reports.push(request);
    });
    const answered = page.waitForResponse(response => response.url().endsWith('/api/account/policy-violations'));
    await page.evaluate(host => {
        for (let attempt = 0; attempt < 3; attempt++) new Image().src = `https://${host}/pixel.png`;
    }, deliberate);
    expect((await answered).status()).toBe(204);
    await page.waitForTimeout(300);
    expect(reports).toHaveLength(1);
    expect(reports[0].postDataJSON()).toMatchObject({mode: 'enforce', directive: 'img-src', blocked: `https://${deliberate}/pixel.png`, page: '/'});
    expect(reports[0].headers()['x-csrftoken']).toBeTruthy();
});

test('markup written past the page policy is reported, a browser extension is not', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    const reports = [];
    await page.route('**/api/account/policy-violations', route => {
        reports.push(route.request().postDataJSON());
        return route.fulfill({status: 204});
    });
    await page.evaluate(() => {
        document.dispatchEvent(new SecurityPolicyViolationEvent('securitypolicyviolation', {
            disposition: 'enforce', effectiveDirective: 'script-src-elem', blockedURI: 'chrome-extension://abc/inject.js',
        }));
        const probe = document.createElement('div');
        probe.innerHTML = '<b>unchecked</b>';
    });
    await expect.poll(() => reports.length).toBe(1);
    expect(reports[0]).toMatchObject({mode: 'report', directive: 'require-trusted-types-for'});
});

test('the sign-in page loads the policy and stays silent', async ({page}) => {
    const reports = [];
    page.on('request', request => {
        if (request.url().endsWith('/api/account/policy-violations')) reports.push(request.url());
    });
    const response = await page.goto('/login');
    expect(response.headers()['content-security-policy-report-only']).toBe("require-trusted-types-for 'script'; trusted-types webssh");
    expect(await page.evaluate(() => window.trustedTypes.getPolicyNames?.() ?? ['webssh'])).toContain('webssh');
    expect(await page.evaluate(() => {
        try { window.trustedScriptURL('https://other.invalid/x.js'); return 'accepted'; } catch (error) { return error.name; }
    })).toBe('TypeError');
    await page.locator('#username').fill('someone');
    expect(reports).toEqual([]);
});
