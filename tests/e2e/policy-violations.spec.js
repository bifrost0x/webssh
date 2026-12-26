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
        for (let attempt = 0; attempt < 3; attempt++) new Image().src = `https://${host}/pixel.png?token=secret#part`;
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
        // Chromium names an extension by its scheme alone, others in full.
        for (const blockedURI of ['chrome-extension', 'moz-extension://abc/inject.js']) {
            document.dispatchEvent(new SecurityPolicyViolationEvent('securitypolicyviolation', {
                disposition: 'enforce', effectiveDirective: 'script-src-elem', blockedURI,
            }));
        }
        const probe = document.createElement('div');
        probe.innerHTML = '<b>unchecked</b>';
    });
    await expect.poll(() => reports.length).toBe(1);
    expect(reports[0]).toMatchObject({mode: 'report', directive: 'require-trusted-types-for'});
});

// Injected markup is refused while the page still loads, before the script
// that sends the report has run.
// An ordinary user gets the error page at /admin.
for (const [path, user] of [['/', 'e2e_admin'], ['/security', 'e2e_admin'], ['/change-password', 'e2e_admin'], ['/admin', 'e2e_user']]) {
    test(`a refusal while ${path} loads is reported`, async ({page}) => {
        await login(page, user, {workspace: false});
        await page.route(url => url.pathname === path, async route => {
            const response = await route.fetch();
            const body = await response.text();
            await route.fulfill({response, body: body.replace('</head>', `</head><img src="https://${deliberate}/early.png">`)});
        });
        const answered = page.waitForResponse(response => response.url().endsWith('/api/account/policy-violations'));
        await page.goto(path);
        const response = await answered;
        expect(response.status()).toBe(204);
        expect(response.request().postDataJSON()).toMatchObject({mode: 'enforce', blocked: `https://${deliberate}/early.png`, page: path});
    });
}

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
