const {test, expect} = require('playwright/test');
const {login} = require('./helpers');

for (const staleFailure of [false, true]) {
test(`audit search ignores a late older ${staleFailure ? 'failure' : 'result'}`, async ({page}) => {
    await login(page);
    await page.goto('/settings#audit');
    await expect(page.locator('#auditSearch')).toBeVisible();
    let releaseOld;
    let oldStarted;
    const started = new Promise(resolve => { oldStarted = resolve; });
    const delayed = new Promise(resolve => { releaseOld = resolve; });
    await page.route('**/admin/api/audit?**', async route => {
        const query = new URL(route.request().url()).searchParams.get('q');
        if (query === 'older') {
            oldStarted(); await delayed;
            if (staleFailure) {
                await route.fulfill({status:503,json:{error:'obsolete-request-error'}});
                return;
            }
        }
        await route.fulfill({json:{total:1,offset:0,items:[{timestamp:'2026-11-02T12:00:00Z',level:'INFO',logger:'audit',message:`result-${query}`}]}});
    });
    await page.locator('#auditSearch').fill('older');
    await started;
    await page.locator('#auditSearch').fill('latest');
    await expect(page.locator('#adminAuditBody')).toContainText('result-latest');
    const olderResponse = page.waitForResponse(response => response.url().includes('q=older'));
    releaseOld();
    await olderResponse;
    // Allow the response handler to render before asserting that it was ignored.
    await page.waitForTimeout(100);
    await expect(page.locator('#adminAuditBody')).toContainText('result-latest');
    await expect(page.locator('#adminAuditBody')).not.toContainText('result-older');
    await expect(page.locator('#notificationContainer')).not.toContainText('obsolete-request-error');
});
}

test('the audit log shows hidden characters of a file name', async ({page}) => {
    await login(page);
    await page.route('**/admin/api/audit?**', route => route.fulfill({json: {total: 1, offset: 0, items: [
        {timestamp: '2026-11-02T12:00:00Z', level: 'INFO', logger: 'audit', message: `deleted /srv/inv${String.fromCodePoint(0x202e)}gpj.exe`},
    ]}}));
    await page.goto('/settings#audit');
    await expect(page.locator('#adminAuditBody .admin-message')).toHaveText('deleted /srv/inv[U+202E]gpj.exe');
});

test('an audit entry reads as a sentence and opens to all of its fields', async ({page}) => {
    await login(page);
    await page.route('**/admin/api/audit?**', route => route.fulfill({json: {total: 1, offset: 0, items: [
        {timestamp: '2026-11-02T12:00:00Z', level: 'WARNING', logger: 'security_audit',
            message: 'SSH_CONNECT_FAILED | error=AUTH_FAILED | host=<b>edge</b> | ip_address=10.0.0.4 | port=22 | route=direct | ssh_user=ops | user=anna'},
    ]}}));
    await page.goto('/settings#audit');
    const entry = page.locator('#adminAuditBody .audit-entry');
    await expect(entry.locator('summary')).toHaveText('SSH connection failedanna · ops@<b>edge</b>:22 · AUTH_FAILED · 10.0.0.4');
    await expect(entry.locator('dl')).toBeHidden();
    await entry.locator('summary').click();
    await expect(entry.locator('dl')).toContainText('routedirect');
    await expect(entry.locator('dl')).toContainText('eventSSH_CONNECT_FAILED');
});
