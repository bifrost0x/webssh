const {test, expect} = require('playwright/test');
const {login} = require('./helpers');

// Ending this browser's login elsewhere closes its realtime connection
// with 4003 and a reason that the session is gone for good. The workspace
// then moves to the sign-in instead of showing "Reconnecting..." forever.
// Revoking the logins of an account signs out every browser of it, so the
// account e2e_ended exists for this spec alone and its tests run in turn.
test.describe.configure({mode: 'default'});

async function revokeFrom(other, current) {
    const handle = (await (await other.request.get('/api/account/sessions')).json())
        .sessions.find(row => !row.current && row.handle !== current).handle;
    const csrf = await other.locator('meta[name="csrf-token"]').getAttribute('content');
    const response = await other.request.post('/api/account/sessions/revoke', {
        data: {session: handle}, headers: {'X-CSRFToken': csrf},
    });
    expect(response.ok()).toBe(true);
}

test('a login ended in another browser moves the workspace to the sign-in', async ({page, browser}) => {
    await login(page, 'e2e_ended');
    const seeded = await page.evaluate(() => new Promise(resolve => (
        window.socket.emit('e2e_workspace_restore', {count: 1}, resolve)
    )));
    expect(seeded.ok).toBe(true);
    await page.reload();
    await expect(page.locator('.session-tab')).toHaveCount(1);
    const unexpected = [];
    page.on('dialog', dialog => {
        unexpected.push(dialog.type());
        dialog.dismiss();
    });
    const otherContext = await browser.newContext({baseURL: test.info().project.use.baseURL});
    try {
        const other = await otherContext.newPage();
        await login(other, 'e2e_ended', {workspace: false});
        const current = (await (await other.request.get('/api/account/sessions')).json())
            .sessions.find(row => row.current).handle;
        await revokeFrom(other, current);
        await expect(page).toHaveURL(/\/login\?next=%2F/);
        await expect(page.locator('#username')).toBeVisible();
        expect(unexpected).toEqual([]);
        await other.evaluate(() => new Promise(resolve => window.socket.emit('e2e_workspace_restore', {count: 0}, resolve)));
    } finally { await otherContext.close(); }
});

test('other closes keep the page and reconnect as before', async ({page}) => {
    await login(page, 'e2e_ended');
    const statusChecks = [];
    page.on('request', request => {
        if (request.url().endsWith('/api/realtime/status')) statusChecks.push(request.url());
    });
    // A dropped transport reconnects with the same session.
    await page.evaluate(() => window.socket._ws.close(4000, 'test'));
    await expect.poll(() => page.evaluate(() => window.socket.connected)).toBe(false);
    await expect.poll(() => page.evaluate(() => window.socket.connected), {timeout: 15_000}).toBe(true);
    // An administrator's close ends the connection of a valid session;
    // the page stays and does not ask for the session status.
    await page.evaluate(() => window.socket._ws.onclose({code: 4003, reason: 'disconnected_by_administrator'}));
    await expect(page.locator('#reconnectBar')).toBeVisible();
    await page.waitForTimeout(1000);
    await expect(page).toHaveURL(/\/$/);
    expect(statusChecks).toEqual([]);
});
