const { test, expect } = require('playwright/test');
const { login } = require('./helpers');

// The realtime channel is the WebSocket endpoint (the server has no long
// polling, ADR 0005), reached through page.routeWebSocket.
const realtimeSocket = /\/ws(\?.*)?$/;

const channelWorks = page => page.evaluate(() => new Promise(resolve => {
    window.socket.timeout(3000).emit('e2e_workspace_restore', { count: 0 }, (error, result) => {
        resolve({ error: Boolean(error), ok: result?.ok });
    });
}));

test('the realtime channel reconnects after its connection drops', async ({ page }) => {
    const sockets = [];
    await page.routeWebSocket(realtimeSocket, ws => {
        ws.connectToServer();
        sockets.push(ws);
    });
    await login(page);
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await expect.poll(() => sockets.length).toBeGreaterThan(0);
    expect(await channelWorks(page)).toEqual({ error: false, ok: true });
    const opened = sockets.length;
    await sockets.at(-1).close({ code: 1001, reason: 'going away' });
    await expect.poll(() => sockets.length).toBeGreaterThan(opened);
    await expect.poll(() => page.evaluate(() => window.socket.connected)).toBe(true);
    expect(await channelWorks(page)).toEqual({ error: false, ok: true });
    expect(errors).toEqual([]);
});

test('cancelled reload preserves the draft and a working realtime channel', async ({ page }) => {
    await login(page);
    expect(await channelWorks(page)).toEqual({ error: false, ok: true });

    await page.locator('#commandLibraryBtn').click();
    await page.locator('#addCommandBtn').click();
    const draft = page.locator('#commandFormName');
    await draft.fill('Keep this draft');
    const cancelled = page.waitForEvent('dialog').then(async dialog => {
        expect(dialog.type()).toBe('beforeunload');
        await dialog.dismiss();
    });
    await page.evaluate(() => setTimeout(() => location.reload(), 0));
    await cancelled;

    await expect(page).toHaveURL(/\/$/);
    await expect(draft).toHaveValue('Keep this draft');
    expect(await channelWorks(page)).toEqual({ error: false, ok: true });
});
