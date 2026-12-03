const { test, expect } = require('playwright/test');
const { openWorkspace, login } = require('./helpers');

test.use({ viewport: { width: 1920, height: 1080 } });

// The realtime channel is the WebSocket endpoint (ADR 0005).
for (const { count, width } of [
    { count: 1, width: 1666 }, { count: 12, width: 1666 },
    { count: 1, width: 390 }, { count: 12, width: 390 },
]) {
    test(`workspace tools survive resize and reload with ${count} sessions over websocket at ${width}px`, async ({ page }) => {
        const errors = [];
        page.on('pageerror', error => errors.push(error.message));
        await login(page);
        const seeded = await page.evaluate(count => new Promise(resolve => (
            window.socket.emit('e2e_workspace_restore', { count }, resolve)
        )), count);
        expect(seeded.ok).toBe(true);
        try {
            await page.setViewportSize({ width, height: 920 });
            await page.reload();
            await openWorkspace(page);
            await expect(page.locator('.session-tab')).toHaveCount(count);
            if (width < 768) await page.locator('#contextWorkspaceLauncher').click();
            await page.locator('#contextCommandsTab').click();
            await expect(page.locator('.session-command-results')).toContainText('E2E command', { timeout: 4000 });
            await page.locator('#contextFilesTab').click();
            await expect(page.locator('#sessionFilesMount')).toContainText('reload-proof.txt', { timeout: 4000 });
            await page.locator('#contextDiagnosticsTab').click();
            await expect(page.locator('#sessionDiagnosticsOs')).toContainText('Reload fixture Linux', { timeout: 4000 });
            expect(errors).toEqual([]);
        } finally {
            await page.evaluate(() => new Promise(resolve => window.socket.emit('e2e_workspace_restore', { count: 0 }, resolve)));
            await page.evaluate(() => window.socket.disconnect());
        }
    });
}
