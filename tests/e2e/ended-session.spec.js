const { test, expect } = require('playwright/test');
const { login } = require('./helpers');

test('an ended session stays readable and Retry continues at the password', async ({ page }) => {
    await login(page);
    await page.evaluate(() => {
        const id = SessionManager.createSession({
            session_id: 'ended', host: 'ended.example', port: 22, username: 'ops', auth_type: 'password',
        });
        SessionManager.assignSessionToPane(id, 0);
    });
    // The terminal clears itself once while it attaches to the pane.
    await page.waitForFunction(() => window.TerminalManager.terminalReady.ended === true);
    await page.evaluate(() => new Promise(resolve => {
        const lines = Array.from({ length: 200 }, (_, index) => `line ${index}`).join('\r\n');
        window.TerminalManager.terminals.ended.write(lines, resolve);
    }));
    await page.evaluate(() => SessionManager.updateSessionStatus('ended', 'disconnected', 'Connection closed'));

    const bar = page.locator('.terminal-pane .session-overlay');
    await expect(bar).toBeVisible();
    await expect(bar).toHaveCSS('backdrop-filter', 'none');
    await expect.poll(async () => {
        const [screen, overlay] = [await page.locator('.terminal-pane .xterm-screen').boundingBox(), await bar.boundingBox()];
        return screen.y + screen.height <= overlay.y;
    }).toBe(true);
    expect(await page.evaluate(() => {
        const terminal = window.TerminalManager.terminals.ended;
        const buffer = terminal.buffer.active;
        return buffer.getLine(buffer.viewportY + terminal.rows - 1).translateToString(true);
    })).toBe('line 199');

    await bar.getByRole('button', { name: 'Retry' }).click();
    await expect(page.locator('#connectionModal')).toHaveClass(/show/);
    await expect(page.locator('#hostInput')).toHaveValue('ended.example');
    await expect(page.locator('#passwordInput')).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(page.locator('#connectionModal')).not.toHaveClass(/show/);
});
