const { test, expect } = require('playwright/test');
const { login, openWorkspace } = require('./helpers');

test.use({ viewport: { width: 1600, height: 1000 } });

// Regression for #389. The restored buffer of each session grows to the
// transcript limit, as after a long listing. Replaying it while the
// workspace is hidden made xterm measure every cell as zero and blocked
// the page for several seconds per session.
async function installLargeRestoreBuffer(page) {
    await page.addInitScript(() => {
        const line = i => `-rwxr-xr-x 1 root root ${String(i).padStart(7)} Nov 29 10:00 \x1b[01;32mbinary-${i}\x1b[0m\r\n`;
        let buffer = '';
        for (let i = 0; buffer.length < 190000; i++) buffer += line(i);
        buffer += 'replay-end-marker\r\n';
        window.__longTasks = [];
        new PerformanceObserver(list => {
            for (const entry of list.getEntries()) window.__longTasks.push(Math.round(entry.duration));
        }).observe({ type: 'longtask', buffered: true });
        let manager;
        Object.defineProperty(window, 'TerminalManager', {
            configurable: true,
            get: () => manager,
            set(value) {
                const seed = value.seedRestoredOutput;
                value.seedRestoredOutput = function seedLargeBuffer(sessionId, output, sequence) {
                    return seed.call(this, sessionId, buffer + output, sequence);
                };
                manager = value;
            },
        });
    });
}

const takeLongTasks = page => page.evaluate(() => window.__longTasks.splice(0));

const terminalLines = page => page.evaluate(() => Object.values(window.TerminalManager.terminals).map(terminal => {
    const buffer = terminal.buffer.active;
    const lines = [];
    for (let row = 0; row < buffer.length; row++) {
        const text = buffer.getLine(row)?.translateToString(true);
        if (text) lines.push(text);
    }
    return lines;
}));

test('a large restored buffer does not block the page while the workspace is hidden', async ({ page }) => {
    await login(page);
    const seeded = await page.evaluate(() => new Promise(resolve => (
        window.socket.emit('e2e_workspace_restore', { count: 2 }, resolve)
    )));
    expect(seeded.ok).toBe(true);
    try {
        await installLargeRestoreBuffer(page);
        await page.reload();
        await expect.poll(() => page.evaluate(() => Object.keys(window.TerminalManager?.terminals || {}).length)).toBe(2);
        await page.locator('#manageProfilesBtn').click();
        await expect(page.locator('#profileManagementModal')).toBeVisible({ timeout: 2000 });
        // Give a replay into the hidden terminals time to run, as it did before.
        await page.waitForTimeout(1500);
        expect(Math.max(0, ...await takeLongTasks(page))).toBeLessThan(1000);

        await openWorkspace(page);
        await expect.poll(async () => (await terminalLines(page)).some(lines => lines.includes('replay-end-marker'))).toBe(true);
        expect(Math.max(0, ...await takeLongTasks(page))).toBeLessThan(1000);

        // The replay keeps the buffered output in order, ahead of the
        // snapshot the server sent for the session.
        const [lines] = (await terminalLines(page)).filter(entry => entry.includes('replay-end-marker'));
        const marker = lines.indexOf('replay-end-marker');
        expect(lines.slice(marker + 1)).toContain('restore fixture ready');
        const numbers = lines.slice(0, marker).map(text => Number(/binary-(\d+)$/.exec(text)?.[1]));
        expect(numbers.length).toBeGreaterThan(100);
        expect(numbers.every((value, index) => index === 0 || value === numbers[index - 1] + 1)).toBe(true);
    } finally {
        await page.evaluate(() => new Promise(resolve => window.socket.emit('e2e_workspace_restore', { count: 0 }, resolve)));
    }
});
