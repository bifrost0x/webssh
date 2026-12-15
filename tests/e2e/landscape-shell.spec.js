const { test, expect } = require('playwright/test');
const { openMore, openView, login, pageEntered, assertNoExternalRequests } = require('./helpers');

test.describe('touch landscape navigation', () => {
    test.use({ hasTouch: true, viewport: { width: 844, height: 390 } });

    for (const width of [844, 1280]) {
        test(`mobile shell keeps the full workspace width at ${width}px`, async ({ page }) => {
            await page.setViewportSize({ width, height: 390 });
            await login(page);
            await page.evaluate(() => SessionManager.createSession({
                session_id: 'landscape-fixture', host: 'landscape.example.invalid', username: 'fixture', port: 22,
            }));
            await expect.poll(() => page.evaluate(() => TerminalManager.terminalReady['landscape-fixture'])).toBe(true);
            await page.evaluate(() => { window.__landscapeTerminal = TerminalManager.terminals['landscape-fixture']; });
            expect(await page.evaluate(() => matchMedia('(pointer: coarse)').matches)).toBe(true);
            await expect(page.locator('body')).toHaveCSS('padding-left', '0px');
            await expect(page.locator('.header-buttons')).toBeHidden();
            expect(await page.locator('body').evaluate(body => getComputedStyle(body, '::after').content)).toBe('none');
            await openMore(page);
            await expect(page.locator('#overviewNavBtn')).toBeVisible();
            await expect(page.locator('.global-navigation')).toHaveCSS('position', 'static');
            await page.locator('#overviewNavBtn').click();
            await expect(page.locator('#connectionOverview')).toBeVisible();
            await expect(page.locator('.header-buttons')).toBeHidden();
            await openView(page, 'workspaces');
            await expect(page.locator('#connectionOverview')).toBeHidden();
            await expect(page.locator('.main-content')).toBeVisible();

            for (const viewport of [{ width: 390, height: 844 }, { width, height: 390 }]) {
                await page.setViewportSize(viewport);
                await expect(page.locator('body')).toHaveCSS('padding-left', '0px');
                await pageEntered(page);
                const geometry = await page.locator('.main-content').boundingBox();
                expect(geometry.x).toBeLessThanOrEqual(1);
                expect(geometry.width).toBeGreaterThanOrEqual(viewport.width - 2);
                expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(viewport.width);
                expect(await page.evaluate(() => TerminalManager.terminals['landscape-fixture'] === window.__landscapeTerminal)).toBe(true);
            }
            await assertNoExternalRequests(page);
        });
    }

    test('touch tablet above the phone height breakpoint shows the column beside the terminal', async ({ page }) => {
        await page.setViewportSize({ width: 844, height: 521 });
        await login(page);
        await assertColumnLayout(page);
        await assertNoExternalRequests(page);
    });
});

test('short narrow windows show the column beside the terminal with a fine pointer', async ({ page }) => {
    await page.setViewportSize({ width: 844, height: 390 });
    await login(page);
    expect(await page.evaluate(() => matchMedia('(pointer: fine)').matches)).toBe(true);
    await assertColumnLayout(page);
    await assertNoExternalRequests(page);
});

async function assertColumnLayout(page) {
    const {width, height} = page.viewportSize();
    for (const view of ['overview', 'hosts', 'commands', 'files', 'workspaces']) {
        await openView(page, view);
        await pageEntered(page);
        const column = await page.locator('#compactColumn').boundingBox();
        const dock = await page.locator('#mobileAppDock').boundingBox();
        expect(column.x).toBe(0);
        expect(dock.y).toBeGreaterThanOrEqual(column.y + column.height - 1);
        expect(dock.y + dock.height).toBeLessThanOrEqual(height);
        const content = await page.locator(view === 'workspaces' ? '.main-content' : '#primaryWorkspaceSurface').boundingBox();
        expect(content.x).toBeCloseTo(column.x + column.width, 0);
        expect(content.x + content.width).toBeCloseTo(width, 0);
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
}
