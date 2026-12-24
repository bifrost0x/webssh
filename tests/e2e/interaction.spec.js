const {test, expect} = require('playwright/test');
const {THEMES, login, installExternalRequestGuard, assertNoExternalRequests, useClassicMap} = require('./helpers');

test('pointing to a host shows its route on the infrastructure map', async ({page}) => {
    await useClassicMap(page);
    installExternalRequestGuard(page);
    await login(page, 'e2e_admin', {workspace: false});
    await page.locator('#overviewNavBtn').click();
    const node = page.locator('#odTopology .od-node').last();
    await node.hover();
    const traced = page.locator('#odTopology .od-edge[data-traced]');
    // The line from WebSSH to the way in, and the one from there to the host.
    await expect(traced).toHaveCount(2);
    await expect(node).toHaveAttribute('data-traced', '');
    await page.locator('#overviewTitle').hover();
    await expect(traced).toHaveCount(0);
    await assertNoExternalRequests(page);
});

test('the navigation marker stands under the chosen page', async ({page}) => {
    await page.setViewportSize({width: 1440, height: 900});
    await login(page, 'e2e_admin', {workspace: false});
    for (const id of ['manageProfilesBtn', 'overviewNavBtn']) {
        const item = page.locator(`#${id}`);
        await item.click();
        await expect(item).toHaveAttribute('aria-current', 'page');
        await expect.poll(() => item.evaluate(element => {
            if (!CSS.supports('anchor-name', '--nav')) return 0;
            const left = parseFloat(getComputedStyle(element.closest('.global-navigation'), '::after').left);
            return Math.round(Math.abs(left - element.getBoundingClientRect().left - 8));
        })).toBeLessThanOrEqual(1);
    }
});

for (const reducedMotion of ['no-preference', 'reduce']) {
    test(`a chosen theme applies and is saved with motion ${reducedMotion}`, async ({page}) => {
        await page.emulateMedia({reducedMotion});
        await login(page, 'e2e_admin', {workspace: false});
        await page.goto('/settings#preferences');
        const select = page.locator('#settingsThemeSelect');
        const before = await select.inputValue();
        const other = before === 'letterpress' ? 'volt' : 'letterpress';
        await select.selectOption(other);
        await expect(page.locator('body')).toHaveAttribute('data-theme', other);
        await expect(page.locator('#settingsPreferenceStatus')).toHaveText('Theme saved.');
        await expect(page.locator('html')).not.toHaveAttribute('data-theme-change', '');
        await select.selectOption(before);
        await expect(page.locator('#settingsPreferenceStatus')).toHaveText('Theme saved.');
        await expect(page.locator('body')).toHaveAttribute('data-theme', before);
    });
}

test('the moving scene runs only in view, with motion and over its own image', async ({page}) => {
    installExternalRequestGuard(page);
    await login(page, 'e2e_admin', {workspace: false});
    await page.evaluate(() => ThemePreference.show(document.body, 'volt', null));
    const canvas = page.locator('.od-hero .theme-scene-canvas');
    const picture = () => canvas.evaluate(element => element.toDataURL());
    const first = await picture();
    await expect.poll(async () => await picture() !== first).toBe(true);

    await page.locator('#manageProfilesBtn').click();
    await page.waitForTimeout(300);
    const hidden = await picture();
    await page.waitForTimeout(300);
    expect(await picture()).toBe(hidden);

    await page.locator('#overviewNavBtn').click();
    await page.emulateMedia({reducedMotion: 'reduce'});
    await expect(canvas).toHaveCount(0);
    await page.emulateMedia({reducedMotion: 'no-preference'});
    await expect(canvas).toHaveCount(1);
    await page.evaluate(() => { document.body.dataset.customBackground = ''; });
    await expect(canvas).toHaveCount(0);
    assertNoExternalRequests(page);
});

test('a page enters from the side of its place in the navigation', async ({page}) => {
    await useClassicMap(page);
    await login(page, 'e2e_admin', {workspace: false});
    await page.locator('#manageProfilesBtn').click();
    await expect(page.locator('body')).toHaveAttribute('data-view-direction', 'forward');
    await page.locator('#commandLibraryBtn').click();
    await expect(page.locator('body')).toHaveAttribute('data-view-direction', 'back');
    await page.locator('#overviewNavBtn').click();
    // The classic drawing is complete once it has unfolded.
    const edges = page.locator('#odTopology .od-edges');
    await expect.poll(() => edges.evaluate(element => getComputedStyle(element).scale)).toBe('1');
});

test('every built-in theme has a moving scene', async ({page}) => {
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto('/login');
    const picture = () => page.locator('.theme-scene-canvas').evaluate(element => element.toDataURL());
    for (const theme of THEMES) {
        await page.evaluate(id => ThemePreference.show(document.body, id, null), theme);
        await expect(page.locator('body')).toHaveAttribute('data-live-scene', theme);
        const first = await picture();
        await expect.poll(async () => await picture() !== first, {message: theme}).toBe(true);
    }
    expect(errors).toEqual([]);
});

test('the moving scene stands still without input and goes on with it', async ({page}) => {
    await page.clock.install();
    await page.goto('/login');
    const picture = () => page.locator('.theme-scene-canvas').evaluate(element => element.toDataURL());
    await page.clock.runFor(500);
    const first = await picture();
    await page.clock.runFor(500);
    expect(await picture()).not.toBe(first);

    await page.clock.fastForward(61_000);
    const still = await picture();
    await page.clock.runFor(500);
    expect(await picture()).toBe(still);

    await page.mouse.move(200, 200);
    await page.clock.runFor(500);
    expect(await picture()).not.toBe(still);
});

for (const reducedMotion of ['no-preference', 'reduce']) {
    test(`transfers, a new connection and a session switch answer with motion ${reducedMotion}`, async ({page}) => {
        await page.emulateMedia({reducedMotion});
        await login(page);
        const moves = reducedMotion === 'no-preference';

        const switched = await page.evaluate(() => {
            const open = name => {
                SessionManager.createSession({session_id: name, host: `${name}.example`, port: 22, username: 'ops'});
                return document.getElementById(SessionManager.sessions[name].terminalId);
            };
            SessionManager.setLayout?.(1);
            const first = open('one');
            open('two');
            SessionManager.assignSessionToPane('two', 0);
            SessionManager.assignSessionToPane('one', 0);
            const running = () => first.getAnimations().filter(item => !item.animationName).length;
            const replaced = running();
            first.getAnimations().forEach(item => item.finish());
            SessionManager.assignSessionToPane('one', 0);
            return {replaced, repeated: running()};
        });
        expect(switched).toEqual({replaced: moves ? 1 : 0, repeated: 0});

        await page.evaluate(() => SessionManager.createPendingConnection('waiting', 'new.example', 'ops', 22));
        const dot = page.locator('#pending-waiting .status-dot');
        await expect(dot).toHaveCSS('animation-iteration-count', moves ? 'infinite' : '1');

        const bar = await page.evaluate(() => {
            const manager = window.sftpFileManager;
            const list = document.getElementById('fmQueueList') || document.body.appendChild(Object.assign(document.createElement('div'), {id: 'fmQueueList'}));
            const transfer = {id: 'motion', type: 'download', status: 'active', progress: 20, filename: 'log.txt', endpoints: {source: 'a', destination: 'b'}};
            manager.transferQueue = [transfer];
            manager.renderTransferQueue();
            transfer.progress = 80;
            manager.renderTransferQueue();
            const moving = list.querySelector('.fm-transfer-progress-fill').getAnimations().length;
            transfer.status = 'complete';
            manager.renderTransferQueue();
            const done = list.querySelector('.fm-transfer-item').getAnimations().length;
            manager.renderTransferQueue();
            const again = list.querySelector('.fm-transfer-item').getAnimations().length;
            return {moving, done, again};
        });
        expect(bar).toEqual({moving: moves ? 1 : 0, done: moves ? 1 : 0, again: 0});
    });
}
