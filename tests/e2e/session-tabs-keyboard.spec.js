const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

async function openSessions(page) {
    await login(page);
    await page.evaluate(() => {
        window.__emitted = [];
        socket.emit = (event, payload) => { window.__emitted.push({event, payload}); return socket; };
        for (const [id, host] of [['keys-one', 'one.example'], ['keys-two', 'two.example'], ['keys-three', 'three.example']]) {
            SessionManager.createSession({session_id: id, host, username: 'ops', port: 22});
        }
        SessionManager.assignSessionToPane('keys-one', 0);
        SessionManager.switchSession('keys-one');
    });
    const tabs = page.getByRole('tablist', {name: 'Sessions'}).getByRole('tab');
    await expect(tabs).toHaveCount(3);
    return tabs;
}

test('session tabs are one tab stop and switch with the arrow keys and Enter', async ({page}) => {
    // With less room the new tab button moves behind the actions of the row.
    await page.setViewportSize({width: 1440, height: 900});
    const tabs = await openSessions(page);
    await expect(page.locator('#sessionTabs').getByRole('tab', {selected: true})).toHaveAccessibleName('ops@one.example');
    await expect(page.locator('#sessionTabs [tabindex="0"]')).toHaveCount(1);
    // The tab row sits right before the new tab button.
    await page.locator('#newTabBtn').focus();
    await page.keyboard.press('Shift+Tab');
    await expect(tabs.nth(0)).toBeFocused();
    await page.keyboard.press('ArrowRight');
    await expect(tabs.nth(1)).toBeFocused();
    await page.keyboard.press('End');
    await expect(tabs.nth(2)).toBeFocused();
    await page.keyboard.press('ArrowRight');
    await expect(tabs.nth(0)).toBeFocused();
    await page.keyboard.press('ArrowLeft');
    await expect(tabs.nth(2)).toBeFocused();
    // Moving focus does not open a session; Enter does.
    expect(await page.evaluate(() => SessionManager.activeSessionId)).toBe('keys-one');
    await page.keyboard.press('Enter');
    await expect.poll(() => page.evaluate(() => SessionManager.activeSessionId)).toBe('keys-three');
    await expect(tabs.nth(2)).toHaveAttribute('aria-selected', 'true');
    await expect(tabs.nth(2)).toHaveAttribute('tabindex', '0');
    await expect(tabs.nth(0)).toHaveAttribute('tabindex', '-1');
});

test('session tab actions run by key and the mouse still switches tabs', async ({page}) => {
    const tabs = await openSessions(page);
    await tabs.nth(1).focus();
    await expect(tabs.nth(1)).toHaveAttribute('aria-keyshortcuts', 'Delete F2 F5');

    await page.keyboard.press('F2');
    const input = page.locator('#tab-keys-two .tab-rename-input');
    await expect(input).toBeFocused();
    await input.fill('Build box');
    await page.keyboard.press('Enter');
    await expect(tabs.nth(1)).toHaveAccessibleName('Build box (ops@two.example)');
    await expect(tabs.nth(1)).toBeFocused();

    await page.evaluate(() => {
        window.__reconnects = [];
        SessionManager.requestReconnect = id => window.__reconnects.push(id);
    });
    await page.keyboard.press('F5');
    expect(await page.evaluate(() => window.__reconnects)).toEqual(['keys-two']);

    await page.keyboard.press('Delete');
    await expect(tabs).toHaveCount(2);
    expect(await page.evaluate(() => window.__emitted.filter(item => item.event === 'ssh_disconnect').map(item => item.payload.session_id)))
        .toEqual(['keys-two']);

    await tabs.nth(1).click();
    await expect.poll(() => page.evaluate(() => SessionManager.activeSessionId)).toBe('keys-three');
});

test('a click in the middle of a background tab opens it', async ({page}) => {
    const tabs = await openSessions(page);
    await page.evaluate(() => {
        SessionManager.sessions['keys-two'].displayName = 'nas';
        SessionManager.renderTabLabelContent(document.querySelector('#tab-keys-two .tab-label'), 'keys-two');
    });
    await expect(page.locator('#tab-keys-one .tab-edit')).toBeVisible();
    await expect(page.locator('#tab-keys-two .tab-edit')).toBeHidden();
    await expect(page.locator('#tab-keys-two .tab-reconnect')).toBeHidden();
    const background = await tabs.nth(1).boundingBox();
    for (let x = background.x + 8; x < background.x + background.width - 34; x += 6) {
        expect(await page.evaluate(([left, top]) => document.elementFromPoint(left, top)
            .closest('.tab-edit, .tab-reconnect') === null, [x, background.y + background.height / 2])).toBe(true);
    }
    await page.mouse.click(background.x + background.width / 2, background.y + background.height / 2);
    await expect.poll(() => page.evaluate(() => SessionManager.activeSessionId)).toBe('keys-two');
    await expect(page.locator('.tab-rename-input')).toHaveCount(0);
    expect((await tabs.nth(1).boundingBox()).width).toBeCloseTo(background.width, 0);
});

test('closing the shown tab of a single pane shows its neighbour', async ({page}) => {
    const tabs = await openSessions(page);
    const active = () => page.evaluate(() => SessionManager.activeSessionId);
    await tabs.nth(1).click();
    await expect.poll(active).toBe('keys-two');
    // Files stays open in the side panel.
    const files = page.getByRole('tab', {name: 'Files', exact: true});
    if (await files.getAttribute('aria-selected') !== 'true') await files.click();
    await expect(files).toHaveAttribute('aria-selected', 'true');
    await page.locator('#tab-keys-two .tab-close').click();
    await expect.poll(active).toBe('keys-three');
    await expect(page.locator('#terminal-keys-three')).toBeVisible();
    await expect(files).toHaveAttribute('aria-selected', 'true');
    await expect.poll(() => page.evaluate(() => document.activeElement.closest('.terminal-wrapper')?.id)).toBe('terminal-keys-three');

    // Closed by key, the focus stays in the tab row, also after the question.
    await page.evaluate(() => { SessionManager.confirmSessionClose = true; });
    await page.locator('#newTabBtn').focus();
    await page.keyboard.press('Shift+Tab');
    await expect(tabs.nth(1)).toBeFocused();
    await page.keyboard.press('Delete');
    await expect(page.getByRole('alertdialog').or(page.getByRole('dialog')).getByRole('button', {name: 'Close session'})).toBeVisible();
    await page.keyboard.press('Tab');
    await page.getByRole('button', {name: 'Close session', exact: true}).last().press('Enter');
    await expect(tabs).toHaveCount(1);
    await expect.poll(active).toBe('keys-one');
    await expect(tabs.first()).toBeFocused();
    await page.evaluate(() => { SessionManager.confirmSessionClose = false; });
    await page.keyboard.press('Delete');
    await expect(tabs).toHaveCount(0);
    await expect(page.locator('#newTabBtn')).toBeFocused();
});

test('a session that ends by itself never puts another host under the cursor', async ({page}) => {
    await openSessions(page);
    await page.evaluate(() => SessionManager.removeSessionUI('keys-one'));
    expect(await page.evaluate(() => [SessionManager.activeSessionId, SessionManager.paneAssignments])).toEqual([null, [null]]);
});
