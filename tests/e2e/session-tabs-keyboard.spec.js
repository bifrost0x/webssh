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
