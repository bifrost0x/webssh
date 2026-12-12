const {test, expect} = require('playwright/test');
const {login, openWorkspace, assertNoExternalRequests, csrfToken} = require('./helpers');

async function overviewLayout(page, layout) {
    const token = await csrfToken(page);
    const response = await page.request.post('/api/account/preferences', {data: {overview_layout: layout}, headers: {'X-CSRFToken': token}});
    expect(response.ok()).toBe(true);
}

test('classic recent connections open the entry with the clicked route (D7)', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await overviewLayout(page, 'classic');
    try {
        await page.goto('/');
        await expect.poll(() => page.evaluate(() => ProfileManager.profilesLoaded)).toBe(true);
        await openWorkspace(page);
        await page.evaluate(() => {
            ConnectionHistory.addConnection('route.example.invalid', 22, 'route-user', {jump_host_id: 'route-jump'});
            ConnectionHistory.addConnection('route.example.invalid', 22, 'route-user', {socks_proxy_id: 'route-socks'});
            window.__reconnectRoutes = [];
            window.prepareSessionReconnectJump = session => {
                window.__reconnectRoutes.push({jump: session.jumpHostId || null, socks: session.socksProxyId || null});
                return {requiresForm: true};
            };
        });
        await page.locator('#overviewNavBtn').click();
        await expect(page.locator('#overviewHistory button')).toHaveCount(2);
        await page.locator('#overviewHistory button').nth(1).click();
        await expect.poll(() => page.evaluate(() => window.__reconnectRoutes)).toEqual([{jump: 'route-jump', socks: null}]);
        await expect(page.locator('#hostInput')).toHaveValue('route.example.invalid');
    } finally {
        await overviewLayout(page, 'dashboard');
    }
    await assertNoExternalRequests(page);
});

test('classic recent connections leave the form untouched while another connection is pending', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await overviewLayout(page, 'classic');
    try {
        await page.goto('/');
        await expect.poll(() => page.evaluate(() => ProfileManager.profilesLoaded)).toBe(true);
        await expect(page.locator('#overviewHistory')).toHaveCount(1);
        await openWorkspace(page);
        await expect.poll(() => page.evaluate(() => ProfileManager.keysLoaded)).toBe(true);
        await page.evaluate(() => {
            ConnectionHistory.addConnection('history.example.invalid', 2222, 'history-user');
            window.openDefaultConnectionModal();
            document.getElementById('cancelConnectionBtn').click();
            // Keep a real saved-profile attempt pending without contacting SSH.
            const emit = window.socket.emit.bind(window.socket);
            window.__pendingConnects = [];
            window.socket.emit = (event, ...args) => {
                if (event === 'ssh_connect') {
                    window.__pendingConnects.push(args[0]);
                    return window.socket;
                }
                return emit(event, ...args);
            };
            document.getElementById('hostInput').value = 'unchanged.example.invalid';
            document.getElementById('usernameInput').value = 'unchanged-user';
            document.getElementById('portInput').value = '2200';
            window.launchProfileForPane(ProfileManager.profiles.find(item => item.name === 'Usable key').id);
        });
        await expect.poll(() => page.evaluate(() => window.__pendingConnects.length)).toBe(1);
        await page.locator('#overviewNavBtn').click();
        await page.locator('#overviewHistory button').click();
        await expect(page.locator('#connectionModal')).not.toHaveClass(/show/);
        await expect(page.locator('#hostInput')).toHaveValue('unchanged.example.invalid');
        await expect(page.locator('#portInput')).toHaveValue('2200');
        await expect(page.locator('#usernameInput')).toHaveValue('unchanged-user');
        expect(await page.evaluate(() => window.__pendingConnects.length)).toBe(1);
    } finally {
        await overviewLayout(page, 'dashboard');
    }
    await assertNoExternalRequests(page);
});
