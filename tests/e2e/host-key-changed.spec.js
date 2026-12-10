const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => { await assertNoExternalRequests(page); });

test('a changed host key names the presented key in the connection dialog', async ({page}) => {
    await login(page);
    if (!await page.locator('#overviewNavBtn').isVisible()) await page.locator('#mobileMoreBtn').click();
    await page.locator('#overviewNavBtn').click();
    await page.locator('#shellConnectBtn').click();
    await expect(page.locator('#connectionModal')).toHaveClass(/show/);

    await page.evaluate(() => {
        const previousEmit = window.socket.emit.bind(window.socket);
        window.__heldConnectAttempts = [];
        window.socket.emit = function holdConnections(event, payload, ...rest) {
            if (event === 'ssh_connect') {
                window.__heldConnectAttempts.push(structuredClone(payload));
                return window.socket;
            }
            return previousEmit(event, payload, ...rest);
        };
    });
    await page.locator('#hostInput').fill('rebuilt.example');
    await page.locator('#usernameInput').fill('rebuilt-user');
    await page.locator('#passwordInput').fill('rebuilt-password');
    await page.locator('#connectBtn').click();
    await expect.poll(() => page.evaluate(() => window.__heldConnectAttempts.length)).toBe(1);

    const fingerprint = `SHA256:${'Q'.repeat(42)}c`;
    await page.evaluate(({fingerprint}) => {
        const requestId = window.__heldConnectAttempts[0].client_request_id;
        window.socket.listeners('ssh_error').forEach(listener => listener({
            error: 'The host key has changed.', code: 'host_key_changed', client_request_id: requestId,
            details: {hop: 'target', key_type: 'ssh-ed25519', fingerprint},
        }));
    }, {fingerprint});

    const error = page.locator('#connectionError');
    await expect(error).toBeVisible();
    await expect(error.locator('span')).toHaveText(
        'The server presented a different SSH host key. WebSSH blocked the connection. '
        + `Verify the change before removing the stored trust entry. Key presented by the server: ssh-ed25519 ${fingerprint}`,
    );
    await expect(error.getByRole('link', {name: 'Review SSH host trust'})).toBeVisible();
    await expect(page.locator('.notification')).toHaveCount(0);
});
