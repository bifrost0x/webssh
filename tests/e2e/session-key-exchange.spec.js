const { test, expect } = require('playwright/test');
const { login } = require('./helpers');

// Sessions are simulated: requests that name a "kex-" session never reach the
// server, and the connection itself is announced by a synthetic event.
async function simulate(page) {
    await page.evaluate(() => {
        const originalEmit = window.socket.emit.bind(window.socket);
        window.socket.emit = function keyExchangeTestEmit(event, payload, ...rest) {
            if (typeof payload?.session_id === 'string' && payload.session_id.startsWith('kex-')) {
                rest.find(item => typeof item === 'function')?.({ success: false, error: 'simulated session' });
                return window.socket;
            }
            return originalEmit(event, payload, ...rest);
        };
        const base = ProfileManager.profiles[0];
        ProfileManager.setProfiles([{...base, id: 'worker', name: 'Worker', host: 'worker.kex.test', username: 'ops', port: 22,
            group: null, jump_host_id: null, socks_proxy_id: null, detection_state: 'detected',
            detected_platform: 'debian', detected_os_version: '13', detected_virt: 'bare-metal'}]);
    });
}

async function connect(page, id, keyExchange, postQuantum) {
    await page.evaluate(([sessionId, method, pq]) => {
        window.socket.listeners('ssh_connected').forEach(listener => listener({
            session_id: `kex-${sessionId}`, host: 'worker.kex.test', port: 22, username: 'ops', profile_id: 'worker',
            client_request_id: `reconnect_kex-${sessionId}`, key_exchange: method, post_quantum: pq,
        }));
    }, [id, keyExchange, postQuantum]);
    await expect(page.locator(`#tab-kex-${id}`)).toBeVisible();
}

test('the key exchange is named in the status bar and the identity line, not in the tab', async ({ page }) => {
    // Laptops leave the room of the status bar to the terminal.
    await page.setViewportSize({ width: 1440, height: 900 });
    await login(page, 'e2e_admin');
    await simulate(page);
    const status = page.locator('#workspaceStatusKeyExchange');
    const line = page.locator('.terminal-pane:has(#terminal-kex-pq) > .session-identity-bar .session-identity-key-exchange');

    await connect(page, 'pq', 'mlkem768x25519-sha256', true);
    await page.locator('#tab-kex-pq').click();
    await expect(status).toBeVisible();
    await expect(status).toHaveText('Post-quantum');
    await expect(status).toHaveClass(/is-post-quantum/);
    await expect(status).toHaveAttribute('title', 'Post-quantum key exchange: mlkem768x25519-sha256');
    await expect(line).toHaveText('Post-quantum');
    await expect(page.locator('#tab-kex-pq')).toHaveAttribute('aria-label', /Post-quantum key exchange: mlkem768x25519-sha256$/);
    await expect(page.locator('.session-tab .material-icons', { hasText: /^(shield|gpp_maybe)$/ })).toHaveCount(0);
    if (process.env.KEX_SHOTS) await page.screenshot({ path: `${process.env.KEX_SHOTS}/pq.png` });

    await connect(page, 'classic', 'curve25519-sha256', false);
    await page.locator('#tab-kex-classic').click();
    await expect(status).toHaveText('Classical key exchange');
    await expect(status).not.toHaveClass(/is-post-quantum/);
    await expect(status).toHaveAttribute('title', /^Classical key exchange: curve25519-sha256\./);
    if (process.env.KEX_SHOTS) await page.screenshot({ path: `${process.env.KEX_SHOTS}/classic.png` });

    await connect(page, 'gateway', null, false);
    await page.locator('#tab-kex-gateway').click();
    await expect(status).toBeHidden();

    // The labels follow a language change.
    await page.locator('#tab-kex-pq').click();
    await page.evaluate(() => window.i18n.setLanguage('de'));
    await expect(status).toHaveText('Post-Quanten');
    await expect(line).toHaveText('Post-Quanten');
});
