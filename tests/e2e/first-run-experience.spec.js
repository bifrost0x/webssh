const {test, expect} = require('playwright/test');
const {login, openProfileManagement, assertNoExternalRequests, openSettings} = require('./helpers');

const wiki = 'https://github.com/bifrost0x/webssh/wiki';

test('the account menu and the mobile menu lead to the documentation', async ({page}) => {
    await login(page);
    await page.locator('#accountBtnHeader').click();
    const docs = page.locator('#accountDocsLink');
    await expect(docs).toBeVisible();
    await expect(docs).toHaveAttribute('href', wiki);
    await expect(docs).toHaveAttribute('target', '_blank');
    await expect(docs).toHaveAttribute('rel', 'noopener noreferrer');
    await page.evaluate(() => window.i18n.setLanguage('de'));
    await expect(docs).toContainText('Dokumentation');
    await page.evaluate(() => window.i18n.setLanguage('en'));
    await page.keyboard.press('Escape');

    await page.setViewportSize({width: 390, height: 844});
    const mobileDocs = page.locator('#mobileDocsAction');
    await page.locator('#mobileMoreBtn').click();
    await expect(mobileDocs).toBeVisible();
    await expect(mobileDocs).toHaveAttribute('href', wiki);
    await expect(mobileDocs).toContainText('Documentation');
    await assertNoExternalRequests(page);
});

test('saved passwords and automation say in Administration that they need HTTPS', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await page.goto('/admin#ssh-rules');
    const rules = page.locator('[data-settings-panel="ssh-rules"]');
    await expect(rules).toBeVisible();
    const credentials = rules.locator('#credentialsHttpsHint');
    await expect(credentials).toBeVisible();
    await expect(credentials).toContainText('Needs HTTPS.');
    await expect(credentials.getByRole('link', {name: 'How to set up HTTPS'})).toHaveAttribute('href', `${wiki}/Saved-Passwords`);
    await expect(page.locator('#settingCredentials')).toHaveAttribute('aria-describedby', /credentialsHttpsHint/);
    await openSettings(page, 'integrations');
    const panel = page.locator('[data-settings-panel="integrations"]');
    await expect(panel).toBeVisible();
    // The test server allows automation over loopback HTTP
    // (AUTOMATION_ALLOW_INSECURE_LOOPBACK), so automation needs no notice here.
    await expect(panel.locator('#automationHttpsHint')).toHaveCount(0);
    await expect(page.locator('#settingAutomation')).toHaveAttribute('aria-describedby', 'automationSettingHint');
    await openSettings(page, 'ssh-rules');
    await page.evaluate(() => window.i18n.setLanguage('fr'));
    await expect(credentials).toContainText('Nécessite HTTPS.');
});

test('over HTTP the host form says the password is asked for when connecting', async ({page}) => {
    await login(page);
    await openProfileManagement(page);
    await page.locator('#newProfileBtn').click();
    await page.locator('#profileEditorAuthType').selectOption('password');
    const status = page.locator('.native-host-credentials [role="status"]');
    await expect(status).toContainText('The password is asked for when you connect. Saving passwords requires HTTPS.');
    const link = status.getByRole('link', {name: 'How to set up HTTPS'});
    await expect(link).toHaveAttribute('href', `${wiki}/Saved-Passwords`);
    await expect(status).not.toContainText('Password management requires HTTPS.');
    // The link takes the notice's colour instead of the browser's default
    // blue, which is hard to read on the dark themes.
    const colours = await link.evaluate(node => [getComputedStyle(node).color, getComputedStyle(node.parentElement).color]);
    expect(colours[0]).toBe(colours[1]);
});

test('save and connect asks only for the password of the new host', async ({page}) => {
    await login(page);
    await page.evaluate(() => {
        const emit = window.socket.emit.bind(window.socket);
        window.socket.emit = (event, payload, ...args) => (event === 'ssh_connect' ? window.socket : emit(event, payload, ...args));
    });
    await openProfileManagement(page);
    await page.locator('#newProfileBtn').click();
    await page.locator('#profileEditorName').fill('First run host');
    await page.locator('#profileEditorHost').fill('first-run.example');
    await page.locator('#profileEditorUsername').fill('pwuser');
    await page.locator('#profileEditorAuthType').selectOption('password');
    await page.locator('#saveConnectProfileBtn').click();

    const form = page.locator('#connectionForm');
    await expect(page.locator('#connectionModal')).toHaveClass(/show/);
    await expect(form).toHaveClass(/quick-connect-password-only/);
    await expect(page.locator('#connectionPasswordOnlyHint')).toHaveText('Enter the password for pwuser@first-run.example.');
    await expect(page.locator('#passwordInput')).toBeVisible();
    await expect(page.locator('#passwordInput')).toBeFocused();
    for (const id of ['#hostInput', '#usernameInput', '#authTypeSelect', '#connectionAdvancedSettings']) {
        await expect(page.locator(id)).toBeHidden();
    }
    await expect(page.locator('#hostInput')).toHaveValue('first-run.example');
    // The hidden right column leaves no empty space: one column, narrow dialog.
    const layout = () => page.evaluate(() => ({
        columns: getComputedStyle(document.querySelector('#connectionForm .quick-connect-grid'))
            .gridTemplateColumns.split(' ').length,
        width: document.querySelector('#connectionModal .modal-content').getBoundingClientRect().width,
    }));
    const passwordOnly = await layout();
    expect(passwordOnly.columns).toBe(1);
    expect(passwordOnly.width).toBeLessThanOrEqual(640);

    await page.locator('#connectionShowAllFields').click();
    await expect(form).not.toHaveClass(/quick-connect-password-only/);
    await expect(page.locator('#hostInput')).toBeVisible();
    await expect(page.locator('#connectionShowAllFields')).toBeHidden();
    const allFields = await layout();
    expect(allFields.columns).toBe(2);
    expect(allFields.width).toBeGreaterThan(1000);

    // A new Quick Connect shows every field again.
    await page.locator('#closeConnectionModal').click();
    await page.evaluate(() => window.openConnectionModalForPane(0));
    await expect(form).not.toHaveClass(/quick-connect-password-only/);
    await expect(page.locator('#hostInput')).toBeVisible();
});

test('save and connect keeps every field when a proxy password is missing too', async ({page}) => {
    await login(page);
    await page.evaluate(() => {
        const emit = window.socket.emit.bind(window.socket);
        window.socket.emit = (event, payload, ...args) => (event === 'ssh_connect' ? window.socket : emit(event, payload, ...args));
    });
    await openProfileManagement(page);
    await page.locator('#newProfileBtn').click();
    await page.locator('#profileEditorName').fill('Proxied first run host');
    await page.locator('#profileEditorHost').fill('proxied.example');
    await page.locator('#profileEditorUsername').fill('pwuser');
    await page.locator('#profileEditorAuthType').selectOption('password');
    await page.locator('#profileAdvancedSettingsCard').evaluate(element => { element.open = true; });
    const proxyId = await page.evaluate(() => SocksProxyManager.socksProxies.find(item => item.auth_type === 'password').id);
    await page.locator('#profileEditorSocksProxySelect').selectOption(proxyId);
    await page.locator('#saveConnectProfileBtn').click();

    await expect(page.locator('#connectionModal')).toHaveClass(/show/);
    // The proxy password is asked for as well, so the form cannot shrink to
    // the target password.
    await expect(page.locator('#connectionForm')).not.toHaveClass(/quick-connect-password-only/);
    await expect(page.locator('#connectionPasswordOnlyHint')).toBeHidden();
    await expect(page.locator('#socksProxyPasswordInput')).toBeVisible();
    await expect(page.locator('#passwordInput')).toBeFocused();
});

test('the host key prompt explains how to check the fingerprint', async ({page}) => {
    await login(page);
    await page.evaluate(() => {
        const emit = window.socket.emit.bind(window.socket);
        window.socket.emit = (event, payload, ...args) => {
            if (event === 'ssh_connect') { window.__trustRequest = payload.client_request_id; return window.socket; }
            if (event === 'ssh_host_key_decision') return window.socket;
            return emit(event, payload, ...args);
        };
    });
    await page.evaluate(() => window.openConnectionModalForPane(0));
    await page.locator('#hostInput').fill('trust.example');
    await page.locator('#usernameInput').fill('tester');
    await page.locator('#passwordInput').fill('not-sent');
    await page.locator('#connectBtn').click();
    await expect.poll(() => page.evaluate(() => window.__trustRequest)).toBeTruthy();
    await page.evaluate(() => {
        for (const handler of window.socket.listeners('ssh_host_key')) handler({
            prompt_id: 'howto', client_request_id: window.__trustRequest, host: 'trust.example', port: 22,
            key_type: 'ecdsa-sha2-nistp256', fingerprint: 'SHA256:abc', context: 'target',
        });
    });
    const modal = page.locator('#sshHostKeyModal');
    await expect(modal).toHaveClass(/show/);
    const howto = page.locator('#sshHostKeyHowto');
    await expect(page.locator('#sshHostKeyHowtoCommand')).toBeHidden();
    await howto.locator('summary').click();
    await expect(page.locator('#sshHostKeyHowtoCommand')).toHaveText('ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub');
    await page.evaluate(() => window.i18n.setLanguage('es'));
    await expect(howto.locator('summary')).toHaveText('¿Cómo compruebo la huella digital?');
});

test('stay signed in reaches the server, which extends only near the end', async ({page}) => {
    await login(page);
    const current = async () => (await (await page.request.get('/api/account/sessions')).json()).sessions.find(s => s.current).expires_at;
    const before = await current();
    const requests = [];
    page.on('request', request => { if (request.url().endsWith('/api/account/session/extend')) requests.push(request.method()); });
    await page.evaluate(() => {
        // A deadline four minutes ahead shows the warning at once.
        const now = Date.now();
        window.__guard = window.AuthSessionGuard.create({expiresAt: now + 4 * 60 * 1000, serverNow: now});
        window.__guard.schedule();
    });
    const notice = page.locator('#notificationContainer .notification').filter({hasText: 'expires in five minutes'});
    await expect(notice).toBeVisible();
    // The warning alone does not extend anything.
    expect(requests).toEqual([]);
    await page.evaluate(() => window.i18n.setLanguage('de'));
    await page.evaluate(() => {
        const now = Date.now();
        window.__guard = window.AuthSessionGuard.create({expiresAt: now + 4 * 60 * 1000, serverNow: now});
        window.__guard.schedule();
    });
    const extended = page.waitForResponse(response => response.url().endsWith('/api/account/session/extend'));
    await page.locator('#notificationContainer').getByRole('button', {name: 'Angemeldet bleiben', exact: true}).first().click();
    // The real sign-in has just started: the server keeps its end, because
    // only the last minutes before the end may be extended.
    expect(await (await extended).json()).toMatchObject({extended: false});
    expect(requests).toEqual(['POST']);
    await expect(page.locator('#notificationContainer')).toContainText('Diese Anmeldung lässt sich nicht weiter verlängern.');
    expect(await current()).toBe(before);
});

test('Files offers the open SSH session first', async ({page}) => {
    await login(page);
    await page.evaluate(() => {
        const originalEmit = window.socket.emit.bind(window.socket);
        window.__listed = [];
        window.socket.emit = (event, payload, ...args) => {
            if (String(payload?.source_id || '').includes(':first-run-')) {
                if (event === 'list_directory') {
                    window.__listed.push(payload.source_id);
                    queueMicrotask(() => window.socket.listeners('directory_listing').forEach(listener => listener({
                        source_id: payload.source_id, path: payload.remote_path, request_id: payload.request_id,
                        files: [{name: 'notes.txt', is_dir: false, size: 12}],
                    })));
                }
                return window.socket;
            }
            return originalEmit(event, payload, ...args);
        };
        openFileManager();
        window.sftpFileManager.availableSessions = [{
            id: 'first-run-session', username: 'pwuser', host: 'lab.example', port: 22, connected: true,
            file_source: {
                source_id: 'sftp-session:first-run-session', kind: 'sftp', label: 'Lab modern', endpoint: 'lab.example:22',
                protocol: 'SFTP', capabilities: ['list', 'read'], ephemeral: false, security: {host_key_verified: true},
            },
        }];
        window.sftpFileManager.renderPane('left');
    });
    const empty = page.locator('#fmLeftList .fm-source-empty-state');
    const suggestion = empty.getByRole('button', {name: 'Open Lab modern'});
    await expect(suggestion).toBeVisible();
    await expect(suggestion).toHaveClass(/btn-primary/);
    await expect(empty.locator('.fm-empty-source-cta')).toHaveClass(/btn-secondary/);
    await suggestion.click();
    await expect.poll(() => page.evaluate(() => window.__listed)).toContain('sftp-session:first-run-session');
    await expect(page.locator('#fmLeftList')).toContainText('notes.txt');
});
