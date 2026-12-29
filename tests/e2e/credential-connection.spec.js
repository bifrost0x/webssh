const {test, expect} = require('playwright/test');
const {login, installSshConnectTrap, assertNoExternalRequests, openWorkspace, setPageTransport} = require('./helpers');
// The specs answer the password endpoints themselves, as over HTTPS.
test.beforeEach(({page}) => setPageTransport(page, {reachedOverHttps: true}));

test('Quick Connect retains the manual draft and submits a freshly authorized named password', async ({page}) => {
    await login(page);
    const profile = await page.evaluate(() => window.ProfileManager.profiles.find(item => !item.key_id && !item.jump_host_id));
    expect(profile).toBeTruthy();
    await page.route('**/api/credentials/state', route => route.fulfill({json:{enabled:true,profiles:[profile],credentials:[{id:'named-test',name:'Connection password',uses:[]}]}}));
    let authorization, intentMutation;
    await page.route('**/api/credentials/intents', route => {
        intentMutation = route.request().postDataJSON().mutation;
        return route.fulfill({json:{intent:'exact-target-intent'}});
    });
    await page.route('**/api/credentials/authorize-target', route => {
        authorization = route.request().postDataJSON();
        return route.fulfill({json:{credential_target_token:'exact-target-token'}});
    });
    await page.evaluate(id => {
        window.ProfileManager.selectProfile(id);
        window.ModalManager.open(document.getElementById('connectionModal'));
    }, profile.id);
    await page.locator('#passwordInput').fill('manual-draft');
    await page.locator('#authTypeSelect').selectOption('saved-password');
    await page.locator('#savedPasswordSelect').selectOption('named-test');
    await expect(page.locator('.credential-picker-dialog')).toHaveCount(0);
    expect(authorization).toBeUndefined();
    await page.locator('#authTypeSelect').selectOption('password');
    await expect(page.locator('#passwordInput')).toHaveValue('manual-draft');
    await page.locator('#authTypeSelect').selectOption('saved-password');
    await page.locator('#savedPasswordSelect').selectOption('named-test');
    await installSshConnectTrap(page);
    await page.locator('#connectBtn').click();
    await expect.poll(async () => page.evaluate(() => window.__sshConnectAttempts.length)).toBe(1);
    const attempts = await page.evaluate(() => window.__sshConnectAttempts);
    expect(intentMutation.method).toBe('authorize_target');
    expect(intentMutation.target).toEqual(authorization.target);
    expect(authorization.intent).toBe('exact-target-intent');
    expect(authorization.credential_id).toBe('named-test');
    expect(authorization.target.host).toBe(profile.host);
    expect(authorization.target.auth_type).toBe('password');
    expect(attempts[0].payload.credential_id).toBe('named-test');
    expect(attempts[0].payload.credential_target_token).toBe('exact-target-token');
    expect(attempts[0].payload.auth_type).toBe('password');
    expect(attempts[0].payload.profile_id).toBe(profile.id);
    expect(attempts[0].payload).not.toHaveProperty('password');
    await assertNoExternalRequests(page);
});

test('host cards in the workspace count an assigned saved password as saved', async ({page}) => {
    await page.route('**/api/credentials/state', route => route.fulfill({json: {enabled: true,
        credentials: [{id: 'named-test', name: 'Connection password', uses: []}],
        profiles: [
            {id: 'password-review', credential_id: 'named-test', credential_status: 'ready'},
            {id: 'ops-first', credential_id: 'named-test', credential_status: 'review'},
        ]}}));
    await login(page);
    const card = id => page.locator(`.terminal-pane.active .profile-launcher-card[data-profile-id="${id}"]`);
    await expect(card('password-review')).toHaveAccessibleName(/Saved · Connect$/);
    await expect(card('password-review').locator('.profile-launcher-action')).toHaveCount(0);
    // An assignment that needs review and a host without one still ask.
    for (const id of ['ops-first', 'ops-second']) {
        await expect(card(id)).toHaveAccessibleName(/Password needed · Connect$/);
        await expect(card(id)).toHaveAttribute('title', 'Password needed');
        await expect(card(id).locator('.profile-launcher-action')).toHaveText('lock');
    }
    await assertNoExternalRequests(page);
});

// Bitwarden appends its menu to the page and keeps it last there: every element
// that follows is moved before it, which takes a modal dialog out of the top layer.
test('the identity question stays on top and usable next to the Bitwarden menu', async ({page}) => {
    await page.route('**/api/credentials/state', route => route.fulfill({json: {enabled: true,
        credentials: [{id: 'named-test', name: 'Connection password', uses: []}], profiles: []}}));
    await page.route('**/api/credentials/intents', route => route.fulfill({json: {intent: 'intent'}}));
    await page.route('**/api/credentials/authorize-target', route => (route.request().headers()['x-webssh-step-up'] === 'grant'
        ? route.fulfill({json: {credential_target_token: 'target-token'}})
        : route.fulfill({status: 403, json: {code: 'step_up_required', error: 'Confirm your identity to continue.'}})));
    await page.route('**/api/account/step-up/intents', route => route.fulfill({json: {intent: 'step-up', methods: ['password'], preferred_method: 'password'}}));
    await page.route('**/api/account/step-up/password', route => route.fulfill({json: {grant: 'grant'}}));
    await login(page, 'e2e_admin', {workspace: false});
    await installSshConnectTrap(page);
    await page.evaluate(() => {
        const menu = document.createElement('password-manager-menu');
        menu.setAttribute('popover', 'manual');
        document.body.append(menu);
        menu.showPopover();
        new MutationObserver(() => {
            const last = document.body.lastElementChild;
            if (last !== menu) document.body.insertBefore(last, menu);
        }).observe(document.body, {childList: true});
    });

    await page.evaluate(() => window.ModalManager.open(document.getElementById('connectionModal')));
    await page.locator('#hostInput').fill('one-off.local');
    await page.locator('#usernameInput').fill('operator');
    await page.locator('#authTypeSelect').selectOption('saved-password');
    await page.locator('#savedPasswordSelect').selectOption('named-test');
    await page.locator('#connectBtn').click();
    const question = page.locator('.credential-question');
    await expect(question).toBeVisible();
    expect(await question.evaluate(dialog => dialog.matches(':modal'))).toBe(true);
    await question.locator('input').fill('account-password');
    await question.getByRole('button', {name: 'Confirm', exact: true}).click();
    await expect.poll(() => page.evaluate(() => window.__sshConnectAttempts.length)).toBe(1);
    expect((await page.evaluate(() => window.__sshConnectAttempts))[0].payload.credential_target_token).toBe('target-token');
});

test('a password assigned to the host needs no confirmation, neither to connect nor to retry', async ({page}) => {
    await page.route('**/api/credentials/state', route => route.fulfill({json: {enabled: true,
        credentials: [{id: 'named-test', name: 'Connection password', uses: [{id: 'password-review', valid: true}]}],
        profiles: [{id: 'password-review', host: 'password.local', port: 22, username: 'passworduser', auth_type: 'password',
            credential_id: 'named-test', credential_status: 'ready'}]}}));
    const asked = [];
    page.on('request', request => { if (/credentials\/(intents|authorize-target)/.test(request.url())) asked.push(request.url()); });
    await login(page);
    await installSshConnectTrap(page);
    await page.locator('.terminal-pane.active .profile-launcher-card[data-profile-id="password-review"]').click();
    const attempts = () => page.evaluate(() => window.__sshConnectAttempts.map(({payload}) => payload));
    await expect.poll(async () => (await attempts()).length).toBe(1);
    expect((await attempts())[0]).toMatchObject({host: 'password.local', credential_id: 'password-review'});
    expect((await attempts())[0]).not.toHaveProperty('credential_target_token');

    await page.reload();
    await openWorkspace(page);
    await installSshConnectTrap(page);
    await expect(page.locator('.profile-launcher-card[data-profile-id="password-review"]').first()).toHaveAttribute('data-readiness', 'saved');
    await page.evaluate(() => {
        SessionManager.createSession({session_id: 'ended', host: 'password.local', port: 22, username: 'passworduser',
            auth_type: 'password', profile_id: 'password-review'});
        SessionManager.assignSessionToPane('ended', 0);
        SessionManager.updateSessionStatus('ended', 'disconnected', 'Connection closed');
    });
    await page.locator('#terminal-ended .session-overlay').getByRole('button', {name: 'Retry'}).click();
    await expect.poll(async () => (await attempts()).length).toBe(1);
    expect((await attempts())[0]).toMatchObject({profile_id: 'password-review', credential_id: 'password-review'});
    await expect(page.locator('#connectionModal')).not.toHaveClass(/show/);
    expect(asked).toEqual([]);
});

test('a password typed for one host does not follow to the next host', async ({page}) => {
    await login(page);
    const profiles = await page.evaluate(() => window.ProfileManager.profiles
        .filter(item => item.auth_type === 'password' && !item.jump_host_id && !item.socks_proxy_id).slice(0, 2).map(item => item.id));
    expect(profiles).toHaveLength(2);
    const modal = page.locator('#connectionModal');
    const password = page.locator('#passwordInput');
    // The launcher asks for the password of a host without a saved one.
    await page.evaluate(id => window.launchProfileForPane(id, 0), profiles[0]);
    await expect(modal).toHaveClass(/show/);
    await password.fill('secret-of-first');
    await page.keyboard.press('Escape');
    await expect(modal).not.toHaveClass(/show/);
    await page.evaluate(id => window.launchProfileForPane(id, 0), profiles[1]);
    await expect(modal).toHaveClass(/show/);
    await expect(password).toHaveValue('');
    // Choosing another host while the form is open drops it as well.
    await password.fill('secret-of-second');
    await page.evaluate(id => window.selectConnectionProfile(id), profiles[0]);
    await expect(password).toHaveValue('');
    // So does leaving the saved host for a new connection.
    await password.fill('secret-of-first');
    await page.evaluate(() => window.selectConnectionProfile(null));
    await expect(password).toHaveValue('');
    await assertNoExternalRequests(page);
});
