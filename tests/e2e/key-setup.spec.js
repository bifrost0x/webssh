const {test, expect} = require('playwright/test');
const {login, openView, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => { await assertNoExternalRequests(page); });

const AUTHORIZED_KEY = `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${'k'.repeat(43)} webssh-00000000-0000-4000-8000-000000000001`;

// The browser suite has no SSH server, so the answers of a switch come from
// here; tests/e2e/lab/key-setup.spec.js runs the whole way against one.
async function openWizard(page) {
    await login(page, 'e2e_admin', {workspace: false});
    const name = await page.evaluate(() => {
        const socket = window.socket;
        const emit = socket.emit.bind(socket);
        window.keySetupCalls = [];
        socket.emit = function hold(event, payload, answer, ...rest) {
            if (event !== 'start_key_setup' && event !== 'cancel_key_setup') return emit(event, payload, answer, ...rest);
            window.keySetupCalls.push({event, payload: structuredClone(payload), answer});
            return socket;
        };
        window.NativeCredentials.keyUploadGrant = async () => 'grant';
        return window.ProfileManager.profiles.find(profile => window.KeySetup.offered(profile)).name;
    });
    await openView(page, 'hosts');
    await page.locator('#profileManagementList .profile-inspect-button').filter({hasText: name}).first().click();
    const offer = page.locator('#profileDetailView [data-key-setup]').first();
    await offer.click();
    const wizard = page.locator('#keySetupModal');
    await expect(wizard).toHaveAttribute('data-page', 'intro');
    await expect(wizard.locator('#keySetupTitle')).toHaveText(`${name} still signs in with a password`);
    await page.keyboard.press('Enter');
    await expect(wizard).toHaveAttribute('data-page', 'prepare');
    return {wizard, name, offer};
}

const calls = (page, event) => page.evaluate(wanted => window.keySetupCalls.filter(call => call.event === wanted).map(call => call.payload), event);

async function answer(page, event, value) {
    await page.evaluate(([wanted, result]) => window.keySetupCalls.findLast(call => call.event === wanted).answer(result), [event, value]);
}

async function step(page, name) {
    await page.evaluate(value => {
        const {payload} = window.keySetupCalls.findLast(call => call.event === 'start_key_setup');
        window.socket.listeners('key_setup_step').forEach(listener => listener({request_id: payload.request_id, step: value}));
    }, name);
}

async function start(page, wizard) {
    await wizard.locator('#keySetup_password').fill('host-password');
    await wizard.locator('#keySetup_password').press('Enter');
    await expect(wizard).toHaveAttribute('data-page', 'run');
}

test('a host without a usable shell gets the key by hand and is tested then', async ({page}) => {
    const {wizard, offer} = await openWizard(page);
    await wizard.getByRole('button', {name: 'Switch now'}).click();
    await expect(wizard.getByRole('alert')).toContainText('Enter the password.');
    await expect(wizard.locator('#keySetup_password')).toBeFocused();
    await start(page, wizard);
    await answer(page, 'start_key_setup', {success: true, outcome: 'manual', key_id: 'k1', key_name: 'web', authorized_key: AUTHORIZED_KEY});
    await expect(wizard.locator('.key-setup-line')).toHaveText(AUTHORIZED_KEY);

    await wizard.getByRole('button', {name: 'Added, test it now'}).click();
    await expect.poll(async () => (await calls(page, 'start_key_setup')).length).toBe(2);
    expect((await calls(page, 'start_key_setup'))[1]).toMatchObject({key_id: 'k1', installed: true, password: 'host-password'});
    await answer(page, 'start_key_setup', {success: false, code: 'precondition_failed', reason: 'key_setup_rejected', error: 'x'});
    await expect(wizard.getByRole('alert')).toBeVisible();
    await wizard.getByRole('button', {name: 'Try again'}).click();
    await expect(wizard.locator('.key-setup-line')).toHaveText(AUTHORIZED_KEY);

    await wizard.locator('.modal-footer').getByRole('button', {name: 'Close'}).click();
    await expect(wizard).toBeHidden();
    await expect(offer).toBeFocused();
    await expect(page.locator('#keySetup_password')).toHaveCount(0);
});

test('closing a running switch cancels it and names a line left on the host', async ({page}) => {
    const {wizard} = await openWizard(page);
    await start(page, wizard);
    await step(page, 'install');
    await expect(wizard.locator('.key-setup-steps .is-done')).toHaveCount(2);
    await page.keyboard.press('Escape');
    await expect.poll(async () => (await calls(page, 'cancel_key_setup')).length).toBe(1);
    await expect(wizard).toBeVisible();
    await expect(wizard.locator('.modal-footer').getByRole('button', {name: 'Cancel'})).toBeDisabled();
    await answer(page, 'cancel_key_setup', {success: true});
    await answer(page, 'start_key_setup', {success: false, code: 'cancelled', error: 'x'});
    await expect(wizard).toHaveAttribute('data-page', 'prepare');
    await expect(wizard.locator('#keySetup_password')).toHaveValue('host-password');

    await start(page, wizard);
    await step(page, 'verify');
    await answer(page, 'start_key_setup', {success: false, code: 'precondition_failed', reason: 'key_setup_rejected', error: 'x', key_left_on_host: true});
    await expect(wizard).toContainText('it still signs in with the password');
    await expect(wizard.locator('.is-warning')).toContainText('authorized_keys');
});

test('a click beside the dialog and Escape close it, but never leave a running switch behind', async ({page}) => {
    const {wizard} = await openWizard(page);
    const beside = () => wizard.click({position: {x: 5, y: 5}});
    await beside();
    await expect(wizard).toBeHidden();
    await page.locator('#profileDetailView .key-setup-offer [data-key-setup]').click();
    await expect(wizard).toHaveAttribute('data-page', 'intro');
    // Text takes no focus, so the key does not reach the dialog itself.
    const escape = async () => {
        await page.evaluate(() => document.activeElement.blur());
        await page.keyboard.press('Escape');
    };
    await escape();
    await expect(wizard).toBeHidden();
    await page.locator('#profileDetailView .key-setup-offer [data-key-setup]').click();
    await wizard.getByRole('button', {name: "Let's go"}).click();

    // Escape in a question on top of the dialog belongs to the question.
    await page.evaluate(() => {
        const question = document.createElement('dialog');
        document.body.append(question);
        question.showModal();
    });
    await page.keyboard.press('Escape');
    await expect(page.locator('dialog[open]')).toHaveCount(0);
    await expect(wizard).toBeVisible();

    await start(page, wizard);
    await beside();
    await expect(wizard).toBeVisible();
    expect(await calls(page, 'cancel_key_setup')).toHaveLength(0);
    await escape();
    await expect.poll(async () => (await calls(page, 'cancel_key_setup')).length).toBe(1);
    await expect(wizard).toBeVisible();
    await answer(page, 'cancel_key_setup', {success: true});
    await answer(page, 'start_key_setup', {success: false, code: 'cancelled', error: 'x'});
    await expect(wizard).toHaveAttribute('data-page', 'prepare');
});

test('a lost connection does not claim to know how the host signs in', async ({page}) => {
    const {wizard} = await openWizard(page);
    await start(page, wizard);
    await step(page, 'save');
    await page.evaluate(() => window.socket.listeners('disconnect').forEach(listener => listener('transport close')));
    await answer(page, 'start_key_setup', {success: false, code: 'connection_lost', error: 'x'});
    await expect(wizard.getByRole('alert')).toContainText('The connection to WebSSH was lost.');
    await expect(wizard).not.toContainText('it still signs in with the password');
});

test('the marked password in the list leads to the switch, which shows every step before the result', async ({page}) => {
    const {wizard, name} = await openWizard(page);
    await page.keyboard.press('Escape');
    await expect(wizard).toBeHidden();
    const mark = page.locator('#profileManagementList .key-setup-mark').first();
    await expect(mark).toHaveAccessibleName(/^Password · Switch to an SSH key · /);
    await mark.click();
    await wizard.getByRole('button', {name: 'Not now'}).click();
    await expect(wizard).toBeHidden();
    await expect(mark).toBeFocused();

    await page.locator('#profileDetailView .key-setup-offer [data-key-setup]').click();
    await wizard.getByRole('button', {name: "Let's go"}).click();
    const stage = wizard.locator('.key-setup-stage');
    await expect(stage).toHaveAttribute('data-state', 'ask');
    await wizard.locator('#keySetup_password').pressSequentially('abc');
    await expect(stage.locator('.key-setup-password .is-on')).toHaveCount(3);
    await stage.evaluate(element => {
        window.keySetupStates = [];
        new MutationObserver(() => window.keySetupStates.push(element.dataset.state)).observe(element, {attributeFilter: ['data-state']});
    });
    await wizard.getByRole('button', {name: 'Switch now'}).click();
    await expect.poll(async () => (await calls(page, 'start_key_setup')).length).toBe(1);
    // The server is faster than the eye: everything arrives at once.
    for (const value of ['connect', 'key', 'install', 'verify', 'save']) await step(page, value);
    await answer(page, 'start_key_setup', {success: true, outcome: 'switched', key_name: 'web'});
    // The host is changed already, so closing now must not hide the result.
    await page.keyboard.press('Escape');
    await expect(wizard).toHaveAttribute('data-page', 'done');
    await expect(wizard).toContainText(`${name} now signs in with an SSH key`);
    expect((await page.evaluate(() => window.keySetupStates)).filter((state, index, all) => state !== all[index - 1]))
        .toEqual(['connect', 'key', 'install', 'verify', 'save', 'done']);
    expect(await calls(page, 'cancel_key_setup')).toHaveLength(0);
});
