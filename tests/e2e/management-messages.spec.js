const {test, expect} = require('playwright/test');
const {login, openProfileManagement, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

async function german(page) {
    await page.evaluate(() => window.i18n.setLanguage('de'));
    await expect(page.locator('html')).toHaveAttribute('lang', 'de');
}

async function openAsset(page, asset) {
    await openProfileManagement(page);
    await page.locator(`#profileManagementModal .connection-asset-nav [data-connection-asset="${asset}"]`).click();
}

test('a refused host save shows one message in the chosen language', async ({page}) => {
    await login(page);
    await german(page);
    await openProfileManagement(page);
    await page.locator('#newProfileBtn').click();
    await page.locator('#profileEditorName').fill('Refused host');
    await page.locator('#profileEditorHost').fill('bad_host!.example');
    await page.locator('#profileEditorUsername').fill('deploy');
    await page.evaluate(() => window.ProfileManager.saveFromEditor());
    const notice = page.locator('.notification-error');
    await expect(notice).toContainText('Ungültiges Format der Host-Adresse');
    await expect(notice).toHaveCount(1);
});

test('a refused command set shows one message', async ({page}) => {
    await login(page);
    await german(page);
    await page.evaluate(() => window.CommandSetManager.emitWithAck('save_command_set', {name: 'x', steps: [{type: 'argv', argv: ['ls']}], parameters: []}));
    await expect(page.locator('.notification-error')).toHaveText(/Argumentschritte brauchen mindestens einen Parameternamen/);
    await expect(page.locator('.notification-error')).toHaveCount(1);
});

test('an example argument step declares its parameter', async ({page}) => {
    await login(page);
    await page.evaluate(() => window.CommandSetManager.openBuilder());
    await page.locator('#addArgumentCommandStepBtn').click();
    await expect(page.locator('#commandSetParameterNames')).toHaveValue('path');
    await page.locator('#commandSetParameterNames').fill('service, path');
    await page.locator('#addArgumentCommandStepBtn').click();
    await expect(page.locator('#commandSetParameterNames')).toHaveValue('service, path');
});

test('a jump host that signs in with a key offers no saved password', async ({page}) => {
    await login(page);
    await openAsset(page, 'jump-hosts');
    await page.locator('#jumpResourceNew').click();
    const passwords = page.locator('#jumpHostForm .native-host-credentials');
    await expect(page.locator('#jhPasswordHint')).toBeVisible();
    await page.locator('input[name="jhAuthType"][value="key"]').check();
    await expect(passwords).toBeHidden();
    await expect(page.locator('#jhPasswordHint')).toBeHidden();
    await expect(page.locator('#jhKeyGroup')).toBeVisible();
    await page.locator('input[name="jhAuthType"][value="password"]').check();
    await expect(passwords).not.toHaveClass(/(^|\s)hidden(\s|$)/);
    await expect(page.locator('#jhPasswordHint')).toBeVisible();
});

test('deleting a key names it and what signs in with it', async ({page}) => {
    await login(page);
    await page.evaluate(() => {
        const manager = window.ProfileManager;
        manager.keys = [{id: 'k1', name: 'Deploy key'}, {id: 'k2', name: 'Spare key'}];
        manager.profiles = [{id: 'p1', name: 'web-01', auth_type: 'key', key_id: 'k1'}, {id: 'p2', name: 'db-01', auth_type: 'password', key_id: 'k1'}];
        window.JumpHostManager.jumpHosts = [{id: 'j1', name: 'bastion', auth_type: 'key', key_id: 'k1'}];
        manager.deleteKey('k1');
    });
    const dialog = page.locator('.confirm-dialog');
    await expect(dialog).toContainText('Delete the SSH key "Deploy key"?');
    await expect(dialog).toContainText('sign in with it: web-01, bastion.');
    await dialog.getByRole('button', {name: 'Cancel', exact: true}).click();
    await page.evaluate(() => { window.ProfileManager.deleteKey('k2'); });
    await expect(dialog).toContainText('No saved host or jump host uses it.');
    await dialog.getByRole('button', {name: 'Cancel', exact: true}).click();
});

test('the impact notice stands once in the command list', async ({page}) => {
    await login(page);
    await page.evaluate(() => {
        SessionManager.createSession({session_id: 'notice-session', host: 'notice.local', username: 'operator', port: 22});
        SessionManager.switchSession('notice-session');
        window.workspaceLayoutController.openContext('commands', 'user');
    });
    await page.locator('.session-command-topic[data-topic="system"]').click();
    const list = page.locator('#session-command-results');
    await expect(list.locator('.session-command-item .command-impact-label').nth(1)).toBeVisible();
    await expect(list.getByText('not a safety guarantee')).toHaveCount(1);
    await expect(list.locator('> .command-template-hint')).toContainText('not a safety guarantee');
});
