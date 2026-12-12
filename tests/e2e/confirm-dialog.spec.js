const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

// Destructive actions ask in an in-app dialog, never with window.confirm.
function failOnNativeDialogs(page) {
    const native = [];
    page.on('dialog', async dialog => {
        native.push(dialog.type());
        await dialog.dismiss();
    });
    return native;
}

async function fileWorkspace(page, names) {
    await login(page);
    await page.evaluate(names => {
        openFileManager();
        const manager = window.sftpFileManager;
        manager.closeSourceLauncher();
        window.__deletes = [];
        const original = window.socket.emit.bind(window.socket);
        window.socket.emit = (event, payload, ...rest) => {
            if (event === 'delete_item') {
                window.__deletes.push(payload.path);
                return window.socket;
            }
            return original(event, payload, ...rest);
        };
        Object.assign(manager.panes.left, manager.createEmptyPaneState(), {
            source: {sourceId: 'sftp-session:confirm-test', kind: 'sftp', label: 'Test source',
                capabilities: ['list', 'delete'], access: {}},
            path: '/srv', files: names.map(name => ({name, is_dir: false, mode: 33152, size: 3})),
        });
        manager.setActivePane('left');
        manager.renderPane('left');
        manager.updateWorkspaceActions();
    }, names);
}

test('deleting one file asks in an in-app dialog that names the file', async ({page}) => {
    const native = failOnNativeDialogs(page);
    await fileWorkspace(page, ['report.txt', 'notes.txt']);
    await page.locator('#fmLeftList .fm-file-item').filter({hasText: 'report.txt'}).click();
    await page.keyboard.press('Delete');
    const dialog = page.getByRole('dialog', {name: 'Delete "report.txt"?'});
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText('This cannot be undone!');
    await expect(dialog.getByRole('button', {name: 'Cancel'})).toBeFocused();
    // Escape cancels and nothing is deleted.
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
    expect(await page.evaluate(() => window.__deletes)).toEqual([]);

    await page.keyboard.press('Delete');
    await dialog.getByRole('button', {name: 'Delete', exact: true}).click();
    await expect(dialog).toHaveCount(0);
    expect(await page.evaluate(() => window.__deletes)).toEqual(['/srv/report.txt']);
    expect(native).toEqual([]);
});

test('deleting several files uses the plural and lists the names', async ({page}) => {
    const native = failOnNativeDialogs(page);
    await fileWorkspace(page, ['report.txt', 'notes.txt']);
    await page.locator('#fmLeftList .fm-file-item').filter({hasText: 'report.txt'}).click();
    await page.keyboard.press('Control+a');
    await page.keyboard.press('Delete');
    const dialog = page.getByRole('dialog', {name: 'Delete 2 items?'});
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText('report.txt');
    await expect(dialog).toContainText('notes.txt');
    await dialog.getByRole('button', {name: 'Cancel'}).click();
    expect(await page.evaluate(() => window.__deletes)).toEqual([]);
    expect(native).toEqual([]);
});

test('the sign-out confirmation follows the interface language', async ({page}) => {
    const native = failOnNativeDialogs(page);
    await login(page, 'e2e_admin', {workspace: false});
    await page.evaluate(() => window.i18n.setLanguage('de'));
    await page.locator('#accountBtnHeader').click();
    await page.locator('#logoutBtn').click();
    const dialog = page.locator('dialog.confirm-dialog[open]');
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole('button', {name: 'Abbrechen'})).toBeFocused();
    await dialog.getByRole('button', {name: 'Abbrechen'}).click();
    await expect(page).toHaveURL(/\/$/);
    await page.evaluate(() => window.i18n.setLanguage('en'));
    expect(native).toEqual([]);
});

// An Escape pressed after the dialog opened cancels it, even when the page's
// timers have not caught up yet, as on a busy machine. The timers the dialog
// queues while it opens are held back to make that lag certain.
test('Escape cancels a dialog whose opening timers have not run yet', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await page.evaluate(() => {
        const setTimer = window.setTimeout;
        window.setTimeout = () => 0;
        try {
            window.__choice = 'pending';
            window.WebSSHConfirm.choose({title: 'Lagging timers', choices: [{value: 'keep', label: 'Keep'}]})
                .then(choice => { window.__choice = choice; });
        } finally {
            window.setTimeout = setTimer;
        }
    });
    const dialog = page.getByRole('dialog', {name: 'Lagging timers'});
    await expect(dialog).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
    await expect.poll(() => page.evaluate(() => window.__choice)).toBeNull();
});

test('a choice with a remember box reports the box with the chosen button', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await page.evaluate(() => {
        window.__choice = 'pending';
        window.WebSSHConfirm.choose({
            title: 'Close tmux tab',
            choices: [{value: null, label: 'Cancel'}, {value: 'end', label: 'End'}, {value: 'detach', label: 'Detach', kind: 'primary'}],
            focus: 'detach',
            remember: {label: 'Remember my choice'},
        }).then(choice => { window.__choice = choice; });
    });
    const dialog = page.getByRole('dialog', {name: 'Close tmux tab'});
    await expect(dialog.getByRole('button', {name: 'Detach'})).toBeFocused();
    await dialog.getByRole('checkbox', {name: 'Remember my choice'}).check();
    await dialog.getByRole('button', {name: 'Detach'}).click();
    await expect(dialog).toHaveCount(0);
    await expect.poll(() => page.evaluate(() => window.__choice)).toEqual({value: 'detach', remember: true});
});
