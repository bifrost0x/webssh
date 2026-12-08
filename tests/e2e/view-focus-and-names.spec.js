const {test, expect} = require('playwright/test');
const {login, assertNoExternalRequests} = require('./helpers');

test.afterEach(async ({page}) => assertNoExternalRequests(page));

// One simulated SFTP session whose home directory and listings arrive like
// those of a real host.
async function openFiles(page) {
    await login(page);
    await page.evaluate(() => {
        window.__names = ['alpha.txt', 'beta.txt'];
        const emit = socket.emit.bind(socket);
        const answer = (event, data) => setTimeout(() => socket.listeners(event).forEach(listener => listener(data)), 30);
        socket.emit = (event, payload, ...rest) => {
            if (payload?.source_id !== 'sftp-session:focus') return emit(event, payload, ...rest);
            const base = {source_id: payload.source_id, request_id: payload.request_id};
            if (event === 'list_directory') {
                answer('directory_listing', {...base, path: payload.remote_path,
                    files: window.__names.map(name => ({name, is_dir: false, size: 3}))});
            } else if (event === 'get_home_directory') {
                setTimeout(() => answer('home_directory', {...base, path: '/home/ops'}), 60);
            } else if (event === 'rename_file') {
                window.__names = ['beta.txt', 'zulu.txt'];
                answer('file_renamed', {...base, old_path: payload.old_path, new_path: payload.new_path});
            }
            return socket;
        };
        openFileManager();
        sftpFileManager.availableSessions = [{
            id: 'focus', username: 'ops', host: 'files.example', port: 22, connected: true,
            file_source: {
                source_id: 'sftp-session:focus', kind: 'sftp', label: 'Files host', endpoint: 'files.example:22',
                protocol: 'SFTP', capabilities: ['list', 'read', 'rename'], ephemeral: false, security: {host_key_verified: true},
            },
        }];
        sftpFileManager.renderPane('left');
    });
    await page.locator('#fmLeftList .fm-empty-source-cta').press('Enter');
    await page.locator('[data-source-key="sftp-session:focus"]').press('Enter');
    await expect(page.locator('#fmLeftPath')).toHaveValue('/home/ops');
}

test('the keyboard stays in the file list after opening, renaming and the action sheet', async ({page}) => {
    await openFiles(page);
    const list = page.getByRole('listbox', {name: 'Files host: /home/ops'});
    const row = name => list.locator('.fm-file-item').filter({hasText: name});
    await expect(list.locator('.fm-file-item').first()).toBeFocused();
    await expect(list.locator('.fm-file-icon:not([aria-hidden="true"])')).toHaveCount(0);

    await page.keyboard.press('ArrowDown');
    await expect(row('alpha.txt')).toBeFocused();
    await page.keyboard.press('Shift+F10');
    await expect(page.locator('#fmActionSheet')).toHaveClass(/visible/);
    await page.keyboard.press('Escape');
    await expect(row('alpha.txt')).toBeFocused();

    await page.keyboard.press('F2');
    await page.getByRole('textbox', {name: 'New name'}).fill('zulu.txt');
    await page.keyboard.press('Enter');
    await expect(row('zulu.txt')).toBeFocused();
});

test('a listing that arrives late leaves the focus where the user went', async ({page}) => {
    await openFiles(page);
    await page.evaluate(() => {
        sftpFileManager.panes.left.focusIfLost = true;
        document.getElementById('fmLeftPath').focus();
        sftpFileManager.renderPane('left');
    });
    await expect(page.locator('#fmLeftPath')).toBeFocused();
});

test('Quick Connect opens on the host field', async ({page}) => {
    await login(page);
    await page.locator('.profile-launcher-new').first().click();
    await expect(page.locator('#hostInput')).toBeFocused();
});

test.describe('touch', () => {
    test.use({hasTouch: true, isMobile: true, viewport: {width: 390, height: 844}});
    test('Quick Connect does not open the keyboard', async ({page}) => {
        await login(page);
        await page.evaluate(() => openConnectionModalForPane(0));
        await expect(page.locator('#connectionModal')).toBeVisible();
        await expect(page.locator('#hostInput')).not.toBeFocused();
    });
});

test('Transfers in the status bar focuses the transfer list', async ({page}) => {
    await login(page);
    await page.locator('#workspaceStatusTransfers').click();
    await expect(page.locator('#fmQueueHeader')).toBeFocused();
    await expect(page.locator('#fmQueueHeader')).toHaveAttribute('aria-expanded', 'true');
});

test('the page title names the view', async ({page}) => {
    await login(page, 'e2e_admin', {workspace: false});
    await expect(page).toHaveTitle('Overview · Web SSH Terminal');
    await page.locator('#manageProfilesBtn').click();
    await expect(page).toHaveTitle('Hosts · Web SSH Terminal');
    await page.locator('#fileTransferBtn').click();
    await expect(page).toHaveTitle('Files · Web SSH Terminal');
    await page.evaluate(() => i18n.setLanguage('de'));
    await expect(page).toHaveTitle('Dateien · Web SSH Terminal');
    await page.evaluate(() => i18n.setLanguage('en'));
    await page.locator('#commandLibraryBtn').click();
    await expect(page).toHaveTitle('Commands · Web SSH Terminal');
    await page.locator('#workspaceNavBtn').click();
    await expect(page).toHaveTitle('Web SSH Terminal');
    await page.goto('/automation');
    await expect(page).toHaveTitle('Automation · Web SSH Terminal');
});
