const {test, expect} = require('playwright/test');

test('restored command IDs remain literal attributes and open the correct detail', async ({page}) => {
    await login(page);
    await page.evaluate(() => window.CommandLibrary.openLibrary());
    await expect(page.locator('#commandsList .command-row').first()).toBeVisible();
    // Opening the library requests a fresh list; a late reply must not replace the fixture below.
    await page.evaluate(() => { window.socket.off('commands_list'); });
    const id = 'legacy" data-injected="yes';
    await page.evaluate(id => {
        window.CommandLibrary.setCommands([{
            id, name: 'Restored command', command: 'pwd', parameters: '',
            description: 'Legacy identifier', os: ['all'], category: 'custom', isSystem: false,
        }]);
    }, id);
    const row = page.locator('#commandsList .command-row');
    await expect(row).toHaveCount(1);
    await expect(row.locator('[data-injected]')).toHaveCount(0);
    await expect(row.locator('.command-inspect-button')).toHaveAttribute('data-cmd-id', id);
    await row.locator('.command-inspect-button').click();
    await expect(page.locator('#commandLibraryDetails')).toContainText('Restored command');
});
const {login, assertNoExternalRequests, reviewScreenshot} = require('./helpers');
const {seedLinuxSession} = require('./session-workspace-fixture');

test.afterEach(async ({page}) => { await assertNoExternalRequests(page); });

test('command sets retain the compact library search position across themes and widths', async ({page}) => {
    test.setTimeout(120000);
    await login(page);
    await page.evaluate(() => window.CommandLibrary.openLibrary());
    for (const width of [360, 768, 1440, 3440]) {
        await page.setViewportSize({width, height: 900});
        for (const theme of ['glass','solar','paper','noir','arctic-ice','rose-gold','obsidian','retro','cyberpunk-neon','emerald-matrix','volt','letterpress']) {
            await page.evaluate(theme => applyTheme(theme), theme);
            await page.locator('#commandLibraryTab').click();
            const reference = await page.locator('#commandSearchInput').boundingBox();
            await page.locator('#commandSetsTab').click();
            const search = await page.locator('#commandSetManagementSearch').boundingBox();
            expect(Math.abs(search.y - reference.y), `${theme} ${width}: search position`).toBeLessThanOrEqual(1);
            expect(search.height).toBeGreaterThanOrEqual(40);
            await expect(page.locator('#newCommandSetBtn')).toBeInViewport();
            await expect(page.locator('#commandSetUsageFilter')).toBeVisible();
            await expect(page.locator('#commandSetsPanel')).toHaveAccessibleDescription('Build reusable command sequences and assign one to any saved connection.');
            expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
            if (theme === 'glass' && [360, 1440].includes(width)) {
                await reviewScreenshot(page, {path: test.info().outputPath(`compact-command-sets-${width}.png`)});
            }
        }
    }
});

test('system command details open a personal copy without running a session command', async ({page}) => {
    await page.setViewportSize({width: 1586, height: 991});
    await login(page);
    await page.evaluate(() => window.CommandLibrary.openLibrary());
    await expect(page.locator('.command-row.system-command').first()).toBeVisible();
    await page.locator('#commandSourceFilter').selectOption('personal');
    await expect(page.locator('.command-row.system-command')).toHaveCount(0);
    await expect(page.locator('.command-row').first()).toBeVisible();
    await page.locator('#commandSourceFilter').selectOption('system');
    expect(await page.evaluate(() => window.CommandLibrary.filteredCommands.every(item => item.isSystem))).toBe(true);
    await page.locator('#commandSourceFilter').selectOption('all');
    const command = await page.evaluate(() => window.CommandLibrary.filteredCommands.find(item => item.isSystem && item.command === 'df' && item.parameters === '-h'));
    expect(command).toBeTruthy();
    const row = page.locator('.command-row').filter({has: page.locator(`button.command-inspect-button[data-cmd-id="${command.id}"]`)});
    await row.locator('.command-inspect-button').click();
    const details = page.locator('#commandLibraryDetails');
    await expect(details).toBeVisible();
    const code = details.locator('.detail-code');
    await expect(details.locator('.detail-facts')).toContainText('System · fixed template');
    await expect(code).toHaveText('df -h');
    // Other parameters change the preview only, not the library.
    await details.getByLabel('Parameters', {exact: true}).fill('-hT /srv');
    await expect(code).toHaveText('df -hT /srv');
    expect(await page.evaluate(id => window.CommandLibrary.commands.find(item => item.id === id).parameters, command.id)).toBe('-h');
    // Without a session nothing can be inserted.
    await expect(details).toContainText('Connect an SSH session to enable insertion.');
    await expect(details.getByRole('button', {name: /Insert into/})).toHaveCount(0);
    await expect(details.getByRole('button', {name: 'Edit', exact: true})).toHaveCount(0);
    await expect(details.getByRole('button', {name: 'Delete', exact: true})).toHaveCount(0);
    await reviewScreenshot(page, {path: test.info().outputPath('commands-reference-render.png')});
    await details.getByRole('button', {name: 'Add to my commands', exact: true}).click();
    await expect(page.locator('#commandFormName')).toHaveValue(command.name);
    await expect(page.locator('#commandFormCommand')).toHaveValue(command.command);
    expect(await page.evaluate(() => window.CommandLibrary.editingCommandId)).toBeNull();
    expect(await page.evaluate(() => Object.keys(SessionManager.sessions).length)).toBe(0);
    await page.locator('#cancelCommandFormBtn').click();
    await expect(row.locator('.command-inspect-button')).toHaveAttribute('aria-current', 'true');
});

test('favorites retain entry type across management and the workspace', async ({page}) => {
    await login(page);
    await page.evaluate(() => window.CommandSetManager.openManagement());
    // Fixture IDs are stable and selection stays literal rather than parsing a label.
    const id = await page.evaluate(() => window.CommandSetManager.commandSets[0].id);
    const target = page.locator('.command-set-management-item').filter({has: page.locator(`[data-command-set-id="${id}"]`)}).first();
    await expect(target).toBeVisible();
    await target.locator('.command-favorite').click();
    await page.locator('#commandFavoritesTab').click();
    await expect(page.locator('#commandFavoritesPanel')).toBeVisible();
    await expect(page.locator('#commandFavoritesList [data-command-entry-type="set"]')).toHaveCount(1);
    await page.locator('#commandFavoritesSearch').fill('no-such-command');
    await expect(page.locator('#commandFavoritesList [data-command-entry-type="set"]')).toHaveCount(0);
    await page.locator('#commandFavoritesSearch').fill('');
    await expect(page.locator('#commandFavoritesList [data-command-entry-type="set"]')).toHaveCount(1);
    await page.locator('#commandFavoritesList button.command-favorite').click();
    await expect(page.locator('#commandFavoritesList [data-command-entry-type="set"]')).toHaveCount(0);
});

test('builder saves in place and protects an unsaved draft from tab changes', async ({page}) => {
    await login(page, 'e2e_user');
    await page.evaluate(() => window.CommandSetManager.openBuilder());
    await page.locator('#commandSetNameInput').fill('Draft protection experience');
    await page.locator('#addInlineCommandStepBtn').click();
    await page.locator('.command-set-inline-input').fill('printf safe');
    const bounds = await page.locator('#commandSetForm').evaluate(form => ({
        stepsBottom: form.querySelector('.command-set-step').getBoundingClientRect().bottom,
        optionsTop: form.querySelector('#commandSetParameterOptions').getBoundingClientRect().top,
    }));
    expect(bounds.optionsTop).toBeGreaterThanOrEqual(bounds.stepsBottom);
    await page.locator('#commandLibraryTab').click();
    const confirm = page.locator('.confirm-dialog');
    await expect(confirm).toBeVisible();
    await confirm.getByRole('button', {name: /keep editing|weiter bearbeiten/i}).click();
    await expect(page.locator('#commandSetNameInput')).toHaveValue('Draft protection experience');
    await page.locator('#saveCommandSetBtn').click();
    await expect(page.locator('#commandSetManagementView')).toBeVisible();
    const row = page.locator('.command-set-management-item').filter({hasText: 'Draft protection experience'});
    await expect(row).toBeVisible();
    await expect(row.locator('.command-set-step-count')).toHaveCount(1);
    await expect(row).not.toContainText('1 step1 step');
    await page.evaluate(async () => {
        const item = window.CommandSetManager.commandSets.find(set => set.name === 'Draft protection experience');
        if (item) await new Promise(resolve => window.socket.emit('delete_command_set', {command_set_id:item.id}, resolve));
    });
});

for (const width of [360, 390]) test(`mobile commands and builder remain usable without horizontal overflow at ${width}px`, async ({page}) => {
    await page.setViewportSize({width,height:740});
    await login(page);
    await page.evaluate(() => window.CommandSetManager.openBuilder());
    await page.locator('#commandSetNameInput').fill('Mobile draft');
    await page.locator('#addInlineCommandStepBtn').click();
    await page.locator('.command-set-inline-input').fill('printf mobile');
    await expect(page.locator('#commandSetDraftPreview')).toContainText('printf mobile');
    await expect(page.locator('#saveCommandSetBtn')).toBeVisible();
    const overflow = await page.evaluate(() => {
        const root = document.querySelector('#commandWorkspaceModal');
        return [...root.querySelectorAll('button,input,textarea,pre')].filter(el => el.getClientRects().length)
            .filter(el => { const r=el.getBoundingClientRect(); return r.left < -1 || r.right > innerWidth + 1; }).map(el=>el.id || el.className);
    });
    expect(overflow).toEqual([]);
    await page.emulateMedia({reducedMotion:'reduce'});
    await expect(page.locator('#commandSetSteps')).toBeVisible();
    await reviewScreenshot(page, {path:test.info().outputPath(`commands-builder-${width}.png`)});
});

test('hostile command names remain literal in library and favorites', async ({page}) => {
    await login(page);
    await expect.poll(()=>page.evaluate(()=>window.CommandLibrary.commands.length)).toBeGreaterThan(0);
    const name = '<img src=x onerror="window.commandInjected=true">';
    await page.evaluate(name=>{
        window.CommandLibrary.setCommands([{id:'literal-command',name,command:'printf',parameters:'<script>',description:'Literal <b>description</b>',os:['all'],category:'custom',isSystem:false}]);
        window.CommandWorkspace.open('library');
    },name);
    const row = page.locator('#commandsList .command-row');
    await expect(row).toHaveCount(1);
    await expect(row).toContainText(name);
    await expect(row.locator('img,script,b')).toHaveCount(0);
    await row.locator('button.command-favorite').click();
    await page.locator('#commandFavoritesTab').click();
    await expect(page.locator('#commandFavoritesList')).toContainText(name);
    await expect(page.locator('#commandFavoritesList img, #commandFavoritesList script')).toHaveCount(0);
    expect(await page.evaluate(()=>window.commandInjected)).toBeUndefined();
});

test('command editor Escape keeps unsaved text unless discard is confirmed', async ({page}) => {
    await login(page);
    await page.evaluate(()=>window.CommandWorkspace.open('library'));
    await page.locator('#addCommandBtn').click();
    await page.locator('#commandFormName').fill('Preserve this draft');
    await page.keyboard.press('Escape');
    const confirmation = page.locator('.confirm-dialog');
    await expect(confirmation).toBeVisible();
    await confirmation.getByRole('button',{name:'Keep editing',exact:true}).click();
    await expect(page.locator('#commandFormName')).toHaveValue('Preserve this draft');
    await page.locator('#cancelCommandFormBtn').click();
    await expect(confirmation).toBeVisible();
    await confirmation.locator('.btn-danger').click();
    await expect(page.locator('#commandFormModal')).not.toBeVisible();
});


test('mobile catalog separates inspection defaults from advanced effects and returns to its filtered list', async ({page}) => {
    await page.setViewportSize({width: 360, height: 740});
    await login(page);
    await page.evaluate(() => window.CommandLibrary.openLibrary());
    await expect(page.locator('#commandsList .command-row').first()).toBeVisible();
    expect(await page.evaluate(() => window.CommandLibrary.filteredCommands.some(item => item.id === 'file-006'))).toBe(false);
    await page.locator('#commandSearchInput').fill('rm -rf');
    const row = page.locator('#commandsList .command-row').filter({has: page.locator('[data-cmd-id="file-006"]')});
    await expect(row).toBeVisible();
    await row.locator('.command-inspect-button').click();
    const details = page.locator('#commandLibraryDetails');
    await expect(details.locator('.detail-facts')).toContainText('Deletes or overwrites data');
    await expect(details.locator('.detail-facts')).toContainText('System · fixed template');
    await details.evaluate(node => { node.scrollTop = node.scrollHeight; });
    await expect(details.getByRole('button', {name:'Back to list', exact:true})).toBeInViewport();
    await details.getByRole('button', {name:'Back to list', exact:true}).click();
    await expect(page.locator('#commandSearchInput')).toHaveValue('rm -rf');
    await expect(row.locator('.command-inspect-button')).toBeFocused();
    await page.locator('#commandSearchInput').fill('ping');
    await page.locator('#commandSystemFilter').selectOption('windows');
    expect(await page.evaluate(() => window.CommandLibrary.filteredCommands.filter(item => item.command === 'ping').map(item => item.parameters))).toEqual(['-n 4 hostname']);
    expect(await page.evaluate(() => Object.keys(SessionManager.sessions).length)).toBe(0);
});

for (const width of [360, 390]) for (const language of ['en', 'de']) {
    test(`mobile inspector return label fits at ${width}px in ${language}`, async ({page}) => {
        // The label is measured where it stays, not on its way in.
        await page.emulateMedia({reducedMotion: 'reduce'});
        await page.setViewportSize({width, height: 740});
        await login(page);
        await page.evaluate(async language => {
            await window.i18n.setLanguage(language);
            window.CommandLibrary.openLibrary();
            await window.CommandLibrary.applyLanguage();
        }, language);
        await page.locator('#commandSearchInput').fill('apt upgrade');
        await page.locator('[data-cmd-id="sys-002"].command-inspect-button').click();
        const back = page.locator('#commandLibraryDetails .detail-back');
        await expect(back).toBeInViewport();
        const dimensions = await back.evaluate(button => {
            const label = button.querySelector('span:not(.material-icons)');
            const range = document.createRange();
            range.selectNodeContents(label);
            const style = getComputedStyle(label);
            return {
                buttonWidth: button.getBoundingClientRect().width,
                panelScrollLeft: button.closest('.detail-view').scrollLeft,
                panelClientWidth: button.closest('.detail-view').clientWidth,
                panelScrollWidth: button.closest('.detail-view').scrollWidth,
                titleWidth: button.parentElement.querySelector('h2').clientWidth,
                titleScrollWidth: button.parentElement.querySelector('h2').scrollWidth,
                lines: range.getClientRects().length,
                height: label.getBoundingClientRect().height,
                lineHeight: parseFloat(style.lineHeight),
            };
        });
        expect(dimensions.panelScrollLeft).toBe(0);
        expect(dimensions.panelScrollWidth).toBeLessThanOrEqual(dimensions.panelClientWidth + 1);
        expect(dimensions.titleScrollWidth).toBeLessThanOrEqual(dimensions.titleWidth + 1);
        expect(dimensions.lines).toBe(1);
        expect(dimensions.buttonWidth).toBeGreaterThan(50);
        expect(dimensions.height).toBeLessThanOrEqual(dimensions.lineHeight + 1);
        await reviewScreenshot(page, {path:test.info().outputPath(`return-label-${width}-${language}.png`), animations:'disabled'});
        await back.click();
        await expect(page.locator('#commandSearchInput')).toHaveValue('apt upgrade');
    });
}


test('command details keep the exact command and its effect visible', async ({page}) => {
    await login(page);
    await page.evaluate(() => window.CommandLibrary.openLibrary());
    await expect(page.locator('.command-row').first()).toBeVisible();
    await page.evaluate(() => {
        window.socket.off('commands_list');
        window.CommandLibrary.commands = [{id: 'refinement-fixture', name: 'Upgrade installed packages', command: 'sudo apt', parameters: 'upgrade', description: 'Upgrade installed packages using the configured package repositories.', os: ['linux'], isSystem: true, safety: {impact: 'changes-system', tool: 'apt', command: 'sudo apt', parameters: 'upgrade'}}];
        window.CommandLibrary.selectCommand('refinement-fixture');
    });
    const details = page.locator('#commandLibraryDetails');
    for (const width of [1440, 390]) {
        await page.setViewportSize({width, height: 1000});
        await expect(details.locator('.detail-code')).toBeInViewport();
        const effect = details.locator('.detail-facts .is-warning');
        await expect(effect).toHaveText('Changes system or data');
        await expect(effect).toBeInViewport();
        await expect(details.locator('.detail-hint').filter({hasText: 'not a safety guarantee'})).toBeVisible();
        await reviewScreenshot(page, {path: test.info().outputPath(`command-inspector-${width}.png`)});
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    }
});

test('the session library follows the system of the host and the user can change it', async ({page}) => {
    await login(page);
    await seedLinuxSession(page);
    const setSession = values => page.evaluate(values => {
        Object.assign(SessionManager.getSession(SessionManager.getActiveSession()), values);
        window.SessionCommandLauncher.render();
    }, values);
    if (await page.locator('#contextWorkspaceLauncher').isVisible()) await page.locator('#contextWorkspaceLauncher').click();
    await page.locator('#contextCommandsTab').click();
    const select = page.locator('.session-command-system-select');
    const results = page.locator('.session-command-results');
    const firstCommand = page.locator('.session-command-item code').first();
    await expect(select.locator('option:checked')).toHaveText('All systems (none detected)');

    await setSession({detectedPlatform: 'ubuntu'});
    await expect(select.locator('option:checked')).toHaveText('Debian / Ubuntu (detected)');
    await page.locator('.session-command-topic[data-topic="updates"]').click();
    await expect(page.locator('.session-command-topic[data-topic="updates"]')).toHaveAttribute('aria-pressed', 'true');
    await expect(results.locator('h4').first()).toHaveText('Ready to use');
    await expect(firstCommand).toHaveText('sudo apt update && sudo apt upgrade -y');
    await expect(results).not.toContainText('dnf');
    await page.locator('.session-command-item').first().getByRole('button', {name: 'Insert', exact: true}).click();
    expect(await page.evaluate(() => window.__workspaceEvents.filter(event => event.event === 'ssh_input').at(-1).payload.data))
        .toBe('sudo apt update && sudo apt upgrade -y');

    // A root session needs no sudo.
    await setSession({username: 'root'});
    await expect(page.locator('.session-command-item code').filter({hasText: /^apt update && apt upgrade -y$/})).toHaveCount(1);
    await setSession({username: 'ops'});

    // A wrong detection is corrected by hand and remembered for the host.
    await select.selectOption('fedora');
    await expect(results).not.toContainText('apt ');
    await expect(results).toContainText('sudo dnf upgrade --refresh');
    await expect(select).toBeFocused();
    expect(await page.evaluate(() => window.SessionCommandLauncher.systems)).toEqual({'edge-01.example|22||': 'fedora'});
    await select.selectOption('all');
    await expect(results).toContainText('sudo pacman -Syu');
    await select.selectOption('');
    await expect(select.locator('option:checked')).toHaveText('Debian / Ubuntu (detected)');
    await expect(results).not.toContainText('dnf');

    // A search covers every topic and names matches for other systems apart.
    await page.locator('.session-command-search').fill('firewall rules');
    await expect(page.locator('.session-command-topic')).toHaveCount(0);
    const other = results.locator('section').filter({has: page.getByRole('heading', {name: 'Other systems'})});
    await expect(other.locator('.session-command-item')).toHaveCount(1);
    await expect(other.locator('.session-command-origin')).toHaveText('BSD');
    await expect(results.locator('section').first()).toContainText('nft list ruleset');
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test('the command library and the set editor follow the system of the active session', async ({page}) => {
    await login(page);
    await seedLinuxSession(page);
    await page.evaluate(() => {
        SessionManager.getSession(SessionManager.getActiveSession()).detectedPlatform = 'ubuntu';
        window.CommandLibrary.openLibrary();
    });
    const select = page.locator('#commandSystemFilter');
    const needs = () => page.evaluate(() => [...new Set(window.CommandLibrary.filteredCommands
        .map(command => command.needs).filter(Boolean))].sort());
    await expect(select.locator('option:checked')).toHaveText('Debian / Ubuntu (detected)');
    await expect(page.locator('#commandTopics [data-topic="updates"]')).toBeVisible();
    expect(await needs()).toEqual(['apt', 'systemd']);
    await select.selectOption('fedora');
    expect(await needs()).toEqual(['dnf', 'systemd']);
    await select.selectOption('all');
    expect(await needs()).toContain('winget');
    await select.selectOption('');
    expect(await needs()).toEqual(['apt', 'systemd']);

    await page.locator('#commandSetsTab').click();
    await page.locator('#newCommandSetBtn').click();
    const picker = page.locator('#commandSetSystemFilter');
    const results = page.locator('#commandSetLibraryResults');
    await expect(picker.locator('option:checked')).toHaveText('Debian / Ubuntu (detected)');
    await page.locator('#commandSetSearchInput').fill('upgrade');
    await expect(results.locator('[data-add-command-id="ready-apt-update"]')).toBeVisible();
    await expect(results.locator('[data-add-command-id="pkg-dnf-upgrade"]')).toHaveCount(0);
    await picker.selectOption('fedora');
    await expect(results.locator('[data-add-command-id="pkg-dnf-upgrade"]')).toBeVisible();
    await expect(results.locator('[data-add-command-id="ready-apt-update"]')).toHaveCount(0);
});

test('the system filter is filled when Commands is opened from the header without a session', async ({page}) => {
    await login(page);
    await page.locator('#commandLibraryBtn').click();
    const select = page.locator('#commandSystemFilter');
    await expect(select.locator('option:checked')).toHaveText('All systems (none detected)');
    await expect(select.locator('option')).toHaveCount(11);
    await select.selectOption('alpine');
    expect(await page.evaluate(() => window.CommandLibrary.filteredCommands.some(command => command.needs === 'apt'))).toBe(false);
});
