// Static checks of the command-set user journey across markup and scripts.
const assert = require('node:assert/strict');
const test = require('node:test');
const {at, between, count, indexPage, read} = require('./support/source-text');

const template = () => indexPage();
const hasIds = (source, ids) => { for (const id of ids) assert.ok(source.includes(`id="${id}"`), id); };
const ordered = (source, ...needles) => {
    const positions = needles.map(needle => at(source, needle));
    for (let index = 1; index < positions.length; index++) assert.ok(positions[index - 1] < positions[index], `${needles[index - 1]} before ${needles[index]}`);
};
const accountMenu = source => source.match(/<div class="account-dropdown-header"[^>]*>(.*?)<button id="logoutBtn"/s);

test('the connection form offers command set, command and free text with a preview', () => {
    hasIds(template(), ['connectionCommandModeNone', 'connectionCommandModeSet', 'connectionCommandModeCommand', 'connectionCommandModeFreeText',
        'connectionCommandSetPanel', 'connectionSingleCommandPanel', 'connectionFreeTextPanel', 'connectionCommandSelect',
        'connectionCommandParameters', 'startupCommandsInput', 'commandSetSelect', 'manageCommandSetsBtn', 'editSelectedCommandSetBtn',
        'editSelectedCommandBtn', 'connectionCommandPreview', 'legacyCommandsNotice', 'convertLegacyCommandsBtn']);
});

test('the commands workspace unifies the library and command sets', () => {
    const source = template();
    const styles = read('static/css/webssh-2.css');
    assert.match(source, /id="commandLibraryBtn"[^>]*>\s*<span class="material-icons"[^>]*>code<\/span>\s*<span data-i18n="commands\.workspace">/);
    hasIds(source, ['commandWorkspaceModal', 'closeCommandWorkspaceModal', 'commandLibraryTab', 'commandSetsTab', 'commandLibraryPanel',
        'commandSetsPanel', 'commandSetManagementList', 'newCommandSetBtn', 'commandSetForm', 'commandSetNameInput',
        'commandSetDescriptionInput', 'commandSetUseSudoInput', 'commandSetSearchInput', 'commandSetLibraryResults', 'commandSetSteps',
        'addInlineCommandStepBtn', 'saveCommandSetBtn']);
    assert.ok(source.includes('role="tablist"'));
    assert.equal([...source.matchAll(/class="command-workspace-tab(?:\s|")/g)].length, 3);
    assert.match(source, /id="commandLibraryTab"[^>]*role="tab"/);
    assert.match(source, /id="commandSetsTab"[^>]*role="tab"/);
    assert.match(source, /id="commandLibraryPanel"[^>]*role="tabpanel"/);
    assert.match(source, /id="commandSetsPanel"[^>]*role="tabpanel"/);
    assert.match(source, /id="commandFavoritesPanel"[^>]*role="tabpanel"/);
    ordered(source, 'id="commandLibraryTab"', 'id="commandFavoritesTab"', 'id="commandSetsTab"');
    for (const fragment of ['id="commandSystemFilter"', 'id="commandSetSystemFilter"', 'class="command-workspace-tabs management-resource-navigation"',
        'class="management-resource-title"']) assert.ok(source.includes(fragment), fragment);
    assert.ok(styles.includes('#primaryWorkspaceSurface .primary-workspace-view-commands .command-workspace-layout'));
    assert.ok(styles.includes('grid-template-columns: 228px minmax(0, 1fr);'));
});

test('command surfaces use the shared management panel hierarchy', () => {
    const source = template();
    const library = between(source, 'id="commandLibraryPanel"', 'id="commandSetsPanel"');
    ordered(library, 'class="management-panel-heading"', 'class="command-toolbar management-panel-toolbar"', 'id="commandSystemFilter"');
    for (const fragment of ['data-i18n="commands.libraryHint"', 'class="management-search-control"', 'class="management-panel-actions"']) {
        assert.ok(library.includes(fragment), fragment);
    }
    const sets = between(source, 'id="commandSetManagementView"', 'id="commandSetEditorView"');
    ordered(sets, 'class="command-set-management-toolbar management-panel-heading"', 'class="command-set-search-toolbar management-panel-toolbar"',
        'id="commandSetManagementList"');
    for (const fragment of ['data-i18n="commandSets.manageHint"', 'data-i18n="commandSets.search"', 'class="management-panel-actions"']) {
        assert.ok(sets.includes(fragment), fragment);
    }
});

test('the commands workspace controller owns every entry point', () => {
    const workspace = read('static/js/command-workspace.js');
    for (const fragment of ["activeSection: 'library'", 'open(section = this.activeSection, options = {})', 'this.select(this.activeSection)',
        'select(section)']) assert.ok(workspace.includes(fragment), fragment);
    const library = read('static/js/command-library.js');
    assert.ok(library.includes("CommandWorkspace.open('library', {primary: true})"));
    assert.ok(library.includes('openEditor(commandId, returnToModalId = null)'));
    assert.ok(read('static/js/command-set-manager.js').includes("CommandWorkspace.open('sets', {primary: !this.returnToConnection})"));
    assert.ok(read('static/js/app.js').includes('CommandWorkspace.init()'));
    assert.ok(template().includes('$.Asset "js/command-workspace.js"'));
});

test('command-set scripts load in dependency order before the application', () => {
    const asset = name => `$.Asset "js/${name}"`;
    ordered(template(), asset('command-set-utils.js'), asset('command-workspace.js'), asset('command-library.js'),
        asset('command-set-manager.js'), asset('connection-command-manager.js'), asset('app.js'));
});

test('connections send the selected command payload of the command manager', () => {
    assert.ok(read('static/js/app.js').includes('ConnectionCommandManager.getPayload()'));
});

test('host selection supports set references and the conversion of legacy commands', () => {
    const source = read('static/js/profile-manager.js');
    for (const fragment of ['ConnectionCommandManager?.applyProfile(profile)', 'profile.startup_commands', 'CommandSetManager.openLegacyConversion(profile)',
        "legacyNotice?.classList.toggle('hidden', !hasLegacyCommands)", 'convertButton.onclick = hasLegacyCommands']) {
        assert.ok(source.includes(fragment), fragment);
    }
});

test('the builder has search, reordering, parameter overrides and explicit promotion', () => {
    const source = read('static/js/command-set-manager.js');
    for (const fragment of ['CommandSetUtils.filterCommands', 'CommandSetUtils.moveStep', 'parameters_override', 'use-default-parameters',
        'showAddCommandForm', 'window.socket.emit(event, payload, acknowledgement']) assert.ok(source.includes(fragment), fragment);
    assert.ok(source.includes("data.stepAction === 'promote'") || source.includes("dataset.stepAction === 'promote'"));
});

test('the command library can hand a new command back to inline promotion', () => {
    const source = read('static/js/command-library.js');
    assert.ok(source.includes('pendingSaveCallback'));
    assert.match(source, /showAddCommandForm\([^)]*options/);
    for (const fragment of ["const event = this.editingCommandId ? 'update_command' : 'add_command'", 'window.socket.emit(event, data, finish)',
        'callback?.(acknowledgement.command)']) assert.ok(source.includes(fragment), fragment);
});

test('editing a selected command returns to the connection dialog', () => {
    assert.match(read('static/js/connection-command-manager.js'), /openEditor\(\s*this\.selectedCommandId,\s*'connectionModal'\s*\)/);
    const library = read('static/js/command-library.js');
    assert.ok(library.includes('returnToModalId'));
    assert.ok(library.includes('window.ModalManager.activeModal = returnModal'));
});

test('the library and the command-set editor each have their own system filter', () => {
    assert.ok(read('static/js/command-library.js').includes("document.getElementById('commandSystemFilter')"));
    assert.ok(read('static/js/command-set-manager.js').includes("document.getElementById('commandSetSystemFilter')"));
});

test('the library search translates categories through the public i18n API', () => {
    assert.ok(read('static/js/command-library.js').includes('window.i18n.t(categoryKey)'));
});

test('closing the command-set editor resets the next management visit', () => {
    const close = read('static/js/command-set-manager.js').match(/\n {4}async close\(options = \{\}\) \{(.*?)\n {4}\},/s);
    assert.ok(close);
    assert.ok(close[1].includes('this.showManagementList()'));
    assert.ok(close[1].includes('this.returnToConnection = false'));
});

test('the command-set editor controls the sudo default and payload', () => {
    const source = read('static/js/command-set-manager.js');
    assert.ok(source.includes('sudoInput.checked = source ? source.use_sudo === true : false'));
    const conversion = source.match(/openLegacyConversion\(profile\) \{(.*?)\n {4}\},/s);
    assert.ok(conversion);
    assert.ok(conversion[1].includes('sudoInput.checked = false'));
    assert.match(source, /use_sudo:\s*document\.getElementById\('commandSetUseSudoInput'\)\?\.checked\s*===\s*true/);
    assert.ok(source.includes('command-set-sudo-badge'));
});

test('hosts are prominent and the connection assets share their navigation', () => {
    const source = template();
    const app = read('static/js/app.js');
    const navigation = source.match(/<nav class="global-navigation"[^>]*>(.*?)<\/nav>/s)?.[1];
    const account = accountMenu(source)?.[1];
    assert.ok(navigation);
    assert.ok(account !== undefined);
    ordered(navigation, 'fileTransferBtn', 'manageProfilesBtn');
    ordered(navigation, 'commandLibraryBtn', 'manageProfilesBtn');
    for (const destination of ['overviewNavBtn', 'workspaceNavBtn', 'fileTransferBtn', 'commandLibraryBtn', 'manageProfilesBtn']) {
        assert.equal(count(navigation, `id="${destination}"`), 1, destination);
    }
    assert.ok(navigation.includes('data-i18n="connectionAssets.hosts">Hosts</span>'));
    for (const button of ['manageProfilesBtn', 'manageKeysBtn', 'manageJumpHostsBtn']) assert.equal(account.includes(button), false, button);
    const assetMenus = [...source.matchAll(/<nav class="connection-asset-nav"[^>]*>(.*?)<\/nav>/gs)].map(match => match[1]);
    assert.equal(assetMenus.length, 5);
    for (const menu of assetMenus) {
        for (const asset of ['hosts', 'jump-hosts', 'socks-proxies', 'keys', 'passwords']) {
            assert.equal(count(menu, `data-connection-asset="${asset}"`), 1, asset);
        }
        ordered(menu, 'data-connection-asset="jump-hosts"', 'data-connection-asset="socks-proxies"', 'data-connection-asset="keys"');
    }
    const routes = [...source.matchAll(/<fieldset class="connection-route-fields">(.*?)<\/fieldset>/gs)].map(match => match[1]);
    assert.equal(routes.length, 2);
    for (const fieldset of routes) {
        assert.equal(count(fieldset, 'data-connection-asset="jump-hosts"'), 1);
        assert.equal(count(fieldset, 'data-connection-asset="socks-proxies"'), 1);
        ordered(fieldset, 'data-connection-asset="jump-hosts"', 'data-connection-asset="socks-proxies"');
    }
    hasIds(source, ['socksProxyManagementModal', 'socksProxyForm', 'socksProxiesList']);
    assert.ok(app.includes('function openConnectionAssetManager(asset)'));
    assert.ok(app.includes("openConnectionAssetManager('keys')"));
});

test('the account menu leads to the workspace and account destinations', () => {
    const account = accountMenu(template());
    assert.ok(account);
    hasIds(account[1], ['accountProfileCard', 'accountWorkspacePulse', 'accountPulseSessions', 'accountPulsePanes', 'accountPulseCurrent',
        'accountSettingsBtn', 'accountShortcutsBtn']);
});

test('settings keep the preferences the account menu no longer holds', () => {
    hasIds(read('internal/httpapi/pages/security.gohtml'), ['settingsThemeSelect', 'settingsLanguageSelect', 'scrollbackInput',
        'confirmSessionCloseInput', 'disconnectSessionActionSelect']);
    assert.ok(template().includes('href="{{$.URL "/settings"}}#preferences"'));
});

test('the close confirmation preference is rendered for the session manager', () => {
    assert.ok(template().includes('data-confirm-session-close="{{if $.ConfirmSessionClose}}true{{else}}false{{end}}"'));
});

test('host management is independent from the connection submit', () => {
    const source = template();
    const profiles = read('static/js/profile-manager.js');
    hasIds(source, ['profileManagementModal', 'profileManagementList', 'newProfileBtn', 'profileEditorForm', 'profileEditorName',
        'profileEditorHost', 'profileEditorPort', 'profileEditorUsername', 'profileEditorAuthType', 'profileEditorPostConnectMode',
        'profileEditorCommandSelect', 'profileEditorCommandSetSelect', 'profileEditorStartupCommands', 'profileEditorCommandPreview']);
    const modal = source.match(/id="profileManagementModal"(.*?)<\/div>\s*<\/div>\s*<\/div>/s);
    assert.ok(modal);
    // Saved hosts never store a password.
    assert.equal(modal[1].includes('type="password"'), false);
    assert.ok(profiles.includes("window.socket.emit('save_profile'"));
    assert.equal(profiles.includes("window.socket.emit('ssh_connect'"), false);
    assert.ok(profiles.includes('renderEditorCommandPreview()'));
});

test('connection mode help uses accessible tooltips', () => {
    const source = template();
    const tooltips = new Set([...source.matchAll(/id="([^"]+Tooltip)"[^>]*role="tooltip"/g)].map(match => match[1]));
    const references = [...source.matchAll(/aria-describedby="([^"]+Tooltip)"/g)].map(match => match[1]);
    assert.ok(references.length > 0);
    for (const reference of references) assert.ok(tooltips.has(reference), reference);
    assert.ok(source.includes('class="info-tooltip-trigger"'));
});
