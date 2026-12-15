// Markup, script and stylesheet contracts of the host launcher in empty
// panes, Quick Connect and host management.
const assert = require('node:assert/strict');
const test = require('node:test');
const {at, between, count, indexPage, read} = require('./support/source-text');
const {LOCALES, localeTable} = require('./i18n-locales.js');

const template = () => indexPage();
const asset = name => `$.Asset "${name}"`;
const ordered = (source, ...needles) => {
    const positions = needles.map(needle => at(source, needle));
    for (let index = 1; index < positions.length; index++) assert.ok(positions[index - 1] < positions[index], `${needles[index - 1]} before ${needles[index]}`);
};
const includesAll = (source, fragments) => { for (const fragment of fragments) assert.ok(source.includes(fragment), fragment); };
const reviewBody = () => between(read('static/js/app.js'), 'function openProfileForReview', 'const savedConnectionLauncher');

test('the launcher utility loads before the connection launcher and the host manager', () => {
    ordered(template(), asset('js/profile-launcher-utils.js'), asset('js/connection-launcher.js'), asset('js/profile-manager.js'));
});

test('the saved host context precedes destination and authentication', () => {
    ordered(template(), 'id="connectionProfileContext"', 'id="hostInput"', 'id="authTypeSelect"');
});

test('the workspace assets use content-addressed URLs', () => {
    const source = template();
    for (const name of ['css/style.css', 'css/sftp-file-manager.css', 'js/i18n.js', 'js/command-workspace.js', 'js/command-palette-utils.js',
        'js/profile-launcher-utils.js', 'js/connection-launcher.js', 'js/profile-manager.js', 'js/session-workspace.js', 'js/session-manager.js',
        'js/terminal-manager.js', 'js/mobile-app-shell.js', 'js/smb-source-dialog.js', 'js/sftp-file-manager.js', 'js/jump-host-manager.js',
        'js/command-library.js', 'js/command-set-manager.js', 'js/session-command-launcher.js', 'js/connection-history.js',
        'js/terminal-search.js', 'js/file-preview.js', 'js/app.js']) assert.ok(source.includes(asset(name)), name);
});

test('preview and search load before the application code', () => {
    const source = template();
    assert.ok(at(source, asset('js/terminal-search.js')) < at(source, asset('js/app.js')));
    assert.ok(at(source, asset('js/file-preview.js')) < at(source, asset('js/app.js')));
});

test('the page exposes only bounded numeric transfer limits', () => {
    const source = template();
    assert.ok(source.includes('<script id="websshRuntimeLimits" type="application/json">{{$.RuntimeLimits}}</script>'));
    ordered(source, 'id="websshRuntimeLimits"', asset('js/runtime-limits.js'), asset('js/i18n.js'));
    includesAll(read('static/js/runtime-limits.js'), ['window.WEBSSH_TRANSFER_LIMITS = Object.freeze(limits.transfer)',
        'window.WEBSSH_SSH_INPUT_LIMITS = Object.freeze(limits.sshInput)']);
});

test('the host manager builds launcher buttons from text', () => {
    const source = read('static/js/profile-manager.js');
    includesAll(source, ['createEmptyPaneContent(paneIndex, options = {})', "button.type = 'button'", 'button.dataset.profileId = profile.id',
        'name.textContent = profile.name', 'endpoint.textContent = ProfileLauncherUtils.formatEndpoint(profile)',
        'window.launchProfileForPane(profile.id, paneIndex)', 'profile-launcher-card', 'profile-launcher-search', 'profile-launcher-section-title',
        'ProfileLauncherUtils.buildProfileSections', 'returnCopy.textContent = returnText', 'options.onReturn()',
        "newConnection.className = 'btn btn-secondary profile-launcher-new';"]);
    assert.equal(source.includes('innerHTML = profile'), false);
});

test('host management uses the shared management panel hierarchy', () => {
    const panel = between(template(), 'id="profileManagementView"', 'id="profileEditorView"');
    ordered(panel, 'class="management-panel-heading"', 'class="profile-management-toolbar management-panel-toolbar"', 'id="profileManagementList"');
    includesAll(panel, ['data-i18n="profiles.savedConnections"', 'data-i18n="profiles.manageHint"', 'class="management-search-control"',
        'class="management-panel-actions"']);
});

test('host and route changes refresh empty and staged launcher panes', () => {
    const profiles = read('static/js/profile-manager.js');
    const sessions = read('static/js/session-manager.js');
    assert.ok(profiles.includes('SessionManager.refreshEmptyPanes()'));
    assert.ok(count(profiles, 'this.refreshEmptyPanes()') >= 2);
    assert.ok(read('static/js/jump-host-manager.js').includes('SessionManager.refreshEmptyPanes()'));
    includesAll(sessions, ['refreshEmptyPanes()', '|| this.connectionLauncherSessions.has(index)', "window.addEventListener('languageChanged'",
        'this.refreshEmptyPanes()']);
});

test('the launcher stylesheet scrolls, adapts and shows the keyboard focus', () => {
    const source = read('static/css/style.css');
    includesAll(source, ['.profile-launcher', '.profile-launcher-list', '.profile-launcher-card', '.profile-launcher-card:focus-visible',
        'overflow-y: auto', 'min-height: var(--touch-target-min)']);
    assert.ok(between(source, '.profile-launcher-sections {', '.profile-launcher-section +').includes('width: min(1120px, 100%);'));
    assert.ok(between(source, '.profile-launcher-list {', '.profile-launcher-card {')
        .includes('grid-template-columns: repeat(auto-fit, minmax(min(300px, 100%), 1fr));'));
    assert.ok(between(source, '.profile-launcher-endpoint {', '.profile-launcher-action {').includes('grid-column: 1 / -1;'));
    const mobileStart = at(source, '@media (max-width: 767px) {', at(source, '.profile-launcher-new'));
    const mobile = source.slice(mobileStart, at(source, '\n}\n\n.terminal-wrapper', mobileStart));
    includesAll(mobile, ['grid-template-columns: minmax(0, 1fr);', '.profile-launcher-action {', 'grid-column: 1;', 'grid-row: auto;',
        'justify-self: start;']);
});

test('the session command launcher loads after the command data managers', () => {
    ordered(template(), asset('js/command-library.js'), asset('js/command-set-manager.js'), asset('js/session-command-launcher.js'), asset('js/app.js'));
});

test('the command palette loads its model before the application and renders text', () => {
    const source = template();
    ordered(source, asset('js/command-palette-utils.js'), asset('js/app.js'));
    includesAll(source, ['data-i18n-placeholder="palette.searchPlaceholder"', 'id="commandPaletteList" role="listbox"']);
    const app = read('static/js/app.js');
    const body = app.slice(at(app, 'function setupCommandPalette()'), at(app, '\n    let openShortcuts', at(app, 'function setupCommandPalette()')));
    includesAll(body, ['CommandPaletteUtils.buildItems', 'label.textContent = item.label', 'description.textContent = item.description',
        'hint.textContent = item.hint', 'window.launchProfileForPane(item.id)', 'SessionManager.switchSession(item.id)',
        'ProfileManager.profiles.some(profile => profile.id === item.id)', 'SessionManager.sessions[item.id]',
        'Object.prototype.hasOwnProperty.call(SessionManager.sessions, item.id)']);
    assert.equal(body.includes('el.innerHTML'), false);
    assert.equal(body.includes("socket.emit('ssh_connect'"), false);
});

test('host management offers search, groups and favourites', () => {
    includesAll(template(), ['id="profileSearchInput"', 'id="profileEditorGroup"', 'maxlength="64"']);
    includesAll(read('static/js/profile-manager.js'), ["dataset.profileAction = 'favorite'", "'update_profile_organization'", "setAttribute('aria-pressed'"]);
});

test('host management orders precisely and confirms leaving a custom group', () => {
    for (const id of ['profileMoveConfirmationModal', 'profileMoveProfileName', 'profileMoveSourceGroup', 'cancelProfileMoveBtn', 'confirmProfileMoveBtn']) {
        assert.ok(template().includes(`id="${id}"`), id);
    }
    includesAll(read('static/js/profile-manager.js'), ["'move_profile'", 'ProfileLauncherUtils?.resolveProfileDrop', 'dataset.profileDropIndex',
        'confirm_source_group_removal']);
    includesAll(read('static/css/style.css'), ['.profile-drag-handle', '.profile-drop-slot.is-active::before']);
});

test('launching a host uses the shared executor and the review callback', () => {
    const source = read('static/js/app.js');
    includesAll(source, ['function startConnection(connectionData, paneIndex, replacedSessionId = null)', 'ConnectionLauncher.createConnectionLauncher',
        'window.launchProfileForPane = (profileId, paneIndex = null, guest = null)', 'function selectConnectionProfile(profileId)']);
    const body = reviewBody();
    ordered(body, 'openConnectionModalForPane(paneIndex)', 'selectConnectionProfile(profileId)');
    // The review opens the form; the user submits it.
    assert.equal(body.includes('form.requestSubmit()'), false);
});

test('password modes focus the missing runtime secret', () => {
    includesAll(reviewBody(), ["mode === 'password'", "document.getElementById('passwordInput')", "mode === 'jump-host-password'",
        "document.getElementById('jumpHostPasswordInput')", '.focus()']);
});

test('submit keeps the target pane until every password is validated', () => {
    const body = between(read('static/js/app.js'), "document.getElementById('connectionForm').addEventListener('submit'", "document.getElementById('keyUploadForm')");
    assert.ok(at(body, 'const started = startConnection') > at(body, "showNotification((window.i18n ? window.i18n.t('toast.jumpPasswordRequired')"));
    includesAll(body, ["document.getElementById('passwordInput').focus()", "document.getElementById('jumpHostPasswordInput').focus()"]);
});

test('connecting from host management goes through the central launcher', () => {
    assert.ok(read('static/js/profile-manager.js').includes('window.launchProfileForPane?.(profileId)'));
});

test('visible connection copy says Hosts and Quick Connect', () => {
    const source = template();
    includesAll(source, ['>Quick Connect<', '>Hosts<']);
    assert.ok(read('static/js/profile-manager.js').includes(": 'Quick Connect';"));
    assert.ok(read('static/js/session-manager.js').includes("t('panes.newConnection', '+ Quick Connect')"));
});

test('Quick Connect keeps optional connection features in closed native details', () => {
    const source = template();
    const advanced = between(source, 'id="connectionAdvancedSettings"', '</details>');
    includesAll(advanced, ['<summary', 'data-i18n="connection.advancedSettings"', 'id="jumpHostSelect"', 'class="form-group post-connect-config"',
        'id="useTmuxCheck"']);
    assert.equal(source.includes('id="connectionAdvancedSettings" open'), false);
});

test('Quick Connect resets the advanced state and expands it for advanced hosts', () => {
    includesAll(read('static/js/app.js'), ['window.setConnectionAdvancedExpanded = expanded =>', 'window.setConnectionAdvancedExpanded(false)']);
    includesAll(read('static/js/profile-manager.js'), ['ProfileLauncherUtils.usesAdvancedConnectionSettings(profile)',
        'window.setConnectionAdvancedExpanded?.(', 'useTmuxCheck.checked = profile.use_tmux === true']);
});

test('the host editor shows and stores the tmux preference', () => {
    includesAll(template(), ['id="profileEditorUseTmux"', '{{if $.TmuxEnabled}}', 'data-i18n="session.persistentTmux"',
        'data-default="{{if $.TmuxDefault}}true{{else}}false{{end}}"']);
    includesAll(read('static/js/profile-manager.js'), ['profile.use_tmux === true', "useTmux.dataset.default === 'true'", 'payload.use_tmux = useTmux.checked']);
});

test('host groups render as accessible collapsibles', () => {
    includesAll(read('static/js/profile-manager.js'), ['collapsedGroups: new Set()', 'dataset.profileGroupToggle = section.key',
        "setAttribute('aria-expanded', String(!collapsed))", 'items.hidden = collapsed', "event.target.closest('[data-profile-group-toggle]')",
        'this.toggleGroupCollapsed(groupToggle.dataset.profileGroupToggle)']);
});

test('host management keeps its toolbar outside the scroll region', () => {
    const source = template();
    const toolbar = at(source, 'class="profile-management-toolbar management-panel-toolbar"');
    const list = at(source, 'id="profileManagementList"');
    for (const id of ['profileSearchInput', 'collapseAllProfilesBtn', 'newProfileBtn']) {
        const position = at(source, `id="${id}"`);
        assert.ok(toolbar < position && position < list, id);
    }
    const style = read('static/css/style.css');
    const view = between(style, '#profileManagementView:not(.hidden) {', '#profileEditorView:not(.hidden)');
    includesAll(view, ['display: flex;', 'flex-direction: column;', 'overflow: hidden;']);
    assert.equal(view.includes('overflow-y: auto;'), false);
    includesAll(between(style, '.profile-management-list {', '.profile-management-section {'), ['flex: 1;', 'min-height: 0;', 'overflow-y: auto;']);
});

test('collapse all is translated for every language', () => {
    const table = localeTable();
    for (const locale of LOCALES) assert.ok(table[locale]['profiles.collapseAll'], locale);
});

test('host groups support handle dragging without favourite targets', () => {
    includesAll(read('static/js/profile-manager.js'), ["'application/x-webssh-profile-id'", "addEventListener('dragstart'", "addEventListener('dragover'",
        "addEventListener('drop'", "section.key !== 'favorites'", "dragHandle.dataset.profileDragHandle = ''", 'dragHandle.draggable = canDrag',
        'slot.dataset.profileDropGroup = targetGroup', 'slot.dataset.profileDropIndex = String(index)', "'move_profile'",
        'confirm_source_group_removal: confirmed === true', 'profile.favorite !== true', 'this.isProfileSortingEnabled()']);
});

test('advanced connection and group controls have visible focus styles', () => {
    const source = read('static/css/style.css');
    const collapsible = ':is(.connection-advanced-settings, .recent-connections-card)';
    includesAll(source, [`${collapsible} {`, `${collapsible} > summary {`, `${collapsible} > summary:focus-visible`,
        '.profile-management-section-toggle:focus-visible', '.profile-drag-handle:focus-visible', '.profile-drop-slot.is-active::before']);
    assert.ok(between(source, `${collapsible} {`, '.profile-management-section +').includes('var(--accent-primary)'));
});
