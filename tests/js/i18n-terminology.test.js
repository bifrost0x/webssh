// Terminology and translation coverage of the pages: the words for Quick
// Connect and saved hosts, and every key the markup and scripts look up.
const assert = require('node:assert/strict');
const test = require('node:test');
const {between, files, read} = require('./support/source-text');
const {LOCALES, localeTable} = require('./i18n-locales.js');

const TERMINOLOGY = {
    en: ['Quick Connect', 'Hosts'],
    vi: ['Kết nối nhanh', 'Máy chủ'],
    de: ['Schnellverbindung', 'Hosts'],
    fr: ['Connexion rapide', 'Hôtes'],
    es: ['Conexión rápida', 'Hosts'],
    zh: ['快速连接', '主机'],
};
// The words of the former "connection profiles" that saved-host copy avoids.
const PROFILE_TERMS = {
    en: /\bprofiles?\b/i,
    vi: /(?:hồ sơ|cấu hình)/i,
    de: /\bprofil(?:e|en|s)?\b/i,
    fr: /\bprofils?\b/i,
    es: /\bperfiles?\b/i,
    zh: /配置(?:文件)?/i,
};
const SAVED_CONNECTION_COPY_KEYS = ['connection.profileUnavailable', 'connection.loadProfile', 'connection.selectProfile', 'connection.saveAsProfile',
    'connection.profileName', 'profiles.create', 'profiles.none', 'profiles.saveFailed', 'commandSets.manageHint', 'commandModes.parametersTooltip',
    'commandSets.legacyNotice'];

const table = localeTable();
const includesAll = (source, fragments) => { for (const fragment of fragments) assert.ok(source.includes(fragment), fragment); };

test('every language has the keys of the connection, command-set, host, palette and key surfaces', () => {
    const required = ['connection.tailscaleSSH', 'connection.commandSet', 'connection.commandSetHint', 'commandSets.manage', 'commandSets.create',
        'commandSets.saveToLibrary', 'commandSets.useSudo', 'commandSets.useSudoHint', 'commandSets.sudoBadge', 'profiles.search',
        'profiles.searchPlaceholder', 'profiles.group', 'profiles.groupPlaceholder', 'profiles.favorites', 'profiles.ungrouped', 'profiles.favorite',
        'profiles.unfavorite', 'profiles.noMatches', 'palette.actions', 'palette.hosts', 'palette.sessions', 'palette.savedHost', 'palette.activeSession',
        'palette.searchPlaceholder', 'keys.addNew', 'keys.add', 'keys.rename', 'keys.renameNamed', 'keys.saveName', 'keys.renameFailed',
        'connection.connectBusy'];
    for (const locale of LOCALES) for (const key of required) assert.ok(table[locale][key], `${locale}: ${key}`);
});

test('Quick Connect and saved host terms are consistent in every language', () => {
    for (const locale of LOCALES) {
        const values = table[locale];
        const [quickConnect, savedConnections] = TERMINOLOGY[locale];
        for (const key of ['connection.newConnection', 'connection.newSSHConnection', 'shortcuts.newConnection']) assert.equal(values[key], quickConnect, `${locale}: ${key}`);
        for (const key of ['connection.savedProfiles', 'fm.qc.savedProfiles']) assert.equal(values[key], savedConnections, `${locale}: ${key}`);
        assert.equal(values['panes.newConnection'], `+ ${quickConnect}`, locale);
        assert.ok([`+ ${quickConnect}...`, `+ ${quickConnect}…`].includes(values['fm.newConnection']), locale);
        for (const key of ['connection.clickToStart', 'panes.selectSession', 'panes.assignInfo']) assert.ok(values[key].includes(quickConnect), `${locale}: ${key}`);
        for (const key of SAVED_CONNECTION_COPY_KEYS) assert.doesNotMatch(values[key], PROFILE_TERMS[locale], `${locale}: ${key} uses the old profile wording`);
    }
});

test('the new tab button names the connection launcher', () => {
    const button = read('internal/httpapi/pages/index.gohtml').match(/<button[^>]+id="newTabBtn"[^>]*>/)?.[0];
    assert.ok(button);
    includesAll(button, ['title="Select a session or use Quick Connect"', 'aria-label="Select a session or use Quick Connect"',
        'data-i18n-title="panes.selectSession"', 'data-i18n-aria-label="panes.selectSession"']);
});

test('the English command-set hint explains where commands run', () => {
    const hint = table.en['connection.commandSetHint'].toLowerCase();
    for (const phrase of ['remote host', 'not in webssh', 'tmux', 'not run again']) assert.ok(hint.includes(phrase), phrase);
});

test('every key the pages and scripts look up literally exists in every language', () => {
    // The flash messages and sign-in methods the pages translate by key.
    const referenced = new Set([...read('internal/httpapi/page_tables.go').matchAll(/"((?:auth|security)\.[a-zA-Z0-9_.]+)"/g)].map(match => match[1]));
    assert.ok(referenced.size > 0);
    // Local t() helpers that put a prefix in front of the key.
    const localPrefixes = {
        'customer-workflows.js': 'customer.',
        'broadcast-input.js': 'terminalSafety.',
        'terminal-paste-guard.js': 'terminalSafety.',
        'support-report.js': 'supportReport.',
    };
    for (const file of [...files('internal/httpapi/pages', '.gohtml'), ...files('static/js', '.js')]) {
        const source = read(file);
        for (const [, key] of source.matchAll(/data-i18n(?:-placeholder|-title|-label|-aria-label|-alt)?="([^"{}]+)"/g)) referenced.add(key);
        for (const [, caller, key] of source.matchAll(/(i18n\.t|window\.i18n\.t|this\.t|(?<![\w.])t)\(\s*'([a-z][a-zA-Z0-9_.-]+)'(?=\s*[,)])/g)) {
            referenced.add(caller === 't' ? (localPrefixes[file.split('/').pop()] || '') + key : key);
        }
    }
    const missing = {};
    for (const locale of LOCALES) {
        const absent = [...referenced].filter(key => !Object.hasOwn(table[locale], key)).sort();
        if (absent.length) missing[locale] = absent;
    }
    assert.deepEqual(missing, {});
});

test('recent settings and GitHub surfaces are translated at runtime', () => {
    const templates = read('internal/httpapi/pages/admin.gohtml') + read('internal/httpapi/pages/security.gohtml');
    for (const key of ['admin.filterUsers', 'admin.githubAuthentication', 'admin.githubSetupFinish', 'admin.githubSave', 'settings.center',
        'settings.securityOverview', 'settings.professionalThemes', 'security.passkeysAndMfa', 'security.githubManagedHint',
        'security.manageGithubHint', 'security.manageOidcHint']) {
        assert.match(templates, new RegExp(`data-i18n(?:-placeholder|-title|-label|-aria-label|-alt)?="${key.replaceAll('.', '\\.')}"`), key);
    }
    includesAll(read('static/js/admin.js'), ["t('admin.filteredUserCount'", "'admin.githubSecretStored'", "'admin.githubClearSecretConfirm'"]);
    includesAll(read('static/js/settings-center.js'), ["t('settings.languageUpdated'", "t('settings.savingTheme'",
        "window.addEventListener('languageChanged', renderMobileSelect)"]);
    assert.ok(read('static/js/webauthn.js').includes("window.addEventListener('languageChanged', renderGitHubIdentity)"));
    includesAll(read('static/js/sftp-file-manager.js'), ["window.addEventListener('languageChanged'", 'data-i18n-aria-label="fm.workspace.leftSources"']);
});

test('dialog inputs translate their placeholder through the explicit attribute', () => {
    const source = read('internal/httpapi/pages/index.gohtml');
    const dialogs = between(source, '<div class="modal', '<script src=');
    assert.deepEqual([...dialogs.matchAll(/<(?:input|textarea)\b[^>]*\bdata-i18n="[^"]+"[^>]*>/g)].map(match => match[0]), []);
    const accountPages = ['login', 'register', 'change_password', 'security'].map(name => read(`internal/httpapi/pages/${name}.gohtml`)).join('\n');
    assert.doesNotMatch(accountPages, /<input\b[^>]*\bdata-i18n="[^"]+"[^>]*>/);
    assert.ok(accountPages.includes('data-i18n-alt="security.totpQrCode"'));
});

test('dynamic select placeholders follow the language', () => {
    const profiles = read('static/js/profile-manager.js');
    assert.match(profiles, /this\.t\(\s*'connection\.selectProfile'/);
    assert.match(profiles, /this\.t\(\s*'connection\.selectSSHKey'/);
    includesAll(read('static/js/jump-host-manager.js'), ["window.addEventListener('languageChanged'", 'window.JumpHostManager.renderSelect();']);
});

test('connection state messages use the active language', () => {
    const app = read('static/js/app.js');
    for (const key of ['connection.reconnected', 'connection.lostReconnecting', 'connection.lostReconnectingAttempt',
        'connection.disconnectedFromServer', 'connection.reloadRequired', 'connection.reloadPage']) assert.ok(app.includes(`i18n.t('${key}')`), key);
});

test('the authentication feature controls of the admin page are translatable', () => {
    const template = read('internal/httpapi/pages/admin.gohtml');
    for (const key of ['admin.ldapDirectory', 'admin.ldapCheckHint', 'admin.checkConnection', 'admin.notChecked', 'admin.authenticationFeatures',
        'admin.authenticationFeaturesHint', 'admin.featureStatusNotLoaded', 'admin.directoryUsername', 'admin.newLocalPasswordAfterUnlinking',
        'admin.unlinkRestoresLocalAuth']) assert.ok(template.includes(`data-i18n="${key}"`), key);
    const scripts = read('static/js/admin.js') + read('static/js/security-ui.js');
    for (const key of ['admin.featureActive', 'admin.deploymentConfiguration', 'admin.openSetupGuide', 'admin.featureStatusLoaded',
        'admin.noAuthenticationFeatures', 'admin.featureStatusLoading']) assert.ok(scripts.includes(`'${key}'`), key);
});

test('native workspace controls are translatable', () => {
    includesAll(read('internal/httpapi/pages/index.gohtml'), ['workspace.closeBroadcast', 'workspace.dropFile', 'workspace.dropDestination',
        'terminal.searchPlaceholder', 'terminal.searchPrevious', 'terminal.searchNext', 'terminal.closeSearch', 'workspace.activeSessionFiles',
        'sessionCommands.panelLabel']);
});

test('the account forms have the validation hints the shared controller fills', () => {
    const register = read('internal/httpapi/pages/register.gohtml');
    const change = read('internal/httpapi/pages/change_password.gohtml');
    for (const id of ['registerUsernameHint', 'registerPasswordHint', 'registerConfirmHint']) assert.ok(register.includes(`id="${id}"`), id);
    for (const id of ['currentPasswordHint', 'newPasswordHint', 'confirmPasswordHint']) assert.ok(change.includes(`id="${id}"`), id);
});
