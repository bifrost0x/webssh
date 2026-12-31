(function () {
    'use strict';

    const t = (key, fallback) => window.i18n?.t?.(key, fallback) ?? fallback ?? key;

    function setPreferenceStatus(message, isError) {
        document.querySelectorAll('[data-preference-status]').forEach(status => {
            status.textContent = message || '';
            status.classList.toggle('text-error', Boolean(isError));
        });
    }

    async function savePreference(payload) {
        const response = await window.WebSSHHttp.send('/api/account/preferences', {body: payload});
        const data = await response.json().catch(() => ({}));
        if (!response.ok) {
            throw new Error(data.error || t('common.requestFailed', 'Request failed (HTTP {status}).').replace('{status}', response.status));
        }
        return data.settings || {};
    }

    function initNavigation() {
        const buttons = Array.from(document.querySelectorAll('[data-account-section]'));
        const panels = Array.from(document.querySelectorAll('[data-account-panel]'));
        const adminTabs = Array.from(document.querySelectorAll('.admin-tab[data-tab]'));
        const mobileSelect = document.getElementById('settingsMobileSection');
        const navigationLinks = Array.from(document.querySelectorAll('a.admin-tab[data-settings-link]'));
        if (!buttons.length || !panels.length) { return; }

        const recoveryMode = document.body.dataset.recoveryMode === 'true';
        const fallback = recoveryMode ? 'factors' : 'security-overview';

        const adminTabFor = requested => adminTabs.find(tab => (
            tab.dataset.settingsSection === requested || tab.dataset.tab === requested
                || (requested && tab.dataset.settingsAlias === requested)
        ));
        const hideAccountPanels = () => {
            buttons.forEach(button => {
                button.classList.remove('active');
                button.setAttribute('aria-current', 'false');
            });
            panels.forEach(panel => panel.classList.add('hidden'));
        };
        const hideAdminPanels = () => {
            adminTabs.forEach(tab => tab.classList.remove('active'));
            ['users', 'audit', 'settings', 'backup', 'operations'].forEach(name => {
                document.getElementById(`tab-${name}`)?.classList.add('hidden');
            });
            document.querySelectorAll('[data-settings-panel]').forEach(panel => {
                panel.classList.add('hidden');
            });
        };
        // Sections that belong together share one entry on the left and a row of tabs
        // above the page. The first tab stands for the entry itself.
        const subtabRows = Array.from(document.querySelectorAll('.settings-subtabs'));
        const ownerOf = row => document.querySelector(
            `.settings-center-navigation [data-account-section="${row.dataset.subtabsOf}"], .settings-center-navigation [data-settings-section="${row.dataset.subtabsOf}"]`
        );
        const syncSubtabs = () => {
            subtabRows.forEach(row => {
                const owner = ownerOf(row);
                const first = row.querySelector('[data-subtab-first]');
                const chosen = row.querySelector('.admin-tab.active:not([data-subtab-first])');
                if (chosen) { owner.classList.add('active'); }
                row.hidden = !owner.classList.contains('active');
                first.classList.toggle('active', !row.hidden && !chosen);
            });
            document.querySelectorAll('.admin-tab').forEach(tab => {
                tab.setAttribute('aria-current', tab.classList.contains('active') ? 'page' : 'false');
            });
        };
        subtabRows.forEach(row => {
            row.querySelector('[data-subtab-first]').addEventListener('click', () => ownerOf(row).click());
        });
        const valueForAdminTab = tab => tab.dataset.settingsSection || tab.dataset.tab;
        const updateMobileSelect = value => {
            if (mobileSelect && mobileSelect.value !== value) {
                mobileSelect.value = value;
            }
        };

        const renderMobileSelect = () => {
            if (!mobileSelect) { return; }
            const selected = mobileSelect.value;
            mobileSelect.replaceChildren();
            let currentGroup = null;
            Array.from(document.querySelector('.settings-center-navigation')?.children || [])
                .forEach(item => {
                    if (item.classList.contains('admin-nav-group')) {
                        const label = item.querySelector('span')?.textContent
                            || item.childNodes[0]?.textContent
                            || item.textContent;
                        currentGroup = document.createElement('optgroup');
                        currentGroup.label = String(label || '').trim();
                        mobileSelect.appendChild(currentGroup);
                        return;
                    }
                    if (!item.matches('.admin-tab')) { return; }
                    const row = subtabRows.find(entry => ownerOf(entry) === item);
                    (row ? Array.from(row.querySelectorAll('.admin-tab')) : [item]).forEach(tab => {
                        const target = tab.matches('[data-subtab-first]') ? item : tab;
                        const option = document.createElement('option');
                        option.value = target.dataset.settingsLink || target.dataset.accountSection || valueForAdminTab(target);
                        option.textContent = tab.querySelector('span:last-child')?.textContent
                            || tab.textContent.trim();
                        (currentGroup || mobileSelect).appendChild(option);
                    });
                });
            if (selected) { mobileSelect.value = selected; }
        };
        renderMobileSelect();
        window.addEventListener('languageChanged', renderMobileSelect);

        const show = (requested, updateHistory) => {
            const requestedAdminTab = adminTabFor(requested);
            if (requestedAdminTab) {
                hideAccountPanels();
                updateMobileSelect(valueForAdminTab(requestedAdminTab));
                if (updateHistory) {
                    requestedAdminTab.click();
                } else {
                    setTimeout(() => requestedAdminTab.click(), 0);
                }
                return;
            }
            const available = buttons.find(button => button.dataset.accountSection === requested);
            const section = available ? requested : fallback;
            hideAdminPanels();
            buttons.forEach(button => {
                const active = button.dataset.accountSection === section;
                button.classList.toggle('active', active);
                button.setAttribute('aria-current', active ? 'page' : 'false');
            });
            panels.forEach(panel => {
                panel.classList.toggle('hidden', panel.dataset.accountPanel !== section);
            });
            updateMobileSelect(section);
            syncSubtabs();
            if (updateHistory) {
                history.replaceState(null, '', `#${section}`);
            }
        };

        buttons.forEach(button => {
            button.addEventListener('click', () => {
                show(button.dataset.accountSection, true);
            });
        });
        adminTabs.forEach(tab => {
            tab.addEventListener('click', hideAccountPanels);
        });
        // Runs after the tab's own handlers, which set the open page.
        document.addEventListener('click', event => {
            if (event.target.closest?.('.admin-tab')) { syncSubtabs(); }
        });
        mobileSelect?.addEventListener('change', () => {
            const link = navigationLinks.find(item => item.dataset.settingsLink === mobileSelect.value);
            if (link) {
                window.location.assign(link.href);
                return;
            }
            show(mobileSelect.value, true);
        });
        document.querySelectorAll('[data-account-jump]').forEach(button => {
            button.addEventListener('click', () => {
                show(button.dataset.accountJump, true);
                document.querySelector('.settings-center-content')?.scrollTo({
                    top: 0,
                    behavior: 'smooth',
                });
            });
        });
        document.querySelectorAll('[data-admin-jump]').forEach(button => {
            button.addEventListener('click', () => {
                const target = adminTabFor(button.dataset.adminJump);
                target?.click();
                document.querySelector('.settings-center-main')?.scrollTo({
                    top: 0,
                    behavior: 'smooth',
                });
            });
        });
        show(String(location.hash || '').slice(1) || new URLSearchParams(location.search).get('section') || '', false);
        window.addEventListener('hashchange', () => {
            show(String(location.hash || '').slice(1) || new URLSearchParams(location.search).get('section') || '', false);
        });
    }

    function initLanguage() {
        const select = document.getElementById('settingsLanguageSelect');
        if (!select || !window.i18n) { return; }
        select.replaceChildren();
        i18n.getLanguages().forEach(language => {
            const option = document.createElement('option');
            option.value = language.code;
            option.textContent = `${language.flag} ${language.name}`;
            select.appendChild(option);
        });
        select.value = i18n.getLanguage();
        select.addEventListener('change', async () => {
            const requested = select.value;
            setPreferenceStatus('');
            // A language that is not loaded yet is fetched first; keep the
            // control busy until that settles so the outcome is announced.
            const loading = !i18n.isLocaleLoaded(requested);
            const hadFocus = document.activeElement === select;
            if (loading) {
                select.disabled = true;
                select.setAttribute('aria-busy', 'true');
                setPreferenceStatus(t('settings.languageLoading', 'Loading language…'));
            }
            let applied = false;
            try {
                applied = await i18n.setLanguage(requested);
            } finally {
                select.disabled = false;
                select.removeAttribute('aria-busy');
                if (hadFocus) select.focus();
            }
            if (applied) {
                setPreferenceStatus(t('settings.languageUpdated', 'Language updated.'));
                return;
            }
            select.value = i18n.getLanguage();
            setPreferenceStatus(i18n.isLocaleLoaded(requested)
                ? ''
                : t('settings.languageFailed', 'The language could not be loaded. Check the connection and try again.'), true);
        });
    }

    function initOverviewLayout() {
        bindPreferenceSelect('settingsOverviewLayout', 'overview_layout');
        bindPreferenceSelect('settingsOverviewReachability', 'overview_reachability');
        bindPreferenceSelect('settingsOverviewHostClick', 'overview_host_click');
        bindPreferenceSelect('settingsXrayView', 'xray_view');
    }

    function bindPreferenceSelect(id, key) {
        const select = document.getElementById(id);
        if (!select) return;
        select.addEventListener('change', async () => {
            const previous = select.dataset.saved;
            const requested = select.value;
            select.disabled = true;
            setPreferenceStatus(t('settings.saving', 'Saving setting…'));
            try {
                await savePreference({[key]: requested});
                select.dataset.saved = requested;
                setPreferenceStatus(t('settings.saved', 'Setting saved.'));
            } catch (error) {
                select.value = previous;
                setPreferenceStatus(error.message, true);
            } finally { select.disabled = false; }
        });
    }

    function initTheme() {
        const select = document.getElementById('settingsThemeSelect');
        if (!select) { return; }
        const themes = window.ThemePreference;
        const custom = window.CustomThemes;
        select.addEventListener('change', async () => {
            const previous = {theme: document.body.dataset.theme || 'volt', custom: custom.active()};
            const chosen = custom.fromValue(select.value);
            const requested = chosen?.base || select.value;
            select.disabled = true;
            await themes.change(() => themes.show(document.body, requested, chosen), select);
            custom.setBusy(true);
            custom.store(requested, chosen);
            setPreferenceStatus(t('settings.savingTheme', 'Saving theme…'));
            try {
                await savePreference(chosen ? {custom_theme: chosen.id} : {theme: requested});
                setPreferenceStatus(t('settings.themeSaved', 'Theme saved.'));
            } catch (error) {
                await themes.change(() => themes.show(document.body, previous.theme, previous.custom), select);
                custom.store(previous.theme, previous.custom);
                setPreferenceStatus(error.message, true);
            } finally {
                custom.setBusy(false);
            }
        });
    }

    function initScrollback() {
        const input = document.getElementById('scrollbackInput');
        if (!input) { return; }
        const storedValue = window.BrowserPreferences?.get(
            'terminalScrollback',
            '500',
        ) ?? '500';
        let initialValue = Number.parseInt(storedValue, 10);
        if (!Number.isFinite(initialValue)) { initialValue = 500; }
        initialValue = Math.min(10000, Math.max(50, initialValue));
        let savedValue = initialValue;
        input.value = String(initialValue);
        input.addEventListener('change', () => {
            let value = Number.parseInt(input.value, 10);
            if (!Number.isFinite(value) || value < 50) { value = 50; }
            if (value > 10000) { value = 10000; }
            input.value = String(value);
            if (window.BrowserPreferences?.set('terminalScrollback', value) !== true) {
                input.value = String(savedValue);
                setPreferenceStatus(t(
                    'settings.scrollbackFailed',
                    'Browser storage is unavailable or full. The previous scrollback setting is unchanged.'
                ), true);
                return;
            }
            savedValue = value;
            setPreferenceStatus(t(
                'settings.scrollbackSaved',
                'Scrollback saved in this browser.'
            ));
        });
    }

    // Keeps the word beside a switch in step with it; returns the update.
    function switchLabel(input) {
        const renderState = () => {
            const label = input.nextElementSibling;
            if (!label) { return; }
            const key = input.checked ? 'common.enabled' : 'common.disabled';
            label.dataset.i18n = key;
            label.textContent = t(key, input.checked ? 'Enabled' : 'Disabled');
        };
        renderState();
        window.addEventListener('languageChanged', renderState);
        return renderState;
    }

    // Settings of this browser, because clipboard access is granted per browser.
    function initClipboardSwitch(id, preference) {
        const input = document.getElementById(id);
        if (!input) { return; }
        input.checked = window.BrowserPreferences?.get(preference, 'on') === 'on';
        const renderState = switchLabel(input);
        input.addEventListener('change', () => {
            if (window.BrowserPreferences?.set(preference, input.checked ? 'on' : 'off') === true) {
                setPreferenceStatus(t('settings.saved', 'Setting saved.'));
            } else {
                input.checked = !input.checked;
                setPreferenceStatus(t(
                    'settings.browserStorageFailed',
                    'Browser storage is unavailable or full. The setting is unchanged.'
                ), true);
            }
            renderState();
        });
    }

    function initTerminalKeys() {
        const choice = document.getElementById('terminalKeyChoice');
        const reset = document.getElementById('terminalKeysReset');
        const Row = window.TerminalKeyRow;
        if (!choice || !reset || !Row) { return; }
        const shown = () => new Set(Row.chosen(window.BrowserPreferences?.get(Row.PREFERENCE)).map(key => key.id));
        const inputs = Row.KEYS.map(key => {
            const label = document.createElement('label');
            const input = document.createElement('input');
            const text = document.createElement('span');
            input.type = 'checkbox';
            input.value = key.id;
            Row.caption(text, key, window.i18n);
            // The name belongs to the control, not to its caption.
            if (text.hasAttribute('aria-label')) {
                input.setAttribute('aria-label', text.getAttribute('aria-label'));
                input.dataset.i18nAriaLabel = text.dataset.i18nAriaLabel;
                text.removeAttribute('aria-label');
                delete text.dataset.i18nAriaLabel;
            }
            label.append(input, text);
            choice.append(label);
            return input;
        });
        const render = () => { const ids = shown(); inputs.forEach(input => { input.checked = ids.has(input.value); }); };
        const save = value => {
            const saved = window.BrowserPreferences?.set(Row.PREFERENCE, value) === true;
            setPreferenceStatus(saved ? t('settings.saved', 'Setting saved.') : t(
                'settings.browserStorageFailed',
                'Browser storage is unavailable or full. The setting is unchanged.'
            ), !saved);
            render();
        };
        choice.addEventListener('change', () => save(Row.stored(inputs.filter(input => input.checked).map(input => input.value))));
        reset.addEventListener('click', () => save(''));
        render();
    }

    function initBooleanPreference(id, datasetKey, payloadKey) {
        const input = document.getElementById(id);
        if (!input) { return; }
        input.checked = document.body.dataset[datasetKey] === 'true';
        const renderState = switchLabel(input);
        input.addEventListener('change', async () => {
            const previous = document.body.dataset[datasetKey] === 'true';
            const requested = input.checked;
            renderState();
            input.disabled = true;
            setPreferenceStatus(t('settings.saving', 'Saving setting…'));
            try {
                await savePreference({[payloadKey]: requested});
                document.body.dataset[datasetKey] = String(requested);
                setPreferenceStatus(t('settings.saved', 'Setting saved.'));
            } catch (error) {
                input.checked = previous;
                setPreferenceStatus(error.message, true);
            } finally {
                input.disabled = false;
                renderState();
            }
        });
    }

    function initDisconnectAction() {
        const select = document.getElementById('disconnectSessionActionSelect');
        if (!select) { return; }
        select.value = document.body.dataset.disconnectSessionAction || 'retry';
        select.addEventListener('change', async () => {
            const previous = document.body.dataset.disconnectSessionAction || 'retry';
            const requested = select.value;
            select.disabled = true;
            setPreferenceStatus(t('settings.saving', 'Saving setting…'));
            try {
                await savePreference({disconnect_session_action: requested});
                document.body.dataset.disconnectSessionAction = requested;
                setPreferenceStatus(t('settings.saved', 'Setting saved.'));
            } catch (error) {
                select.value = previous;
                setPreferenceStatus(error.message, true);
            } finally {
                select.disabled = false;
            }
        });
    }

    function initTmuxCloseAction() {
        const select = document.getElementById('tmuxCloseActionSelect');
        if (!select) { return; }
        const current = () => document.body.dataset.tmuxCloseAction || 'ask';
        select.value = current();
        select.addEventListener('change', async () => {
            const previous = current();
            const requested = select.value;
            select.disabled = true;
            setPreferenceStatus(t('settings.saving', 'Saving setting…'));
            try {
                await savePreference({tmux_close_action: requested});
                document.body.dataset.tmuxCloseAction = requested;
                setPreferenceStatus(t('settings.saved', 'Setting saved.'));
            } catch (error) {
                select.value = previous;
                setPreferenceStatus(error.message, true);
            } finally {
                select.disabled = false;
            }
        });
    }

    function initAuthenticationSessionDuration() {
        const select = document.getElementById(
            'authenticationSessionDurationSelect'
        );
        if (!select) { return; }
        const allowed = new Set(['30', '60', '120', '240', '480']);
        const initial = document.body.dataset.authenticationSessionDurationMinutes
            || '30';
        select.value = allowed.has(initial) ? initial : '30';
        select.addEventListener('change', async () => {
            const previous = document.body.dataset.authenticationSessionDurationMinutes
                || '30';
            const requested = select.value;
            select.disabled = true;
            setPreferenceStatus(t('settings.saving', 'Saving setting…'));
            try {
                if (!allowed.has(requested)) {
                    throw new Error(t('settings.saveFailed', 'Failed to save setting'));
                }
                await savePreference({
                    authentication_session_duration_minutes: Number.parseInt(
                        requested,
                        10,
                    ),
                });
                document.body.dataset.authenticationSessionDurationMinutes = requested;
                setPreferenceStatus(t(
                    'settings.sessionDurationSaved',
                    'Sign-in duration saved. It will apply at your next sign-in.'
                ));
            } catch (error) {
                select.value = allowed.has(previous) ? previous : '30';
                setPreferenceStatus(error.message, true);
            } finally {
                select.disabled = false;
            }
        });
    }

    document.addEventListener('DOMContentLoaded', () => {
        initNavigation();
        initLanguage();
        initTheme();
        initOverviewLayout();
        bindPreferenceSelect('settingsStartPage', 'start_page');
        initScrollback();
        initClipboardSwitch('copyOnSelectInput', 'terminalCopyOnSelect');
        initClipboardSwitch('pasteOnRightClickInput', 'terminalPasteOnRightClick');
        initTerminalKeys();
        initBooleanPreference(
            'directorySyncDefaultInput',
            'syncTerminalDirectory',
            'sync_terminal_directory',
        );
        initBooleanPreference(
            'confirmSessionCloseInput',
            'confirmSessionClose',
            'confirm_session_close',
        );
        initAuthenticationSessionDuration();
        initDisconnectAction();
        initTmuxCloseAction();
        // Signing out here also tells open workspace tabs (see auth-session-guard.js).
        document.addEventListener('submit', event => {
            if (!/\/logout$/.test(new URL(event.target.action, window.location.href).pathname)) return;
            try { window.localStorage.setItem('webssh:signed-out', String(Date.now())); } catch { /* optional storage */ }
        });
    });
})();
