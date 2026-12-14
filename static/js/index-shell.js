/* Theme, language and account menu wiring for the main page. Function
 * declarations stay global: other scripts and tests call applyTheme() and
 * closeAccountDropdownHeader(); header-actions.js calls toggleAccountDropdownHeader(). */
/* exported applyTheme, toggleAccountDropdownHeader */
function initThemeSelectorHeader() {
    const currentTheme = document.body.getAttribute('data-theme') || 'volt';
    window.ThemePreference?.store(currentTheme);
    window.addEventListener('storage', event => {
        const customChanged = event.key === 'websshCustomTheme';
        if (event.key !== 'websshTheme' && !customChanged) return;
        const theme = customChanged ? window.ThemePreference?.read() : event.newValue;
        if (!window.ThemePreference?.isValid(theme)) return;
        if (!customChanged && document.body.dataset.theme === theme) return;
        window.ThemePreference.show(document.body, theme, window.ThemePreference.readCustom());
        window.TerminalManager?.applyThemeToAll();
        window.dispatchEvent(new CustomEvent('themeChanged', {detail: {theme}}));
    });
    const select = document.getElementById('settingsThemeSelect');

    if (select) {
        select.value = currentTheme;
        select.addEventListener('change', () => {
            applyTheme(select.value);
        });
    }
}

function applyTheme(themeId) {
    if (!window.ThemePreference?.isValid(themeId)) {
        return;
    }
    window.ThemePreference.show(document.body, themeId, null);
    window.ThemePreference.storeCustom(null);
    window.ThemePreference.store(themeId);
    if (window.socket) {
        window.socket.emit('set_theme', { theme: themeId });
    }
    const select = document.getElementById('settingsThemeSelect');
    if (select) select.value = themeId;
    if (window.TerminalManager && typeof TerminalManager.applyThemeToAll === 'function') {
        TerminalManager.applyThemeToAll();
    }
    window.dispatchEvent(new CustomEvent('themeChanged', {detail: {theme: themeId}}));
}

// Cards light up where the pointer is, the image behind the heading shifts a little (interaction.css).
document.addEventListener('pointermove', event => {
    if (event.pointerType !== 'mouse') return;
    const card = event.target.closest?.('.od-host, .od-kpi, .od-hero');
    if (!card) return;
    const box = card.getBoundingClientRect();
    card.style.setProperty('--pointer-x', `${event.clientX - box.left}px`);
    card.style.setProperty('--pointer-y', `${event.clientY - box.top}px`);
}, {passive: true});

function initLanguageSelectorHeader() {
    const select = document.getElementById('settingsLanguageSelect');
    const languages = i18n.getLanguages();
    const currentLang = i18n.getLanguage();

    if (!select) return;
    select.replaceChildren();
    languages.forEach(lang => {
        const option = document.createElement('option');
        option.value = lang.code;
        option.textContent = `${lang.flag} ${lang.name}`;
        select.appendChild(option);
    });
    select.value = currentLang;
    select.addEventListener('change', async () => {
        const requested = select.value;
        const loading = !i18n.isLocaleLoaded(requested);
        if (loading) {
            select.disabled = true;
            select.setAttribute('aria-busy', 'true');
        }
        let applied = false;
        try {
            applied = await i18n.setLanguage(requested);
        } finally {
            select.disabled = false;
            select.removeAttribute('aria-busy');
        }
        if (applied) return;
        select.value = i18n.getLanguage();
        if (!i18n.isLocaleLoaded(requested)) {
            window.showNotification?.(i18n.t('settings.languageFailed'), 'error');
        }
    });
}

function closeAccountDropdownHeader() {
    document.getElementById('accountDropdownHeader')?.classList.remove('show');
    document.getElementById('accountBtnHeader')?.setAttribute('aria-expanded', 'false');
}

function toggleAccountDropdownHeader(event) {
    if (event) {
        event.stopPropagation();
    }
    const dropdown = document.getElementById('accountDropdownHeader');
    if (!dropdown) {
        return;
    }
    if (dropdown.classList.contains('show')) {
        closeAccountDropdownHeader();
        return;
    }
    dropdown.classList.add('show');
    document.getElementById('accountBtnHeader')?.setAttribute('aria-expanded', 'true');
}

document.getElementById('accountDropdownHeader')?.addEventListener('click', (e) => {
    if (e.target.closest('.account-action')) {
        closeAccountDropdownHeader();
    }
});

document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || !document.getElementById('accountDropdownHeader')?.classList.contains('show')) return;
    e.preventDefault();
    closeAccountDropdownHeader();
    document.getElementById('accountBtnHeader')?.focus();
});

window.addEventListener('click', (e) => {
    if (!e.target.closest('.account-selector')) {
        closeAccountDropdownHeader();
    }
});

document.addEventListener('DOMContentLoaded', () => {
    initThemeSelectorHeader();
    initLanguageSelectorHeader();
    window.WebSSH2Shell?.init({
        sessionManager: SessionManager,
        document,
    });
    window.accountWorkspacePulse = window.AccountWorkspacePulseModule?.createAccountWorkspacePulse({
        sessionManager: SessionManager,
        document,
        window,
        translate: key => window.i18n ? i18n.t(key) : key,
    });
    window.accountWorkspacePulse?.init();
});
