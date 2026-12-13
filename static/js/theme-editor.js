/* Custom themes on the settings page: copy a theme, change its colours with a
 * live preview of the page, save it to the account. */
(function () {
    'use strict';
    const themes = window.ThemePreference;
    const select = document.getElementById('settingsThemeSelect');
    const editor = document.getElementById('themeEditor');
    if (!themes || !select || !editor) return;

    const PREFIX = 'custom:';
    const t = (key, values) => window.i18n?.t?.(key, undefined, values) ?? key;
    const element = id => document.getElementById(id);
    const name = element('themeEditorName');
    const issue = element('themeEditorIssue');
    const hint = element('themeEditorHint');
    const save = element('themeEditorSave');
    const copy = element('themeCopy');
    const edit = element('themeEdit');
    const remove = element('themeDelete');
    const status = element('settingsPreferenceStatus');
    const LIMIT = 20;
    const ANSI = ['black', 'red', 'green', 'yellow', 'blue', 'magenta', 'cyan', 'white'];
    // Where the page takes the colours of a built-in theme from.
    const SOURCES = {
        background: '--ws2-canvas', surface: '--ws2-surface', panel: '--ws2-panel', border: '--ws2-border',
        text: '--ws2-text', text_secondary: '--ws2-text-secondary', accent: '--ws2-accent',
        success: '--ws2-success', warning: '--ws2-warning', danger: '--ws2-danger', term_cursor: '--term-cursor, var(--accent-primary)',
    };
    let saved = JSON.parse(select.dataset.customThemes || '[]');
    let draft = null;
    let busy = false;
    const group = document.createElement('optgroup');
    group.id = 'settingsCustomThemes';
    group.dataset.i18nLabel = 'themeEditor.group';
    group.label = t('themeEditor.group');

    const find = id => saved.find(theme => theme.id === id) || null;
    const active = () => find(document.body.getAttribute('data-custom-theme'));
    const fromValue = value => (value.startsWith(PREFIX) ? find(value.slice(PREFIX.length)) : null);

    function report(text, error = false) {
        status.textContent = text;
        status.classList.toggle('text-error', error);
    }

    function label(color) {
        const tone = color.replace(/^term_(bright_)?/, '');
        if (!color.startsWith('term_') || !ANSI.includes(tone)) return t(`themeEditor.${color}`);
        const plain = t(`themeEditor.${tone}`);
        return color.includes('bright_') ? t('themeEditor.bright', {color: plain}) : plain;
    }

    // Select the theme in use and offer what can be done with it.
    function sync() {
        group.replaceChildren(...saved.map(theme => new Option(theme.name, PREFIX + theme.id)));
        if (saved.length) select.append(group);
        else group.remove();
        const current = active();
        select.value = current ? PREFIX + current.id : document.body.dataset.theme;
        edit.hidden = remove.hidden = !current;
        select.disabled = copy.disabled = edit.disabled = remove.disabled = busy || Boolean(draft);
    }

    // While a request runs nothing may change what its answer will show.
    function setBusy(running) {
        busy = running;
        [...editor.elements].forEach(control => { control.disabled = running; });
        if (draft && !running) preview();
        sync();
    }

    // Colours may be mixed or translucent: paint them over the surface and
    // read the pixel.
    function pageColors() {
        const context = Object.assign(document.createElement('canvas'), {width: 1, height: 1})
            .getContext('2d', {willReadFrequently: true});
        const probe = document.body.appendChild(document.createElement('span'));
        // With reduced motion every element has a short transition: the probe
        // would still report the previous colour.
        probe.style.transition = 'none';
        const resolve = variable => {
            probe.style.color = `var(${variable})`;
            return getComputedStyle(probe).color;
        };
        const surface = resolve('--ws2-surface');
        const colors = Object.fromEntries(themes.COLORS.map(color => {
            const value = resolve(SOURCES[color] || `--${color.replaceAll('_', '-')}`);
            [surface, value].forEach(fill => { context.fillStyle = fill; context.fillRect(0, 0, 1, 1); });
            const pixel = [...context.getImageData(0, 0, 1, 1).data].slice(0, 3);
            return [color, `#${pixel.map(part => part.toString(16).padStart(2, '0')).join('')}`];
        }));
        probe.remove();
        return colors;
    }

    // A theme that hides its own text must not be saved: the way back would
    // be unreadable as well. Everything else is only pointed out.
    function check({base, colors}) {
        const surfaces = ['background', 'surface', 'panel'];
        const light = ['paper', 'letterpress'].includes(base);
        if (surfaces.some(color => themes.luminance(colors[color]) > 0.18 !== light)) {
            return {issue: t(light ? 'themeEditor.needsLight' : 'themeEditor.needsDark')};
        }
        const weak = (color, backgrounds, minimum) => backgrounds
            .some(background => themes.contrast(colors[color], colors[background]) < minimum);
        const list = found => found.map(label).join(', ');
        const hidden = ['text', 'text_secondary'].filter(color => weak(color, surfaces, 4.5));
        if (hidden.length) return {issue: t('themeEditor.unreadable', {colors: list(hidden)})};
        const faint = [
            ...(weak('accent', surfaces, 4.5) ? ['accent'] : []),
            ...['success', 'warning', 'danger'].filter(color => weak(color, surfaces, 3)),
            ...(weak('term_foreground', ['term_background'], 4.5) ? ['term_foreground'] : []),
            ...['term_cursor', 'term_selection'].filter(color => weak(color, ['term_background'], 3)),
        ];
        return {hint: faint.length ? t('themeEditor.faint', {colors: list(faint)}) : ''};
    }

    function preview() {
        themes.show(document.body, draft.base, draft);
        editor.querySelector('mark').style.color = themes.textOn(draft.colors.term_selection);
        const result = check(draft);
        issue.textContent = result.issue || '';
        hint.textContent = result.hint || '';
        save.disabled = busy || Boolean(result.issue);
    }

    function fields() {
        editor.querySelectorAll('[data-theme-colors]').forEach(group => {
            const colors = themes.COLORS.filter(color => {
                const ansi = ANSI.includes(color.replace(/^term_(bright_)?/, ''));
                return (color.startsWith('term_') ? (ansi ? 'palette' : 'terminal') : 'interface') === group.dataset.themeColors;
            });
            group.replaceChildren(...colors.map(color => {
                const field = document.createElement('label');
                const input = Object.assign(document.createElement('input'), {type: 'color', value: draft.colors[color]});
                input.dataset.color = color;
                input.addEventListener('input', () => {
                    draft.colors[color] = input.value;
                    preview();
                });
                const text = document.createElement('span');
                text.textContent = label(color);
                field.append(input, text);
                return field;
            }));
        });
    }

    function open(theme) {
        draft = theme;
        name.value = theme.name;
        report('');
        fields();
        preview();
        editor.hidden = false;
        sync();
        name.focus();
        name.select();
    }

    function close(theme, custom) {
        draft = null;
        editor.hidden = true;
        themes.show(document.body, theme, custom);
        sync();
    }

    // Other tabs follow the browser storage.
    function store(theme, custom) {
        themes.storeCustom(custom);
        themes.store(theme);
    }

    async function request(method, id, body) {
        const response = await window.WebSSHHttp.send(`/api/account/themes/${id}`, {method, body});
        const data = await response.json().catch(() => ({}));
        // A proxy in front of WebSSH may answer 200 with a page of its own.
        if (!response.ok || !Array.isArray(data.custom_themes)) {
            throw new Error(response.status === 409 ? t('themeEditor.limit')
                : window.WebSSHServerText?.message(data) || t('common.requestFailed', {status: response.status}));
        }
        saved = data.custom_themes;
        const custom = find(data.custom_theme);
        store(data.theme, custom);
        close(data.theme, custom);
    }

    let before = null;
    copy.addEventListener('click', () => {
        if (saved.length >= LIMIT) {
            report(t('themeEditor.limit'), true);
            return;
        }
        before = {theme: document.body.dataset.theme, custom: active()};
        const source = select.selectedOptions[0]?.textContent || '';
        const bytes = [...crypto.getRandomValues(new Uint8Array(8))];
        open({
            id: bytes.map(part => part.toString(16).padStart(2, '0')).join(''),
            name: [...t('themeEditor.copyName', {name: source})].slice(0, 40).join('').trim(),
            base: before.theme,
            colors: before.custom ? {...before.custom.colors} : pageColors(),
        });
    });
    edit.addEventListener('click', () => {
        const custom = active();
        if (!custom) return;
        before = {theme: document.body.dataset.theme, custom};
        open({...custom, colors: {...custom.colors}});
    });
    element('themeEditorCancel').addEventListener('click', () => {
        report('');
        close(before.theme, before.custom);
        (before.custom ? edit : copy).focus();
    });
    editor.addEventListener('submit', async event => {
        event.preventDefault();
        if (save.disabled) return;
        // Without invisible characters, except the joiners of emoji and some scripts.
        const title = name.value.replace(/\s+/g, ' ').replace(/[^\P{C}\u200c\u200d]/gu, '').trim();
        name.setCustomValidity(title ? '' : t('themeEditor.nameMissing'));
        if (!editor.reportValidity()) return;
        setBusy(true);
        report(t('settings.savingTheme'));
        try {
            await request('PUT', draft.id, {name: title, base: draft.base, colors: draft.colors});
            setBusy(false);
            report(t('settings.themeSaved'));
            edit.focus();
        } catch (error) {
            setBusy(false);
            report(error.message, true);
            save.focus();
        }
    });
    name.addEventListener('input', () => name.setCustomValidity(''));
    remove.addEventListener('click', async () => {
        const custom = active();
        if (!custom || !await window.WebSSHConfirm.ask({
            title: t('themeEditor.deleteTitle', {name: custom.name}), message: t('themeEditor.deleteMessage'),
            confirmLabel: t('common.delete'), danger: true,
        })) return;
        setBusy(true);
        try {
            await request('DELETE', custom.id);
            setBusy(false);
            report(t('themeEditor.deleted'));
            copy.focus();
        } catch (error) {
            setBusy(false);
            report(error.message, true);
            remove.focus();
        }
    });
    window.addEventListener('languageChanged', () => {
        group.label = t('themeEditor.group');
        if (!draft) return;
        fields();
        preview();
    });

    window.CustomThemes = Object.freeze({active, fromValue, setBusy, store});
    sync();
})();
