(function(global) {
    'use strict';

    const STORAGE_KEY = 'websshTheme';
    const THEMES = new Set([
        'glass',
        'werkbank',
        'retro',
        'solar',
        'paper',
        'noir',
        'arctic-ice',
        'rose-gold',
        'cyberpunk-neon',
        'emerald-matrix',
        'obsidian',
        'volt',
        'letterpress'
    ]);

    // A custom theme is {id, name, base, colors}: a copy of the built-in theme
    // base with its own colours. theme-scenes.css derives all other tones.
    const CUSTOM_KEY = 'websshCustomTheme';
    const COLORS = Object.freeze([
        'background', 'surface', 'panel', 'border', 'text', 'text_secondary', 'accent', 'success', 'warning', 'danger',
        'term_background', 'term_foreground', 'term_cursor', 'term_selection',
        ...['', 'bright_'].flatMap(tone => ['black', 'red', 'green', 'yellow', 'blue', 'magenta', 'cyan', 'white']
            .map(name => `term_${tone}${name}`)),
    ]);
    const cssName = name => `--ct-${name.replaceAll('_', '-')}`;

    function luminance(hex) {
        return [1, 3, 5].map(start => parseInt(hex.slice(start, start + 2), 16) / 255)
            .map(value => (value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4))
            .reduce((sum, value, index) => sum + value * [0.2126, 0.7152, 0.0722][index], 0);
    }

    function contrast(one, two) {
        const [dark, light] = [luminance(one), luminance(two)].sort((a, b) => a - b);
        return (light + 0.05) / (dark + 0.05);
    }

    // White where it is readable, otherwise black.
    function textOn(color) {
        return contrast(color, '#ffffff') >= 4.5 ? '#ffffff' : '#000000';
    }

    function isValidCustom(custom) {
        return Boolean(custom) && isValid(custom.base)
            && COLORS.every(name => /^#[\da-f]{6}$/i.test(custom.colors?.[name]));
    }

    function parseCustom(text) {
        try {
            const custom = JSON.parse(text);
            return isValidCustom(custom) ? custom : null;
        } catch {
            return null;
        }
    }

    function readCustom() {
        try {
            return parseCustom(global.localStorage.getItem(CUSTOM_KEY));
        } catch {
            return null;
        }
    }

    function storeCustom(custom) {
        try {
            // The name stays with the account: the sign-in page reads this.
            if (custom) global.localStorage.setItem(CUSTOM_KEY, JSON.stringify({id: custom.id, base: custom.base, colors: custom.colors}));
            else global.localStorage.removeItem(CUSTOM_KEY);
        } catch {
            // The sign-in page then shows the built-in theme.
        }
    }

    // Shows themeId, or the custom theme that started from it.
    function show(element, themeId, custom) {
        const used = isValidCustom(custom) && custom.base === themeId ? custom : null;
        if (used) {
            COLORS.forEach(name => element.style.setProperty(cssName(name), used.colors[name]));
            element.style.setProperty('--ct-accent-text', textOn(used.colors.accent));
            element.setAttribute('data-custom-theme', used.id || '');
        } else if (element.hasAttribute('data-custom-theme')) {
            ['accent_text', ...COLORS].forEach(name => element.style.removeProperty(cssName(name)));
            element.removeAttribute('data-custom-theme');
        }
        if (element.getAttribute('data-theme') !== themeId) element.setAttribute('data-theme', themeId);
    }

    // Runs update, which shows another theme, as a circle that opens from origin.
    // Resolves once update has run, which is before the circle is complete.
    function change(update, origin) {
        const still = global.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
        if (!document.startViewTransition || still || document.hidden) {
            return update();
        }
        const box = origin?.getBoundingClientRect?.();
        if (box?.width) {
            document.documentElement.style.setProperty('--theme-x', `${box.left + box.width / 2}px`);
            document.documentElement.style.setProperty('--theme-y', `${box.top + box.height / 2}px`);
        }
        // Controls take the new colours at once instead of fading behind the circle.
        const root = document.documentElement;
        root.setAttribute('data-theme-change', '');
        // A skipped transition still runs update.
        const transition = document.startViewTransition(update);
        transition.ready.catch(() => {});
        transition.finished.finally(() => root.removeAttribute('data-theme-change'));
        return transition.updateCallbackDone;
    }

    function isValid(themeId) {
        return THEMES.has(themeId);
    }

    function read() {
        try {
            const themeId = global.localStorage.getItem(STORAGE_KEY);
            return isValid(themeId) ? themeId : null;
        } catch {
            return null;
        }
    }

    function store(themeId) {
        if (!isValid(themeId)) {
            return false;
        }
        try {
            global.localStorage.setItem(STORAGE_KEY, themeId);
            return true;
        } catch {
            return false;
        }
    }

    function applyStored(element) {
        const themeId = read();
        if (!themeId || !element) {
            return null;
        }
        show(element, themeId, readCustom());
        return themeId;
    }

    global.ThemePreference = Object.freeze({
        COLORS,
        applyStored,
        change,
        contrast,
        isValid,
        luminance,
        read,
        readCustom,
        show,
        store,
        storeCustom,
        textOn
    });

    if (document.body?.hasAttribute('data-use-theme-preference')) {
        applyStored(document.body);
    } else if (document.body) {
        // Signed-in pages carry the theme in use; the others follow the browser.
        const saved = document.body.getAttribute('data-saved-custom-theme');
        const custom = saved === null ? readCustom() : parseCustom(saved);
        show(document.body, document.body.getAttribute('data-theme'), custom);
        // Both, or open tabs would combine the custom theme with another base.
        if (saved !== null) {
            storeCustom(custom);
            store(document.body.getAttribute('data-theme'));
        }
    }
    // Resolve the saved theme before allowing CSS to request its background.
    // Do not wait for load or idle: the image is part of the initial appearance.
    if (document.body?.hasAttribute('data-defer-theme-background')) {
        document.body.setAttribute('data-theme-background-ready', '');
    }
})(window);
