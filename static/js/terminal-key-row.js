/* Keys phone keyboards lack: a block above the phone command input sends Esc,
   Tab, arrows and Ctrl combinations to the active terminal. Which keys it
   holds is a setting of the browser. */
(function(root, factory) {
    const api = factory();
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    if (root) root.TerminalKeyRow = api;
}(typeof window !== 'undefined' ? window : null, function() {
    'use strict';

    const ARROWS = Object.freeze({up: 'A', down: 'B', right: 'C', left: 'D'});

    // Characters that take several taps on a phone keyboard.
    const CHARACTERS = Object.freeze(['/', '|', '-', '~']);

    // Keys with a number in their sequence: ESC [ number ~.
    const NUMBERED = Object.freeze({delete: 3, pageup: 5, pagedown: 6, f5: 15, f6: 17, f7: 18, f8: 19, f9: 20, f10: 21, f11: 23, f12: 24});
    const LETTERED = Object.freeze({f1: 'P', f2: 'Q', f3: 'R', f4: 'S'});

    // Every key in its order: id, caption, icon, and the text key and English name for screen readers.
    const KEYS = Object.freeze([
        {id: 'esc', text: 'Esc'}, {id: 'tab', text: 'Tab'}, {id: 'ctrl', text: 'Ctrl'},
        ...CHARACTERS.map(character => ({id: character, text: character})),
        {id: 'left', icon: 'keyboard_arrow_left', label: ['terminal.keyLeft', 'Arrow left']},
        {id: 'down', icon: 'keyboard_arrow_down', label: ['terminal.keyDown', 'Arrow down']},
        {id: 'up', icon: 'keyboard_arrow_up', label: ['terminal.keyUp', 'Arrow up']},
        {id: 'right', icon: 'keyboard_arrow_right', label: ['terminal.keyRight', 'Arrow right']},
        {id: 'home', text: 'Home', label: ['terminal.keyHome', 'Home: start of the line'], extra: true},
        {id: 'end', text: 'End', label: ['terminal.keyEnd', 'End: end of the line'], extra: true},
        {id: 'pageup', text: 'PgUp', label: ['terminal.keyPageUp', 'Page up'], extra: true},
        {id: 'pagedown', text: 'PgDn', label: ['terminal.keyPageDown', 'Page down'], extra: true},
        {id: 'delete', text: 'Del', label: ['terminal.keyDelete', 'Delete'], extra: true},
        ...Array.from({length: 12}, (_, index) => ({id: `f${index + 1}`, text: `F${index + 1}`, extra: true})),
        {id: 'copy', icon: 'content_copy', label: ['terminal.copySelection', 'Copy Selection']},
        {id: 'paste', icon: 'content_paste', label: ['terminal.pasteClipboard', 'Paste Clipboard']},
    ].map(Object.freeze));
    const PREFERENCE = 'terminalKeys';
    const REPEATING = Object.freeze([...Object.keys(ARROWS), 'pageup', 'pagedown', 'delete']);
    const REPEAT_AFTER_MS = 400;
    const REPEAT_EVERY_MS = 70;

    // The keys of a stored setting ("esc,tab"), in the order of the block. Without one the default.
    function chosen(stored) {
        if (!stored) return KEYS.filter(key => !key.extra);
        const ids = new Set(stored.split(','));
        return KEYS.filter(key => ids.has(key.id));
    }
    // An empty text would read as no setting.
    const stored = ids => (ids.length ? ids.join(',') : 'none');

    // Fills an element with the caption of a key and names it for screen readers.
    function caption(element, {text, icon, label}, i18n) {
        if (icon) {
            const symbol = element.ownerDocument.createElement('span');
            symbol.className = 'material-icons';
            symbol.setAttribute('aria-hidden', 'true');
            symbol.textContent = icon;
            element.append(symbol);
        } else element.append(text);
        if (!label) return;
        element.dataset.i18nAriaLabel = label[0];
        element.setAttribute('aria-label', i18n?.t(...label) ?? label[1]);
    }

    // What a keyboard would send for a key of the row, or null.
    function sequence(key, {application = false, ctrl = false} = {}) {
        if (key === 'esc') return '\x1b';
        if (key === 'tab') return '\t';
        if (CHARACTERS.includes(key)) return (ctrl && controlCharacter(key)) || key;
        if (Object.hasOwn(NUMBERED, key)) return `\x1b[${NUMBERED[key]}${ctrl ? ';5' : ''}~`;
        if (Object.hasOwn(LETTERED, key)) return ctrl ? `\x1b[1;5${LETTERED[key]}` : `\x1bO${LETTERED[key]}`;
        const letter = {...ARROWS, home: 'H', end: 'F'};
        if (!Object.hasOwn(letter, key)) return null;
        if (ctrl) return `\x1b[1;5${letter[key]}`;
        return `\x1b${application ? 'O' : '['}${letter[key]}`;
    }

    // The control character of Ctrl plus a typed character, or null.
    function controlCharacter(character) {
        if (character === ' ') return '\0';
        if (character === '?') return '\x7f';
        if (character === '/') return '\x1f';
        return /^[@-_a-z]$/.test(character) ? String.fromCharCode(character.toUpperCase().charCodeAt(0) & 31) : null;
    }

    // options: row, input (the command input), getTerminal, showInput (true when it
    // opened the input), hideInput, sendDraft, copy, paste.
    function install({row, input, getTerminal, showInput, hideInput, sendDraft, copy, paste}) {
        if (!row || !input) return null;
        const documentRef = row.ownerDocument;
        const root = documentRef.defaultView;
        let armed = null;
        let composing = null;
        let holding = null;

        function render() {
            stopHolding();
            if (armed) disarm();
            row.querySelectorAll('[data-terminal-key]').forEach(button => button.remove());
            row.append(...chosen(root.BrowserPreferences?.get(PREFERENCE)).map(key => {
                const button = documentRef.createElement('button');
                button.type = 'button';
                button.dataset.terminalKey = key.id;
                caption(button, key, root.i18n);
                if (key.id === 'ctrl') button.setAttribute('aria-pressed', 'false');
                return button;
            }));
        }

        const send = data => getTerminal()?.input(data);

        // A keyboard still composing a word has not sent it. Commit the word
        // first, or the key would overtake it. Leaving the field makes xterm
        // drop the unfinished text, so it is sent here exactly once.
        function commitComposition() {
            const textarea = getTerminal()?.textarea;
            const text = composing;
            if (!text || documentRef.activeElement !== textarea) return;
            textarea.blur();
            composing = null;
            send(text);
            textarea.focus();
        }

        function setArmed(next) {
            const previous = armed;
            armed = next;
            row.querySelector('[data-terminal-key="ctrl"]')?.setAttribute('aria-pressed', String(Boolean(next)));
            if (previous?.opened && !next) hideInput?.();
            return previous;
        }

        function disarm() {
            const previous = setArmed(null);
            if (previous?.returnTo?.isConnected) previous.returnTo.focus();
        }

        // Ctrl waits for the next character in the command input: phone
        // keyboards report typed text there, not single key presses.
        function toggleCtrl() {
            if (armed) return disarm();
            const textarea = getTerminal()?.textarea;
            const returnTo = documentRef.activeElement === textarea ? textarea : null;
            const opened = showInput?.() === true;
            input.focus();
            return setArmed({draft: input.value, returnTo, opened});
        }

        function press(key) {
            if (key === 'copy') return copy();
            if (key === 'paste') return paste();
            commitComposition();
            if (key === 'ctrl') return toggleCtrl();
            const ctrl = Boolean(armed);
            if (armed) disarm();
            // Completion works on the text typed so far.
            if (key === 'tab' && input.value) return sendDraft('\t');
            // A character belongs to the command being written, unless the terminal itself has the keyboard.
            if (CHARACTERS.includes(key) && !(ctrl && controlCharacter(key)) && input.getClientRects().length
                && documentRef.activeElement !== getTerminal()?.textarea) {
                return input.setRangeText(key, input.selectionStart, input.selectionEnd, 'end');
            }
            return send(sequence(key, {ctrl, application: getTerminal()?.modes?.applicationCursorKeysMode === true}));
        }

        const keyOf = event => event.target.closest?.('[data-terminal-key]')?.dataset.terminalKey;

        // A held key repeats as on a keyboard, but never into another terminal.
        function hold(key) {
            const terminal = getTerminal();
            const repeat = () => {
                if (!terminal || getTerminal() !== terminal) return stopHolding();
                holding.repeated = true;
                holding.timer = root.setTimeout(repeat, REPEAT_EVERY_MS);
                return press(key);
            };
            holding = {repeated: false, timer: root.setTimeout(repeat, REPEAT_AFTER_MS)};
        }
        function stopHolding() {
            if (holding) root.clearTimeout(holding.timer);
        }

        row.addEventListener('mousedown', event => event.preventDefault());
        row.addEventListener('contextmenu', event => event.preventDefault());
        row.addEventListener('pointerdown', event => {
            stopHolding();
            holding = null;
            const key = keyOf(event);
            if (event.button === 0 && !armed && REPEATING.includes(key)) hold(key);
        });
        for (const name of ['pointerup', 'pointercancel', 'blur']) root.addEventListener(name, stopHolding);
        documentRef.addEventListener('visibilitychange', stopHolding);
        row.addEventListener('click', event => {
            // The click that ends holding a key is not one more press. A click
            // without a pointer, as from a screen reader, never ends one.
            const held = holding?.repeated && event.detail > 0;
            holding = null;
            const key = keyOf(event);
            if (key && !held) press(key);
        });
        // The settings are a page of their own, often in another tab.
        root.addEventListener('storage', event => { if (event.key === PREFERENCE || event.key === null) render(); });
        root.addEventListener('pageshow', event => { if (event.persisted) render(); });
        input.addEventListener('input', event => {
            if (!armed) return;
            const control = controlCharacter(Array.from(event.data || '').at(-1) || '');
            if (control !== null) {
                input.value = armed.draft;
                send(control);
            }
            disarm();
        });
        input.addEventListener('keydown', event => { if (event.key === 'Enter') setArmed(null); });
        input.addEventListener('blur', () => setArmed(null));
        for (const name of ['compositionstart', 'compositionupdate', 'compositionend']) {
            documentRef.addEventListener(name, event => {
                composing = name !== 'compositionend' && event.target === getTerminal()?.textarea ? event.data : null;
            }, true);
        }
        render();
        return {press};
    }

    return {KEYS, PREFERENCE, chosen, stored, caption, sequence, controlCharacter, install};
}));
