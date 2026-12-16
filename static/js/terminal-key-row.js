/* Keys phone keyboards lack: a row above the phone command input sends Esc,
   Tab, arrows and Ctrl combinations to the active terminal. */
(function(root, factory) {
    const api = factory();
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    if (root) root.TerminalKeyRow = api;
}(typeof window !== 'undefined' ? window : null, function() {
    'use strict';

    const ARROWS = Object.freeze({up: 'A', down: 'B', right: 'C', left: 'D'});

    // Characters that take several taps on a phone keyboard.
    const CHARACTERS = Object.freeze(['/', '|', '-', '~']);

    // What a keyboard would send for a key of the row, or null.
    function sequence(key, {application = false, ctrl = false} = {}) {
        if (key === 'esc') return '\x1b';
        if (key === 'tab') return '\t';
        if (CHARACTERS.includes(key)) return (ctrl && controlCharacter(key)) || key;
        if (!Object.hasOwn(ARROWS, key)) return null;
        if (ctrl) return `\x1b[1;5${ARROWS[key]}`;
        return `\x1b${application ? 'O' : '['}${ARROWS[key]}`;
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
        const ctrlButton = row.querySelector('[data-terminal-key="ctrl"]');
        let armed = null;
        let composing = null;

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
            ctrlButton.setAttribute('aria-pressed', String(Boolean(next)));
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

        row.addEventListener('mousedown', event => event.preventDefault());
        row.addEventListener('click', event => {
            const key = event.target.closest?.('[data-terminal-key]')?.dataset.terminalKey;
            if (key) press(key);
        });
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
        return {press};
    }

    return {sequence, controlCharacter, install};
}));
