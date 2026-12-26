const TerminalManager = {
    terminals: {},
    fitAddons: {},
    searchAddons: {},
    terminalReady: {},
    pendingOutput: {},
    pendingOutputSizes: {},
    sessionTerminals: {},
    transcripts: {},
    transcriptSizes: {},
    sequencedOutput: {},
    sequencedOutputSizes: {},
    lastOutputSequences: {},
    backgroundWrites: {},
    maxBackgroundWriteSize: 65536,
    maxBackgroundWriteEvents: 128,
    fitSyncTimer: null,
    pendingFitSyncOptions: null,
    syncedSizes: {},
    layoutSyncTimer: null,
    layoutSyncForce: false,
    layoutSyncDelay: 120,
    resizeObserverDisposers: {},
    scrollbarDisposers: {},
    compositionDisposers: {},
    clipboardDisposers: {},
    terminalWriteCallbacks: {},
    osc52ClipboardAllowed: {},
    clipboardReadPermission: null,
    herdrMouseMenus: {},
    directorySyncReplayDepths: {},
    replayWriteDepths: {},
    directorySyncDisposers: {},
    deferredReplayDisposers: {},

    isVirtualKeyboardVisible(visualViewportHeight, layoutViewportHeight) {
        if (visualViewportHeight <= 0 || layoutViewportHeight <= 0) {
            return false;
        }
        return (visualViewportHeight / layoutViewportHeight) < 0.75;
    },
    maxTranscriptSize: 200000,
    maxPendingOutputSize: 200000,

    getCssVar(name, fallback = '') {
        return getComputedStyle(document.body).getPropertyValue(name).trim() || fallback;
    },

    // OSC 8 hyperlinks come from remote output. Only plain http(s) targets
    // without embedded credentials are opened, after the user confirms the
    // exact address, and the new tab gets neither opener nor referrer.
    terminalLinkTarget(uri) {
        let url;
        try {
            url = new URL(String(uri));
        } catch {
            return null;
        }
        if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return null;
        return url.href;
    },

    // A very long address would push the buttons out of the dialog. The
    // middle of it is left out; the host line above names the target in
    // full, and the link opens with the whole address.
    shortLinkAddress(address, limit = 300) {
        const chars = Array.from(address);
        if (chars.length <= limit) return address;
        const tail = Math.floor(limit / 4);
        return `${chars.slice(0, limit - tail - 1).join('')}…${chars.slice(-tail).join('')}`;
    },

    async activateTerminalLink(event, uri) {
        const target = this.terminalLinkTarget(uri);
        if (!target) return false;
        // The host comes first: a dialog may cut a long address before the
        // registrable domain. The address stays on its own line so no
        // punctuation reads as part of it.
        const host = new URL(target).host;
        const shown = this.shortLinkAddress(target);
        const template = window.i18n?.t('terminal.openLinkConfirm');
        const message = template && template !== 'terminal.openLinkConfirm'
            ? template.replace(/\{(host|url)\}/g, (_match, name) => (name === 'host' ? host : shown))
            : `Do you want to open this link?\n\nHost: ${host}\n${shown}\n\nWARNING: This link could potentially be dangerous`;
        // The question is the title; host, address and warning follow it.
        const [question, ...details] = message.split('\n\n');
        const openLabel = window.i18n?.t('terminal.openLink');
        if (!await window.WebSSHConfirm.ask({title: question, message: details.join('\n\n'), danger: false,
            confirmLabel: openLabel && openLabel !== 'terminal.openLink' ? openLabel : 'Open link'})) return false;
        window.open(target, '_blank', 'noopener,noreferrer');
        return true;
    },

    createLinkHandler() {
        return {
            activate: (event, uri) => {
                this.activateTerminalLink(event, uri);
            },
        };
    },

    isMacPlatform() {
        const platform = navigator.userAgentData?.platform || navigator.platform || navigator.userAgent || '';
        return /mac|iphone|ipad|ipod/i.test(platform);
    },

    isAndroidPlatform() {
        const platform = navigator.userAgentData?.platform || '';
        return /android/i.test(`${platform} ${navigator.userAgent || ''}`);
    },

    setupAndroidCompositionGuard(terminal, isAndroid = this.isAndroidPlatform()) {
        const textarea = terminal?.textarea;
        if (!isAndroid || !textarea?.addEventListener || terminal.options?.screenReaderMode) {
            return () => {};
        }

        const eventSurface = terminal.element || textarea;
        const targetsTextarea = event => (
            eventSurface === textarea || event.target === textarea
        );
        let compositionActive = false;
        let recentTextInput = null;

        const resetStaleInput = event => {
            if (!targetsTextarea(event)) return;
            compositionActive = true;
            recentTextInput = null;
            // Some Android IMEs replace xterm's accumulated helper value when a
            // composition starts. Starting from that stale offset truncates the
            // same number of characters from the committed terminal input.
            textarea.value = '';
            textarea.setSelectionRange?.(0, 0);
        };

        const finishComposition = event => {
            if (!targetsTextarea(event)) return;
            compositionActive = false;
            recentTextInput = null;
        };

        const rememberTextInput = event => {
            if (
                !targetsTextarea(event)
                || compositionActive
                || event.isComposing
                || event.inputType !== 'insertText'
                || typeof event.data !== 'string'
                || event.data.length === 0
            ) {
                return;
            }
            recentTextInput = {
                data: event.data,
                timeStamp: Number(event.timeStamp),
            };
        };

        const suppressDuplicateImeFallback = event => {
            if (!targetsTextarea(event)) return;
            const keyCode = Number(event.keyCode || event.which);
            if (
                keyCode !== 229
                || compositionActive
                || event.isComposing
                || event.ctrlKey
                || event.metaKey
                || event.altKey
            ) {
                return;
            }

            const key = typeof event.key === 'string' ? event.key : '';
            const printableKey = Array.from(key).length === 1;
            const keyTime = Number(event.timeStamp);
            const inputDelay = keyTime - recentTextInput?.timeStamp;
            const followsTextInput = (
                Number.isFinite(inputDelay)
                && inputDelay >= 0
                && inputDelay <= 50
                && ['', 'Unidentified', 'Process'].includes(key)
            );
            if (!printableKey && !followsTextInput) return;

            // Android IMEs can deliver insertText before a printable keydown 229
            // without any composition events. xterm has already accepted that
            // input, so its deferred textarea-diff fallback would duplicate it.
            // Do not prevent the browser default: a keydown-first IME still needs
            // to produce its subsequent input event.
            recentTextInput = null;
            event.stopImmediatePropagation?.();
        };

        // Capture on xterm's parent runs before xterm's own capture listeners on
        // the helper textarea. This matters for keydown as well as composition.
        eventSurface.addEventListener('compositionstart', resetStaleInput, true);
        eventSurface.addEventListener('compositionend', finishComposition, true);
        eventSurface.addEventListener('input', rememberTextInput, true);
        eventSurface.addEventListener('keydown', suppressDuplicateImeFallback, true);
        return () => {
            eventSurface.removeEventListener('compositionstart', resetStaleInput, true);
            eventSurface.removeEventListener('compositionend', finishComposition, true);
            eventSurface.removeEventListener('input', rememberTextInput, true);
            eventSurface.removeEventListener('keydown', suppressDuplicateImeFallback, true);
        };
    },

    // Keep the encoded form below xterm's deterministic 200,000-character
    // OSC/DCS parser ceiling (128 KiB becomes at most 174,764 base64 chars).
    osc52ClipboardPreview(text, limit = 80) {
        // Line breaks and other control characters are shown, never hidden.
        const visible = Array.from(String(text), character => {
            if (character === '\n') return '⏎';
            const code = character.codePointAt(0);
            if (code < 0x20 || (code >= 0x7f && code < 0xa0)) return ' ';
            // Zero-width and bidirectional controls would let the preview
            // look like different text; show a replacement mark instead.
            if ((code >= 0x200b && code <= 0x200f) || (code >= 0x202a && code <= 0x202e)
                || (code >= 0x2066 && code <= 0x2069) || code === 0xfeff) {
                return '\ufffd';
            }
            return character;
        });
        return visible.length > limit
            ? `${visible.slice(0, limit).join('')}…`
            : visible.join('');
    },

    // The size of text whose preview is shortened, so line breaks past the
    // preview are not hidden; null when the preview shows all of it.
    osc52ClipboardSize(text, limit = 80) {
        const characters = Array.from(String(text)).length;
        if (characters <= limit) return null;
        return {characters, lines: String(text).split('\n').length};
    },

    decodeOsc52Clipboard(data, maxBytes = 128 * 1024) {
        if (typeof data !== 'string') return null;
        const separator = data.indexOf(';');
        if (separator < 0) return null;

        const selection = data.slice(0, separator);
        if (selection && (!/^[cps0-7]+$/.test(selection) || !selection.includes('c'))) {
            return null;
        }

        const encoded = data.slice(separator + 1);
        if (
            !encoded
            || encoded === '?'
            || encoded.length > Math.ceil(maxBytes / 3) * 4
            || !/^[A-Za-z0-9+/]*={0,2}$/.test(encoded)
        ) {
            return null;
        }

        const remainder = encoded.length % 4;
        if (remainder === 1) return null;

        try {
            const padded = encoded + '='.repeat((4 - remainder) % 4);
            const binary = atob(padded);
            if (binary.length > maxBytes) return null;
            const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
            return new TextDecoder('utf-8', {fatal: true}).decode(bytes);
        } catch {
            return null;
        }
    },

    registerOsc52ClipboardHandler(terminal) {
        if (!terminal?.parser?.registerOscHandler) return null;
        let failureReported = false;
        let pendingRequest = null;

        const translation = (key, fallback) => {
            const value = window.i18n?.t?.(key);
            return value && value !== key ? value : fallback;
        };

        const reportFailure = () => {
            if (failureReported) return;
            failureReported = true;
            window.showNotification?.(
                translation(
                    'terminal.remoteClipboardDenied',
                    'Clipboard access denied',
                ),
                'error',
            );
        };

        const oscDisposable = terminal.parser.registerOscHandler(52, data => {
            const text = this.decodeOsc52Clipboard(data);
            if (text === null) return true;

            // A newer request replaces the open prompt instead of changing its
            // text behind the preview, so Copy writes exactly what was shown.
            if (pendingRequest) {
                const previous = pendingRequest;
                pendingRequest = null;
                previous.dismiss?.();
            }

            const request = {text};
            pendingRequest = request;
            const size = this.osc52ClipboardSize(text);
            const sizeText = size
                ? ` (${translation('terminal.remoteClipboardSize', '{characters} characters, {lines} lines')
                    .replace('{characters}', () => String(size.characters))
                    .replace('{lines}', () => String(size.lines))})`
                : '';
            request.dismiss = window.showNotification?.({
                message: `${translation(
                    'terminal.remoteClipboardPrompt',
                    'The remote tmux session wants to copy text to your clipboard.',
                )} “${this.osc52ClipboardPreview(text)}”${sizeText}`,
                type: 'info',
                duration: 15000,
                action: {
                    label: translation(
                        'terminal.remoteClipboardApprove',
                        'Copy',
                    ),
                    onClick: () => {
                        if (pendingRequest !== request) return;
                        const requestedText = request.text;
                        pendingRequest = null;
                        try {
                            Promise.resolve(
                                this.writeTextToClipboard(requestedText)
                            ).then(() => {
                                failureReported = false;
                                window.showNotification?.(
                                    translation(
                                        'terminal.remoteClipboardCopied',
                                        'Remote text copied to clipboard',
                                    ),
                                    'success',
                                );
                            }).catch(reportFailure);
                        } catch {
                            reportFailure();
                        }
                    },
                },
                onDismiss: () => {
                    if (pendingRequest === request) pendingRequest = null;
                },
            });
            return true;
        });

        return {
            dispose() {
                pendingRequest = null;
                oscDisposable?.dispose?.();
            },
        };
    },

    activateOsc52ClipboardHandler(terminalKey, expectedTerminal) {
        const terminal = this.terminals[terminalKey];
        if (
            terminal !== expectedTerminal
            || !this.osc52ClipboardAllowed[terminalKey]
            || this.clipboardDisposers[terminalKey]
        ) {
            return;
        }
        const disposable = this.registerOsc52ClipboardHandler(terminal);
        if (disposable) {
            this.clipboardDisposers[terminalKey] = disposable;
        }
    },

    shouldProcessClipboardKeyEvent(event, terminal, isMac) {
        if (event.type !== 'keydown' || event.altKey || event.shiftKey) {
            return true;
        }

        const key = (event.key || '').toLowerCase();
        if (key !== 'c' && key !== 'v') {
            return true;
        }

        if (isMac) {
            return !(event.metaKey && !event.ctrlKey);
        }

        if (!event.ctrlKey || event.metaKey) {
            return true;
        }

        return key === 'c' ? !terminal.hasSelection() : false;
    },

    isCopyShortcut(event, isMac) {
        if (
            event.type !== 'keydown'
            || event.altKey
            || event.shiftKey
            || (event.key || '').toLowerCase() !== 'c'
        ) {
            return false;
        }
        return isMac
            ? event.metaKey && !event.ctrlKey
            : event.ctrlKey && !event.metaKey;
    },

    writeTextToClipboard(text) {
        const clipboard = typeof navigator !== 'undefined'
            ? navigator.clipboard
            : undefined;
        if (clipboard && typeof clipboard.writeText === 'function') {
            try {
                return Promise.resolve(clipboard.writeText(text)).catch(() => (
                    this.writeTextToClipboardFallback(text)
                ));
            } catch {
                return this.writeTextToClipboardFallback(text);
            }
        }
        return this.writeTextToClipboardFallback(text);
    },

    // Hidden-textarea fallback for browser contexts where the
    // async Clipboard API is unavailable or permission is denied. Mirrors
    // the defaultWriteClipboard fallback in static/js/session-diagnostics.js.
    writeTextToClipboardFallback(text) {
        let textarea = null;
        const previousFocus = typeof document !== 'undefined' ? document.activeElement : null;
        return new Promise((resolve, reject) => {
            try {
                if (typeof document === 'undefined' || typeof document.createElement !== 'function') {
                    throw new Error('copy unavailable');
                }
                textarea = document.createElement('textarea');
                textarea.value = text;
                textarea.setAttribute('readonly', '');
                textarea.style.position = 'fixed';
                textarea.style.opacity = '0';
                document.body?.appendChild(textarea);
                textarea.select?.();
                if (typeof document.execCommand !== 'function' || !document.execCommand('copy')) {
                    throw new Error('copy unavailable');
                }
                resolve();
            } catch (error) {
                reject(error);
            } finally {
                textarea?.remove?.();
                if (previousFocus?.isConnected) {
                    previousFocus.focus?.({preventScroll: true});
                }
            }
        });
    },

    copySelectionToClipboard(terminal) {
        const selection = terminal?.getSelection?.() || '';
        if (!selection) {
            return Promise.resolve(false);
        }

        try {
            return Promise.resolve(this.writeTextToClipboard(selection)).then(() => true);
        } catch (error) {
            return Promise.reject(error);
        }
    },

    /**
     * Herdr opens its own pane menu on a right click. While the application
     * tracks the mouse, the browser menu would cover it, so it is suppressed;
     * Shift+right click keeps the browser menu, like Shift selection. So does
     * Option on a Mac, when the page cannot paste itself.
     */
    handleHerdrContextMenu(event, terminal, herdrMouseMenu) {
        if (herdrMouseMenu !== true || event.shiftKey || this.overridesProgramMouse(event)) return false;
        if (!terminal?.modes || terminal.modes.mouseTrackingMode === 'none') return false;
        event.preventDefault();
        return true;
    },

    handleClipboardKeyEvent(event, terminal, isMac) {
        const shouldProcess = this.shouldProcessClipboardKeyEvent(
            event,
            terminal,
            isMac,
        );
        if (
            !shouldProcess
            && terminal.hasSelection()
            && this.isCopyShortcut(event, isMac)
        ) {
            this.copySelectionOrNotify(terminal);
        }
        return shouldProcess;
    },

    copySelectionOrNotify(terminal) {
        return this.copySelectionToClipboard(terminal).catch(() => {
            window.showNotification?.((window.i18n ? window.i18n.t('toast.clipboardDenied') : 'Clipboard access denied'), 'error');
        });
    },

    // The key with which xterm takes a click back from a remote program that
    // tracks the mouse: Option on a Mac, otherwise Shift.
    overridesProgramMouse(event) {
        return this.isMacPlatform() ? event.altKey : event.shiftKey;
    },

    // Copies a selection when the mouse button is released. The release can
    // happen outside the terminal. While a remote program tracks the mouse, a
    // plain click belongs to that program.
    handleSelectionStart(event, terminal) {
        if (event.button !== 0
            || (terminal.modes?.mouseTrackingMode !== 'none' && !this.overridesProgramMouse(event))
            || window.BrowserPreferences?.get('terminalCopyOnSelect', 'on') !== 'on') return;
        const pending = this.startClipboardWrite();
        window.addEventListener('mouseup', () => {
            // A drag over blank cells selects them, but their text is empty.
            const text = terminal.hasSelection() ? terminal.getSelection() : '';
            if (!text) {
                pending?.cancel();
            } else if (pending) {
                pending.finish(text).catch(() => this.copySelectionOrNotify(terminal));
            } else {
                this.copySelectionOrNotify(terminal);
            }
        }, {once: true});
    },

    // Browsers allow a clipboard write only for a few seconds after a click,
    // and releasing the button does not count. Selecting a long text takes
    // longer, so the write starts on mousedown and gets its text on release.
    // Returns null where the browser cannot write a ClipboardItem.
    startClipboardWrite() {
        if (typeof ClipboardItem !== 'function' || typeof navigator.clipboard?.write !== 'function') return null;
        let settle;
        const text = new Promise((resolve, reject) => { settle = {resolve, reject}; });
        const blob = text.then(value => new Blob([value], {type: 'text/plain'}));
        blob.catch(() => {});
        let written;
        try {
            written = Promise.resolve(navigator.clipboard.write([new ClipboardItem({'text/plain': blob})]));
        } catch {
            return null;
        }
        // The browser may refuse while the button is still held; finish() reports it.
        written.catch(() => {});
        return {
            finish(value) {
                settle.resolve(value);
                return written;
            },
            cancel() {
                settle.reject(new Error('nothing selected'));
            },
        };
    },

    // Chromium reports a clipboard permission the user has blocked. Firefox
    // and Safari cannot be asked and confirm each paste instead.
    watchClipboardReadPermission() {
        if (this.clipboardReadPermission) return;
        this.clipboardReadPermission = {state: 'prompt'};
        new Promise(resolve => resolve(navigator.permissions.query({name: 'clipboard-read'})))
            .then(status => { this.clipboardReadPermission = status; }, () => {});
    },

    // Pastes on a right click. As for selection, a plain click belongs to a
    // remote program that tracks the mouse. Without such a program, Shift keeps
    // the browser menu. The browser menu also stays where the page cannot read
    // the clipboard: on plain HTTP and once the user has blocked the permission.
    // Its Paste entry needs no permission.
    handleRightClickPaste(event, sessionId, terminal) {
        const programUsesMouse = terminal.modes.mouseTrackingMode !== 'none';
        if (event.button !== 2 || event.pointerType === 'touch'
            || (programUsesMouse ? !this.overridesProgramMouse(event) : event.shiftKey)
            || typeof navigator.clipboard?.readText !== 'function'
            || this.clipboardReadPermission?.state === 'denied'
            || window.BrowserPreferences?.get('terminalPasteOnRightClick', 'on') !== 'on') return;
        event.preventDefault();
        event.stopPropagation();
        // A right click does not activate a split pane on its own.
        if (SessionManager.getActiveSession() !== sessionId) SessionManager.switchSession(sessionId);
        window.TerminalPasteGuard?.pasteClipboard(sessionId, terminal);
    },

    // The only chords WebSSH takes from the remote program. Returns false for
    // them, which keeps xterm from sending anything.
    handleAppShortcut(event) {
        if (!event.ctrlKey || !event.shiftKey || event.altKey || event.metaKey) return true;
        const key = String(event.key).toLowerCase();
        if (!['f', 'k', 'f6'].includes(key)) return true;
        if (event.type === 'keydown') {
            event.preventDefault();
            if (key === 'f') window.TerminalSearch?.open();
            else if (key === 'k') window.openCommandPalette?.();
            else this.focusSessionTabs();
        }
        return false;
    },

    focusSessionTabs() {
        const tab = document.querySelector('#sessionTabs .session-tab.active');
        tab?.focus();
        // The phone layout shows the session button instead of the tab row.
        if (!tab || document.activeElement !== tab) document.getElementById('mobileSessionSummary')?.focus();
    },

    buildTheme() {
        const selection = this.getCssVar('--term-selection', '#3f6aa5');
        return {
            background: this.getCssVar('--term-background', '#1c2128'),
            foreground: this.getCssVar('--term-foreground', '#e6edf3'),
            cursor: this.getCssVar('--term-cursor', '') || this.getCssVar('--accent-primary', '#58a6ff'),
            cursorAccent: this.getCssVar('--term-background', '#1c2128'),
            selectionBackground: selection,
            selectionForeground: window.ThemePreference?.textOn?.(selection) || '#ffffff',
            black: this.getCssVar('--term-black', '#484848'),
            red: this.getCssVar('--term-red', '#ff6b6b'),
            green: this.getCssVar('--term-green', '#4ec97a'),
            yellow: this.getCssVar('--term-yellow', '#e5c07b'),
            blue: this.getCssVar('--term-blue', '#61afef'),
            magenta: this.getCssVar('--term-magenta', '#c678dd'),
            cyan: this.getCssVar('--term-cyan', '#56b6c2'),
            white: this.getCssVar('--term-white', '#dcdfe4'),
            brightBlack: this.getCssVar('--term-bright-black', '#636363'),
            brightRed: this.getCssVar('--term-bright-red', '#ff8787'),
            brightGreen: this.getCssVar('--term-bright-green', '#7ee0a0'),
            brightYellow: this.getCssVar('--term-bright-yellow', '#ffd68a'),
            brightBlue: this.getCssVar('--term-bright-blue', '#82c8f5'),
            brightMagenta: this.getCssVar('--term-bright-magenta', '#d9a0e8'),
            brightCyan: this.getCssVar('--term-bright-cyan', '#7ccbd4'),
            brightWhite: this.getCssVar('--term-bright-white', '#ffffff'),
            // Not a colour: TerminalAppearance turns it into the xterm option.
            minimumContrastRatio: Number(this.getCssVar('--term-minimum-contrast', '1')) || 1,
        };
    },

    getMonoFont() {
        return this.getCssVar('--font-mono', 'monospace');
    },

    getAppearance() {
        const theme = this.buildTheme();
        const font = this.getMonoFont();
        const size = this.getResponsiveFontSize();
        return window.TerminalAppearance?.resolve(
            window.TerminalAppearance.getPreferences(), theme, font, size,
        ) || {surface: theme.background, opacity: 1, options: {theme, fontFamily: font, fontSize: size}};
    },

    updateAppearanceSurface() {
        const appearance = this.getAppearance();
        document.body.style.setProperty('--terminal-surface-color', appearance.surface);
        document.body.style.setProperty('--terminal-surface-opacity', `${appearance.opacity * 100}%`);
    },

    getResponsiveFontSize() {
        const width = window.innerWidth;
        if (width < 480) return 12;
        if (width < 768) return 13;
        return 16;
    },

    isMobile() {
        return window.innerWidth < 768 || 'ontouchstart' in window;
    },

    getScrollbackLines() {
        const rawValue = window.BrowserPreferences?.get(
            'terminalScrollback',
            '500',
        ) ?? '500';
        const parsed = Number.parseInt(rawValue, 10);
        if (!Number.isFinite(parsed)) return 500;
        return Math.min(10000, Math.max(50, parsed));
    },

    // A browser setting, like the scrollback. Not offered on Android: xterm's
    // screen reader mode and the composition guard exclude each other there.
    isScreenReaderMode() {
        return !this.isAndroidPlatform()
            && window.BrowserPreferences?.get('terminalScreenReader', 'off') === 'on';
    },

    setScreenReaderMode(enabled) {
        return window.BrowserPreferences?.set('terminalScreenReader', enabled ? 'on' : 'off') === true;
    },

    createTerminal(sessionId, terminalKey = null, options = {}) {
        const key = terminalKey || sessionId;
        const monoFont = this.getMonoFont();
        const theme = this.buildTheme();
        const scrollbackLines = this.getScrollbackLines();
        const terminal = new Terminal({
            cursorBlink: true,
            fontSize: this.getResponsiveFontSize(),
            fontFamily: monoFont || 'monospace',
            theme: theme,
            scrollback: scrollbackLines,
            scrollOnOutput: true,
            scrollOnUserInput: true,
            tabStopWidth: 4,
            allowProposedApi: true,
            macOptionClickForcesSelection: true,
            screenReaderMode: this.isScreenReaderMode(),
            ...this.getAppearance().options,
            linkHandler: this.createLinkHandler(),
        });

        const isMac = this.isMacPlatform();
        terminal.attachCustomKeyEventHandler(event => (
            this.handleAppShortcut(event)
            && options.handleKey?.(event) !== false
            && this.handleClipboardKeyEvent(event, terminal, isMac)
        ));

        this.osc52ClipboardAllowed[key] = options.allowOsc52Clipboard === true;
        this.herdrMouseMenus[key] = options.herdrMouseMenu === true;

        const fitAddon = new FitAddon.FitAddon();
        terminal.loadAddon(fitAddon);

        let searchAddon = null;
        if (typeof SearchAddon !== 'undefined') {
            searchAddon = new SearchAddon.SearchAddon();
            terminal.loadAddon(searchAddon);
        }

        this.terminals[key] = terminal;
        this.directorySyncDisposers[key]?.dispose?.();
        this.directorySyncDisposers[key] = window.SessionDirectorySync?.trackTerminal(
            sessionId,
            terminal,
        );
        if (options.restoredOutput === true) {
            this.beginDirectorySyncReplay(sessionId, key);
        }
        this.fitAddons[key] = fitAddon;
        this.searchAddons[key] = searchAddon;

        if (!this.sessionTerminals[sessionId]) {
            this.sessionTerminals[sessionId] = [];
        }
        if (!this.sessionTerminals[sessionId].includes(key)) {
            this.sessionTerminals[sessionId].push(key);
        }

        window.TerminalAppearance?.loadForTerminal?.(this);
        return terminal;
    },

    beginDirectorySyncReplay(sessionId, terminalKey) {
        this.directorySyncReplayDepths[terminalKey] = (
            this.directorySyncReplayDepths[terminalKey] || 0
        ) + 1;
        window.SessionDirectorySync?.beginReplay(sessionId);
    },

    // While stored output is written again, xterm answers the queries it
    // contains (cursor position, colours, DECRQSS) a second time. Those
    // answers belong to a past screen and must not reach the host as input.
    beginReplayWrite(terminalKey) {
        this.replayWriteDepths[terminalKey] = (this.replayWriteDepths[terminalKey] || 0) + 1;
    },

    endReplayWrite(terminalKey) {
        const depth = this.replayWriteDepths[terminalKey] || 0;
        if (depth <= 1) delete this.replayWriteDepths[terminalKey];
        else this.replayWriteDepths[terminalKey] = depth - 1;
    },

    isReplayWriting(terminalKey) {
        return (this.replayWriteDepths[terminalKey] || 0) > 0;
    },

    // Report shapes xterm sends on its own: OSC and DCS strings, cursor and
    // status reports (CSI ... R / n), mode reports (CSI ... $y) and window
    // reports (CSI ... t), device attributes (CSI ? ... c, CSI > ... c).
    // Typed keys never take these shapes, except modified F3
    // (CSI 1;<mod>R), which is dropped only during a replay.
    stripTerminalReports(data) {
        return data
            .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
            .replace(/\x1bP[^\x1b]*\x1b\\/g, '')
            .replace(/\x1b\[[?>]?[0-9;]*(?:R|n|c|\$y|t)/g, '');
    },

    endDirectorySyncReplay(sessionId, terminalKey) {
        const depth = this.directorySyncReplayDepths[terminalKey] || 0;
        if (depth < 1) return;
        if (depth === 1) delete this.directorySyncReplayDepths[terminalKey];
        else this.directorySyncReplayDepths[terminalKey] = depth - 1;
        window.SessionDirectorySync?.endReplay(sessionId);
    },

    attachTerminal(sessionId, containerId, terminalKey = null) {
        const key = terminalKey || sessionId;
        const terminal = this.terminals[key];
        if (!terminal) {
            console.error('Terminal not found');
            return false;
        }

        const container = document.getElementById(containerId);
        if (!container) {
            console.error('Terminal container not found');
            return false;
        }

        this.cancelDeferredReplay(key);
        this.pendingOutput[key] = [];
        this.pendingOutputSizes[key] = 0;
        this.terminalReady[key] = false;
        if (!this.transcripts[sessionId]) {
            this.transcripts[sessionId] = [];
            this.transcriptSizes[sessionId] = 0;
        }

        terminal.open(container);
        terminal.textarea?.setAttribute?.('aria-describedby', 'terminalKeyHint');
        window.TerminalPasteGuard?.attach(sessionId, terminal);
        if (terminal.element && !terminal.element.dataset.herdrContextMenu) {
            terminal.element.dataset.herdrContextMenu = 'bound';
            terminal.element.addEventListener('contextmenu', event => {
                this.handleHerdrContextMenu(event, terminal, this.herdrMouseMenus[key]);
            });
            this.watchClipboardReadPermission();
            terminal.element.addEventListener('contextmenu', event => this.handleRightClickPaste(event, sessionId, terminal), true);
            terminal.element.addEventListener('mousedown', event => this.handleSelectionStart(event, terminal), true);
        }

        this.compositionDisposers[key]?.();
        this.compositionDisposers[key] = this.setupAndroidCompositionGuard(terminal);

        // Add custom scrollbar on the right side of the terminal
        this.setupScrollbar(container, terminal, key);
        this.observeContainerResize(container, key);

        requestAnimationFrame(() => {
            requestAnimationFrame(() => {
                this.fitTerminal(sessionId);

                setTimeout(() => {
                    if (this.terminals[key] !== terminal) return;
                    if (this.hasTerminalLayout(terminal)) {
                        this.replayAttachedTerminal(sessionId, key, terminal);
                    } else {
                        this.deferAttachReplay(sessionId, key, terminal);
                    }
                }, 50);
            });
        });

        return true;
    },

    // xterm's DOM renderer measures glyph widths with offsetWidth and only
    // caches non-zero results. Inside a display:none ancestor every cell
    // measures as zero, so each repaint of a filled screen forces one
    // synchronous layout per cell and a large replay blocks the page for
    // seconds. Repaints are not limited to visible terminals: selection and
    // resize updates render even while xterm pauses for intersection.
    hasTerminalLayout(terminal) {
        const element = terminal?.element;
        if (!element || typeof element.getClientRects !== 'function') return true;
        return element.getClientRects().length > 0;
    },

    // Hold the replay of a terminal without a layout until it gets one, so
    // xterm parses and renders it with valid glyph measurements. The bounded
    // transcript already holds every chunk in order and remains the single
    // replay source, so output that arrives meanwhile is acknowledged at
    // once instead of holding server flow-control credit until the user
    // opens the workspace.
    deferAttachReplay(sessionId, key, terminal) {
        const ResizeObserverCtor = window.ResizeObserver;
        if (typeof ResizeObserverCtor !== 'function') {
            this.replayAttachedTerminal(sessionId, key, terminal);
            return;
        }
        this.deferredReplayDisposers[key]?.();
        const pendingOutput = this.pendingOutput[key] || [];
        this.pendingOutput[key] = [];
        this.pendingOutputSizes[key] = 0;
        const observer = new ResizeObserverCtor(() => {
            if (this.deferredReplayDisposers[key] !== stopWaiting
                    || !this.hasTerminalLayout(terminal)) return;
            this.cancelDeferredReplay(key);
            this.fitTerminal(sessionId);
            this.replayAttachedTerminal(sessionId, key, terminal);
        });
        const stopWaiting = () => observer.disconnect();
        this.deferredReplayDisposers[key] = stopWaiting;
        observer.observe(terminal.element);
        pendingOutput.forEach(entry => entry.onWritten?.());
    },

    cancelDeferredReplay(key) {
        this.deferredReplayDisposers[key]?.();
        delete this.deferredReplayDisposers[key];
    },

    replayAttachedTerminal(sessionId, key, terminal) {
        terminal.clear();
        const pendingOutput = this.pendingOutput[key] || [];
        this.pendingOutput[key] = [];
        this.pendingOutputSizes[key] = 0;
        this.terminalReady[key] = true;

        // Rebuild the replay snapshot now, after all output that
        // arrived during attachment has passed through the bounded
        // transcript. Pending entries may have been released to
        // enforce their own limit, but data retained by the
        // bounded transcript is never omitted from xterm.
        const replayOutput = [
            ...(this.transcripts[sessionId] || [])
        ];
        const acceptPendingOutput = () => {
            pendingOutput.forEach(entry => entry.onWritten?.());
        };
        if (replayOutput.length === 0) {
            this.endDirectorySyncReplay(sessionId, key);
            acceptPendingOutput();
            this.activateOsc52ClipboardHandler(key, terminal);
            return;
        }

        let remainingWrites = replayOutput.length;
        this.beginReplayWrite(key);
        replayOutput.forEach(data => {
            this.writeOutputToTerminal(key, data, () => {
                remainingWrites -= 1;
                if (remainingWrites === 0) {
                    this.endReplayWrite(key);
                    this.endDirectorySyncReplay(sessionId, key);
                    acceptPendingOutput();
                    this.activateOsc52ClipboardHandler(key, terminal);
                }
            });
        });
    },

    writeOutput(sessionId, data, sequence = null, onAccepted = null) {
        const normalizedSequence = Number.isSafeInteger(sequence) && sequence > 0
            ? sequence
            : null;
        if (normalizedSequence !== null) {
            const lastSequence = this.lastOutputSequences[sessionId] || 0;
            if (normalizedSequence <= lastSequence) {
                onAccepted?.();
                return;
            }
            this.lastOutputSequences[sessionId] = normalizedSequence;
            if (!this.sequencedOutput[sessionId]) {
                this.sequencedOutput[sessionId] = [];
                this.sequencedOutputSizes[sessionId] = 0;
            }
            this.sequencedOutput[sessionId].push({
                sequence: normalizedSequence,
                data,
            });
            this.sequencedOutputSizes[sessionId] += data.length;
            while (
                this.sequencedOutputSizes[sessionId] > this.maxTranscriptSize
                && this.sequencedOutput[sessionId].length > 1
            ) {
                const removed = this.sequencedOutput[sessionId].shift();
                this.sequencedOutputSizes[sessionId] -= removed.data.length;
            }
        }
        const terminalKeys = this.sessionTerminals[sessionId] || [];
        this.appendTranscript(sessionId, data);
        if (terminalKeys.length === 0) {
            console.error('Terminal not found for output');
            onAccepted?.();
            return;
        }

        let remainingTerminals = terminalKeys.length;
        const terminalAccepted = () => {
            remainingTerminals -= 1;
            if (remainingTerminals === 0) onAccepted?.();
        };
        terminalKeys.forEach(key => {
            this.writeOutputToTerminal(key, data, terminalAccepted);
        });
    },

    handleSocketOutput(data, acknowledge) {
        let acknowledged = false;
        const acknowledgeOnce = () => {
            if (acknowledged) return;
            acknowledged = true;
            if (typeof acknowledge === 'function') acknowledge();
        };
        try {
            this.writeOutput(
                data.session_id,
                data.data,
                data.sequence,
                acknowledgeOnce,
            );
        } catch (error) {
            acknowledgeOnce();
            throw error;
        }
    },

    writeOutputToTerminal(terminalKey, data, onWritten = null) {
        const terminal = this.terminals[terminalKey];
        if (!terminal) {
            onWritten?.();
            return;
        }

        // Filter out Device Attributes responses (ESC[c sequences only).
        // Bare-pattern regexes were removed because they corrupt legitimate
        // output like "padding:0;color:red" or "cat file".
        data = data.replace(/\x1b\[[?>]?[0-9;]*c/g, '');
        if (!data) {
            onWritten?.();
            return;
        }

        if (this.terminalReady[terminalKey]) {
            if (!this.terminalWriteCallbacks[terminalKey]) {
                this.terminalWriteCallbacks[terminalKey] = new Set();
            }
            let completed = false;
            const complete = (acceptOutput = true) => {
                if (completed) return;
                completed = true;
                this.terminalWriteCallbacks[terminalKey]?.delete(complete);
                if (acceptOutput) onWritten?.();
            };
            this.terminalWriteCallbacks[terminalKey].add(complete);
            try {
                if (!this.isTerminalKeyVisible(terminalKey)) {
                    this.queueBackgroundOutput(terminalKey, data, complete);
                } else {
                    // Older background chunks must precede the new live write.
                    this.flushBackgroundOutput(terminalKey);
                    this.writeToTerminalWithScroll(terminal, data, complete);
                }
            } catch (error) {
                complete();
                throw error;
            }
        } else if (this.deferredReplayDisposers[terminalKey]) {
            // The transcript keeps this chunk for the deferred replay.
            onWritten?.();
        } else {
            if (!this.pendingOutput[terminalKey]) {
                this.pendingOutput[terminalKey] = [];
                this.pendingOutputSizes[terminalKey] = 0;
            }
            this.pendingOutput[terminalKey].push({data, onWritten});
            this.pendingOutputSizes[terminalKey] = (
                this.pendingOutputSizes[terminalKey] || 0
            ) + data.length;
            while (
                this.pendingOutputSizes[terminalKey] > this.maxPendingOutputSize
                && this.pendingOutput[terminalKey].length > 1
            ) {
                const removed = this.pendingOutput[terminalKey].shift();
                this.pendingOutputSizes[terminalKey] -= removed.data.length;
                // The chunk remains in the separately bounded transcript; it
                // is safe to release server capacity without feeding an
                // unbounded pre-attach xterm queue.
                removed.onWritten?.();
            }
        }
    },

    isTerminalAtBottom(terminal) {
        const buffer = terminal.buffer?.active;
        if (!buffer) {
            return true;
        }
        return buffer.viewportY >= buffer.baseY;
    },

    writeToTerminalWithScroll(terminal, data, onWritten = null, allowScroll = true) {
        const shouldScroll = allowScroll && this.isTerminalAtBottom(terminal);
        terminal.write(data, () => {
            if (shouldScroll) {
                terminal.scrollToBottom();
            }
            onWritten?.();
        });
    },

    appendTranscript(sessionId, data) {
        if (!this.transcripts[sessionId]) {
            this.transcripts[sessionId] = [];
            this.transcriptSizes[sessionId] = 0;
        }

        this.transcripts[sessionId].push(data);
        this.transcriptSizes[sessionId] += data.length;

        while (this.transcriptSizes[sessionId] > this.maxTranscriptSize && this.transcripts[sessionId].length > 0) {
            const removed = this.transcripts[sessionId].shift();
            this.transcriptSizes[sessionId] -= removed.length;
        }
    },

    seedRestoredOutput(sessionId, bufferedOutput, outputSequence = null) {
        if (typeof bufferedOutput !== 'string') return;
        const snapshot = bufferedOutput;

        const watermark = Number.isSafeInteger(outputSequence) && outputSequence >= 0
            ? outputSequence
            : null;
        let liveOutput = this.getTranscript(sessionId);
        if (watermark !== null) {
            const events = (this.sequencedOutput[sessionId] || [])
                .filter(event => event.sequence > watermark);
            liveOutput = events.map(event => event.data).join('');
            this.sequencedOutput[sessionId] = events;
            this.sequencedOutputSizes[sessionId] = liveOutput.length;
            this.lastOutputSequences[sessionId] = Math.max(
                this.lastOutputSequences[sessionId] || 0,
                watermark,
            );
        }

        const merged = `${snapshot}${liveOutput}`;
        const bounded = merged.slice(-this.maxTranscriptSize);
        this.transcripts[sessionId] = bounded ? [bounded] : [];
        this.transcriptSizes[sessionId] = bounded.length;
    },

    resyncRestoredOutput(sessionId, bufferedOutput, outputSequence = null) {
        this.seedRestoredOutput(sessionId, bufferedOutput, outputSequence);

        (this.sessionTerminals[sessionId] || []).forEach(key => {
            const terminal = this.terminals[key];
            if (!terminal || !this.terminalReady[key]) return;

            this.beginDirectorySyncReplay(sessionId, key);

            // Hold output that arrives during resync so the authoritative
            // snapshot remains ordered before the new live stream.
            this.terminalReady[key] = false;
            this.pendingOutput[key] = [];
            this.pendingOutputSizes[key] = 0;

            this.clearBackgroundOutput(key);

            // Socket.IO acknowledgements belong to the connection that
            // delivered them. Retire callbacks from the disconnected socket
            // without acknowledging them on the replacement connection.
            (this.terminalWriteCallbacks[key] || new Set()).forEach(
                callback => callback(false)
            );

            // Replayed terminal output is untrusted history, so keep OSC 52
            // disabled until xterm has finished rebuilding the screen.
            this.clipboardDisposers[key]?.dispose?.();
            delete this.clipboardDisposers[key];

            // Hidden terminals must rebuild at the reconnect boundary too.
            // Later tab switches retain the parser state: bounded history cannot
            // reconstruct modes or control sequences after transcript eviction.
            const rebuildTerminal = () => {
                if (this.terminals[key] !== terminal) return;
                // The writes in flight have passed the barrier. A replay
                // among them was retired and never reaches its end.
                delete this.replayWriteDepths[key];

                const pendingOutput = this.pendingOutput[key] || [];
                this.pendingOutput[key] = [];
                this.pendingOutputSizes[key] = 0;
                if (typeof terminal.reset === 'function') {
                    terminal.reset();
                } else {
                    terminal.clear?.();
                }
                this.terminalReady[key] = true;

                const acceptPendingOutput = () => {
                    pendingOutput.forEach(entry => entry.onWritten?.());
                };
                const replayOutput = this.getTranscript(sessionId);
                if (!replayOutput) {
                    this.endDirectorySyncReplay(sessionId, key);
                    acceptPendingOutput();
                    this.activateOsc52ClipboardHandler(key, terminal);
                    return;
                }
                this.beginReplayWrite(key);
                this.writeOutputToTerminal(key, replayOutput, () => {
                    this.endReplayWrite(key);
                    this.endDirectorySyncReplay(sessionId, key);
                    acceptPendingOutput();
                    this.activateOsc52ClipboardHandler(key, terminal);
                });
            };

            // Queue a zero-length write as a barrier behind xterm writes that
            // were already in flight when the old Socket.IO transport ended.
            try {
                terminal.write('', rebuildTerminal);
            } catch {
                rebuildTerminal();
            }
        });
    },

    getTranscript(sessionId) {
        if (!this.transcripts[sessionId]) {
            return '';
        }
        return this.transcripts[sessionId].join('');
    },

    getCleanTranscript(sessionId) {
        const raw = this.getTranscript(sessionId);
        if (!raw) {
            return '';
        }
        const stripped = this.stripAnsiSequences(raw.replace(/\r\n/g, '\n'));
        return this.normalizeControlChars(stripped);
    },

    stripAnsiSequences(text) {
        const parts = [];
        let plainStart = 0;
        for (let index = 0; index < text.length; index++) {
            if (text[index] !== '\x1b' || text[index + 1] !== ']') continue;
            parts.push(text.slice(plainStart, index));
            index += 2;
            while (index < text.length) {
                if (text[index] === '\x07') break;
                if (text[index] === '\x1b' && text[index + 1] === '\\') {
                    index++;
                    break;
                }
                index++;
            }
            plainStart = Math.min(index + 1, text.length);
        }
        parts.push(text.slice(plainStart));
        return parts.join('')
            .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '')
            .replace(/\x1b[()][0-2]?/g, '')
            .replace(/\x1b[>=]/g, '')
            .replace(/\x1b[0-9A-Za-z]/g, '')
            .replace(/\x07/g, '');
    },

    normalizeControlChars(text) {
        const output = [];
        let lineStart = 0;
        for (let i = 0; i < text.length; i++) {
            const ch = text[i];
            if (ch === '\n') {
                output.push('\n');
                lineStart = output.length;
                continue;
            }
            if (ch === '\r') {
                output.splice(lineStart);
                continue;
            }
            if (ch === '\b') {
                if (output.length > lineStart) {
                    output.pop();
                }
                continue;
            }
            if (ch === '\t') {
                output.push('\t');
                continue;
            }
            if (ch < ' ' || (ch >= '\x7f' && ch <= '\x9f')) {
                continue;
            }
            output.push(ch);
        }
        return output.join('');
    },

    // A new connection lights up its terminal once (interaction.css).
    markArrival(terminalKey) {
        const wrapper = this.terminals[terminalKey]?.element?.closest?.('.terminal-wrapper');
        if (!wrapper) return;
        wrapper.classList.add('session-arrived');
        setTimeout(() => wrapper.classList.remove('session-arrived'), 1000);
    },

    isTerminalKeyVisible(terminalKey) {
        const terminal = this.terminals[terminalKey];
        const wrapper = terminal?.element?.closest?.('.terminal-wrapper');
        return Boolean(terminal && !wrapper?.classList.contains('unassigned'));
    },

    canFitTerminalKey(terminalKey) {
        if (!this.isTerminalKeyVisible(terminalKey)) {
            return false;
        }
        // Hidden pages and collapsed containers report transient layouts.
        // Fitting to them shrinks xterm until the next window resize event,
        // so keep the last measured size until a real layout is available.
        if (typeof document !== 'undefined' && document.hidden === true) {
            return false;
        }
        const container = this.terminals[terminalKey].element?.parentElement;
        if (container && typeof container.getBoundingClientRect === 'function') {
            if (container.isConnected === false) {
                return false;
            }
            const rect = container.getBoundingClientRect();
            if (!(rect.width > 0 && rect.height > 0)) {
                return false;
            }
        }
        return true;
    },

    fitTerminal(sessionId) {
        const terminalKeys = this.sessionTerminals[sessionId] || [];
        terminalKeys.forEach(key => {
            if (!this.canFitTerminalKey(key)) {
                return;
            }
            const fitAddon = this.fitAddons[key];
            if (fitAddon) {
                try {
                    fitAddon.fit();
                } catch {
                    console.error('Error fitting terminal');
                }
            }
        });
    },

    hasVisibleTerminal(sessionId) {
        const terminalKeys = this.sessionTerminals[sessionId] || [];
        return terminalKeys.some(key => this.isTerminalKeyVisible(key));
    },

    getVisibleTerminalSize(sessionId) {
        const terminalKeys = this.sessionTerminals[sessionId] || [];
        for (const key of terminalKeys) {
            const terminal = this.terminals[key];
            if (terminal && this.isTerminalKeyVisible(key)) {
                return { rows: terminal.rows, cols: terminal.cols };
            }
        }
        return null;
    },

    fitAndSyncVisibleTerminals({
        socket,
        isConnected = () => true,
        force = false,
    } = {}) {
        const synchronized = [];
        Object.keys(this.sessionTerminals).forEach(sessionId => {
            if (!isConnected(sessionId) || !this.hasVisibleTerminal(sessionId)) {
                return;
            }
            this.fitTerminal(sessionId);
            const size = this.getVisibleTerminalSize(sessionId);
            const previous = this.syncedSizes[sessionId];
            if (!size || (
                !force
                && previous?.rows === size.rows
                && previous?.cols === size.cols
            )) {
                return;
            }
            if (!socket?.emit || socket.connected === false) {
                return;
            }
            socket.emit('ssh_resize', {
                session_id: sessionId,
                rows: size.rows,
                cols: size.cols,
            });
            this.syncedSizes[sessionId] = { rows: size.rows, cols: size.cols };
            synchronized.push({ sessionId, rows: size.rows, cols: size.cols });
        });
        return synchronized;
    },

    clearSyncedSize(sessionId) {
        delete this.syncedSizes[sessionId];
    },

    destroyTerminal(sessionId) {
        const terminalKeys = this.sessionTerminals[sessionId] || [];
        terminalKeys.forEach(key => {
            this.destroyTerminalKey(key, sessionId);
        });
        delete this.sessionTerminals[sessionId];
        delete this.transcripts[sessionId];
        delete this.transcriptSizes[sessionId];
        delete this.sequencedOutput[sessionId];
        delete this.sequencedOutputSizes[sessionId];
        delete this.lastOutputSequences[sessionId];
        this.clearSyncedSize(sessionId);
    },

    queueBackgroundOutput(terminalKey, data, onWritten) {
        let batch = this.backgroundWrites[terminalKey];
        if (!batch) {
            batch = {chunks: [], callbacks: [], size: 0, timer: null};
            this.backgroundWrites[terminalKey] = batch;
            // Coalesce the current delivery burst, then let xterm parse it.
            // A frame-sized delay holds scarce server ACK slots even though
            // hidden terminals do not need to wait for a visual repaint.
            batch.timer = setTimeout(() => this.flushBackgroundOutput(terminalKey), 0);
        }
        batch.chunks.push(data);
        batch.callbacks.push(onWritten);
        batch.size += data.length;
        if (batch.size >= this.maxBackgroundWriteSize
                || batch.chunks.length >= this.maxBackgroundWriteEvents) {
            this.flushBackgroundOutput(terminalKey);
        }
    },

    clearBackgroundOutput(terminalKey) {
        const batch = this.backgroundWrites[terminalKey];
        if (!batch) return null;
        clearTimeout(batch.timer);
        delete this.backgroundWrites[terminalKey];
        return batch;
    },

    flushBackgroundOutput(terminalKey) {
        const batch = this.clearBackgroundOutput(terminalKey);
        if (!batch) return;
        const accepted = () => batch.callbacks.forEach(callback => callback?.());
        const terminal = this.terminals[terminalKey];
        if (!terminal) {
            accepted();
            return;
        }
        // Parse every byte in order: bounded raw history cannot reconstruct
        // terminal modes or a partially received control sequence. Hidden
        // panes batch parser work and avoid scroll/layout work, but ACK only
        // once xterm consumes the batch, retaining server-side backpressure.
        try {
            this.writeToTerminalWithScroll(
                terminal, batch.chunks.join(''), accepted,
                this.isTerminalKeyVisible(terminalKey),
            );
        } catch (error) {
            accepted();
            throw error;
        }
    },

    resumeVisibleOutput(sessionId) {
        (this.sessionTerminals[sessionId] || []).forEach(key => {
            if (this.isTerminalKeyVisible(key)) this.flushBackgroundOutput(key);
        });
    },

    repaintVisibleTerminal(sessionId) {
        const repaint = () => {
            (this.sessionTerminals[sessionId] || []).forEach(key => {
                const terminal = this.terminals[key];
                if (!terminal || !this.isTerminalKeyVisible(key)) {
                    return;
                }
                try {
                    if (typeof terminal.refresh === 'function') {
                        terminal.refresh(0, terminal.rows - 1);
                    }
                } catch {
                    // A repaint must never break tab switching.
                }
            });
        };
        // The pane move + fit run before layout settles, so an idle session
        // with no new output keeps a stale blank canvas. Repaint behind a
        // double rAF like attachTerminal does, once layout is final.
        if (typeof requestAnimationFrame === 'function') {
            requestAnimationFrame(() => requestAnimationFrame(repaint));
        } else {
            setTimeout(repaint, 0);
        }
    },

    connectedSyncOptions() {
        return {
            socket: window.socket,
            isConnected: sessionId => typeof SessionManager !== 'undefined'
                && Boolean(SessionManager.getSession(sessionId)?.connected),
        };
    },

    scheduleLayoutSync({force = false} = {}) {
        // Layout changes arrive in bursts (container observers, window and
        // viewport resizes). Refit and send the PTY size once they settle so
        // the local xterm grid and the remote PTY never drift apart.
        this.layoutSyncForce = this.layoutSyncForce || force;
        clearTimeout(this.layoutSyncTimer);
        this.layoutSyncTimer = setTimeout(() => {
            const forceSync = this.layoutSyncForce;
            this.layoutSyncTimer = null;
            this.layoutSyncForce = false;
            this.fitAndSyncVisibleTerminals({
                ...this.connectedSyncOptions(),
                force: forceSync,
            });
        }, this.layoutSyncDelay);
    },

    observeContainerResize(container, terminalKey) {
        this.resizeObserverDisposers[terminalKey]?.();
        delete this.resizeObserverDisposers[terminalKey];
        const ResizeObserverCtor = window.ResizeObserver;
        if (typeof ResizeObserverCtor !== 'function' || !container) {
            return;
        }
        // A container can recover from a collapsed layout without any window
        // resize event, e.g. after a tab switch or a restored window.
        const observer = new ResizeObserverCtor(() => this.scheduleLayoutSync());
        observer.observe(container);
        this.resizeObserverDisposers[terminalKey] = () => observer.disconnect();
    },

    scheduleFitAndSyncVisibleTerminals(options = {}) {
        // A tab may change again before this pass runs. Use the latest target
        // and transport without postponing the already scheduled layout pass.
        this.pendingFitSyncOptions = {...options};
        if (this.fitSyncTimer !== null) {
            return;
        }
        // Cold restore assigns many panes in one burst; coalesce the forced
        // fit pass so N sessions pay one layout round instead of N.
        this.fitSyncTimer = setTimeout(() => {
            const latestOptions = this.pendingFitSyncOptions;
            this.pendingFitSyncOptions = null;
            this.fitSyncTimer = null;
            this.fitAndSyncVisibleTerminals({force: true, ...latestOptions});
        }, 120);
    },

    setupTouchScroll(container, terminal) {
        const surface = terminal.element || container.querySelector?.('.xterm') || container;
        if (!surface?.addEventListener) return () => {};

        let pointerId = null;
        let lastX = 0;
        let lastY = 0;
        let verticalGesture = false;
        let scrollRemainder = 0;

        const shouldForwardWheel = () => {
            const mouseTrackingMode = terminal.modes?.mouseTrackingMode || 'none';
            const activeBufferType = terminal.buffer?.active?.type || 'normal';
            return mouseTrackingMode !== 'none' || activeBufferType === 'alternate';
        };

        const getLineHeight = () => {
            const renderedHeight = Number(
                terminal._core?._renderService?.dimensions?.css?.cell?.height,
            );
            if (Number.isFinite(renderedHeight) && renderedHeight > 0) {
                return renderedHeight;
            }
            const fontSize = Number(terminal.options?.fontSize);
            return Number.isFinite(fontSize) && fontSize > 0
                ? Math.max(8, fontSize * 1.2)
                : 16;
        };

        const reset = event => {
            if (pointerId === null || (
                event?.pointerId !== undefined && event.pointerId !== pointerId
            )) return;
            try {
                surface.releasePointerCapture?.(pointerId);
            } catch {
                // The pointer may already be gone; the gesture state still resets.
            }
            pointerId = null;
            verticalGesture = false;
            scrollRemainder = 0;
        };

        const pointerDown = event => {
            if (event.pointerType !== 'touch') return;
            pointerId = event.pointerId;
            lastX = event.clientX;
            lastY = event.clientY;
            verticalGesture = false;
            scrollRemainder = 0;
            try {
                surface.setPointerCapture?.(pointerId);
            } catch {
                // Synthetic and older browser pointer events may not be capturable.
            }
        };

        const pointerMove = event => {
            if (pointerId === null || event.pointerId !== pointerId) return;
            const deltaX = event.clientX - lastX;
            const deltaY = lastY - event.clientY;
            lastX = event.clientX;
            lastY = event.clientY;
            if (!verticalGesture) {
                if (Math.abs(deltaY) < 3 || Math.abs(deltaY) <= Math.abs(deltaX)) return;
                verticalGesture = true;
            }

            if (shouldForwardWheel()) {
                // Full-screen applications consume wheel input themselves. Keep the
                // pointer coordinates so tmux/Vim mouse tracking receives the gesture.
                const WheelConstructor = window.WheelEvent || globalThis.WheelEvent;
                if (typeof WheelConstructor !== 'function') return;
                const wheelEvent = new WheelConstructor('wheel', {
                    bubbles: true,
                    cancelable: true,
                    composed: true,
                    deltaMode: 0,
                    deltaX: 0,
                    deltaY,
                    clientX: event.clientX,
                    clientY: event.clientY,
                });
                surface.dispatchEvent(wheelEvent);
            } else {
                // Synthetic wheel events do not perform the browser's native scroll
                // default action, so normal xterm scrollback must move explicitly.
                scrollRemainder += deltaY;
                const lineHeight = getLineHeight();
                const lines = scrollRemainder < 0
                    ? Math.ceil(scrollRemainder / lineHeight)
                    : Math.floor(scrollRemainder / lineHeight);
                if (lines !== 0) {
                    terminal.scrollLines(lines);
                    scrollRemainder -= lines * lineHeight;
                }
            }
            event.preventDefault?.();
        };

        surface.addEventListener('pointerdown', pointerDown);
        surface.addEventListener('pointermove', pointerMove, {passive: false});
        surface.addEventListener('pointerup', reset);
        surface.addEventListener('pointercancel', reset);

        return () => {
            surface.removeEventListener('pointerdown', pointerDown);
            surface.removeEventListener('pointermove', pointerMove, {passive: false});
            surface.removeEventListener('pointerup', reset);
            surface.removeEventListener('pointercancel', reset);
        };
    },

    setupScrollbar(container, terminal, terminalKey) {
        this.scrollbarDisposers[terminalKey]?.();

        // Create a pointer-capable scrollbar overlay on the right side.
        const scrollbar = document.createElement('div');
        scrollbar.className = 'terminal-scrollbar';
        scrollbar.innerHTML = trustedHTML('<div class="terminal-scrollbar-thumb"></div>');
        container.style.position = 'relative';
        container.appendChild(scrollbar);

        const thumb = scrollbar.querySelector('.terminal-scrollbar-thumb');
        let isDragging = false;
        let dragPointerId = null;
        let startY = 0;
        let startScroll = 0;

        const updateScrollbar = () => {
            if (!this.isTerminalKeyVisible(terminalKey)) return;
            const buffer = terminal.buffer.active;
            const totalLines = buffer.length;
            const viewportHeight = terminal.rows;
            const scrollPos = buffer.viewportY;
            const maxScroll = totalLines - viewportHeight;

            if (maxScroll <= 0) {
                scrollbar.style.display = 'none';
                return;
            }
            scrollbar.style.display = 'block';

            const trackHeight = scrollbar.clientHeight;
            const thumbHeight = Math.max(30, (viewportHeight / totalLines) * trackHeight);
            const thumbTop = (scrollPos / maxScroll) * (trackHeight - thumbHeight);

            thumb.style.height = `${thumbHeight}px`;
            thumb.style.top = `${thumbTop}px`;
        };

        // xterm emits onScroll for every line output moves the viewport, and
        // each update reads layout. Coalesce bursts into one update per frame;
        // the thumb is only painted at the next frame anyway.
        let scheduledFrame = null;
        const scheduleScrollbarUpdate = () => {
            if (typeof requestAnimationFrame !== 'function') {
                updateScrollbar();
                return;
            }
            if (scheduledFrame !== null) return;
            scheduledFrame = requestAnimationFrame(() => {
                scheduledFrame = null;
                updateScrollbar();
            });
        };
        const scrollDisposable = terminal.onScroll(scheduleScrollbarUpdate);
        const resizeDisposable = terminal.onResize(scheduleScrollbarUpdate);

        // Also update periodically for output-driven changes. Hidden panes
        // skip DOM reads/writes here; scroll/resize events still refresh the
        // thumb on the next visible interaction.
        const intervalId = setInterval(() => {
            if (!this.terminals[terminalKey]) {
                clearInterval(intervalId);
                return;
            }
            if (!this.isTerminalKeyVisible(terminalKey)) {
                return;
            }
            updateScrollbar();
        }, 500);

        // Drag the thumb with mouse, pen, or touch.
        const pointerDown = event => {
            if (event.button !== undefined && event.button !== 0) return;
            isDragging = true;
            dragPointerId = event.pointerId ?? 'mouse';
            startY = event.clientY;
            startScroll = terminal.buffer.active.viewportY;
            thumb.setPointerCapture?.(event.pointerId);
            event.preventDefault?.();
            event.stopPropagation?.();
        };

        const pointerMove = event => {
            if (!isDragging || (
                event.pointerId !== undefined && event.pointerId !== dragPointerId
            )) return;
            const buffer = terminal.buffer.active;
            const totalLines = buffer.length;
            const maxScroll = totalLines - terminal.rows;
            const trackHeight = scrollbar.clientHeight;
            const thumbHeight = Math.max(30, (terminal.rows / totalLines) * trackHeight);
            const usableTrack = Math.max(1, trackHeight - thumbHeight);
            const deltaY = event.clientY - startY;
            const scrollDelta = (deltaY / usableTrack) * maxScroll;
            const newScroll = Math.max(0, Math.min(maxScroll, Math.round(startScroll + scrollDelta)));
            const currentScroll = buffer.viewportY;
            terminal.scrollLines(newScroll - currentScroll);
            event.preventDefault?.();
        };

        const pointerUp = event => {
            if (!isDragging || (
                event?.pointerId !== undefined && event.pointerId !== dragPointerId
            )) return;
            try {
                thumb.releasePointerCapture?.(event?.pointerId);
            } catch {
                // The pointer may already be gone; the drag still ends.
            }
            isDragging = false;
            dragPointerId = null;
        };

        // Tapping or clicking the track jumps to that position.
        const trackPointerDown = event => {
            if (event.target === thumb) return;
            if (event.button !== undefined && event.button !== 0) return;
            const rect = scrollbar.getBoundingClientRect();
            const clickY = event.clientY - rect.top;
            const trackHeight = rect.height;
            const buffer = terminal.buffer.active;
            const maxScroll = Math.max(0, buffer.length - terminal.rows);
            const targetScroll = Math.round((clickY / trackHeight) * maxScroll);
            const currentScroll = buffer.viewportY;
            terminal.scrollLines(targetScroll - currentScroll);
            event.preventDefault?.();
        };

        thumb.addEventListener('pointerdown', pointerDown);
        thumb.addEventListener('pointermove', pointerMove, {passive: false});
        thumb.addEventListener('pointerup', pointerUp);
        thumb.addEventListener('pointercancel', pointerUp);
        scrollbar.addEventListener('pointerdown', trackPointerDown);

        const disposeTouchScroll = this.setupTouchScroll(container, terminal);
        const dispose = () => {
            clearInterval(intervalId);
            if (scheduledFrame !== null && typeof cancelAnimationFrame === 'function') {
                cancelAnimationFrame(scheduledFrame);
            }
            scheduledFrame = null;
            scrollDisposable?.dispose?.();
            resizeDisposable?.dispose?.();
            disposeTouchScroll?.();
            thumb.removeEventListener('pointerdown', pointerDown);
            thumb.removeEventListener('pointermove', pointerMove, {passive: false});
            thumb.removeEventListener('pointerup', pointerUp);
            thumb.removeEventListener('pointercancel', pointerUp);
            scrollbar.removeEventListener('pointerdown', trackPointerDown);
            scrollbar.remove?.();
            if (this.scrollbarDisposers[terminalKey] === dispose) {
                delete this.scrollbarDisposers[terminalKey];
            }
        };
        this.scrollbarDisposers[terminalKey] = dispose;

        updateScrollbar();
        return dispose;
    },

    destroyTerminalKey(terminalKey, sessionId) {
        this.clearBackgroundOutput(terminalKey);
        const terminal = this.terminals[terminalKey];
        (this.pendingOutput[terminalKey] || []).forEach(entry => {
            entry.onWritten?.();
        });
        (this.terminalWriteCallbacks[terminalKey] || new Set()).forEach(
            callback => callback()
        );
        this.cancelDeferredReplay(terminalKey);
        this.scrollbarDisposers[terminalKey]?.();
        this.resizeObserverDisposers[terminalKey]?.();
        this.compositionDisposers[terminalKey]?.();
        this.clipboardDisposers[terminalKey]?.dispose?.();
        this.directorySyncDisposers[terminalKey]?.dispose?.();
        while ((this.directorySyncReplayDepths[terminalKey] || 0) > 0) {
            this.endDirectorySyncReplay(sessionId, terminalKey);
        }
        if (terminal) {
            terminal.dispose();
        }
        delete this.terminals[terminalKey];
        delete this.replayWriteDepths[terminalKey];
        delete this.fitAddons[terminalKey];
        delete this.searchAddons[terminalKey];
        delete this.terminalReady[terminalKey];
        delete this.pendingOutput[terminalKey];
        delete this.pendingOutputSizes[terminalKey];
        delete this.compositionDisposers[terminalKey];
        delete this.resizeObserverDisposers[terminalKey];
        delete this.clipboardDisposers[terminalKey];
        delete this.terminalWriteCallbacks[terminalKey];
        delete this.osc52ClipboardAllowed[terminalKey];
        delete this.herdrMouseMenus[terminalKey];
        delete this.directorySyncReplayDepths[terminalKey];
        delete this.directorySyncDisposers[terminalKey];

        if (sessionId && this.sessionTerminals[sessionId]) {
            this.sessionTerminals[sessionId] = this.sessionTerminals[sessionId].filter(key => key !== terminalKey);

        }
    },

    clear(sessionId) {
        const terminal = this.terminals[sessionId];
        if (terminal) {
            terminal.clear();
        }
    },

    setupInputHandler(sessionId, callback) {
        const terminalKeys = this.sessionTerminals[sessionId] || [];
        terminalKeys.forEach(key => {
            this.setupInputHandlerForTerminal(key, callback);
        });
    },

    setupInputHandlerForTerminal(terminalKey, callback) {
        const terminal = this.terminals[terminalKey];
        if (terminal) {
            terminal.onData(data => {
                if (this.isReplayWriting(terminalKey)) {
                    data = this.stripTerminalReports(data);
                    if (!data) return;
                }
                callback(data);
            });
        }
    },

    fitAllTerminals() {
        Object.keys(this.sessionTerminals).forEach(sessionId => {
            this.fitTerminal(sessionId);
        });
    },

    applyThemeToTerminal(sessionId) {
        const terminalKeys = this.sessionTerminals[sessionId] || [];
        const appearance = this.getAppearance();
        terminalKeys.forEach(key => {
            const terminal = this.terminals[key];
            if (!terminal) {
                return;
            }
            Object.assign(terminal.options, appearance.options, {screenReaderMode: this.isScreenReaderMode()});
            terminal.refresh(0, terminal.rows - 1);
        });
    },

    // xterm measures the cell size only when fontFamily or fontSize changes.
    // After a face of the current family has loaded, set another value and
    // restore it, so the cells are measured with that face. The PTY is
    // resized only when the fitted size really changes.
    refreshFontMetrics() {
        Object.values(this.terminals).forEach(terminal => {
            const family = terminal.options.fontFamily;
            terminal.options.fontFamily = `${family}, monospace`;
            terminal.options.fontFamily = family;
        });
        requestAnimationFrame(() => {
            this.fitAndSyncVisibleTerminals(this.connectedSyncOptions());
        });
    },

    applyThemeToAll() {
        requestAnimationFrame(() => {
            this.updateAppearanceSurface();
            Object.keys(this.sessionTerminals).forEach(sessionId => {
                this.applyThemeToTerminal(sessionId);
            });
            // xterm updates measured cell dimensions on its next render frame.
            // Fitting immediately after font/spacing changes uses stale metrics
            // and leaves full-screen applications with the old server PTY size.
            requestAnimationFrame(() => {
                this.fitAndSyncVisibleTerminals({
                    ...this.connectedSyncOptions(),
                    force: true,
                });
            });
        });
    },

    findNext(sessionId, searchTerm, options = {}) {
        const terminalKeys = this.sessionTerminals[sessionId] || [];
        if (terminalKeys.length === 0) return false;

        const searchAddon = this.searchAddons[terminalKeys[0]];
        if (!searchAddon) return false;

        return searchAddon.findNext(searchTerm, {
            caseSensitive: options.caseSensitive || false,
            wholeWord: options.wholeWord || false,
            regex: options.regex || false,
            incremental: options.incremental !== false
        });
    },

    findPrevious(sessionId, searchTerm, options = {}) {
        const terminalKeys = this.sessionTerminals[sessionId] || [];
        if (terminalKeys.length === 0) return false;

        const searchAddon = this.searchAddons[terminalKeys[0]];
        if (!searchAddon) return false;

        return searchAddon.findPrevious(searchTerm, {
            caseSensitive: options.caseSensitive || false,
            wholeWord: options.wholeWord || false,
            regex: options.regex || false
        });
    },

    clearSearch(sessionId) {
        const terminalKeys = this.sessionTerminals[sessionId] || [];
        if (terminalKeys.length === 0) return;

        const searchAddon = this.searchAddons[terminalKeys[0]];
        if (searchAddon) {
            searchAddon.clearDecorations();
        }
    },

    hasSearchSupport() {
        return typeof SearchAddon !== 'undefined';
    },

    updateFontSize(newSize) {
        Object.values(this.terminals).forEach(terminal => {
            if (terminal) {
                terminal.options.fontSize = newSize;
            }
        });
        this.fitAllTerminals();
    },

    handleOrientationChange() {
        const newFontSize = this.getAppearance().options.fontSize;
        this.updateFontSize(newFontSize);
        this.scheduleLayoutSync();
    }
};

window.TerminalManager = TerminalManager;

window.addEventListener('resize', () => {
    TerminalManager.scheduleLayoutSync();
});

window.document?.addEventListener?.('visibilitychange', () => {
    if (!window.document.hidden) {
        TerminalManager.scheduleLayoutSync();
    }
});

window.addEventListener('orientationchange', () => {
    TerminalManager.handleOrientationChange();
});

if (window.visualViewport) {
    let keyboardVisible = false;

    window.visualViewport.addEventListener('resize', () => {
        const currentHeight = window.visualViewport.height;
        const newKeyboardVisible = TerminalManager.isVirtualKeyboardVisible(
            currentHeight,
            window.innerHeight,
        );

        if (newKeyboardVisible !== keyboardVisible) {
            keyboardVisible = newKeyboardVisible;
            const notepadFocused = document.activeElement?.id === 'sessionNotepad';
            document.body.classList.toggle('keyboard-open', keyboardVisible);
            document.body.classList.toggle('notepad-focused', keyboardVisible && notepadFocused);

            TerminalManager.scheduleLayoutSync();
        }
    });
}
