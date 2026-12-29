(function (root, factory) {
    const api = factory(root);
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root?.document) root.AuthSessionGuard = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function (root) {
    'use strict';

    const FIVE_MINUTES = 5 * 60 * 1000;
    const ONE_MINUTE = 60 * 1000;
    const RESTORE_TTL = 30 * 60 * 1000;
    const LEGACY_STORAGE_KEY = 'webssh:auth-session-return';
    const STORAGE_KEY_PREFIX = `${LEGACY_STORAGE_KEY}:`;
    const SIGNED_OUT_KEY = 'webssh:signed-out';
    const EXTENDED_KEY = 'webssh:session-extended';
    let started = null;
    let dismissWarning = null;

    /** Tell other open tabs that this browser signed out, so they leave instead of failing requests. */
    function markSignedOut(browserWindow = root) {
        try { browserWindow.localStorage?.setItem(SIGNED_OUT_KEY, String(Date.now())); } catch { /* optional storage */ }
    }

    function watchSignOut(browserWindow, onSignedOut) {
        browserWindow.addEventListener?.('storage', event => {
            if (event.key === SIGNED_OUT_KEY && event.newValue && !browserWindow.authSessionRedirectPending) onSignedOut();
        });
    }

    function getSessionManager(browserWindow) {
        // Classic scripts expose this const as a global lexical binding, not
        // a window property. Alternate windows/tests can supply their own manager.
        return browserWindow.SessionManager
            || (browserWindow === root && typeof SessionManager !== 'undefined' ? SessionManager : null);
    }

    function accountScope(browserDocument) {
        return String(browserDocument?.body?.dataset?.connectionHistoryScope || '').trim();
    }

    function storageKey(scope) {
        return scope ? `${STORAGE_KEY_PREFIX}${scope}` : null;
    }

    function pruneRestoreStorage(storage, keepKey) {
        try {
            storage?.removeItem(LEGACY_STORAGE_KEY);
            for (let index = Number(storage?.length) - 1; index >= 0; index -= 1) {
                const key = storage.key(index);
                if (key !== keepKey && key?.startsWith(STORAGE_KEY_PREFIX)) {
                    storage.removeItem(key);
                }
            }
        } catch {
            // Storage cleanup must not affect authentication expiry.
        }
    }

    function readRestore(storage, now = Date.now(), scope = '') {
        const key = storageKey(scope);
        pruneRestoreStorage(storage, key);
        if (!key) return null;
        try {
            const value = JSON.parse(storage?.getItem(key) || 'null');
            if (!value || value.accountScope !== scope || !Number.isFinite(value.savedAt)
                    || value.savedAt > now + ONE_MINUTE
                    || now - value.savedAt > RESTORE_TTL) return null;
            return value;
        } catch {
            return null;
        }
    }

    function saveRestore(
        browserWindow,
        browserDocument,
        storage,
        now = Date.now(),
        scope = accountScope(browserDocument),
    ) {
        const key = storageKey(scope);
        pruneRestoreStorage(storage, key);
        const note = browserDocument.getElementById('sessionNotepad');
        const sessionManager = getSessionManager(browserWindow);
        const layout = sessionManager?.layout;
        const windowMode = layout === 'windows';
        const sessionId = sessionManager?.getActiveSession?.() || null;
        const assignments = sessionManager?.paneAssignments;
        const noteRevision = browserWindow.notepadController?.revision?.();
        const state = {
            accountScope: scope,
            savedAt: now,
            path: `${browserWindow.location.pathname}${browserWindow.location.search}${browserWindow.location.hash}`,
            sessionId,
            primaryView: browserDocument.body?.dataset?.primaryWorkspace || 'workspaces',
            activeContext: browserWindow.workspaceLayoutController?.getState?.().activeContext || null,
            noteDraft: browserWindow.notepadController?.hasUnsaved?.() ? note?.value : null,
            ...(Number.isInteger(noteRevision) ? {noteRevision} : {}),
            // Older clients read these fields on rollback. Keep a usable split
            // fallback; window geometry is already stored separately per session.
            layout: windowMode ? 1 : layout || null,
            ...(windowMode ? {windowMode: true} : {}),
            paneAssignments: Array.isArray(assignments)
                ? windowMode ? [sessionId || assignments.find(Boolean) || null] : assignments.slice(0, 4)
                : [],
            commandDrafts: Array.from(
                browserWindow.SessionCommandLauncher?.parameterDrafts?.entries?.() || [],
            ).filter(([key, value]) => (
                typeof key === 'string' && typeof value === 'string' && value.length <= 4096
            )).slice(0, 100),
        };
        try {
            if (key) storage?.setItem(key, JSON.stringify(state));
        } catch {
            // Session storage is optional; expiry still proceeds safely.
        }
        return state;
    }

    function restore(browserWindow, browserDocument, storage, scope = accountScope(browserDocument)) {
        const key = storageKey(scope);
        const state = readRestore(storage, Date.now(), scope);
        if (!state) return false;
        const sessionManager = getSessionManager(browserWindow);
        try { storage?.removeItem(key); } catch { /* optional storage */ }
        if (typeof state.noteDraft === 'string') {
            const note = browserDocument.getElementById('sessionNotepad');
            if (note) {
                note.value = state.noteDraft;
                browserWindow.notepadController?.resume?.(state.noteRevision);
                note.dispatchEvent(new browserWindow.Event('input', { bubbles: true }));
            }
        }
        if (Array.isArray(state.commandDrafts) && browserWindow.SessionCommandLauncher) {
            browserWindow.SessionCommandLauncher.parameterDrafts = new Map(
                state.commandDrafts.filter(entry => Array.isArray(entry) && entry.length === 2),
            );
        }
        if (typeof state.path === 'string' && state.path.startsWith('/')
                && !state.path.startsWith('//')) {
            browserWindow.history?.replaceState?.(null, '', state.path);
        }
        let attempts = 0;
        let uiRestored = false;
        let applying = false;
        // Also accept records written before the split-compatible format.
        const hasWorkspaceContext = Boolean(state.sessionId)
            || (Array.isArray(state.paneAssignments) && state.paneAssignments.some(Boolean))
            || typeof state.noteDraft === 'string'
            || (Array.isArray(state.commandDrafts) && state.commandDrafts.length > 0);
        const windowMode = state.windowMode === true || state.layout === 'windows';
        const layout = windowMode ? 'windows' : state.layout;
        const apply = () => {
            if (applying) return false;
            applying = true;
            try {
                attempts += 1;
                if ([1, 2, 4, 'windows'].includes(layout) && sessionManager?.setSplitLayout) {
                    sessionManager.setSplitLayout(layout);
                }
                if (!windowMode && Array.isArray(state.paneAssignments)) {
                    state.paneAssignments.forEach((sessionId, paneIndex) => {
                        if (sessionId && sessionManager?.getSession?.(sessionId)) {
                            sessionManager.assignSessionToPane?.(sessionId, paneIndex);
                        }
                    });
                }
                if (state.sessionId && sessionManager?.getSession?.(state.sessionId)) {
                    sessionManager.switchSession(state.sessionId);
                }
                if (!uiRestored) {
                    if (state.primaryView === 'overview'
                            || ((!state.primaryView || state.primaryView === 'workspaces') && !hasWorkspaceContext)) {
                        browserDocument.getElementById('overviewNavBtn')?.click();
                    }
                    else if (state.primaryView === 'files') browserDocument.getElementById('fileTransferBtn')?.click();
                    else if (state.primaryView === 'hosts') browserDocument.getElementById('manageProfilesBtn')?.click();
                    else if (state.primaryView === 'commands') browserDocument.getElementById('commandLibraryBtn')?.click();
                    else browserWindow.primaryWorkspaceController?.showWorkspaces?.();
                    if (state.activeContext) {
                        browserWindow.workspaceLayoutController?.openContext?.(state.activeContext, 'restore');
                    }
                    uiRestored = true;
                }
                return !state.sessionId || Boolean(sessionManager?.getSession?.(state.sessionId));
            } finally {
                applying = false;
            }
        };
        const restored = apply();
        const socket = browserWindow.socket;
        if (socket?.on && socket.connected !== true) {
            // The server emits connected/success after all restoration events.
            // Select the saved session after the batch, so later arrivals cannot
            // replace its focus or split assignment. No SSH protocol change.
            const onConnected = data => {
                if (data?.status !== 'success') return;
                socket.off?.('connected', onConnected);
                apply();
            };
            socket.on('connected', onConnected);
        } else if (!restored) {
            const listener = () => {
                if (apply() || attempts >= 20) {
                    browserWindow.removeEventListener('session-workspace-change', listener);
                }
            };
            browserWindow.addEventListener('session-workspace-change', listener);
        }
        return true;
    }

    function create(options = {}) {
        const browserWindow = options.window || root;
        const browserDocument = options.document || browserWindow.document;
        let storage = options.storage || null;
        if (!storage) {
            try { storage = browserWindow.sessionStorage; } catch { storage = null; }
        }
        const now = options.now || Date.now;
        const scope = String(options.accountScope
            ?? accountScope(browserDocument)).trim();
        const setTimer = options.setTimeout || browserWindow.setTimeout.bind(browserWindow);
        const clearTimer = options.clearTimeout || browserWindow.clearTimeout?.bind(browserWindow) || (() => {});
        const request = options.fetch || browserWindow.fetch?.bind(browserWindow);
        const expiresAt = Number(options.expiresAt
            ?? browserDocument.body?.dataset?.authSessionExpiresAt);
        const initialNow = now();
        const suppliedServerNow = Number(options.serverNow
            ?? browserDocument.body?.dataset?.authServerNow);
        const serverNow = Number.isFinite(suppliedServerNow)
            ? suppliedServerNow
            : initialNow;
        let deadline = initialNow + Math.max(0, expiresAt - serverNow);
        let warningLevel = 0;
        let timer = null;
        let extending = false;

        function message(level) {
            const key = level === 2 ? 'authSession.expiringOne' : 'authSession.expiringFive';
            const fallback = level === 2
                ? 'Your WebSSH sign-in expires in less than one minute. This is separate from the SSH idle timeout. You will return to this workspace after signing in again.'
                : 'Your WebSSH sign-in expires in five minutes. This is separate from the SSH idle timeout; current workspace context will be restored after sign-in.';
            const translated = browserWindow.i18n?.t?.(key);
            return translated && translated !== key ? translated : fallback;
        }

        function text(key, fallback) {
            const translated = browserWindow.i18n?.t?.(key);
            return translated && translated !== key ? translated : fallback;
        }

        function showWarning(level) {
            if (warningLevel >= level) return;
            warningLevel = level;
            dismissWarning?.();
            // Closing the notice keeps the expiry; only the button asks the
            // server for more time. Terminal activity never extends a sign-in.
            dismissWarning = browserWindow.showNotification?.({
                message: message(level),
                type: level === 2 ? 'warning' : 'info',
                persistent: true,
                action: {
                    label: text('authSession.staySignedIn', 'Stay signed in'),
                    onClick() { extend(); },
                },
            }) || null;
        }

        // A new end from the server (this tab or another one) replaces the
        // deadline and starts the warnings over.
        function adopt(expiresAtMs, serverNowMs) {
            if (!Number.isFinite(expiresAtMs) || !Number.isFinite(serverNowMs)) return false;
            const next = now() + Math.max(0, expiresAtMs - serverNowMs);
            if (next <= deadline) return false;
            deadline = next;
            warningLevel = 0;
            dismissWarning?.();
            dismissWarning = null;
            if (timer !== null) clearTimer(timer);
            schedule();
            return true;
        }

        async function faultCode(response) {
            try {
                const body = await response.json();
                return typeof body?.code === 'string' ? body.code : '';
            } catch {
                return '';
            }
        }

        async function extend() {
            if (extending || typeof request !== 'function') return false;
            extending = true;
            try {
                const appRoot = String(browserWindow.APP_ROOT || '');
                const csrf = browserDocument.querySelector?.('meta[name="csrf-token"]')?.content || '';
                const response = await request(`${appRoot}/api/account/session/extend`, {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
                    body: '{}',
                });
                if (response.status === 401) {
                    expire();
                    return false;
                }
                if (!response.ok) {
                    const code = await faultCode(response);
                    // A sign-in that may not be extended at all, such as a
                    // recovery session: not "any further".
                    const notice = code === 'recovery_required'
                        ? text('authSession.extendNotAllowed', 'This sign-in cannot be extended. Sign in again when it ends.')
                        : code === 'csrf_expired'
                            ? text('common.pageExpired', 'This page expired. Reload it and try again.')
                            : null;
                    if (notice) {
                        browserWindow.showNotification?.({message: notice, type: 'warning', persistent: true});
                        return false;
                    }
                    throw new Error(`extend failed: ${response.status}`);
                }
                const data = await response.json();
                if (!data?.extended) {
                    browserWindow.showNotification?.({
                        message: text('authSession.extendRefused', 'This sign-in cannot be extended any further. Sign in again when it ends.'),
                        type: 'warning', persistent: true,
                    });
                    return false;
                }
                adopt(Number(data.expires_at_ms), Number(data.server_now_ms));
                try {
                    browserWindow.localStorage?.setItem(EXTENDED_KEY, JSON.stringify({
                        expiresAt: data.expires_at_ms, serverNow: data.server_now_ms, scope,
                    }));
                } catch { /* optional storage: other tabs then sign in again */ }
                browserWindow.showNotification?.(text('authSession.extended', 'You stay signed in.'), 'success');
                return true;
            } catch {
                browserWindow.showNotification?.({
                    message: text('authSession.extendFailed', 'The sign-in could not be extended. Check the connection and try again.'),
                    type: 'warning', persistent: true,
                });
                return false;
            } finally {
                extending = false;
            }
        }

        // Every tab of this account follows an extension made in one of them.
        browserWindow.addEventListener?.('storage', event => {
            if (event.key !== EXTENDED_KEY || !event.newValue) return;
            try {
                const value = JSON.parse(event.newValue);
                if (value?.scope === scope) adopt(Number(value.expiresAt), Number(value.serverNow));
            } catch { /* ignore malformed entries */ }
        });

        function expire() {
            saveRestore(browserWindow, browserDocument, storage, now(), scope);
            browserWindow.authSessionRedirectPending = true;
            const appRoot = String(browserWindow.APP_ROOT || '');
            const next = `${browserWindow.location.pathname}${browserWindow.location.search}`;
            browserWindow.location.assign(`${appRoot}/login?next=${encodeURIComponent(next)}`);
        }

        function schedule() {
            if (!Number.isFinite(deadline)) return false;
            const remaining = deadline - now();
            if (remaining <= 0) return expire();
            if (remaining <= ONE_MINUTE) showWarning(2);
            else if (remaining <= FIVE_MINUTES) showWarning(1);
            const nextDelay = remaining > FIVE_MINUTES
                ? remaining - FIVE_MINUTES
                : remaining > ONE_MINUTE ? remaining - ONE_MINUTE : remaining;
            timer = setTimer(schedule, Math.max(50, Math.min(nextDelay, 2147483647)));
            return timer;
        }

        return {
            schedule,
            expire,
            extend,
            restore: () => restore(browserWindow, browserDocument, storage, scope),
        };
    }

    function start() {
        if (started || !root?.document) return null;
        const guard = create();
        started = guard;
        guard.restore();
        guard.schedule();
        watchSignOut(root, guard.expire);
        return guard;
    }

    /** The server ended this login: go to the sign-in as on expiry. False when no guard runs on this page. */
    function sessionEnded() {
        if (!started) return false;
        if (!root.authSessionRedirectPending) started.expire();
        return true;
    }

    return { create, start, sessionEnded, readRestore, saveRestore, restore, markSignedOut, watchSignOut };
}));
