/* exported SessionManager */
const SessionManager = {
    socksLabel(session) {
        const name = window.SocksProxyManager?.getById(session.socksProxyId)?.name || '';
        return (window.i18n?.t('connection.socksProxyVia') || 'via SOCKS5 {name}').replace('{name}', () => name).trim();
    },
    endpointKey(host, port, username, guest = null) {
        if (guest) return 'guest:v1:' + JSON.stringify([host, String(port), username, guest]);
        return String(username).includes(':')
            ? 'gateway:v1:' + JSON.stringify([host, String(port), username])
            : `${host}:${port}:${username}`;
    },
    legacyDisplayNameStorageKey: 'sessionDisplayNames',
    displayNameStoragePrefix: 'sessionDisplayNames:',
    activeDisplayNameScopeKey: 'sessionDisplayNames:activeScope',
    sessions: {},
    activeSessionId: null,
    pendingConnections: {},
    layout: 1,
    paneAssignments: [],
    connectionLauncherSessions: new Map(),
    activePaneIndex: 0,
    confirmSessionClose: document.body?.dataset.confirmSessionClose === 'true',
    disconnectSessionAction: ['retry', 'close'].includes(
        document.body?.dataset.disconnectSessionAction
    ) ? document.body.dataset.disconnectSessionAction : 'retry',
    detachAckTimeoutMs: 10000,
    tmuxProbeTimeoutMs: 2000,
    // What closing a tab with a persistent tmux session does: ask, detach
    // (tmux keeps running) or end. Detached sessions wait under Resume.
    tmuxCloseAction: ['ask', 'detach', 'end'].includes(
        document.body?.dataset.tmuxCloseAction
    ) ? document.body.dataset.tmuxCloseAction : 'ask',
    detachedSessions: {},
    takenOffers: new Map(), // by request id of the attempt that resumes them
    signInAttempts: new Map(), // sign-in of a running attempt, by request id
    refusedSignIns: new Set(), // refused by the host; the form offers another one
    reconnectNotice: null, // {requestId, dismiss} of the running direct reconnect
    dismissRefusalNotice: null, // gives way to the form, which names the reason itself
    windowMode: false,
    windowModePreferred: false,
    windowDesktop: null,
    windowCompactMedia: null,
    windowSyncTimer: null,
    maxWindows: 16,
    windowModeStorageKey: 'webssh.workspace.windowMode',
    windowLayoutStoragePrefix: 'webssh.workspace.windows:',

    init() {
        this.initializeDisplayNameStorage();
        if (window.socket) {
            window.socket.on('ssh_session_restored', (data) => {
                this.restoreSession(data);
            });
            window.socket.on('persistent_session_available', data => this.offerPersistentSession(data));
        }
        this.ensureTerminalGrid();
        this.setSplitLayout(1);
        this.initWindowMode();
        this.initTabScrollAffordances();
        window.SessionTabKeys?.install(this.getSessionTabsElement());
        window.addEventListener('languageChanged', () => {
            this.refreshEmptyPanes();
            this.refreshSessionIdentity();
            this.refreshPostQuantumLabels();
        });
        const sessionBar = document.getElementById('sessionBar');
        if (sessionBar) {
            sessionBar.classList.remove('hidden');
        }
        this.updateSessionMeta(null);
    },

    displayNameScope() {
        return String(document.body?.dataset.connectionHistoryScope || '').trim();
    },

    displayNameStorageKey() {
        const scope = this.displayNameScope();
        return scope ? `${this.displayNameStoragePrefix}${scope}` : null;
    },

    initializeDisplayNameStorage() {
        try {
            localStorage.removeItem(this.legacyDisplayNameStorageKey);
            localStorage.removeItem(this.activeDisplayNameScopeKey);
        } catch {
            // Session aliases are optional when browser storage is unavailable.
        }
    },

    readDisplayNames() {
        const key = this.displayNameStorageKey();
        if (!key) return {};
        try {
            const value = JSON.parse(localStorage.getItem(key) || '{}');
            return value && typeof value === 'object' && !Array.isArray(value)
                ? value
                : {};
        } catch {
            return {};
        }
    },

    writeDisplayNames(value) {
        const key = this.displayNameStorageKey();
        if (!key) return;
        try {
            localStorage.setItem(key, JSON.stringify(value));
        } catch {
            console.error('Failed to save session display name');
        }
    },

    clearScopedBrowserStorage() {
        try {
            localStorage.removeItem(this.legacyDisplayNameStorageKey);
            localStorage.removeItem(this.activeDisplayNameScopeKey);
        } catch {
            // Logout must continue even when browser storage is unavailable.
        }
    },

    restoreSession(data) {
        const sessionId = data.session_id;

        if (this.sessions[sessionId]) {
            TerminalManager.resyncRestoredOutput(
                sessionId,
                data.buffered_output,
                data.output_sequence,
            );
            if (data.file_source) this.sessions[sessionId].fileSource = data.file_source;
            this.updateSessionStatus(sessionId, 'connected');
            return;
        }

        const sessionData = {
            session_id: sessionId,
            host: data.host,
            port: data.port,
            username: data.username,
            auth_type: data.auth_type,
            via_jump: data.via_jump,
            jump_host_id: data.jump_host_id,
            via_socks: data.via_socks,
            socks_proxy_id: data.socks_proxy_id,
            profile_id: data.profile_id,
            reconnect_route_known: data.reconnect_route_known,
            key_id: data.key_id,
            display_name: data.display_name,
            file_source: data.file_source,
            use_tmux: data.use_tmux,
            tmux_session_name: data.tmux_session_name,
            herdr: data.herdr,
            use_herdr: data.use_herdr,
            guest: data.guest,
            guest_name: data.guest_name,
            key_exchange: data.key_exchange,
            post_quantum: data.post_quantum,
            restored: true,
        };

        // Seed the authoritative snapshot before terminal attachment. Any live
        // output already received is merged behind it without replay overlap.
        TerminalManager.seedRestoredOutput(
            sessionId,
            data.buffered_output,
            data.output_sequence,
        );

        const restoredId = this.createSession(sessionData);

        this.assignSessionToPane(restoredId, this.resolvePaneForNewSession(null));

    },

    // The server names its offers on every connection, also after a short loss
    // of the network: a session kept under Continue working stays there.
    // Another browser may have given the same tmux session a new id.
    offerPersistentSession(data) {
        const kept = this.findDetached(data);
        if (kept) {
            delete this.detachedSessions[kept.session_id];
            this.detachedSessions[data.session_id] = data;
            this.notifyWorkspaceChange();
            this.refreshEmptyPanes();
        } else if (!this.findOffer(data.tmux_session_name, data.host, data.port)) {
            this.showPersistentSessionTab(data);
        }
    },

    showPersistentSessionTab(data, {assign = true} = {}) {
        const {
            session_id, host, port, username, key_id, auth_type,
            tmux_session_name, display_name
        } = data;
        this.forgetDetached(session_id);

        if (this.sessions[session_id]) {
            return;
        }

        const terminalId = `terminal-${session_id}`;
        const terminalContainer = document.createElement('div');
        terminalContainer.id = terminalId;
        terminalContainer.className = 'terminal-wrapper unassigned';
        document.getElementById('terminalsContainer').appendChild(terminalContainer);

        const sessionBar = document.getElementById('sessionBar');
        if (sessionBar) {
            sessionBar.classList.remove('hidden');
        }

        this.sessions[session_id] = {
            id: session_id,
            host,
            port,
            username,
            connected: false,
            terminalId,
            os: 'all',
            displayName: display_name || null,
            viaJump: data.via_jump || null,
            jumpHostId: data.jump_host_id || null,
            viaSocks: data.via_socks === true,
            socksProxyId: data.socks_proxy_id || null,
            profileId: data.profile_id || null,
            reconnectRouteKnown: data.reconnect_route_known === true,
            useTmux: true,
            tmuxSessionName: tmux_session_name,
            isPersistentCandidate: true,
            keyId: key_id,
            authType: auth_type || 'password'
        };

        // Save display name to localStorage by host:port:user key
        if (display_name) {
            const stored = this.readDisplayNames();
            const hostKey = this.endpointKey(host, port, username);
            stored[hostKey] = display_name;
            this.writeDisplayNames(stored);
        }

        this.createSessionTab(session_id);
        this.updateSessionStatus(session_id, 'disconnected');

        if (assign) this.assignSessionToPane(session_id, this.resolvePaneForNewSession(null));

    },

    createSession(sessionData) {
        const { session_id, host, port, username, display_name, guest = null } = sessionData;
        // Its tmux session may still be on offer, when the answer to a resume was lost.
        this.removeOffer(sessionData.tmux_session_name, host, port);

        const terminalId = `terminal-${session_id}`;
        const terminalContainer = document.createElement('div');
        terminalContainer.id = terminalId;
        terminalContainer.className = 'terminal-wrapper unassigned';
        document.getElementById('terminalsContainer').appendChild(terminalContainer);

        TerminalManager.createTerminal(session_id, null, {
            allowOsc52Clipboard: Boolean(
                sessionData.use_tmux && sessionData.tmux_session_name
            ),
            restoredOutput: sessionData.restored === true,
            herdrMouseMenu: sessionData.use_herdr === true && !sessionData.use_tmux,
            handleKey: event => !this.handleEndedKey(session_id, event),
        });
        TerminalManager.attachTerminal(session_id, terminalId);
        TerminalManager.setupInputHandler(session_id, (data) => {
            if (window.socket) {
                // Filter out Device Attributes responses (ESC[c sequences only).
                // Bare-pattern regexes were removed because they corrupt legitimate input.
                data = data.replace(/\x1b\[[?>]?[0-9;]*c/g, '');
                if (data) {
                    if (window.SSHInput) {
                        window.SSHInput.send(session_id, data);
                    } else {
                        window.socket.emit('ssh_input', {
                            session_id: session_id,
                            data: data
                        });
                    }
                }
            }
        });

        const sessionBar = document.getElementById('sessionBar');
        if (sessionBar) {
            sessionBar.classList.remove('hidden');
        }

        const fallbackKey = this.endpointKey(host, port, username, guest);
        const fallbackName = this.pendingDisplayNames ? this.pendingDisplayNames[fallbackKey] : null;
        const storedName = display_name || this.pendingDisplayName || fallbackName || this.getStoredDisplayName(session_id, host, port, username, guest);
        this.pendingDisplayName = null;
        if (this.pendingDisplayNames) {
            delete this.pendingDisplayNames[fallbackKey];
        }
        this.sessions[session_id] = {
            id: session_id,
            host,
            port,
            username,
            connected: true,
            terminalId,
            os: 'all',
            displayName: storedName || null,
            viaJump: sessionData.via_jump || null,
            jumpHostId: sessionData.jump_host_id || null,
            viaSocks: sessionData.via_socks === true,
            socksProxyId: sessionData.socks_proxy_id || null,
            profileId: sessionData.profile_id || null,
            reconnectRouteKnown: sessionData.reconnect_route_known,
            useTmux: sessionData.use_tmux || false,
            tmuxSessionName: sessionData.tmux_session_name || null,
            herdr: sessionData.herdr === true,
            useHerdr: sessionData.use_herdr === true,
            guest,
            guestName: sessionData.guest_name || null,
            keyId: sessionData.key_id || null,
            authType: sessionData.auth_type || 'password',
            fileSource: sessionData.file_source || null,
            restored: sessionData.restored === true,
            keyExchange: typeof sessionData.key_exchange === 'string' ? sessionData.key_exchange : null,
            postQuantum: sessionData.post_quantum === true,
        };

        this.createSessionTab(session_id);
        this.updateSessionStatus(session_id, 'connected');

        this.hideReconnectOverlay(session_id);

        return session_id;
    },

    createSessionTab(sessionId) {
        const tab = document.createElement('div');
        tab.className = 'session-tab';
        tab.id = `tab-${sessionId}`;

        const statusDot = document.createElement('span');
        statusDot.className = 'status-dot connected';

        const tabLabel = document.createElement('span');
        tabLabel.className = 'tab-label';
        this.renderTabLabelContent(tabLabel, sessionId);

        const tabEdit = document.createElement('span');
        tabEdit.className = 'tab-edit material-icons';
        tabEdit.textContent = 'edit';
        const renameLabel = window.i18n ? i18n.t('session.rename') : 'Rename session';
        tabEdit.setAttribute('aria-label', renameLabel);
        tabEdit.setAttribute('title', renameLabel);
        tabEdit.dataset.i18nAriaLabel = 'session.rename';
        tabEdit.dataset.i18nTitle = 'session.rename';

        const tabClose = document.createElement('span');
        tabClose.className = 'tab-close material-icons';
        tabClose.dataset.sessionId = sessionId;
        tabClose.textContent = 'close';
        tabClose.setAttribute('aria-label', window.i18n ? i18n.t('session.close') : 'Close session');
        tabClose.dataset.i18nAriaLabel = 'session.close';

        tab.appendChild(statusDot);
        tab.appendChild(tabLabel);
        const platformIcon = document.createElement('span');
        platformIcon.className = 'session-platform-icon';
        const iconSession = this.sessions[sessionId];
        const iconProfile = window.ProfileManager?.profiles.find(profile => profile.id === iconSession?.profileId);
        if (window.HostPlatform) platformIcon.append(window.HostPlatform.renderSession(iconSession, iconProfile, document));
        tab.insertBefore(platformIcon, tabLabel);
        window.HostPlatform?.markSessionTab?.(tab, iconSession, iconProfile, document);
        const sess = this.sessions[sessionId];
        if (sess?.viaSocks || sess?.socksProxyId) {
            const badge = document.createElement('span');
            badge.className = 'tab-jump-badge material-icons';
            badge.textContent = 'lan';
            badge.title = this.socksLabel(sess);
            badge.setAttribute('aria-label', badge.title);
            tab.appendChild(badge);
        }
        if (sess && sess.viaJump) {
            const jumpBadge = document.createElement('span');
            jumpBadge.className = 'tab-jump-badge material-icons';
            jumpBadge.textContent = 'alt_route';
            jumpBadge.title = 'via ' + sess.viaJump;
            tab.appendChild(jumpBadge);
        }
        if (sess && sess.useHerdr && !sess.useTmux) {
            const herdrBadge = document.createElement('span');
            herdrBadge.className = 'tab-herdr-badge material-icons';
            herdrBadge.textContent = 'view_quilt';
            herdrBadge.title = window.i18n ? i18n.t('herdr.sessionMode') : 'Herdr';
            tab.appendChild(herdrBadge);
        }
        if (sess && sess.useTmux) {
            const tmuxBadge = document.createElement('span');
            tmuxBadge.className = 'tab-tmux-badge material-icons';
            tmuxBadge.textContent = 'push_pin';
            tmuxBadge.title = (window.i18n ? i18n.t('session.persistentTmux') : 'Persistent session (tmux)') + (sess.tmuxSessionName ? ': ' + sess.tmuxSessionName : '');
            tab.appendChild(tmuxBadge);
        }
        const tabReconnect = document.createElement('span');
        tabReconnect.className = 'tab-reconnect material-icons';
        tabReconnect.textContent = 'refresh';
        tabReconnect.setAttribute('aria-label', window.i18n ? i18n.t('session.reconnect') : 'Reconnect');
        tabReconnect.setAttribute('title', window.i18n ? i18n.t('session.reconnect') : 'Reconnect');
        tabReconnect.dataset.i18nAriaLabel = 'session.reconnect';
        tabReconnect.dataset.i18nTitle = 'session.reconnect';

        tab.appendChild(tabEdit);
        tab.appendChild(tabReconnect);
        tab.appendChild(tabClose);
        tab.setAttribute('aria-label', this.tabAccessibleName(this.sessions[sessionId]));

        tab.addEventListener('click', () => {
            this.switchSession(sessionId);
        });

        tabLabel.addEventListener('dblclick', (e) => {
            e.stopPropagation();
            this.startRenameSession(sessionId, tabLabel);
        });

        tabEdit.addEventListener('click', (e) => {
            e.stopPropagation();
            this.startRenameSession(sessionId, tabLabel);
        });

        tabReconnect.addEventListener('click', (e) => {
            e.stopPropagation();
            this.requestReconnect(sessionId);
        });

        tabClose.addEventListener('click', (e) => {
            e.stopPropagation();
            this.requestCloseSession(sessionId);
        });

        document.getElementById('sessionTabs').appendChild(tab);
        this.scrollTabIntoView(sessionId);
    },

    switchSession(sessionId) {
        if (!this.sessions[sessionId]) {
            console.error('Session not found');
            return;
        }

        const assignedIndex = this.paneAssignments.findIndex(id => id === sessionId);
        if (assignedIndex !== -1) {
            if (this.connectionLauncherSessions.has(assignedIndex)) {
                this.restoreConnectionLauncher(assignedIndex);
                return;
            }
            this.setActivePane(assignedIndex);
            return;
        }

        if (this.windowMode) {
            const paneIndex = this.resolvePaneForNewSession(null);
            this.assignSessionToPane(sessionId, paneIndex);
            // An explicit tab selection must reveal its terminal even when a
            // reused slot or saved placement was minimized. Automatic restore
            // still preserves minimized state in assignSessionToPane.
            this.setActivePane(paneIndex);
            return;
        }

        let targetIndex = this.activePaneIndex;
        if (targetIndex === null || targetIndex === undefined) {
            targetIndex = 0;
        }
        if (this.paneAssignments[targetIndex]) {
            const emptyIndex = this.getFirstEmptyPaneIndex();
            if (emptyIndex !== -1) {
                targetIndex = emptyIndex;
            }
        }
        this.assignSessionToPane(sessionId, targetIndex);
    },

    closeSession(sessionId, {showNeighbour = true, focusTab = false, forget = false, detach = false} = {}) {
        if (!this.sessions[sessionId]) {
            return;
        }

        const session = this.sessions[sessionId];
        if (window.socket) {
            if (session.isPersistentCandidate || forget) {
                this.forgetOffer(sessionId);
            } else {
                window.socket.emit('ssh_disconnect', { session_id: sessionId, ...(detach ? { detach: true } : {}) });
            }
        }

        this.removeSessionUI(sessionId, {showNeighbour, focusTab});
    },

    // Drops a tmux session the server only offers for a reattach. Without a
    // connection to the host tmux is not ended, so the message names it and
    // stays long enough to copy. Unless the server has no such offer, a
    // failure brings the tab back; ssh_error reports a refusal, but nothing
    // reports a missing connection.
    forgetOffer(sessionId) {
        const offer = this.resumeOffer(sessionId);
        this.sendForget(offer, () => {
            if (!this.findOffer(offer.tmux_session_name, offer.host, offer.port)) {
                this.showPersistentSessionTab(offer, {assign: !this.paneAssignments[this.activePaneIndex]});
            }
        });
    },

    // failed: puts back what the page took away before the answer.
    sendForget(offer, failed) {
        const name = offer.tmux_session_name || '';
        window.socket.emit('ssh_disconnect', {session_id: offer.session_id, forget: true}, response => {
            if (response?.code === 'not_found') return;
            if (!response?.success) {
                failed();
                if (response?.code === 'unavailable') {
                    window.showNotification?.(window.i18n ? i18n.t('connection.lostReconnecting')
                        : 'Connection lost. Reconnecting...', 'warning');
                }
                return;
            }
            const text = window.i18n ? i18n.t('session.offerRemoved')
                : 'Removed from WebSSH. If tmux still runs on the host, end it there: {command}';
            window.showNotification?.(text.replace('{command}', () => `tmux kill-session -t ${name}`), 'info', 10000);
        });
    },

    // The tab that takes over a single pane when its session is closed: the
    // next one, or the previous one after the last tab.
    neighbourForSinglePane(sessionId) {
        if (this.windowMode || this.layout !== 1 || this.paneAssignments[0] !== sessionId
                || this.connectionLauncherSessions.has(0)) {
            return null;
        }
        const order = this.getTabOrderedSessionIds();
        const index = order.indexOf(sessionId);
        return order[index + 1] || order[index - 1] || null;
    },

    // showNeighbour is for a tab the user closes. A session that ends or is
    // replaced leaves its pane empty, so typing never reaches another host.
    removeSessionUI(sessionId, {keepWindow = false, showNeighbour = false, focusTab = false, focus = true} = {}) {
        window.SSHInput?.cancelSession?.(sessionId);
        if (!this.sessions[sessionId]) {
            return;
        }

        const terminalContainer = document.getElementById(this.sessions[sessionId].terminalId);
        if (terminalContainer) {
            terminalContainer.remove();
        }

        TerminalManager.destroyTerminal(sessionId);

        const neighbour = showNeighbour ? this.neighbourForSinglePane(sessionId) : null;
        const tab = document.getElementById(`tab-${sessionId}`);
        // A click on the close icon focuses the tab too, but not visibly.
        const closedByKey = focusTab || (showNeighbour && Boolean(tab?.matches?.(':focus-visible')));
        if (tab) tab.remove();

        const paneIndex = this.paneAssignments.findIndex(id => id === sessionId);
        if (paneIndex !== -1) {
            this.connectionLauncherSessions.delete(paneIndex);
            this.paneAssignments[paneIndex] = null;
            if (this.windowMode && !keepWindow) {
                this.forgetWindowLayout(sessionId);
                this.closeWindowSlot(paneIndex, {activate: false});
            } else {
                this.renderPane(paneIndex);
                this.updateWindowChrome(paneIndex);
            }
        }

        window.dispatchEvent(new CustomEvent('session-removed', {
            detail: { sessionId },
        }));
        delete this.sessions[sessionId];

        const remainingSessions = Object.keys(this.sessions);
        if (this.windowMode) {
            this.activateTopWindow({focus});
        } else if (neighbour) {
            this.assignSessionToPane(neighbour, 0);
        } else if (remainingSessions.length > 0) {
            const assignedIndex = this.paneAssignments.findIndex(id => id);
            if (assignedIndex !== -1) {
                this.setActivePane(assignedIndex, {focus});
            } else {
                this.setActivePane(this.activePaneIndex, {focus});
            }
        } else {
            this.activeSessionId = null;
            this.updateSessionMeta(null);
            this.notifyWorkspaceChange();
        }
        if (closedByKey) {
            (document.querySelector('#sessionTabs .session-tab.active')
                || document.querySelector('#sessionTabs .session-tab')
                || document.getElementById('newTabBtn'))?.focus();
        }
    },

    async requestCloseSession(sessionId) {
        const session = this.sessions[sessionId];
        if (!session) {
            return;
        }

        if (session.useTmux && !session.isPersistentCandidate) {
            if (session.connected) {
                await this.requestCloseTmuxSession(sessionId);
                return;
            }
            if (await this.requestCloseDroppedTmux(sessionId)) return;
        }

        if (!this.confirmSessionClose) {
            this.closeSession(sessionId);
            return;
        }

        const label = this.getDisplayLabel(sessionId, session.username, session.host);
        const message = window.i18n
            ? i18n.t('session.closeConfirm').replace('{label}', () => label)
            : `Close session "${label}"?`;
        if (await window.WebSSHConfirm.ask({title: message,
            confirmLabel: window.i18n ? i18n.t('session.close') : 'Close session'})) {
            this.closeSession(sessionId);
        }
    },

    // The buttons and keys of an ended tab close it without the general
    // question; only a tmux session that may still run needs a decision.
    async closeEndedSession(sessionId, {focusTab = false} = {}) {
        const session = this.sessions[sessionId];
        if (session?.useTmux && !session.isPersistentCandidate
                && await this.requestCloseDroppedTmux(sessionId, {focusTab})) {
            return;
        }
        this.closeSession(sessionId, {focusTab});
    },

    // What the server knows about a tab without a connection: 'gone' if tmux
    // ended with the terminal (exit) or was resumed in another tab, 'live' if
    // only this page lost the session. Without an answer tmux may still run.
    droppedTmuxState(sessionId) {
        return new Promise(resolve => {
            if (!window.socket) {
                resolve('unknown');
                return;
            }
            const timer = setTimeout(resolve, this.tmuxProbeTimeoutMs, 'unknown');
            window.socket.emit('tmux_resumable', {session_id: sessionId}, response => {
                clearTimeout(timer);
                resolve(response?.code === 'not_found' ? 'gone' : response?.live ? 'live' : 'unknown');
            });
        });
    },

    // Without a connection tmux cannot be ended: the tab either stays within
    // reach under Continue working or leaves WebSSH for good. Resolves false
    // when there is nothing to decide and the tab closes like any other.
    async requestCloseDroppedTmux(sessionId, {focusTab = false} = {}) {
        const session = this.sessions[sessionId];
        if (session.closing) return true;
        session.closing = true;
        try {
            const state = await this.droppedTmuxState(sessionId);
            if (this.sessions[sessionId] !== session || session.connected) return true;
            if (state === 'gone') return false;
            if (state === 'live') await this.requestCloseTmuxSession(sessionId, {focusTab});
            else await this.askKeepDroppedTmux(sessionId, {focusTab});
            return true;
        } finally {
            session.closing = false;
        }
    },

    async askKeepDroppedTmux(sessionId, {focusTab}) {
        const session = this.sessions[sessionId];
        const t = (key, fallback) => (window.i18n ? i18n.t(key, fallback) : fallback);
        const label = this.getDisplayLabel(sessionId, session.username, session.host);
        let action = 'keep';
        // A remembered "End tmux" cannot be carried out here, so it asks too.
        if (this.tmuxCloseAction !== 'detach') {
            action = await window.WebSSHConfirm.choose({
                title: t('session.tabCloseTitle', 'Close tab "{label}"?').replace('{label}', () => label),
                message: t('session.tmuxDroppedMessage', 'WebSSH has no connection and cannot end tmux, which may still run on the host. If you keep the session, you find it again under "Continue working".'),
                choices: [
                    {value: null, label: t('common.cancel', 'Cancel')},
                    {value: 'remove', label: t('session.offerRemove', 'Remove from WebSSH'), kind: 'danger'},
                    {value: 'keep', label: t('session.tmuxKeep', 'Close and keep'), kind: 'primary'},
                ],
                focus: 'keep',
            });
        } else if (this.confirmSessionClose
                && !await window.WebSSHConfirm.ask({
                    title: t('session.closeConfirm', 'Close session "{label}"?').replace('{label}', () => label),
                    confirmLabel: t('session.close', 'Close session'),
                })) {
            return;
        }
        // Closed, replaced or connected again while the question was open.
        if (!action || this.sessions[sessionId] !== session || session.connected) {
            return;
        }
        if (action === 'keep') this.detachSession(sessionId, {focusTab});
        else this.closeSession(sessionId, {focusTab, forget: true});
    },

    // A tab with a persistent tmux session either detaches, leaving tmux
    // running for a later reattach, or ends tmux. The account's remembered
    // answer applies; otherwise the user chooses and may keep the choice.
    async requestCloseTmuxSession(sessionId, {focusTab = false} = {}) {
        const session = this.sessions[sessionId];
        const t = (key, fallback) => (window.i18n ? i18n.t(key, fallback) : fallback);
        const label = this.getDisplayLabel(sessionId, session.username, session.host);
        let action = this.tmuxCloseAction;
        if (action === 'ask') {
            const answer = await window.WebSSHConfirm.choose({
                title: t('session.tmuxCloseTitle', 'Close session "{label}"?').replace('{label}', () => label),
                message: t('session.tmuxCloseMessage', 'The tmux session can keep running on the host. You find it again under Continue working.'),
                choices: [
                    {value: null, label: t('common.cancel', 'Cancel')},
                    {value: 'end', label: t('session.tmuxEnd', 'End tmux'), kind: 'danger'},
                    {value: 'detach', label: t('session.tmuxDetach', 'Detach (keeps running)'), kind: 'primary'},
                ],
                focus: 'detach',
                remember: {label: t('session.tmuxRemember', 'Remember my choice (change it under Settings)')},
            });
            if (!answer || !answer.value) {
                return;
            }
            action = answer.value;
            if (answer.remember) {
                this.rememberTmuxCloseAction(action);
            }
        } else if (this.confirmSessionClose) {
            const message = t('session.closeConfirm', 'Close session "{label}"?').replace('{label}', () => label);
            if (!await window.WebSSHConfirm.ask({title: message, confirmLabel: t('session.close', 'Close session')})) {
                return;
            }
        }
        // The session may have ended or been replaced while the question was open.
        if (this.sessions[sessionId] !== session) {
            return;
        }
        if (action === 'detach') {
            this.detachSession(sessionId, {focusTab});
        } else {
            // The connection dropped meanwhile: "End tmux" still means that
            // the session must not come back as an offer.
            this.closeSession(sessionId, {focusTab, forget: action === 'end' && !session.connected});
        }
    },

    async rememberTmuxCloseAction(action) {
        try {
            const response = await window.WebSSHHttp.send('/api/account/preferences', {body: {tmux_close_action: action}});
            if (!response.ok) {
                return;
            }
            this.tmuxCloseAction = action;
            document.body.dataset.tmuxCloseAction = action;
        } catch {
            // The choice applies to this close; it is asked again next time.
        }
    },

    /** The tmux session of a tab, as persistent_session_available describes it. */
    resumeOffer(sessionId) {
        const session = this.sessions[sessionId];
        return {
            session_id: sessionId, host: session.host, port: session.port, username: session.username,
            display_name: session.displayName || null, key_id: session.keyId || null,
            auth_type: session.authType || (session.keyId ? 'key' : 'password'),
            tmux_session_name: session.tmuxSessionName, profile_id: session.profileId || null,
            via_jump: session.viaJump || null, jump_host_id: session.jumpHostId || null,
            via_socks: session.viaSocks === true, socks_proxy_id: session.socksProxyId || null,
            reconnect_route_known: session.reconnectRouteKnown === true,
        };
    },

    // Removes the tab of the tmux session an attempt resumes. A lost connection
    // needs no returnOffer: the server offers the session again by itself.
    takeOffer(attempt) {
        const {client_request_id: requestId, reconnect_tmux_name: name, host, port} = attempt;
        this.signInAttempts.set(requestId, this.signInKey(attempt));
        const offer = this.removeOffer(name, host, port);
        if (offer) this.takenOffers.set(requestId, offer);
    },

    /** The id of the tab that offers this tmux session. */
    findOffer(name, host, port) {
        return Object.keys(this.sessions).find(id => {
            const session = this.sessions[id];
            return name && session.isPersistentCandidate && session.tmuxSessionName === name
                && session.host === host && session.port === Number(port);
        });
    },

    /** Removes the tab that offers this tmux session and returns its offer, null without one. */
    removeOffer(name, host, port) {
        const sessionId = this.findOffer(name, host, port);
        if (!sessionId) {
            return null;
        }
        const offer = this.resumeOffer(sessionId);
        // What is typed into an open dialog must not reach the next terminal.
        const modals = window.ModalManager;
        this.removeSessionUI(sessionId, {focus: !modals?.isTrappable(modals.activeModal)});
        return offer;
    },

    // After a failed or cancelled attempt: without its tab the running tmux
    // session could not be reached until the page is loaded again.
    returnOffer(requestId, {refused = false} = {}) {
        if (refused && this.signInAttempts.has(requestId)) {
            this.refusedSignIns.add(this.signInAttempts.get(requestId));
            this.refreshEndedOverlays();
        }
        this.signInAttempts.delete(requestId);
        if (this.reconnectNotice?.requestId === requestId) {
            this.reconnectNotice.dismiss?.();
            this.reconnectNotice = null;
        }
        const offer = this.takenOffers.get(requestId);
        if (!offer) {
            return;
        }
        this.takenOffers.delete(requestId);
        // Whoever works in another session meanwhile stays there.
        this.showPersistentSessionTab(offer, {assign: !this.paneAssignments[this.activePaneIndex]});
        // The button that started the attempt went with the old tab.
        const container = document.getElementById(`terminal-${offer.session_id}`);
        if (this.activeSessionId === offer.session_id
                && (document.activeElement === document.body || container?.contains(document.activeElement))) {
            container?.querySelector('.session-overlay .btn-primary')?.focus();
        }
    },

    // The attempt succeeded. A tmux session it did not resume, because a login
    // shell or another tmux session started, still waits on its host.
    offerAccepted(requestId, {tmux_session_name: name, tmux_recreated: recreated}) {
        const offer = this.takenOffers.get(requestId);
        this.takenOffers.delete(requestId);
        if (!offer || recreated === true || name === offer.tmux_session_name) return;
        this.detachedSessions[offer.session_id] = offer;
        this.notifyWorkspaceChange();
        this.refreshEmptyPanes();
    },

    // The same address behind another jump host or proxy is another host. A
    // saved password counts as one, whether named by its host or its own id.
    signInKey({host, port, username, auth_type: authType, key_id: keyId, credential_id: credentialId,
        proxy_jump: jump, socks_proxy: socks}) {
        return JSON.stringify([host, Number(port), username, authType,
            authType === 'key' ? keyId || '' : Boolean(credentialId),
            jump?.jump_host_id || '', socks?.socks_proxy_id || '']);
    },

    signInAccepted(requestId) {
        this.refusedSignIns.delete(this.signInAttempts.get(requestId));
        this.signInAttempts.delete(requestId);
        this.refreshEndedOverlays();
    },

    /** Whether the host refused the sign-in a direct reconnect of this tab would send. */
    signInRefused(session) {
        const authType = session.authType || (session.keyId ? 'key' : 'password');
        return this.refusedSignIns.has(this.signInKey({
            host: session.host, port: session.port, username: session.username, auth_type: authType,
            key_id: session.keyId, credential_id: authType === 'password' ? session.profileId : '',
            proxy_jump: {jump_host_id: session.jumpHostId}, socks_proxy: {socks_proxy_id: session.socksProxyId},
        }));
    },

    // Closes the tab and leaves tmux running. Once the server confirmed,
    // the session is offered under Resume until it is reattached. A session
    // whose tmux ended meanwhile closes without a word.
    detachSession(sessionId, {focusTab = false, keepWindow = false} = {}) {
        if (!this.sessions[sessionId]) {
            return;
        }
        const dropped = !this.sessions[sessionId].connected;
        const offer = this.resumeOffer(sessionId);
        const notConfirmed = () => window.showNotification?.(window.i18n
            ? i18n.t('session.detachFailed')
            : 'Detaching was not confirmed. The tmux session may still run on the host: connect to it again to pick it up.', 'warning');
        if (window.socket) {
            // An answer that does not come in time (a connection lost in
            // between) is reported like a refusal; a late confirmation still
            // offers the session under Continue working.
            let answered = false;
            const timer = setTimeout(() => {
                if (!answered) {
                    answered = true;
                    notConfirmed();
                }
            }, this.detachAckTimeoutMs);
            window.socket.emit('ssh_disconnect', {session_id: sessionId, detach: true}, response => {
                const late = answered;
                answered = true;
                clearTimeout(timer);
                if (!response?.success) {
                    if (!late && !(dropped && response?.code === 'not_found')) notConfirmed();
                    return;
                }
                if (!this.sessions[sessionId]) {
                    this.detachedSessions[sessionId] = offer;
                    this.notifyWorkspaceChange();
                    this.refreshEmptyPanes();
                }
            });
        } else {
            notConfirmed();
        }
        this.removeSessionUI(sessionId, {showNeighbour: !keepWindow, focusTab, keepWindow});
    },

    // The session that replaces this one in a reconnect keeps its name; the
    // endpoint key is the fallback when the server answers with a new id.
    rememberDisplayName(session) {
        this.pendingDisplayName = session.displayName;
        this.pendingDisplayNames = this.pendingDisplayNames || {};
        if (session.displayName) {
            this.pendingDisplayNames[this.endpointKey(session.host, session.port, session.username, session.guest)] = session.displayName;
        }
    },

    getDetachedSessions() {
        return Object.values(this.detachedSessions);
    },

    forgetDetached(sessionId) {
        if (this.detachedSessions[sessionId]) {
            delete this.detachedSessions[sessionId];
            this.notifyWorkspaceChange();
            this.refreshEmptyPanes();
        }
    },

    /** The session kept under Continue working that runs the tmux session of this offer. */
    findDetached({tmux_session_name: name, host, port}) {
        return this.getDetachedSessions().find(offer => offer.tmux_session_name === name
            && offer.host === host && Number(offer.port) === Number(port));
    },

    // Drops a session kept under Continue working for good, after a question.
    // Resolves false when it stays or is no longer there.
    async removeDetached(sessionId) {
        const asked = this.detachedSessions[sessionId];
        if (!asked || !window.socket) return false;
        const t = (key, fallback) => (window.i18n ? i18n.t(key, fallback) : fallback);
        const label = asked.display_name || `${asked.username}@${asked.host}`;
        if (!await window.WebSSHConfirm.ask({
            title: t('session.offerRemoveTitle', 'Remove "{label}" from WebSSH?').replace('{label}', () => label),
            message: t('session.offerRemoveMessage', 'You can then no longer resume this session here. tmux is not ended: if it still runs on the host, it keeps running.'),
            confirmLabel: t('session.offerRemove', 'Remove from WebSSH'),
        })) return false;
        // Resumed, or offered under a new id, while the question was open.
        const offer = this.findDetached(asked);
        if (!offer) return false;
        this.forgetDetached(offer.session_id);
        this.sendForget(offer, () => {
            if (this.findDetached(offer) || this.findOffer(offer.tmux_session_name, offer.host, offer.port)) return;
            this.detachedSessions[offer.session_id] = offer;
            this.notifyWorkspaceChange();
            this.refreshEmptyPanes();
        });
        return true;
    },

    // Reopens a detached session as a reconnect tab and reattaches it.
    resumeDetached(sessionId) {
        const offer = this.detachedSessions[sessionId];
        if (!offer) {
            return;
        }
        this.showPersistentSessionTab(offer);
        this.requestReconnect(sessionId);
    },

    async requestReconnect(sessionId) {
        const session = this.sessions[sessionId];
        if (!session) {
            return;
        }

        // Decide before anything is closed: a live session stays open when its
        // reconnect needs the form (a deleted key, a password, an unsaved route).
        this.keepContainerHost(session);
        const plan = this.reconnectPlan(session);
        if (plan.mode === 'form') {
            if (!session.isPersistentCandidate) this.rememberDisplayName(session);
            this.prefillConnectionForm(sessionId, true);
            return;
        }

        if (session.isPersistentCandidate) {
            this.directReconnect(sessionId);
            return;
        }

        // Active session — disconnect first, then reconnect
        if (session.connected) {
            const label = this.getDisplayLabel(sessionId, session.username, session.host);
            const message = window.i18n
                ? i18n.t('session.reconnectConfirm').replace('{label}', () => label)
                : `Reconnect session "${label}"?`;
            if (!await window.WebSSHConfirm.ask({title: message, danger: false,
                confirmLabel: window.i18n ? i18n.t('session.reconnect') : 'Reconnect'})) {
                return;
            }
            // The session may have ended or reconnected while the question was open.
            if (this.sessions[sessionId] !== session || !session.connected) {
                return;
            }
            // The key or route may have been deleted while the question was open.
            this.keepContainerHost(session);
            const confirmed = this.reconnectPlan(session);
            if (confirmed.mode === 'form') {
                this.rememberDisplayName(session);
                this.prefillConnectionForm(sessionId, true);
                return;
            }

            const connectionData = window.SessionReconnectPlan.reconnectPayload(session, confirmed);
            // app.js treats a reconnect_ request id as the reconnect of an
            // existing tab; startConnection would give it a req_ id instead.
            connectionData.client_request_id = `reconnect_${Date.now().toString(36)}`;
            this.rememberDisplayName(session);

            // Disconnect the current session (sends ssh_disconnect to server).
            // tmux keeps running for the new connection, and if that fails, the
            // session is offered again.
            const detach = Boolean(session.useTmux && session.tmuxSessionName);
            this.takeOffer(connectionData);
            if (detach) this.takenOffers.set(connectionData.client_request_id, this.resumeOffer(sessionId));
            this.closeSession(sessionId, {showNeighbour: false, detach});

            setTimeout(() => {
                if (window.socket) {
                    window.SSHGatewayDialog?.prepare(connectionData);
                    window.socket.emit('ssh_connect', connectionData);
                    const message = window.i18n
                        ? i18n.t('session.reconnecting').replace('{label}', () => label)
                        : `Reconnecting to ${label}...`;
                    this.reconnectNotice = {requestId: connectionData.client_request_id, dismiss: window.showNotification(message, 'info')};
                }
            }, 500);
        }
    },

    // The close reason of a session the tailnet block ended
    // (reasonTailnet in internal/terminal/tailnet.go).
    TAILNET_CLOSE_REASON: 'This host is on the tailnet and requires Tailscale SSH',

    // Close reasons with a text of their own: translation key and what the
    // English text adds. The last two are those of internal/terminal/shared.go.
    CLOSE_REASONS: {
        'This host is on the tailnet and requires Tailscale SSH': ['session.closedTailnet', 'Connect with Tailscale SSH.'],
        'This host is no longer shared with you': ['serverText.host_share_missing', ''],
        'The share of this host has expired': ['serverText.host_share_expired', 'Ask its owner to share it again.'],
    },

    /** The translation key for a close reason of the server, null without one. */
    closeReasonKey(reason) {
        return Object.hasOwn(this.CLOSE_REASONS, reason || '') ? this.CLOSE_REASONS[reason][0] : null;
    },

    // reason: the server's close reason of a disconnected session.
    updateSessionStatus(sessionId, status, reason) {
        if (status === 'disconnected' && this.sessions[sessionId]) {
            this.sessions[sessionId].closeReason = typeof reason === 'string' ? reason : '';
        }
        const tab = document.getElementById(`tab-${sessionId}`);
        if (tab) {
            if (status === 'connected') {
                tab.classList.add('connected');
                tab.classList.remove('disconnected');
            } else if (status === 'disconnected') {
                tab.classList.remove('connected');
                tab.classList.add('disconnected');
            }

            const dot = tab.querySelector('.status-dot');
            if (dot) {
                dot.classList.remove('connected', 'disconnected', 'connecting');
                dot.classList.add(status);
            }
        }

        if (this.sessions[sessionId]) {
            if (status !== 'connected') {
                this.sessions[sessionId].inputGeneration = (this.sessions[sessionId].inputGeneration || 0) + 1;
            }
            this.sessions[sessionId].connected = (status === 'connected');
        }

        if (
            status === 'disconnected'
            && this.disconnectSessionAction === 'close'
            && !this.sessions[sessionId]?.isPersistentCandidate
            && !this.sessions[sessionId]?.useTmux
            && !this.sessions[sessionId]?.tmuxSessionName
        ) {
            this.removeSessionUI(sessionId);
            return;
        }

        if (status === 'disconnected') {
            if (this.sessions[sessionId]) this.sessions[sessionId].endedKeysFrom = (window.performance?.now() || 0) + 1000;
            this.showReconnectOverlay(sessionId);
        } else if (status === 'connected') {
            this.hideReconnectOverlay(sessionId);
        }
        this.refreshWindowChrome(sessionId);
        this.notifyWorkspaceChange();
    },

    createPendingConnection(requestId, host, username, port, label = `${username}@${host}`) {
        const tab = document.createElement('div');
        tab.className = 'session-tab';
        tab.id = `pending-${requestId}`;
        tab.dataset.pendingId = requestId;

        const statusDot = document.createElement('span');
        statusDot.className = 'status-dot connecting';

        const tabLabel = document.createElement('span');
        tabLabel.className = 'tab-label';
        tabLabel.textContent = label;

        const tabClose = document.createElement('button');
        tabClose.type = 'button';
        tabClose.className = 'tab-close';
        tabClose.dataset.pendingId = requestId;
        tabClose.classList.add('material-icons');
        tabClose.textContent = 'close';
        const cancelLabel = window.i18n ? i18n.t('connection.authBannerCancel') : 'Cancel connection';
        tabClose.setAttribute('aria-label', cancelLabel);
        tabClose.setAttribute('title', cancelLabel);
        tabClose.dataset.i18nAriaLabel = 'connection.authBannerCancel';
        tabClose.dataset.i18nTitle = 'connection.authBannerCancel';

        tab.appendChild(statusDot);
        tab.appendChild(tabLabel);
        tab.appendChild(tabClose);

        tabClose.addEventListener('click', (e) => {
            e.stopPropagation();
            window.dispatchEvent?.(new CustomEvent(
                'ssh-connection-cancel-requested',
                { detail: { requestId } },
            ));
        });

        document.getElementById('sessionTabs').appendChild(tab);
        this.scrollTabIntoView(requestId);
        this.pendingConnections[requestId] = { host, username, port, label };
        window.dispatchEvent?.(new CustomEvent('connection-pending-change'));
    },

    clearPendingConnection(requestId) {
        const tab = document.getElementById(`pending-${requestId}`);
        const shouldRestoreFocus = Boolean(
            tab && tab.contains?.(document.activeElement)
        );
        if (tab) {
            tab.remove();
        }
        delete this.pendingConnections[requestId];
        window.dispatchEvent?.(new CustomEvent('connection-pending-change'));
        if (shouldRestoreFocus) {
            const restoreFocus = () => {
                if (this.getActiveSession()) {
                    this.focusActivePane();
                } else {
                    this.focusConnectionLauncher(this.activePaneIndex);
                }
            };
            if (typeof window.requestAnimationFrame === 'function') {
                window.requestAnimationFrame(restoreFocus);
            } else {
                restoreFocus();
            }
        }
    },

    // The saved host's name, while that profile still describes this endpoint.
    profileNameFor(session) {
        if (!session?.profileId) return '';
        const profile = window.ProfileManager?.profiles?.find(item => item.id === session.profileId);
        if (!profile) return '';
        const sameHost = String(profile.host || '').toLowerCase() === String(session.host || '').toLowerCase();
        const sameUser = String(profile.username || '') === String(session.username || '');
        return sameHost && sameUser ? String(profile.name || '').trim() : '';
    },

    // "nextcloud · pve01" for a container opened through its host.
    guestTitle(session) {
        const guest = window.SavedHostRoute?.guestLabel(session);
        return guest ? `${guest} · ${this.profileNameFor(session) || session.host}` : '';
    },

    guestSession(profileId, vmid) {
        return this.getAllSessions().find(session => session.connected === true
            && session.guest === vmid && session.profileId === profileId) || null;
    },

    // Opens a container through its saved host, or shows the tab that already runs in it.
    openGuest(profileId, {vmid, name}) {
        window.primaryWorkspaceController?.showWorkspaces();
        const open = this.guestSession(profileId, vmid);
        if (open) this.switchSession(open.id);
        else window.launchProfileForPane?.(profileId, null, {vmid, name});
    },

    /** The open terminal in a Docker container of the host a session is connected to. */
    containerSession(sessionId, name) {
        const host = this.sessions[sessionId];
        return host ? this.getAllSessions().find(session => session.connected === true && session.guest === name
            && window.SavedHostRoute.sameEndpoint({...session, guest: null}, host)) || null : null;
    },

    // A container of another account's host stays closed, as its other programs do.
    opensContainers(sessionId) {
        const session = this.sessions[sessionId];
        return Boolean(session && !session.guest && !String(session.profileId || '').startsWith('share:'));
    },

    // A saved host names another server once it was changed; a container is on the one the session is connected to.
    sessionProfileId(session) {
        const saved = session?.profileId && window.ProfileManager?.profiles?.find(item => item.id === session.profileId);
        return saved && window.SavedHostRoute.sameEndpoint(session, saved) ? saved.id : null;
    },

    // The tab of a Docker container goes back to the server it was on, or with its host asked for in the form.
    keepContainerHost(session) {
        if (typeof session?.guest !== 'string' || !session.profileId || window.ProfileManager?.profilesLoaded !== true) return;
        session.profileId = this.sessionProfileId({...session, guest: null});
    },

    // Opens a terminal in a Docker container over a connection of its own to
    // the host of the session, or shows the tab that already runs in it.
    openContainer(sessionId, name) {
        const host = this.sessions[sessionId];
        if (!this.opensContainers(sessionId)) return;
        window.primaryWorkspaceController?.showWorkspaces();
        const open = this.containerSession(sessionId, name);
        if (open) {
            this.switchSession(open.id);
            return;
        }
        const session = {...host, profileId: this.sessionProfileId(host), connected: false, guest: name, guestName: name, displayName: null,
            useTmux: false, tmuxSessionName: null, useHerdr: false, isPersistentCandidate: false};
        const plan = this.reconnectPlan(session);
        if (plan.mode === 'form') {
            this.prefillConnectionForm(sessionId, true, session);
        } else if (!window.startConnection(window.SessionReconnectPlan.reconnectPayload(session, plan), null)) {
            window.showNotification(window.i18n
                ? i18n.t('connection.connectBusy') : 'A connection attempt is already in progress.', 'info');
        }
    },

    sessionAddress(session) {
        const address = `${session.username}@${session.host}`;
        return session.guest ? `${address} · ${window.SavedHostRoute.guestId(session.guest)}` : address;
    },

    getDisplayLabel(sessionId, username, host) {
        const session = this.sessions[sessionId];
        if (session && session.displayName) {
            return session.displayName;
        }
        return this.guestTitle(session) || this.profileNameFor(session) || `${username}@${host}`;
    },

    renderTabLabelContent(labelEl, sessionId) {
        const session = this.sessions[sessionId];
        labelEl.replaceChildren();
        if (!session) return;
        if (session.displayName) {
            const nameSpan = document.createElement('span');
            nameSpan.className = 'tab-display-name';
            nameSpan.textContent = session.displayName;
            labelEl.appendChild(nameSpan);
        } else {
            const profileName = this.profileNameFor(session);
            const hostSpan = document.createElement('span');
            hostSpan.className = 'tab-host-name';
            const guest = window.SavedHostRoute?.guestLabel(session);
            hostSpan.textContent = guest || profileName || session.host;
            const userSpan = document.createElement('span');
            userSpan.className = 'tab-user-name';
            userSpan.textContent = guest ? profileName || session.host : session.username;
            labelEl.appendChild(hostSpan);
            labelEl.appendChild(userSpan);
        }
        labelEl.title = this.tabTitle(session);
        labelEl.closest?.('.session-tab')?.setAttribute('aria-label', this.tabAccessibleName(session));
    },

    // Address and key exchange; a laptop has no status bar that shows them.
    tabTitle(session) {
        const keyExchange = window.FormFactor?.current() === 'laptop' && this.keyExchangeStatus(session)?.label;
        return [this.sessionAddress(session), keyExchange].filter(Boolean).join('\n');
    },

    // The tab's name for assistive technology; its actions run by key.
    tabAccessibleName(session) {
        const address = this.sessionAddress(session);
        const name = session.displayName || this.guestTitle(session) || this.profileNameFor(session);
        const label = name ? `${name} (${address})` : address;
        return session.postQuantum || this.classicalKeyExchange(session) ? `${label}, ${this.postQuantumLabel(session)}` : label;
    },

    // A session with a known key exchange that is not post-quantum on every
    // hop. Gateway sessions report none and get no notice.
    classicalKeyExchange(session) {
        return !session.postQuantum && typeof session.keyExchange === 'string' && session.keyExchange !== '';
    },

    // Names the key exchange of a session: post-quantum, classical, or
    // post-quantum to the target but classical on a jump host.
    postQuantumLabel(session) {
        const translate = (key, fallback, values) => (window.i18n ? i18n.t(key, fallback, values) : fallback.replace('{method}', values?.method ?? ''));
        if (session.postQuantum) {
            const text = translate('session.postQuantum', 'Post-quantum key exchange');
            return session.keyExchange ? `${text}: ${session.keyExchange}` : text;
        }
        if (session.keyExchange === 'mlkem768x25519-sha256') {
            return translate('session.classicalJumpHost', 'A jump host uses a classical key exchange; this session is not post-quantum on every hop.');
        }
        return translate('session.classicalKeyExchange',
            'Classical key exchange: {method}. Recorded traffic could be decrypted later by a quantum computer; the server may need an update.',
            {method: session.keyExchange});
    },

    /**
     * The key exchange of a session as the status bar and the identity line show
     * it: a short text, its full explanation and whether it is post-quantum on
     * every hop. Null when the method is not known, as for gateway sessions.
     */
    keyExchangeStatus(session) {
        if (!session || (!session.postQuantum && !this.classicalKeyExchange(session))) return null;
        const translate = (key, fallback) => (window.i18n ? i18n.t(key, fallback) : fallback);
        return session.postQuantum
            ? {postQuantum: true, text: translate('session.keyExchangePostQuantum', 'Post-quantum'), label: this.postQuantumLabel(session)}
            : {postQuantum: false, text: translate('session.keyExchangeClassical', 'Classical key exchange'), label: this.postQuantumLabel(session)};
    },

    // The key exchange label is translated text, so it follows a language change.
    refreshPostQuantumLabels() {
        Object.values(this.sessions).forEach(session => {
            if (!session.postQuantum && !this.classicalKeyExchange(session)) return;
            const tab = document.getElementById(`tab-${session.id}`);
            tab?.setAttribute('aria-label', this.tabAccessibleName(session));
            const label = tab?.querySelector('.tab-label');
            if (label) label.title = this.tabTitle(session);
        });
    },

    refreshSessionLabels() {
        Object.keys(this.sessions).forEach(sessionId => {
            const label = document.getElementById(`tab-${sessionId}`)?.querySelector('.tab-label');
            // Never replace a rename that is in progress.
            if (label && !label.querySelector('.tab-rename-input')) {
                this.updateSessionLabel(sessionId);
            }
        });
    },

    updateSessionLabel(sessionId) {
        const session = this.sessions[sessionId];
        if (!session) {
            return;
        }
        const tab = document.getElementById(`tab-${sessionId}`);
        if (!tab) {
            return;
        }
        const label = tab.querySelector('.tab-label');
        if (label) {
            this.renderTabLabelContent(label, sessionId);
        }
        this.refreshWindowChrome(sessionId);
    },

    startRenameSession(sessionId, labelElement) {
        const session = this.sessions[sessionId];
        if (!session) return;

        const defaultName = this.guestTitle(session) || `${session.username}@${session.host}`;
        const currentName = session.displayName || defaultName;
        const input = document.createElement('input');
        input.type = 'text';
        input.className = 'tab-rename-input';
        input.value = currentName;
        input.placeholder = defaultName;

        labelElement.replaceChildren();
        labelElement.appendChild(input);
        input.focus();
        input.select();

        let renameFinished = false;
        const finishRename = (save) => {
            if (renameFinished) return;
            renameFinished = true;
            const newName = input.value.trim();
            // Enter or Escape leaves the focus on the tab instead of the page.
            const tab = document.activeElement === input ? labelElement.closest?.('.session-tab') : null;
            input.remove();

            if (save && newName && newName !== defaultName) {
                session.displayName = newName;
                this.saveSessionDisplayName(sessionId, newName);
            } else if (save && !newName) {
                session.displayName = null;
                this.saveSessionDisplayName(sessionId, null);
            }
            this.renderTabLabelContent(labelElement, sessionId);
            this.updateSessionMeta(sessionId);
            this.refreshWindowChrome(sessionId);
            tab?.focus({preventScroll: true});
        };

        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                e.preventDefault();
                finishRename(true);
            } else if (e.key === 'Escape') {
                e.preventDefault();
                finishRename(false);
            }
        });

        input.addEventListener('blur', () => {
            finishRename(true);
        });

        input.addEventListener('click', (e) => {
            e.stopPropagation();
        });
    },

    saveSessionDisplayName(sessionId, displayName) {
        const session = this.sessions[sessionId];
        const stored = this.readDisplayNames();
        if (displayName) {
            stored[sessionId] = displayName;
        } else {
            delete stored[sessionId];
        }
        // Also save by host:port:user key so it survives session ID changes.
        if (session) {
            const hostKey = this.endpointKey(session.host, session.port, session.username, session.guest);
            if (displayName) {
                stored[hostKey] = displayName;
            } else {
                delete stored[hostKey];
            }
        }
        this.writeDisplayNames(stored);
        // Save to server DB
        if (window.socket) {
            window.socket.emit('save_session_name', {
                session_id: sessionId,
                display_name: displayName
            });
        }
    },

    getStoredDisplayName(sessionId, host, port, username, guest = null) {
        const stored = this.readDisplayNames();
        // Check by session ID first.
        if (stored[sessionId]) return stored[sessionId];
        // Check by host:port:user key (persists across session ID changes).
        if (host && port && username) {
            const hostKey = this.endpointKey(host, port, username, guest);
            if (stored[hostKey]) return stored[hostKey];
        }
        return null;
    },

    updateSessionMeta(sessionId) {
        const meta = document.getElementById('sessionMeta');
        const titleEl = document.getElementById('sessionMetaTitle');
        const notesEl = document.getElementById('sessionMetaNotes');
        if (!meta || !titleEl || !notesEl) {
            return;
        }
        const session = this.sessions[sessionId];
        if (!session) {
            titleEl.textContent = window.i18n ? window.i18n.t('panes.emptyPane') : 'Empty pane';
            notesEl.textContent = window.i18n ? window.i18n.t('panes.selectSession') : 'Select a session or open a connection';
            notesEl.classList.add('empty');
            return;
        }

        titleEl.textContent = this.getDisplayLabel(sessionId, session.username, session.host);

        notesEl.textContent = `${session.username}@${session.host}:${session.port}${session.guest ? ` · ${window.SavedHostRoute.guestId(session.guest)}` : ''}`;
        if (session.viaJump) {
            const via = window.i18n ? i18n.t('connection.via') : 'via';
            notesEl.appendChild(document.createTextNode('  ·  '));
            const viaSpan = document.createElement('span');
            viaSpan.className = 'session-via';
            viaSpan.textContent = `${via} ${session.viaJump}`;
            notesEl.appendChild(viaSpan);
        }
        if (session.viaSocks || session.socksProxyId) notesEl.appendChild(document.createTextNode('  ·  ' + this.socksLabel(session)));
        notesEl.classList.remove('empty');
    },

    ensureTerminalGrid() {
        return document.getElementById('terminalGrid');
    },

    getSessionTabsElement() {
        return document.getElementById('sessionTabs');
    },

    isSessionTabsRowHidden() {
        const tabs = this.getSessionTabsElement();
        const row = tabs?.closest?.('.session-tabs-row');
        return Boolean(row?.hidden);
    },

    scrollTabIntoView(sessionId) {
        if (!sessionId || this.isSessionTabsRowHidden()) {
            return;
        }
        const tab = document.getElementById(`tab-${sessionId}`)
            || document.getElementById(`pending-${sessionId}`);
        tab?.scrollIntoView?.({block: 'nearest', inline: 'nearest'});
    },

    initNewTabPlacement() {
        const tabs = this.getSessionTabsElement();
        const row = tabs?.closest?.('.session-tabs-row');
        const button = document.getElementById('newTabBtn');
        const actions = row?.querySelector('.tab-row-actions');
        if (!row || !button || !actions) return;

        const mobile = window.matchMedia?.(
            '(max-width: 767px), (max-height: 520px)'
        );
        const update = () => {
            if (row.hidden || !row.clientWidth) return;
            // Both positions reserve the same width, so moving the button cannot
            // change the overflow threshold and make its position oscillate.
            const atEnd = mobile?.matches || tabs.scrollWidth > tabs.clientWidth + 1;
            const reference = atEnd ? null : actions;
            if (button.parentNode === row && button.nextElementSibling === reference) return;
            const focused = document.activeElement === button;
            const scrollLeft = tabs.scrollLeft;
            row.insertBefore(button, reference);
            if (focused) button.focus({preventScroll: true});
            tabs.scrollLeft = scrollLeft;
        };
        let scheduled = false;
        const schedule = () => {
            if (scheduled) return;
            scheduled = true;
            window.setTimeout(() => {
                scheduled = false;
                update();
            }, 0);
        };
        if (window.ResizeObserver) {
            const observer = new window.ResizeObserver(schedule);
            [row, tabs, actions, button].forEach(element => observer.observe(element));
        }
        if (window.MutationObserver) {
            const observer = new window.MutationObserver(schedule);
            observer.observe(tabs, {childList: true, subtree: true, characterData: true, attributes: true});
            observer.observe(row, {attributes: true, attributeFilter: ['hidden']});
        }
        mobile?.addEventListener?.('change', schedule);
        window.addEventListener('resize', schedule);
        update();
    },

    initTabScrollAffordances() {
        const tabs = this.getSessionTabsElement();
        if (!tabs || tabs.dataset.tabScrollReady === 'true') {
            return;
        }
        tabs.dataset.tabScrollReady = 'true';
        this.initNewTabPlacement();

        tabs.addEventListener('wheel', (event) => {
            if (event.ctrlKey || event.metaKey || event.shiftKey) {
                return;
            }
            const delta = Math.abs(event.deltaX) > Math.abs(event.deltaY)
                ? event.deltaX
                : event.deltaY;
            if (!delta) {
                return;
            }
            const maxScroll = tabs.scrollWidth - tabs.clientWidth;
            if (maxScroll <= 0) {
                return;
            }
            const next = tabs.scrollLeft + delta;
            if ((delta < 0 && tabs.scrollLeft <= 0)
                || (delta > 0 && tabs.scrollLeft >= maxScroll)) {
                return;
            }
            event.preventDefault();
            tabs.scrollLeft = next;
        }, {passive: false});

        let dragPointerId = null;
        let dragStartX = 0;
        let dragStartScrollLeft = 0;
        let dragDistance = 0;
        let suppressClick = false;

        const endDrag = () => {
            if (dragPointerId === null) {
                return;
            }
            dragPointerId = null;
            const wasDrag = dragDistance > 6;
            dragDistance = 0;
            if (tabs.style) {
                tabs.style.userSelect = '';
            }
            window.removeEventListener('pointermove', onDragMove);
            window.removeEventListener('pointerup', onDragEnd);
            window.removeEventListener('pointercancel', onDragEnd);
            window.setTimeout(() => {
                suppressClick = false;
            }, 0);
            suppressClick = wasDrag;
        };

        const onDragMove = (event) => {
            if (dragPointerId === null || event.pointerId !== dragPointerId) {
                return;
            }
            if (event.pointerType === 'touch') {
                return;
            }
            const deltaX = event.clientX - dragStartX;
            if (Math.abs(deltaX) <= 6) {
                return;
            }
            dragDistance = Math.max(dragDistance, Math.abs(deltaX));
            if (tabs.style) {
                tabs.style.userSelect = 'none';
            }
            tabs.scrollLeft = dragStartScrollLeft - deltaX;
            suppressClick = true;
        };

        const onDragEnd = (event) => {
            if (dragPointerId === null || event.pointerId !== dragPointerId) {
                return;
            }
            endDrag();
        };

        tabs.addEventListener('pointerdown', (event) => {
            if (event.pointerType === 'mouse' && event.button !== 0) {
                return;
            }
            if (dragPointerId !== null) {
                return;
            }
            dragPointerId = event.pointerId;
            dragStartX = event.clientX;
            dragStartScrollLeft = tabs.scrollLeft;
            dragDistance = 0;
            suppressClick = false;
            window.addEventListener('pointermove', onDragMove);
            window.addEventListener('pointerup', onDragEnd);
            window.addEventListener('pointercancel', onDragEnd);
        });

        tabs.addEventListener('click', (event) => {
            if (!suppressClick) {
                return;
            }
            suppressClick = false;
            event.stopPropagation();
            event.preventDefault();
        }, true);
    },

    notifyWorkspaceChange() {
        window.TerminalPasteGuard?.onWorkspaceChange();
        if (!window.dispatchEvent || !window.CustomEvent) {
            return;
        }
        window.dispatchEvent(new CustomEvent('session-workspace-change', {
            detail: {
                layout: this.layout,
                sessionId: this.getWorkspaceSession(),
            },
        }));
    },

    setSplitLayout(layout) {
        if (layout === 'windows') {
            this.setWindowMode(true);
            return;
        }
        if (this.windowMode) {
            this.setWindowModePreference(false);
            this.leaveWindowMode(layout);
            return;
        }
        this.buildSplitLayout(layout);
    },

    buildSplitLayout(layout) {
        const grid = this.ensureTerminalGrid();
        if (!grid) {
            return;
        }
        if (this.layout === layout && this.paneAssignments.length === layout) {
            this.updateSplitControls();
            return;
        }

        const previousAssignments = this.paneAssignments.slice();
        this.connectionLauncherSessions.clear();
        this.layout = layout;
        this.paneAssignments = new Array(layout).fill(null);
        for (let i = 0; i < layout; i++) {
            this.paneAssignments[i] = previousAssignments[i] || null;
        }

        this.parkTerminalWrappers();

        grid.className = `terminal-grid split-${layout}`;
        grid.replaceChildren();

        for (let i = 0; i < layout; i++) {
            const pane = document.createElement('div');
            pane.className = 'terminal-pane';
            pane.dataset.paneIndex = String(i);
            pane.addEventListener('click', () => {
                this.setActivePane(i);
            });
            grid.appendChild(pane);
            this.renderPane(i);
        }

        if (this.activePaneIndex >= layout) {
            this.activePaneIndex = 0;
        }
        this.setActivePane(this.activePaneIndex);
        this.updateSplitControls();
        this.notifyWorkspaceChange();
    },

    refreshEmptyPanes() {
        this.paneAssignments.forEach((sessionId, index) => {
            if (!this.paneAssignments[index]
                    || this.connectionLauncherSessions.has(index)) {
                this.renderPane(index, {preserveLauncherSearch: true});
            }
        });
        if (this.windowMode) {
            this.windowDesktop?.relabel();
            this.paneAssignments.forEach((sessionId, index) => this.updateWindowChrome(index));
        }
    },

    savedHostFor(session) {
        const profiles = window.ProfileManager?.profiles;
        if (!session?.profileId || !Array.isArray(profiles)) return null;
        return profiles.find(profile => profile.id === session.profileId) || null;
    },

    /** Brings every visible identity line and window title bar in line with the saved hosts. */
    refreshSessionIdentity() {
        if (this.windowMode) {
            this.paneAssignments.forEach((sessionId, index) => this.updateWindowChrome(index));
            return;
        }
        const grid = this.ensureTerminalGrid();
        this.paneAssignments.forEach((sessionId, index) => {
            const pane = grid?.querySelector(`.terminal-pane[data-pane-index="${index}"]`);
            if (!pane || !sessionId || this.connectionLauncherSessions.has(index)) return;
            const session = this.sessions[sessionId];
            if (session) window.HostPlatform?.markIdentityBar?.(pane, session, this.savedHostFor(session), document, this.keyExchangeStatus(session));
        });
    },

    renderPane(paneIndex, {preserveLauncherSearch = false} = {}) {
        const grid = this.ensureTerminalGrid();
        if (!grid) {
            return;
        }
        const pane = grid.querySelector(`.terminal-pane[data-pane-index="${paneIndex}"]`);
        if (!pane) {
            return;
        }
        const previousSearch = preserveLauncherSearch
            ? pane.querySelector('.profile-launcher-search') : null;
        const searchQuery = previousSearch?.value || '';
        const restoreSearchFocus = previousSearch && document.activeElement === previousSearch;
        const searchSelection = restoreSearchFocus
            ? [previousSearch.selectionStart, previousSearch.selectionEnd, previousSearch.selectionDirection]
            : null;
        // Clearing the pane must never detach a live terminal from the page.
        const container = document.getElementById('terminalsContainer');
        Array.from(pane.children || []).forEach(child => {
            if (container && child.classList?.contains('terminal-wrapper')) {
                child.classList.add('unassigned');
                container.appendChild(child);
            }
        });
        pane.replaceChildren();

        const sessionId = this.paneAssignments[paneIndex];
        const launcherSessionId = this.connectionLauncherSessions.get(paneIndex);
        if (this.windowMode && this.windowDesktop?.isMinimized(paneIndex)) {
            // Minimized windows keep their slot; the terminal runs in the
            // background exactly like an unassigned tab.
            return;
        }
        if (sessionId && !launcherSessionId) {
            const session = this.sessions[sessionId];
            if (!session) {
                return;
            }
            const wrapper = document.getElementById(session.terminalId);
            if (wrapper) {
                wrapper.classList.remove('unassigned');
                pane.appendChild(wrapper);
            }
            // A window names its host in the title bar instead.
            if (!this.windowMode) {
                window.HostPlatform?.markIdentityBar?.(pane, session, this.savedHostFor(session), document, this.keyExchangeStatus(session));
            }
            TerminalManager.fitTerminal(sessionId);
            TerminalManager.resumeVisibleOutput?.(sessionId);
            TerminalManager.repaintVisibleTerminal?.(sessionId);
            return;
        }

        if (sessionId && launcherSessionId) {
            const session = this.sessions[sessionId];
            const wrapper = session
                ? document.getElementById(session.terminalId)
                : null;
            const container = document.getElementById('terminalsContainer');
            if (wrapper && container && wrapper.parentElement !== container) {
                wrapper.classList.add('unassigned');
                container.appendChild(wrapper);
            }
        }

        const empty = typeof ProfileManager !== 'undefined'
            ? ProfileManager.createEmptyPaneContent(paneIndex, {
                searchQuery,
                ...(launcherSessionId ? {
                    returnLabel: this.getDisplayLabel(
                        launcherSessionId,
                        this.sessions[launcherSessionId]?.username,
                        this.sessions[launcherSessionId]?.host,
                    ),
                    onReturn: () => this.restoreConnectionLauncher(paneIndex),
                } : {}),
            })
            : document.createElement('div');
        if (!empty.className) {
            empty.className = 'pane-empty';
            empty.textContent = window.i18n ? i18n.t('panes.emptyPane') : 'Empty pane';
        }
        pane.appendChild(empty);
        if (restoreSearchFocus) {
            const search = empty.querySelector('.profile-launcher-search');
            search?.focus({preventScroll: true});
            if (searchSelection) search?.setSelectionRange(...searchSelection);
        }
    },

    assignSessionToPane(sessionId, paneIndex) {
        if (paneIndex === null || paneIndex === undefined) {
            return;
        }
        if (paneIndex < 0 || paneIndex >= this.paneAssignments.length) {
            return;
        }
        const session = this.sessions[sessionId];
        if (!session) {
            return;
        }
        const slotWasEmpty = !this.paneAssignments[paneIndex];
        const replacesSession = !slotWasEmpty && this.paneAssignments[paneIndex] !== sessionId;

        this.connectionLauncherSessions.delete(paneIndex);
        const clearedIndices = [];
        this.paneAssignments = this.paneAssignments.map((existing, index) => {
            if (existing === sessionId) {
                this.connectionLauncherSessions.delete(index);
                clearedIndices.push(index);
                return null;
            }
            return existing;
        });

        if (this.paneAssignments[paneIndex] && this.paneAssignments[paneIndex] !== sessionId) {
            const oldSessionId = this.paneAssignments[paneIndex];
            const oldSession = this.sessions[oldSessionId];
            if (oldSession) {
                const wrapper = document.getElementById(oldSession.terminalId);
                if (wrapper) {
                    wrapper.classList.add('unassigned');
                    const container = document.getElementById('terminalsContainer');
                    if (container && wrapper.parentElement !== container) {
                        container.appendChild(wrapper);
                    }
                }
            }
        }

        this.paneAssignments[paneIndex] = sessionId;
        if (this.windowMode) {
            this.openWindowForSlot(paneIndex, sessionId, {slotWasEmpty});
        }
        this.renderPane(paneIndex);
        if (replacesSession && !window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
            // Only the opacity: the terminal is measured while it fades in.
            document.getElementById(session.terminalId)?.animate?.([{opacity: 0}, {}], {duration: 180, easing: 'ease-out'});
        }
        clearedIndices.forEach(index => {
            if (index === paneIndex) {
                return;
            }
            if (this.windowMode) {
                this.closeWindowSlot(index, {activate: false});
            } else {
                this.renderPane(index);
            }
        });
        if (this.windowMode) {
            this.updateWindowChrome(paneIndex);
            this.saveWindowLayouts();
            if (this.windowDesktop?.isMinimized(paneIndex)) {
                // A restored session reopens minimized when it was left that way.
                this.updateWindowTabState();
                this.notifyWorkspaceChange();
                return;
            }
        }
        this.setActivePane(paneIndex);
    },

    setActivePane(paneIndex, {focus = true} = {}) {
        const grid = this.ensureTerminalGrid();
        if (!grid) {
            return;
        }
        if (paneIndex < 0 || paneIndex >= this.paneAssignments.length) {
            return;
        }
        if (this.windowMode) {
            if (!this.windowDesktop?.isOpen(paneIndex)) {
                return;
            }
            if (this.windowDesktop.isMinimized(paneIndex)) {
                this.windowDesktop.restore(paneIndex);
            }
            this.windowDesktop.focus(paneIndex);
        }
        const previousPaneIndex = this.activePaneIndex;
        if (
            previousPaneIndex !== paneIndex
            && this.connectionLauncherSessions.has(previousPaneIndex)
        ) {
            this.restoreConnectionLauncher(previousPaneIndex, { activate: false });
        }

        this.activePaneIndex = paneIndex;
        grid.querySelectorAll('.terminal-pane').forEach(pane => {
            pane.classList.toggle('active', pane.dataset.paneIndex === String(paneIndex));
        });

        const assignedSessionId = this.paneAssignments[paneIndex] || null;
        const launcherOpen = this.connectionLauncherSessions.has(paneIndex);
        const sessionId = assignedSessionId;
        // Preserve the pane context for Files and diagnostics, but never expose
        // a hidden terminal as the target for paste, mobile input, or commands.
        this.activeSessionId = launcherOpen ? null : sessionId;
        this.updateSessionMeta(sessionId);

        document.querySelectorAll('.session-tab').forEach(tab => {
            tab.classList.remove('active');
        });
        if (sessionId) {
            const tab = document.getElementById(`tab-${sessionId}`);
            if (tab) {
                tab.classList.add('active');
                this.scrollTabIntoView(sessionId);
            }
        }
        if (focus) {
            if (launcherOpen || (this.windowMode && !sessionId)) {
                this.focusConnectionLauncher(paneIndex);
            } else {
                this.focusActivePane();
            }
        }

        if (sessionId && !launcherOpen) {
            TerminalManager.scheduleFitAndSyncVisibleTerminals?.({
                socket: window.socket,
                isConnected: candidateId => (
                    candidateId === sessionId
                    && Boolean(this.sessions[sessionId]?.connected)
                ),
            });
        }
        if (this.windowMode) {
            this.updateWindowTabState();
            this.saveWindowLayouts();
        }
        this.notifyWorkspaceChange();
    },

    focusActivePane() {
        const sessionId = this.getActiveSession();
        if (!sessionId) {
            return;
        }
        const terminal = TerminalManager.terminals[sessionId];
        if (terminal) {
            terminal.focus();
        }
    },

    getActiveTerminal() {
        const sessionId = this.getActiveSession();
        if (!sessionId) {
            return null;
        }
        return TerminalManager.terminals[sessionId] || null;
    },

    getActivePaneIndex() {
        return this.activePaneIndex;
    },

    isConnectionLauncherOpen(paneIndex = this.activePaneIndex) {
        return this.connectionLauncherSessions.has(paneIndex);
    },

    getWorkspaceSession() {
        return this.paneAssignments[this.activePaneIndex] || null;
    },

    getFirstEmptyPaneIndex() {
        return this.paneAssignments.findIndex(
            (sessionId, index) => !sessionId && this.isPaneSlotOpen(index)
        );
    },

    isPaneSlotOpen(index) {
        return !this.windowMode || Boolean(this.windowDesktop?.isOpen(index));
    },

    // New sessions fill an empty pane. In window mode they open a window of
    // their own instead of replacing the session in the focused one.
    resolvePaneForNewSession(preferredIndex) {
        if (!this.windowMode) {
            if (Number.isInteger(preferredIndex)
                    && preferredIndex >= 0 && preferredIndex < this.paneAssignments.length) {
                return preferredIndex;
            }
            const emptyIndex = this.getFirstEmptyPaneIndex();
            return emptyIndex !== -1 ? emptyIndex : this.activePaneIndex;
        }
        const isOpenEmptyWindow = index => (
            Number.isInteger(index)
            && index >= 0
            && index < this.paneAssignments.length
            && !this.paneAssignments[index]
            && this.isPaneSlotOpen(index)
        );
        if (isOpenEmptyWindow(preferredIndex)) return preferredIndex;
        if (isOpenEmptyWindow(this.activePaneIndex)) return this.activePaneIndex;
        const emptyIndex = this.getFirstEmptyPaneIndex();
        if (emptyIndex !== -1) return emptyIndex;
        const created = this.allocateWindowSlot({render: false});
        return created !== -1 ? created : this.activePaneIndex;
    },

    // The pane a connection started from a global control should land in:
    // in window mode only an empty window qualifies, otherwise a new one opens.
    getLauncherPaneIndex() {
        if (!this.windowMode) return null;
        const active = this.activePaneIndex;
        if (!this.paneAssignments[active] && this.isPaneSlotOpen(active)
                && active < this.paneAssignments.length) {
            return active;
        }
        const emptyIndex = this.getFirstEmptyPaneIndex();
        return emptyIndex !== -1 ? emptyIndex : null;
    },

    showConnectionLauncher(paneIndex) {
        if (this.windowMode) {
            return this.openNewWindow() !== -1;
        }
        if (
            !Number.isInteger(paneIndex)
            || paneIndex < 0
            || paneIndex >= this.paneAssignments.length
        ) {
            return false;
        }

        const sessionId = this.paneAssignments[paneIndex];
        const session = sessionId ? this.sessions[sessionId] : null;
        const wrapper = session
            ? document.getElementById(session.terminalId)
            : null;
        const container = document.getElementById('terminalsContainer');
        if (window.TerminalSearch?.isOpen) {
            window.TerminalSearch.close();
        }
        const workspaceState = window.workspaceLayoutController?.getState?.();
        if (workspaceState?.mode !== 'desktop' && workspaceState?.activeContext) {
            window.workspaceLayoutController.closeContext?.('connection-launcher');
        }
        if (wrapper && container) {
            wrapper.classList.add('unassigned');
            container.appendChild(wrapper);
        }

        if (sessionId) {
            this.connectionLauncherSessions.set(paneIndex, sessionId);
        }
        this.renderPane(paneIndex);
        this.setActivePane(paneIndex);
        return true;
    },

    restoreConnectionLauncher(paneIndex, options = {}) {
        if (!this.connectionLauncherSessions.has(paneIndex)) {
            return false;
        }
        this.connectionLauncherSessions.delete(paneIndex);
        this.renderPane(paneIndex);
        if (options.activate !== false) {
            this.setActivePane(paneIndex);
        }
        return true;
    },

    focusConnectionLauncher(paneIndex = this.activePaneIndex) {
        const grid = this.ensureTerminalGrid();
        const pane = grid?.querySelector(
            `.terminal-pane[data-pane-index="${paneIndex}"]`
        );
        pane?.querySelector(
            '.profile-launcher-return, .profile-launcher-search, '
            + '.profile-launcher-card, .profile-launcher-new'
        )?.focus?.();
    },

    updateSplitControls() {
        document.querySelectorAll('.split-btn').forEach(btn => {
            const active = btn.dataset.layout === 'windows'
                ? this.windowMode
                : !this.windowMode && parseInt(btn.dataset.layout, 10) === this.layout;
            btn.classList.toggle('active', active);
            btn.setAttribute('aria-pressed', String(active));
        });
        const arrange = document.getElementById('windowArrangeControls');
        if (arrange) {
            arrange.hidden = !this.windowMode;
        }
        document.body?.classList.toggle('terminal-window-mode', this.windowMode);
    },

    showReconnectOverlay(sessionId) {
        const session = this.sessions[sessionId];
        if (!session) {
            return;
        }
        const container = document.getElementById(session.terminalId);
        if (!container) {
            return;
        }
        let overlay = container.querySelector('.session-overlay');
        if (!overlay) {
            overlay = document.createElement('div');
            overlay.className = 'session-overlay';
            const isPersistent = session.isPersistentCandidate;
            const refused = this.signInRefused(session);
            overlay.dataset.refused = String(refused);
            overlay.classList.toggle('session-overlay-ended', !isPersistent);

            const card = document.createElement('div');
            card.className = 'session-overlay-card';

            const heading = document.createElement('h3');
            heading.dataset.i18n = refused ? 'session.refused' : isPersistent ? 'session.persistent' : 'session.disconnected';
            heading.textContent = refused
                ? (window.i18n ? i18n.t('session.refused') : 'Sign-in refused')
                : isPersistent
                ? (window.i18n ? i18n.t('session.persistent') : 'Persistent session')
                : (window.i18n ? i18n.t('session.disconnected') : 'Session disconnected');
            card.appendChild(heading);

            const desc = document.createElement('p');
            const endedBecause = this.closeReasonKey(session.closeReason);
            if (endedBecause) {
                desc.dataset.i18n = endedBecause;
                desc.textContent = window.i18n ? i18n.t(endedBecause)
                    : `${session.closeReason}. ${this.CLOSE_REASONS[session.closeReason][1]}`.trim();
            } else if (refused) {
                desc.dataset.i18n = 'session.refusedDescription';
                desc.textContent = window.i18n
                    ? i18n.t('session.refusedDescription')
                    : 'The host refused the last sign-in. Choose another key or a password, or try again once access is allowed there.';
            } else {
                desc.dataset.i18n = isPersistent
                    ? 'session.persistentDescription'
                    : 'session.disconnectedDescription';
                desc.textContent = isPersistent
                    ? (window.i18n ? i18n.t('session.persistentDescription') : 'This tmux session may still run on the host. Reconnect to resume it, or remove it from WebSSH.')
                    : (window.i18n ? i18n.t('session.disconnectedDescription') : 'Reconnect to resume your work.');
            }
            card.appendChild(desc);

            const tmuxName = session.tmuxSessionName || '';
            if (tmuxName) {
                const tmuxInfo = document.createElement('p');
                tmuxInfo.className = 'session-overlay-tmux';
                tmuxInfo.textContent = `${session.username}@${session.host} · tmux: ${tmuxName}`;
                card.appendChild(tmuxInfo);
            }

            const actions = document.createElement('div');
            actions.className = 'session-overlay-actions';

            const retryButton = document.createElement('button');
            retryButton.className = 'btn btn-primary';
            retryButton.dataset.sessionId = sessionId;
            this.labelOverlayButton(retryButton, isPersistent ? 'session.reconnect' : 'session.retry',
                isPersistent ? 'Reconnect' : 'Retry', isPersistent ? null : 'R');
            retryButton.addEventListener('click', () => {
                this.retryEndedSession(sessionId);
            });

            const closeButton = document.createElement('button');
            closeButton.className = 'btn btn-secondary session-overlay-close-tab';
            closeButton.dataset.sessionId = sessionId;
            this.labelOverlayButton(closeButton, isPersistent ? 'session.offerRemove' : 'session.closeTab',
                isPersistent ? 'Remove from WebSSH' : 'Close tab', isPersistent ? null : 'Enter');
            closeButton.addEventListener('click', () => {
                this.closeEndedSession(sessionId);
            });

            actions.appendChild(retryButton);
            actions.appendChild(closeButton);
            card.appendChild(actions);

            overlay.appendChild(card);
            container.appendChild(overlay);
        }
        overlay.classList.remove('hidden');
        if (overlay.classList.contains('session-overlay-ended')) this.reserveEndedBar(sessionId, container, overlay);
    },

    // A refused or accepted sign-in changes what the overlays of ended tabs say.
    refreshEndedOverlays() {
        for (const [sessionId, session] of Object.entries(this.sessions)) {
            const container = !session.connected && document.getElementById(session.terminalId);
            const overlay = container && container.querySelector('.session-overlay:not(.hidden)');
            if (!overlay || overlay.dataset.refused === String(this.signInRefused(session))) continue;
            const focused = overlay.contains(document.activeElement);
            overlay.endedObserver?.disconnect();
            overlay.remove();
            this.showReconnectOverlay(sessionId);
            if (focused) container.querySelector('.session-overlay .btn-primary')?.focus();
        }
    },

    labelOverlayButton(button, key, fallback, shortcut) {
        const label = document.createElement('span');
        label.dataset.i18n = key;
        label.textContent = window.i18n ? i18n.t(key) : fallback;
        button.appendChild(label);
        if (!shortcut) return;
        button.setAttribute('aria-keyshortcuts', shortcut);
        const hint = document.createElement('kbd');
        hint.setAttribute('aria-hidden', 'true');
        hint.textContent = shortcut;
        button.appendChild(hint);
    },

    hideReconnectOverlay(sessionId) {
        const session = this.sessions[sessionId];
        if (!session) {
            return;
        }
        const container = document.getElementById(session.terminalId);
        if (!container) {
            return;
        }
        const overlay = container.querySelector('.session-overlay');
        if (overlay) {
            overlay.classList.add('hidden');
            container.classList.remove('session-ended');
        }
    },

    reconnectPlan(session) {
        const profiles = window.ProfileManager;
        return window.SessionReconnectPlan.reconnectPlan(session, {keys: profiles?.keys || [],
            keysLoaded: profiles?.keysLoaded === true,
            savedPassword: item => profiles?.savedPasswordFits?.(item) === true,
            refused: item => this.signInRefused(item),
            jumpHosts: window.JumpHostManager, socksProxies: window.SocksProxyManager});
    },

    prefillConnectionForm(sessionId, forceForm = false, session = this.sessions[sessionId]) {
        if (!session) {
            return;
        }

        this.keepContainerHost(session);
        const authType = session.authType || (session.keyId ? 'key' : 'password');

        if (!forceForm && session.isPersistentCandidate && this.reconnectPlan(session).mode === 'direct') {
            this.directReconnect(sessionId);
            return;
        }

        // The tab of a persistent candidate goes once the form is submitted.
        if (session.isPersistentCandidate) {
            this.pendingDisplayName = session.displayName;
            this.pendingDisplayNames = this.pendingDisplayNames || {};
            if (session.displayName) {
                this.pendingDisplayNames[this.endpointKey(session.host, session.port, session.username)] = session.displayName;
            }
        }

        window.clearConnectionProfileState();
        // The form may still be set up for the files it opened last.
        window.setConnectionTarget?.(null);
        if (session.guest) {
            window.setPendingGuest?.(session.profileId, {vmid: session.guest, name: session.guestName}, this.guestTitle(session), {...session, guest: null});
        }
        this.pendingReconnectProfileId = session.profileId || null;
        this.pendingReconnectHerdr = session.useHerdr === true && !session.useTmux;
        this.pendingReconnectSessionId = session.connected && !session.isPersistentCandidate
            ? sessionId : null;
        const hostInput = document.getElementById('hostInput');
        const portInput = document.getElementById('portInput');
        const userInput = document.getElementById('usernameInput');
        if (hostInput) {
            hostInput.value = session.host;
        }
        if (portInput) {
            portInput.value = session.port;
        }
        if (userInput) {
            userInput.value = session.username;
        }

        const authTypeSelect = document.getElementById('authTypeSelect');
        if (authTypeSelect) {
            authTypeSelect.value = authType;
            authTypeSelect.dispatchEvent(new Event('change'));
        }

        // If persistent session with key_id, auto-select the key
        if (session.keyId) {
            setTimeout(() => {
                const keySelect = document.getElementById('keySelect');
                if (keySelect) {
                    for (const opt of keySelect.options) {
                        if (opt.value === session.keyId) {
                            opt.selected = true;
                            keySelect.dispatchEvent(new Event('change'));
                            break;
                        }
                    }
                }
            }, 200);
        }

        // Pre-check tmux checkbox for persistent sessions
        if (session.useTmux) {
            const tmuxCheck = document.getElementById('useTmuxCheck');
            if (tmuxCheck) {
                tmuxCheck.checked = true;
            }
            // Store the tmux session name for reconnection
            this.pendingReconnectTmux = session.tmuxSessionName || null;
        } else {
            if (this.pendingReconnectHerdr) {
                // A deployment-wide tmux default would otherwise win over Herdr.
                const tmuxCheck = document.getElementById('useTmuxCheck');
                if (tmuxCheck) tmuxCheck.checked = false;
            }
            this.pendingReconnectTmux = null;
        }

        window.prepareSessionReconnectJump?.(session, {applyToForm: true});

        const modal = document.getElementById('connectionModal');
        if (window.ModalManager && modal) {
            window.ModalManager.open(modal);
        } else if (modal) {
            modal.classList.add('show');
        }
        const reason = this.reconnectFormNote(session);
        if (reason) {
            if (this.signInRefused(session)) this.dismissRefusalNotice?.();
            window.connectionFailure?.show(null, {}, {message: reason});
        }
        this.focusReconnectForm(Boolean(reason) && authType === 'key');
    },

    // Why the form asks although the tab has a saved sign-in, null when
    // only a password is missing.
    reconnectFormNote(session) {
        const [key, fallback] = {
            refused: ['session.refusedDescription', 'The host refused the last sign-in. Choose another key or a password, or try again once access is allowed there.'],
            'key-missing': ['session.keyMissing', 'The SSH key of this session is no longer saved. Choose another key or sign-in method.'],
            'key-unusable': ['session.keyUnusable', 'The SSH key of this session cannot be read. Choose another key or sign-in method.'],
        }[this.reconnectPlan(session).reason] || [];
        return key ? (window.i18n ? i18n.t(key) : fallback) : null;
    },

    // A prefilled form continues at the password that is missing. The click
    // that opened it still hands focus to the terminal, so wait a frame.
    focusReconnectForm(chooseKey = false) {
        window.ConnectionHistory?.renderHistoryDropdown();
        window.requestAnimationFrame?.(() => {
            const modal = document.getElementById('connectionModal');
            if (!modal?.classList.contains('show')) return;
            const target = [...(chooseKey ? ['keySelect'] : []), 'passwordInput', 'jumpHostPasswordInput', 'socksProxyPasswordInput', 'connectBtn']
                .map(id => document.getElementById(id))
                .find(element => element?.getClientRects().length);
            target?.focus();
        });
    },

    // Retry of an ended session: without a password to enter it connects
    // right away. The ended tab keeps its output.
    retryEndedSession(sessionId) {
        const session = this.sessions[sessionId];
        if (!session) return;
        this.keepContainerHost(session);
        const plan = this.reconnectPlan(session);
        if (session.isPersistentCandidate || session.closeReason === this.TAILNET_CLOSE_REASON
                || plan.mode === 'form' || !window.startConnection) {
            this.prefillConnectionForm(sessionId);
            return;
        }
        const connectionData = window.SessionReconnectPlan.reconnectPayload(session, plan);
        const pane = this.paneAssignments.indexOf(sessionId);
        if (!window.startConnection(connectionData, pane === -1 ? null : pane)) {
            window.showNotification(window.i18n
                ? i18n.t('connection.connectBusy') : 'A connection attempt is already in progress.', 'info');
        }
    },

    // R retries and Enter closes the tab while the terminal of an ended session
    // has the focus. Keys of a line that was still being typed when the
    // connection broke do not count.
    handleEndedKey(sessionId, event) {
        const session = this.sessions[sessionId];
        if (event.type !== 'keydown' || !session || session.connected || !(session.endedKeysFrom >= 0)) return false;
        if (event.timeStamp < session.endedKeysFrom) {
            session.endedKeysFrom = Math.max(session.endedKeysFrom, event.timeStamp + 500);
            return false;
        }
        if (event.repeat || event.ctrlKey || event.altKey || event.metaKey) return false;
        const retry = event.key.toLowerCase() === 'r';
        if (!retry && event.key !== 'Enter') return false;
        event.preventDefault();
        event.stopPropagation();
        if (retry) {
            this.retryEndedSession(sessionId);
        } else {
            // The focus goes to the next tab, not into its terminal: whatever is
            // still typed must not reach another host.
            this.closeEndedSession(sessionId, {focusTab: true});
        }
        return true;
    },

    // The bar of an ended session sits below the last lines, not on them.
    reserveEndedBar(sessionId, container, overlay) {
        container.classList.add('session-ended');
        if (overlay.endedObserver || typeof window.ResizeObserver !== 'function') return;
        overlay.endedObserver = new window.ResizeObserver(() => {
            container.style.setProperty('--session-ended-height', `${overlay.offsetHeight}px`);
            TerminalManager.fitTerminal(sessionId);
        });
        overlay.endedObserver.observe(overlay);
    },

    directReconnect(sessionId) {
        const session = this.sessions[sessionId];
        if (!session || !session.isPersistentCandidate) {
            return;
        }
        const plan = this.reconnectPlan(session);
        if (plan.mode === 'form') {
            this.prefillConnectionForm(sessionId, true);
            return;
        }

        const {host, port, username, displayName} = session;
        // Built before the tab is removed; reconnect_ marks it as the reconnect of a tab.
        const connectionData = window.SessionReconnectPlan.reconnectPayload(session, plan);
        connectionData.client_request_id = `reconnect_${Date.now().toString(36)}`;

        this.pendingDisplayName = displayName;
        // Also store by host:port:user as a fallback key
        if (displayName) {
            this.pendingDisplayNames = this.pendingDisplayNames || {};
            this.pendingDisplayNames[this.endpointKey(host, port, username)] = displayName;
        }

        // Emit reconnect directly
        if (window.socket) {
            this.takeOffer(connectionData);
            window.SSHGatewayDialog?.prepare(connectionData);
            window.socket.emit('ssh_connect', connectionData);
            const label = `${username}@${host}`;
            const message = window.i18n
                ? i18n.t('session.reconnecting').replace('{label}', () => label)
                : `Reconnecting to ${label}...`;
            this.reconnectNotice = {requestId: connectionData.client_request_id, dismiss: window.showNotification(message, 'info')};
        }
    },

    pendingDisplayName: null,

    // The container the connection form opens: {profileId, vmid, name}, or null for a host.
    pendingGuest: null,

    pendingReconnectTmux: null,
    pendingReconnectHerdr: false,

    getActiveSession() {
        return this.activeSessionId;
    },

    getSession(sessionId) {
        return this.sessions[sessionId];
    },

    getAllSessions() {
        return Object.values(this.sessions);
    },

    hasAnySessions() {
        return Object.keys(this.sessions).length > 0;
    },

    showPaneAssignmentModal(targetLayout) {
        const modal = document.getElementById('paneAssignmentModal');
        if (!modal) {
            return;
        }

        const list = document.getElementById('paneAssignmentList');
        if (!list) {
            return;
        }

        const currentAssignments = this.paneAssignments.slice();
        const tempAssignments = new Array(targetLayout).fill(null);

        for (let i = 0; i < Math.min(targetLayout, currentAssignments.length); i++) {
            tempAssignments[i] = currentAssignments[i];
        }
        // Empty panes start with the connected sessions not shown yet.
        const waiting = this.getTabOrderedSessionIds()
            .filter(id => this.sessions[id].connected && !tempAssignments.includes(id));
        for (let i = 0; i < targetLayout; i++) {
            tempAssignments[i] = tempAssignments[i] || waiting.shift() || null;
        }

        // One entry per pane: a session id, '__new__' for Quick Connect, or null.
        const chosen = tempAssignments.map(id => (this.sessions[id] ? id : null));
        const t = (key, fallback) => (window.i18n ? window.i18n.t(key) : fallback);
        const el = (tag, className, text) => {
            const node = document.createElement(tag);
            if (className) node.className = className;
            if (text !== undefined) node.textContent = text;
            return node;
        };
        const icon = name => {
            const node = el('span', 'material-icons', name);
            node.setAttribute('aria-hidden', 'true');
            return node;
        };
        const paneName = index => `${t('panes.pane', 'Pane')} ${index + 1}`;
        let active = Math.max(0, chosen.indexOf(null));
        const render = focusKey => {
            const stage = el('div', 'pane-stage');
            stage.dataset.panes = String(targetLayout);
            chosen.forEach((value, index) => {
                const session = this.sessions[value];
                const tile = el('div', 'pane-tile');
                tile.dataset.state = value === '__new__' ? 'new' : (session ? 'session' : 'empty');
                tile.classList.toggle('active', index === active);
                const select = el('button', 'pane-tile-select');
                select.type = 'button';
                select.dataset.key = `pane:${index}`;
                select.dataset.pane = String(index);
                select.dataset.value = value === null ? '__empty__' : value;
                select.setAttribute('aria-pressed', String(index === active));
                select.append(el('span', 'pane-number', String(index + 1)));
                const body = el('span', 'pane-tile-body');
                if (session) {
                    body.append(el('span', 'pane-tile-title', this.getDisplayLabel(session.id, session.username, session.host)));
                    const state = el('span', 'pane-tile-note', session.connected
                        ? t('panes.connected', 'Connected') : t('panes.disconnected', 'Disconnected'));
                    state.dataset.connected = String(Boolean(session.connected));
                    body.append(state);
                } else if (value === '__new__') {
                    body.append(el('span', 'pane-tile-title', t('panes.newConnection', '+ Quick Connect')));
                    body.append(el('span', 'pane-tile-note', t('panes.newConnectionDesc', 'Open Quick Connect for this pane')));
                } else {
                    body.append(el('span', 'pane-tile-title', t('panes.empty', 'Empty')));
                }
                select.append(body);
                select.setAttribute('aria-label', `${paneName(index)}: ${[...body.children].map(part => part.textContent).join(', ')}`);
                select.addEventListener('click', () => { active = index; render(select.dataset.key); });
                tile.append(select);
                const action = el('button', 'pane-tile-action');
                action.type = 'button';
                if (value === null) {
                    action.dataset.key = `new:${index}`;
                    action.append(icon('add_link'), el('span', '', t('panes.newConnection', '+ Quick Connect').replace(/^\+\s*/, '')));
                    action.title = t('panes.newConnectionDesc', 'Open Quick Connect for this pane');
                    action.addEventListener('click', () => { chosen[index] = '__new__'; active = index; render(`clear:${index}`); });
                } else {
                    action.dataset.key = `clear:${index}`;
                    action.classList.add('pane-tile-clear');
                    action.append(icon('close'));
                    action.title = t('panes.emptyDesc', 'Leave this pane empty');
                    action.setAttribute('aria-label', `${paneName(index)}: ${action.title}`);
                    action.addEventListener('click', () => { chosen[index] = null; active = index; render(`new:${index}`); });
                }
                tile.append(action);
                stage.append(tile);
            });

            const side = el('div', 'pane-sessions');
            const heading = el('h3', 'pane-sessions-title', t('palette.sessions', 'Sessions'));
            heading.id = 'paneSessionsTitle';
            const rows = el('div', 'pane-session-rows');
            rows.setAttribute('role', 'group');
            rows.setAttribute('aria-labelledby', heading.id);
            allSessions.forEach(session => {
                const shown = chosen.indexOf(session.id);
                const row = el('button', 'pane-session');
                row.type = 'button';
                row.dataset.key = `session:${session.id}`;
                row.dataset.session = session.id;
                row.dataset.connected = String(Boolean(session.connected));
                row.classList.toggle('placed', shown >= 0);
                row.classList.toggle('current', shown === active);
                row.append(el('span', 'pane-session-name', this.getDisplayLabel(session.id, session.username, session.host)));
                if (!session.connected) row.append(el('span', 'sr-only', t('panes.disconnected', 'Disconnected')));
                if (shown >= 0) {
                    const badge = el('span', 'pane-number', String(shown + 1));
                    badge.setAttribute('aria-hidden', 'true');
                    row.append(el('span', 'sr-only', paneName(shown)), badge);
                }
                row.addEventListener('click', () => {
                    if (shown === active) {
                        chosen[active] = null;
                    } else {
                        // A session is shown once: placing it moves it.
                        if (shown >= 0) chosen[shown] = null;
                        chosen[active] = session.id;
                        const next = chosen.findIndex((value, index) => value === null && index !== shown);
                        if (next >= 0) active = next;
                    }
                    render(row.dataset.key);
                });
                rows.append(row);
            });
            side.append(heading, rows);
            list.replaceChildren(stage, side);
            if (focusKey) list.querySelector(`[data-key="${CSS.escape(focusKey)}"]`)?.focus();
        };
        const allSessions = this.getTabOrderedSessionIds().map(id => this.sessions[id]);
        render();

        const closeBtn = document.getElementById('closePaneAssignmentModal');
        const cancelBtn = document.getElementById('cancelPaneAssignment');
        const applyBtn = document.getElementById('applyPaneAssignment');

        const closeHandler = () => {
            if (window.ModalManager) {
                window.ModalManager.close(modal);
            } else {
                modal.classList.remove('show');
            }
        };

        const applyHandler = () => {
            this.applyPaneAssignments(targetLayout, chosen.map(value => (value === '__new__' ? null : value)));
            chosen.forEach((value, index) => {
                if (value === '__new__' && window.openConnectionModalForPane) {
                    setTimeout(() => window.openConnectionModalForPane(index), 100);
                }
            });

            closeHandler();
        };

        closeBtn.onclick = closeHandler;
        cancelBtn.onclick = closeHandler;
        applyBtn.onclick = applyHandler;

        if (window.ModalManager) {
            window.ModalManager.open(modal);
        } else {
            modal.classList.add('show');
        }
    },

    applyPaneAssignments(layout, assignments) {
        const grid = this.ensureTerminalGrid();
        if (!grid) {
            return;
        }

        if (this.windowMode) {
            this.setWindowModePreference(false);
            this.teardownWindowMode();
        }
        this.connectionLauncherSessions.clear();
        this.layout = layout;
        this.paneAssignments = new Array(layout).fill(null);

        this.parkTerminalWrappers();

        grid.className = `terminal-grid split-${layout}`;
        grid.replaceChildren();

        for (let i = 0; i < layout; i++) {
            const pane = document.createElement('div');
            pane.className = 'terminal-pane';
            pane.dataset.paneIndex = String(i);
            pane.addEventListener('click', () => {
                this.setActivePane(i);
            });
            grid.appendChild(pane);
        }

        const assignedSessions = new Set();
        for (let i = 0; i < layout; i++) {
            if (assignments[i] && this.sessions[assignments[i]] && !assignedSessions.has(assignments[i])) {
                this.paneAssignments[i] = assignments[i];
                assignedSessions.add(assignments[i]);
            }
            this.renderPane(i);
        }

        if (this.activePaneIndex >= layout) {
            this.activePaneIndex = 0;
        }
        this.setActivePane(this.activePaneIndex);
        this.updateSplitControls();
    },

    // Floating windows -----------------------------------------------------
    // Each pane slot becomes a window on a desktop. Slots keep their index
    // while a window is open so in-flight connections still find their pane.

    initWindowMode() {
        try {
            this.windowCompactMedia = window.matchMedia?.(
                '(max-width: 767px), (max-height: 520px)'
            ) || null;
        } catch {
            this.windowCompactMedia = null;
        }
        this.windowCompactMedia?.addEventListener?.(
            'change', () => this.applyWindowModePreference()
        );
        this.windowModePreferred = this.readWindowModePreference();
        this.applyWindowModePreference();
    },

    isWindowModeAvailable() {
        return typeof TerminalWindows !== 'undefined'
            && Boolean(this.ensureTerminalGrid())
            && !this.windowCompactMedia?.matches;
    },

    readWindowModePreference() {
        try {
            return localStorage.getItem(this.windowModeStorageKey) === 'on';
        } catch {
            return false;
        }
    },

    setWindowModePreference(enabled) {
        this.windowModePreferred = Boolean(enabled);
        try {
            localStorage.setItem(this.windowModeStorageKey, enabled ? 'on' : 'off');
        } catch {
            // The layout still applies to this page without storage.
        }
    },

    setWindowMode(enabled) {
        this.setWindowModePreference(enabled);
        this.applyWindowModePreference();
    },

    // Narrow screens fall back to a single pane and return to windows when
    // there is room again, without forgetting the preference.
    applyWindowModePreference() {
        const wanted = this.windowModePreferred && this.isWindowModeAvailable();
        if (wanted && !this.windowMode) {
            this.enterWindowMode();
        } else if (!wanted && this.windowMode) {
            this.leaveWindowMode(1);
        } else {
            this.updateSplitControls();
        }
    },

    windowText(key, fallback) {
        const value = window.i18n ? i18n.t(key) : null;
        return value && value !== key ? value : fallback;
    },

    getTabOrderedSessionIds() {
        const tabs = this.getSessionTabsElement();
        const ordered = Array.from(tabs?.children || [])
            .map(tab => (String(tab.id || '').startsWith('tab-') ? tab.id.slice(4) : null))
            .filter(sessionId => sessionId && this.sessions[sessionId]);
        Object.keys(this.sessions).forEach(sessionId => {
            if (!ordered.includes(sessionId)) ordered.push(sessionId);
        });
        return ordered;
    },

    parkTerminalWrappers() {
        const container = document.getElementById('terminalsContainer');
        if (!container) {
            return;
        }
        Object.values(this.sessions).forEach(session => {
            const wrapper = document.getElementById(session.terminalId);
            if (wrapper && wrapper.parentElement !== container) {
                wrapper.classList.add('unassigned');
                container.appendChild(wrapper);
            }
        });
    },

    windowDesktopCallbacks() {
        return {
            label: key => (window.i18n ? i18n.t(key) : null),
            minSize: {width: TerminalWindows.MIN_WIDTH, height: TerminalWindows.MIN_HEIGHT},
            onActivate: index => this.setActivePane(index),
            onInteractionEnd: index => {
                if (index === this.activePaneIndex) this.focusWindowContent(index);
            },
            onMinimizeRequest: index => this.minimizeWindow(index),
            onCloseRequest: index => this.closeWindow(index),
            onMinimizeStart: index => {
                this.updateWindowTabState();
                if (index === this.activePaneIndex) this.activateTopWindow();
            },
            onMinimized: index => {
                this.renderPane(index);
                this.saveWindowLayouts();
            },
            onRestored: index => {
                this.renderPane(index);
                this.updateWindowTabState();
            },
            onLayout: (index, {final}) => this.syncWindowTerminal(index, final),
            onChange: () => this.saveWindowLayouts(),
            onReflow: () => this.scheduleWindowTerminalSync(),
            minimizeTarget: index => {
                const sessionId = this.paneAssignments[index];
                const tab = sessionId ? document.getElementById(`tab-${sessionId}`) : null;
                return tab?.getBoundingClientRect?.() || null;
            },
            renderEmpty: container => this.renderWindowDesktopEmpty(container),
        };
    },

    enterWindowMode() {
        const grid = this.ensureTerminalGrid();
        if (!grid || this.windowMode || typeof TerminalWindows === 'undefined') {
            return;
        }
        const focusedSessionId = this.getWorkspaceSession();
        const sessionIds = this.getTabOrderedSessionIds().slice(0, this.maxWindows);
        const saved = this.readWindowLayouts();

        this.parkTerminalWrappers();
        this.connectionLauncherSessions.clear();
        this.windowMode = true;
        this.layout = 'windows';
        this.paneAssignments = sessionIds.length ? sessionIds.slice() : [null];
        grid.className = 'terminal-grid window-mode';
        grid.replaceChildren();
        this.windowDesktop = TerminalWindows.createDesktop(grid, this.windowDesktopCallbacks());

        const fresh = [];
        this.paneAssignments.forEach((sessionId, index) => {
            const layout = sessionId ? saved[sessionId] : null;
            this.windowDesktop.open(index, {
                ...(sessionId ? this.windowOpenConfig(layout) : {fraction: this.centeredWindowFraction()}),
                animate: false,
            });
            if (!layout) fresh.push(index);
        });
        if (sessionIds.length && fresh.length) {
            this.windowDesktop.arrange('tile', fresh, {animated: false});
        }
        sessionIds
            .map((sessionId, index) => ({index, z: Number(saved[sessionId]?.z ?? -1)}))
            .sort((a, b) => a.z - b.z)
            .forEach(item => this.windowDesktop.focus(item.index));

        this.paneAssignments.forEach((sessionId, index) => {
            this.renderPane(index);
            this.updateWindowChrome(index);
        });

        const focusedIndex = focusedSessionId ? this.paneAssignments.indexOf(focusedSessionId) : -1;
        this.updateSplitControls();
        if (focusedIndex !== -1 && !this.windowDesktop.isMinimized(focusedIndex)) {
            this.setActivePane(focusedIndex);
        } else {
            this.activateTopWindow();
        }
        this.scheduleWindowTerminalSync();
    },

    leaveWindowMode(layout = 1) {
        if (!this.windowMode) {
            return;
        }
        this.teardownWindowMode();
        this.buildSplitLayout(layout);
    },

    teardownWindowMode() {
        if (!this.windowMode) {
            return;
        }
        const ordered = this.getWindowStackOrder();
        this.saveWindowLayouts();
        clearTimeout(this.windowSyncTimer);
        this.windowSyncTimer = null;
        this.parkTerminalWrappers();
        this.windowDesktop?.destroy();
        this.windowDesktop = null;
        this.windowMode = false;
        this.connectionLauncherSessions.clear();
        this.paneAssignments = ordered;
        this.layout = null;
        this.activePaneIndex = 0;
        const grid = this.ensureTerminalGrid();
        if (grid) {
            grid.replaceChildren();
            grid.className = 'terminal-grid';
        }
        this.updateWindowTabState();
        this.updateSplitControls();
    },

    // Front-most windows first, then minimized ones, so a split layout picks
    // up the sessions the user was looking at.
    getWindowStackOrder() {
        const desktop = this.windowDesktop;
        if (!desktop) {
            return this.paneAssignments.filter(Boolean);
        }
        const visible = desktop.visibleOrder().reverse();
        const hidden = desktop.order().reverse().filter(index => !visible.includes(index));
        return [...visible, ...hidden]
            .map(index => this.paneAssignments[index])
            .filter(sessionId => sessionId && this.sessions[sessionId]);
    },

    centeredWindowFraction() {
        const bounds = this.windowDesktop.bounds();
        const size = TerminalWindows.defaultSize(bounds);
        return TerminalWindows.toFraction({
            x: Math.round((bounds.width - size.width) / 2),
            y: Math.max(16, Math.round((bounds.height - size.height) / 2) - 16),
            width: size.width,
            height: size.height,
        }, bounds);
    },

    windowOpenConfig(layout) {
        if (!layout || typeof layout !== 'object') {
            return {};
        }
        return {
            fraction: layout.fraction,
            restoreFraction: layout.restoreFraction,
            maximized: layout.maximized === true,
            tiled: layout.tiled === true,
            minimized: layout.minimized === true,
        };
    },

    openWindowForSlot(index, sessionId, {slotWasEmpty = false} = {}) {
        const desktop = this.windowDesktop;
        if (!desktop) {
            return;
        }
        const layout = this.readWindowLayouts()[sessionId];
        // A restored session reclaims its own placement, even when it lands
        // in the launcher window that was waiting for it.
        if (!desktop.isOpen(index) || (layout && slotWasEmpty)) {
            desktop.open(index, this.windowOpenConfig(layout));
        }
    },

    allocateWindowSlot({render = true} = {}) {
        const desktop = this.windowDesktop;
        if (!desktop) {
            return -1;
        }
        const openCount = this.paneAssignments.filter((_, index) => desktop.isOpen(index)).length;
        if (openCount >= this.maxWindows) {
            return -1;
        }
        let index = this.paneAssignments.findIndex(
            (sessionId, slot) => !sessionId && !desktop.isOpen(slot)
        );
        if (index === -1) {
            index = this.paneAssignments.length;
            this.paneAssignments.push(null);
        }
        desktop.open(index, desktop.visibleOrder().length ? {} : {
            fraction: this.centeredWindowFraction(),
        });
        if (render) {
            this.renderPane(index);
            this.updateWindowChrome(index);
        }
        return index;
    },

    openNewWindow() {
        if (!this.windowMode) {
            return -1;
        }
        const index = this.allocateWindowSlot();
        if (index === -1) {
            window.showNotification?.(
                this.windowText('windows.limitReached', 'Close a window to open another one.'),
                'info',
            );
            return -1;
        }
        this.setActivePane(index);
        return index;
    },

    minimizeWindow(index) {
        if (!this.windowMode || !this.paneAssignments[index]) {
            return false;
        }
        return Boolean(this.windowDesktop?.minimize(index));
    },

    closeWindow(index) {
        if (!this.windowMode || !this.windowDesktop?.isOpen(index)) {
            return;
        }
        if (this.connectionLauncherSessions.has(index)) {
            this.restoreConnectionLauncher(index);
            return;
        }
        const sessionId = this.paneAssignments[index];
        if (sessionId && this.sessions[sessionId]) {
            this.requestCloseSession(sessionId);
            return;
        }
        this.closeWindowSlot(index);
    },

    closeWindowSlot(index, {activate = true} = {}) {
        const desktop = this.windowDesktop;
        if (!desktop) {
            return;
        }
        this.connectionLauncherSessions.delete(index);
        if (index < this.paneAssignments.length) {
            this.paneAssignments[index] = null;
        }
        desktop.close(index);
        while (this.paneAssignments.length
                && !this.paneAssignments[this.paneAssignments.length - 1]
                && !desktop.isOpen(this.paneAssignments.length - 1)) {
            this.paneAssignments.pop();
        }
        if (activate) {
            this.activateTopWindow();
        }
        this.updateWindowTabState();
    },

    activateTopWindow({focus = true} = {}) {
        const top = this.windowDesktop?.topMost();
        if (top !== null && top !== undefined) {
            this.setActivePane(top, {focus});
            return;
        }
        this.activeSessionId = null;
        this.updateSessionMeta(null);
        document.querySelectorAll('.session-tab.active').forEach(tab => {
            tab.classList.remove('active');
        });
        this.windowDesktop?.refreshEmpty({rerender: true});
        this.updateWindowTabState();
        this.notifyWorkspaceChange();
    },

    focusWindowContent(index) {
        if (this.connectionLauncherSessions.has(index) || !this.paneAssignments[index]) {
            this.focusConnectionLauncher(index);
        } else {
            this.focusActivePane();
        }
    },

    arrangeWindows(mode) {
        const desktop = this.windowDesktop;
        if (!this.windowMode || !desktop) {
            return;
        }
        // Arrange in tab order; a cascade keeps the focused window on top.
        const visible = desktop.visibleOrder();
        const ordered = [
            ...this.getTabOrderedSessionIds().map(sessionId => this.paneAssignments.indexOf(sessionId)),
            ...this.paneAssignments.map((sessionId, index) => (sessionId ? -1 : index)),
        ].filter((index, position, list) => (
            visible.includes(index) && list.indexOf(index) === position
        ));
        if (mode === 'cascade' && ordered.includes(this.activePaneIndex)) {
            ordered.splice(ordered.indexOf(this.activePaneIndex), 1);
            ordered.push(this.activePaneIndex);
        }
        desktop.arrange(mode === 'cascade' ? 'cascade' : 'tile', ordered);
        const top = this.windowDesktop.topMost();
        if (top !== null && top !== this.activePaneIndex) {
            this.setActivePane(top);
        }
        this.saveWindowLayouts();
    },

    updateWindowTabState() {
        Object.keys(this.sessions).forEach(sessionId => {
            const tab = document.getElementById(`tab-${sessionId}`);
            if (!tab) return;
            const index = this.windowMode ? this.paneAssignments.indexOf(sessionId) : -1;
            tab.classList.toggle(
                'is-minimized',
                index !== -1 && Boolean(this.windowDesktop?.isMinimized(index)),
            );
        });
    },

    refreshWindowChrome(sessionId) {
        if (!this.windowMode) {
            return;
        }
        const index = this.paneAssignments.indexOf(sessionId);
        if (index !== -1) {
            this.updateWindowChrome(index);
        }
    },

    updateWindowChrome(index) {
        if (!this.windowMode || !this.windowDesktop?.isOpen(index)) {
            return;
        }
        const sessionId = this.paneAssignments[index];
        const session = sessionId ? this.sessions[sessionId] : null;
        if (!session || this.connectionLauncherSessions.has(index)) {
            this.windowDesktop.setChrome(index, {
                title: this.windowText('windows.newConnection', 'New connection'),
                subtitle: this.windowText(
                    'windows.newConnectionHint', 'Pick a saved host or use Quick Connect'
                ),
                status: 'idle',
                minimizable: false,
            });
            return;
        }
        const dot = document.getElementById(`tab-${sessionId}`)?.querySelector('.status-dot');
        const status = dot?.classList.contains('connecting')
            ? 'connecting'
            : (session.connected ? 'connected' : 'disconnected');
        const parts = [session.displayName || session.guest
            ? `${session.username}@${session.host}:${session.port}`
            : `SSH · ${session.port}`];
        if (session.viaSocks || session.socksProxyId) parts.push(this.socksLabel(session));
        if (session.viaJump) {
            parts.push(`${this.windowText('connection.via', 'via')} ${session.viaJump}`);
        }
        const badges = [];
        if (session.useHerdr && !session.useTmux) {
            badges.push({icon: 'view_quilt', title: this.windowText('herdr.sessionMode', 'Herdr')});
        }
        if (session.useTmux) {
            badges.push({
                icon: 'push_pin',
                title: session.tmuxSessionName ? `tmux: ${session.tmuxSessionName}` : 'tmux',
            });
        }
        const identity = window.HostPlatform?.sessionIdentity?.(session, this.savedHostFor(session)) || null;
        // The title bar names the host's role, system, machine and services as text.
        const known = identity ? [identity.label, identity.system, identity.virt, identity.services] : [];
        this.windowDesktop.setChrome(index, {
            title: this.getDisplayLabel(sessionId, session.username, session.host),
            subtitle: parts.join(' · '),
            identity: known.filter(Boolean).join(' · '),
            status,
            badges,
            role: identity?.role || null,
            closeLabel: this.windowText('session.close', 'Close session'),
        });
    },

    renderWindowDesktopEmpty(container) {
        const hasSessions = Object.keys(this.sessions).length > 0;
        const icon = document.createElement('span');
        icon.className = 'ws-desktop-empty-icon material-icons';
        icon.setAttribute('aria-hidden', 'true');
        icon.textContent = hasSessions ? 'web_asset_off' : 'web_asset';
        const title = document.createElement('h2');
        title.textContent = this.windowText('windows.emptyTitle', 'No visible windows');
        const text = document.createElement('p');
        text.textContent = hasSessions
            ? this.windowText(
                'windows.emptyMinimized',
                'Select a session tab above to show its terminal.',
            )
            : this.windowText('windows.emptyHint', 'Open a connection to start a terminal window.');
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-primary ws-desktop-empty-action';
        const buttonIcon = document.createElement('span');
        buttonIcon.className = 'material-icons';
        buttonIcon.setAttribute('aria-hidden', 'true');
        buttonIcon.textContent = 'add';
        const buttonLabel = document.createElement('span');
        buttonLabel.textContent = this.windowText('windows.newWindow', 'New window');
        button.append(buttonIcon, buttonLabel);
        button.addEventListener('click', () => this.openNewWindow());
        container.append(icon, title, text, button);
    },

    // Live resizes refit locally; the remote PTY learns the size once the
    // gesture settles so full-screen programs redraw once, not per frame.
    syncWindowTerminal(index, final) {
        const sessionId = this.paneAssignments[index];
        if (!sessionId || this.connectionLauncherSessions.has(index)
                || this.windowDesktop?.isMinimized(index)) {
            return;
        }
        if (!final) {
            TerminalManager.fitTerminal?.(sessionId);
            this.scheduleWindowTerminalSync(400);
            return;
        }
        TerminalManager.fitAndSyncVisibleTerminals?.({
            socket: window.socket,
            isConnected: candidateId => (
                candidateId === sessionId && Boolean(this.sessions[sessionId]?.connected)
            ),
        });
    },

    scheduleWindowTerminalSync(delay = 120) {
        clearTimeout(this.windowSyncTimer);
        this.windowSyncTimer = setTimeout(() => {
            this.windowSyncTimer = null;
            if (!this.windowMode) return;
            TerminalManager.fitAndSyncVisibleTerminals?.({
                socket: window.socket,
                isConnected: sessionId => Boolean(this.sessions[sessionId]?.connected),
            });
        }, delay);
    },

    windowLayoutStorageKey() {
        const scope = this.displayNameScope();
        return scope ? `${this.windowLayoutStoragePrefix}${scope}` : null;
    },

    readWindowLayouts() {
        const key = this.windowLayoutStorageKey();
        if (!key) return {};
        try {
            const value = JSON.parse(window.sessionStorage?.getItem(key) || '{}');
            return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
        } catch {
            return {};
        }
    },

    writeWindowLayouts(layouts) {
        const key = this.windowLayoutStorageKey();
        if (!key) return;
        try {
            const entries = Object.entries(layouts).slice(-32);
            window.sessionStorage?.setItem(key, JSON.stringify(Object.fromEntries(entries)));
        } catch {
            // Window placement is a convenience; the workspace works without it.
        }
    },

    saveWindowLayouts() {
        if (!this.windowMode || !this.windowDesktop) {
            return;
        }
        const layouts = this.readWindowLayouts();
        this.paneAssignments.forEach((sessionId, index) => {
            const snapshot = sessionId ? this.windowDesktop.snapshot(index) : null;
            if (snapshot) {
                delete layouts[sessionId];
                layouts[sessionId] = snapshot;
            }
        });
        this.writeWindowLayouts(layouts);
    },

    forgetWindowLayout(sessionId) {
        const layouts = this.readWindowLayouts();
        if (!Object.prototype.hasOwnProperty.call(layouts, sessionId)) return;
        delete layouts[sessionId];
        this.writeWindowLayouts(layouts);
    }
};
