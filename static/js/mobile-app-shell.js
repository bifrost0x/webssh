/* Navigation of phones and tablets: the column with hosts and sessions, the dock
   and the bar above the terminal. A phone shows one of them at a time, a tablet
   shows the column beside the content. */
(function(root, factory) {
    const api = factory();
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    if (root) root.MobileAppShell = api;
}(typeof window !== 'undefined' ? window : globalThis, function() {
    'use strict';

    const LIST_PAGES = Object.freeze(['hosts', 'sessions']);
    // Actions of the session menu that need an open session.
    const SESSION_ACTIONS = Object.freeze([
        'mobileBroadcastAction', 'mobileSearchAction', 'mobileTranscriptAction', 'compactReconnectAction', 'compactCloseAction',
    ]);

    function createController(options = {}) {
        const windowRef = options.window || window;
        const documentRef = options.document || document;
        const sessionManager = options.sessionManager || windowRef.SessionManager;
        const terminalManager = options.terminalManager || windowRef.TerminalManager;
        const byId = id => documentRef.getElementById(id);
        const body = documentRef.body;
        const elements = {
            headerButtons: byId('headerButtons'),
            moreButton: byId('mobileMoreBtn'),
            commandToggle: byId('mobileCommandToggle'),
            mobileInput: byId('mobileInput'),
            sessionSummary: byId('mobileSessionSummary'),
            sessionSummaryLabel: byId('mobileSessionSummaryLabel'),
            sessionSummaryState: byId('mobileSessionSummaryState'),
            column: byId('compactColumn'),
            title: byId('compactTitle'),
            host: byId('compactHost'),
            hosts: byId('compactHosts'),
            sessions: byId('compactSessions'),
            search: byId('compactSearch'),
            add: byId('compactAdd'),
            back: byId('compactBack'),
            files: byId('compactFiles'),
            commands: byId('compactCommands'),
            menu: byId('compactSessionMenu'),
            dots: byId('compactDots'),
            count: byId('compactSessionCount'),
            dockItems: Array.from(documentRef.querySelectorAll?.('[data-mobile-view]') || []),
        };
        const listeners = [];
        let initialized = false;
        let commandOpen = false;
        let moreOpen = false;
        let columnHidden = false;
        // Two sides of files fill a tablet: the column opens only to choose a host.
        let filesFilled = false;
        let choosingFiles = false;
        let overviewRequested = false;
        let primaryView = body?.dataset?.primaryWorkspace || 'workspaces';
        // The page of the column; a phone shows it in place of the content.
        let page = primaryView === 'workspaces' ? 'sessions' : 'hosts';
        let pageShown = true;
        let hostId = null;
        let listPage = page;
        let shownView = null;
        let pending = 0;

        const hostList = windowRef.CompactHosts?.create({
            window: windowRef, sessionManager, list: elements.hosts, page: elements.host,
            showHost: id => showPage('host', {host: id}),
            showList: () => showPage('hosts'),
            openOverview: () => byId('overviewNavBtn')?.click(),
            showWorkspaces: () => windowRef.primaryWorkspaceController?.showWorkspaces(),
        });
        const sessionList = windowRef.CompactSessions?.create({
            window: windowRef, sessionManager, terminalManager, list: elements.sessions,
            openSession: id => {
                windowRef.primaryWorkspaceController?.showWorkspaces();
                sessionManager.switchSession(id);
            },
            connect: () => windowRef.openDefaultConnectionModal?.(),
        });

        function listen(target, name, listener, capture = false) {
            target?.addEventListener?.(name, listener, capture);
            listeners.push(() => target?.removeEventListener?.(name, listener, capture));
        }

        const form = () => windowRef.FormFactor?.current() || 'desktop';
        const isPhone = () => form() === 'phone';
        const isCompact = () => windowRef.FormFactor?.isCompact() === true;
        const translate = (key, fallback) => windowRef.i18n?.t?.(key, fallback) ?? fallback;
        const workspaceSession = () => sessionManager?.getWorkspaceSession?.() || sessionManager?.getActiveSession?.();
        const pendingConnection = () => Object.values(sessionManager?.pendingConnections || {})[0];

        function scheduleTerminalFit() {
            windowRef.requestAnimationFrame?.(() => {
                terminalManager?.fitAndSyncVisibleTerminals?.({
                    socket: windowRef.socket,
                    isConnected: sessionId => Boolean(sessionManager?.getSession?.(sessionId)?.connected),
                    force: true,
                });
            });
        }

        // What fills the window: a page of the column, the More page, the terminal
        // or one of the other views.
        function currentView() {
            if (!isCompact()) return null;
            if (isPhone() && moreOpen) return 'more';
            if (isPhone() && pageShown) return 'page';
            return primaryView === 'workspaces' ? 'terminal' : 'view';
        }

        function renderColumn() {
            if (!isCompact()) return;
            if (page === 'host' && hostList && !hostList.renderHost(hostId)) page = 'hosts';
            if (page === 'hosts') hostList?.renderList();
            if (page === 'sessions') sessionList?.render();
        }

        function renderDock() {
            const view = currentView();
            const shownPage = page === 'host' ? 'hosts' : page;
            elements.dockItems.forEach(button => {
                const name = button.dataset.mobileView;
                let selected;
                if (name === 'more') selected = moreOpen || (view === 'view' && primaryView !== 'files' && isPhone());
                else if (name === 'files') selected = !moreOpen && view !== 'page' && primaryView === 'files';
                else selected = !moreOpen && name === shownPage && (view === 'page' || (!isPhone() && primaryView !== 'files'));
                button.classList.toggle('active', selected);
                if (selected) button.setAttribute('aria-current', 'page');
                else button.removeAttribute('aria-current');
            });
        }

        function render() {
            const view = currentView();
            if (view) body.dataset.compactView = view;
            else delete body.dataset.compactView;
            const tabletTerminal = view === 'terminal' && !isPhone();
            const tabletFiles = filesFilled && primaryView === 'files' && view === 'view' && !isPhone();
            body.classList.toggle('compact-column-hidden', (tabletTerminal && columnHidden) || (tabletFiles && !choosingFiles));
            if (byId('fmShowHosts')) byId('fmShowHosts').hidden = !tabletFiles || choosingFiles;
            if (elements.column) {
                elements.column.hidden = !view;
                elements.column.dataset.page = page;
            }
            if (elements.host) elements.host.hidden = page !== 'host';
            if (elements.hosts) elements.hosts.hidden = page !== 'hosts';
            if (elements.sessions) elements.sessions.hidden = page !== 'sessions';
            if (elements.search) elements.search.hidden = page === 'sessions';
            if (elements.title) {
                const key = page === 'sessions' ? 'account.sessions' : 'connectionAssets.hosts';
                elements.title.dataset.i18n = key;
                elements.title.textContent = translate(key, page === 'sessions' ? 'Sessions' : 'Hosts');
            }
            if (elements.add) {
                const [key, fallback] = page === 'sessions' ? ['connection.newConnection', 'Quick Connect'] : ['profiles.newHost', 'New host'];
                elements.add.dataset.i18nAriaLabel = key;
                elements.add.setAttribute('aria-label', translate(key, fallback));
            }
            if (elements.back) {
                const [key, fallback, glyph] = !tabletTerminal ? ['compact.back', 'Back', 'arrow_back_ios_new']
                    : columnHidden ? ['compact.showList', 'Show list', 'menu'] : ['compact.hideList', 'Hide list', 'menu_open'];
                elements.back.dataset.i18nAriaLabel = key;
                elements.back.setAttribute('aria-label', translate(key, fallback));
                elements.back.firstElementChild.textContent = glyph;
            }
            sessionList?.setVisible(Boolean(view) && page === 'sessions' && (view === 'page' || !isPhone()) && !moreOpen);
            renderDock();
            if (view !== shownView) {
                shownView = view;
                if (view === 'terminal') scheduleTerminalFit();
            }
        }

        function showPage(next, {host = null} = {}) {
            const focusWasInside = elements.column?.contains(documentRef.activeElement)
                || !LIST_PAGES.includes(next);
            page = next;
            pageShown = true;
            hostId = host;
            if (LIST_PAGES.includes(next)) listPage = next;
            setMoreOpen(false, {restoreFocus: false});
            setCommandOpen(false);
            renderColumn();
            render();
            if (focusWasInside && elements.column && !elements.column.contains(documentRef.activeElement)) {
                (page === 'host' ? byId('compactHostBack') : elements.title)?.focus({preventScroll: true});
            }
        }

        function showContent() {
            pageShown = false;
            render();
        }

        function renderDots(ids, active) {
            if (!elements.dots) return;
            elements.dots.hidden = ids.length < 2;
            elements.dots.replaceChildren(...(ids.length < 2 ? [] : ids.map(id => {
                const dot = documentRef.createElement('span');
                dot.toggleAttribute('data-active', id === active);
                return dot;
            })));
        }

        function updateSessionSummary() {
            const sessionId = workspaceSession();
            const session = sessionId ? sessionManager?.getSession?.(sessionId) : null;
            const waiting = pendingConnection();
            const connected = Boolean(!waiting && session?.connected && windowRef.socket?.connected !== false);
            const label = waiting ? waiting.label
                : session ? sessionManager.getDisplayLabel(sessionId, session.username, session.host)
                    : translate('connection.newConnection', 'Quick Connect');
            const state = waiting ? translate('compact.connecting', 'Connecting…')
                : connected ? [translate('workspace.connected', 'Connected'), sessionManager.keyExchangeStatus?.(session)?.text].filter(Boolean).join(' · ')
                    : session ? translate('panes.disconnected', 'Disconnected') : '';

            if (elements.sessionSummaryLabel) elements.sessionSummaryLabel.textContent = label;
            if (elements.sessionSummaryState) {
                elements.sessionSummaryState.textContent = state;
                elements.sessionSummaryState.parentElement.hidden = !state;
            }
            if (elements.sessionSummary) {
                elements.sessionSummary.dataset.state = waiting ? 'connecting' : connected ? 'connected' : session ? 'disconnected' : 'none';
                elements.sessionSummary.setAttribute('aria-label', session || waiting
                    ? `${label}, ${state}. ${translate('compact.showSessions', 'Show all sessions')}` : label);
            }
            const interactive = Boolean(sessionManager?.getActiveSession?.());
            body.classList.toggle('compact-has-session', interactive);
            // Without a session the dock stays the way out of the empty terminal.
            body.classList.toggle('compact-terminal-empty', !session && !waiting);
            if (elements.commandToggle) elements.commandToggle.disabled = !interactive;
            if (!interactive) setCommandOpen(false);
            SESSION_ACTIONS.forEach(id => {
                const action = byId(id);
                if (action) action.disabled = !interactive;
            });
            const reconnect = byId('compactReconnectAction');
            if (reconnect) reconnect.hidden = !session || connected;
            const ids = (sessionManager?.getTabOrderedSessionIds?.() || []).filter(id => sessionManager.getSession(id));
            if (elements.count) {
                elements.count.textContent = String(ids.length);
                elements.count.hidden = !ids.length;
            }
            renderDots(ids, sessionId);
            syncToolAvailability();
            renderColumn();
            render();
        }

        // The bar opens the same tools as the tabs of the tool panel.
        function syncToolAvailability() {
            [[elements.files, 'contextFilesTab'], [elements.commands, 'contextCommandsTab'],
                [byId('compactMonitorAction'), 'contextDiagnosticsTab']].forEach(([button, tabId]) => {
                if (button) button.disabled = Boolean(byId(tabId)?.disabled);
            });
            const map = byId('compactMapAction');
            if (map) map.disabled = !windowRef.ServiceMap?.available(workspaceSession());
        }

        function setCommandOpen(open) {
            const wasOpen = commandOpen;
            commandOpen = Boolean(open && isCompact() && !elements.commandToggle?.disabled);
            body.classList.toggle('mobile-command-open', commandOpen);
            if (elements.commandToggle) {
                const key = commandOpen ? 'terminal.hideInput' : 'terminal.showInput';
                elements.commandToggle.setAttribute('aria-expanded', String(commandOpen));
                elements.commandToggle.setAttribute('aria-label', translate(key, commandOpen ? 'Hide command input' : 'Show command input'));
                elements.commandToggle.dataset.i18nAriaLabel = key;
            }
            if (commandOpen) elements.mobileInput?.focus();
            if (commandOpen !== wasOpen) scheduleTerminalFit();
            return commandOpen;
        }

        function setMoreOpen(open, {restoreFocus = true} = {}) {
            const wasOpen = moreOpen;
            moreOpen = Boolean(open && isCompact());
            if (moreOpen === wasOpen) return moreOpen;
            if (moreOpen) setCommandOpen(false);
            elements.headerButtons?.classList.toggle('is-open', moreOpen);
            body.classList.toggle('mobile-more-open', moreOpen);
            elements.moreButton?.setAttribute('aria-expanded', String(moreOpen));
            render();
            if (moreOpen) byId('compactMoreTitle')?.focus({preventScroll: true});
            else if (restoreFocus) elements.moreButton?.focus();
            return moreOpen;
        }

        function openTool(tabId) {
            windowRef.primaryWorkspaceController?.showWorkspaces();
            const tab = byId(tabId);
            if (tab?.getAttribute('aria-selected') === 'true') windowRef.workspaceLayoutController?.closeContext('user');
            else tab?.click();
        }

        function handleDockClick(event) {
            const view = event.currentTarget.dataset.mobileView;
            if (view === 'more') setMoreOpen(!moreOpen);
            else if (view === 'files') {
                setMoreOpen(false, {restoreFocus: false});
                byId('fileTransferBtn')?.click();
            } else showPage(view);
        }

        function handleBack() {
            if (isPhone()) {
                windowRef.workspaceLayoutController?.closeContext?.();
                showPage(listPage);
                return;
            }
            columnHidden = !columnHidden;
            render();
            scheduleTerminalFit();
        }

        function handleSessionSummary() {
            if (!workspaceSession() && !pendingConnection()) {
                windowRef.openDefaultConnectionModal?.();
                return;
            }
            columnHidden = false;
            windowRef.workspaceLayoutController?.closeContext?.();
            showPage('sessions');
        }

        function switchSession(direction) {
            if (currentView() !== 'terminal') return;
            const ids = sessionList?.ids() || [];
            const next = ids[ids.indexOf(workspaceSession()) + (direction === 'left' ? 1 : -1)];
            if (next) sessionManager.switchSession(next);
        }

        function init() {
            if (initialized || !body) return controller;
            initialized = true;
            elements.dockItems.forEach(button => listen(button, 'click', handleDockClick));
            listen(elements.back, 'click', handleBack);
            listen(byId('compactHostBack'), 'click', () => showPage('hosts'));
            listen(elements.search, 'click', () => windowRef.openCommandPalette?.());
            listen(elements.add, 'click', () => {
                if (page === 'sessions') windowRef.openDefaultConnectionModal?.();
                else hostList?.newHost();
            });
            listen(elements.files, 'click', () => openTool('contextFilesTab'));
            listen(elements.commands, 'click', () => openTool('contextCommandsTab'));
            listen(byId('compactMonitorAction'), 'click', () => openTool('contextDiagnosticsTab'));
            listen(byId('compactMapAction'), 'click', () => windowRef.ServiceMap?.open(workspaceSession(), byId('compactSessionMenuBtn')));
            listen(byId('compactReconnectAction'), 'click', () => sessionManager.requestReconnect(workspaceSession()));
            listen(byId('compactCloseAction'), 'click', () => sessionManager.requestCloseSession(workspaceSession()));
            listen(byId('compactManageHosts'), 'click', () => byId('manageProfilesBtn')?.click());
            // Closes before the action runs, so a dialog it opens returns the focus to the menu button.
            listen(elements.menu, 'click', event => {
                if (event.target.closest('button')) elements.menu.hidePopover?.();
            }, true);
            // The layout buttons of a tablet stand for those of the tab row, which it does not show.
            const layoutButton = button => documentRef.querySelector(`.split-controls [data-layout="${button.dataset.compactLayout}"]`);
            const layoutButtons = Array.from(documentRef.querySelectorAll('[data-compact-layout]'));
            layoutButtons.forEach(button => listen(button, 'click', () => layoutButton(button)?.click()));
            listen(elements.menu, 'beforetoggle', () => layoutButtons.forEach(button => {
                button.setAttribute('aria-pressed', String(layoutButton(button)?.classList.contains('active') === true));
            }));
            listen(elements.commandToggle, 'click', () => setCommandOpen(!commandOpen));
            listen(byId('mobileInputCloseBtn'), 'click', () => setCommandOpen(false));
            listen(elements.sessionSummary, 'click', handleSessionSummary);
            // Runs before the button opens the view, so the switch below knows who asked for it.
            listen(byId('overviewNavBtn'), 'click', () => { overviewRequested = true; }, true);
            listen(windowRef, 'session-workspace-change', updateSessionSummary);
            listen(windowRef, 'session-removed', () => {
                updateSessionSummary();
                if (isPhone() && currentView() === 'terminal' && !sessionManager.getAllSessions().length) showPage('hosts');
            });
            listen(windowRef, 'connection-pending-change', () => {
                const count = Object.keys(sessionManager.pendingConnections || {}).length;
                if (count > pending && primaryView === 'workspaces') showContent();
                pending = count;
                updateSessionSummary();
            });
            ['languageChanged', 'profile-list-change', 'jump-host-list-change', 'socks-proxy-list-change'].forEach(
                name => listen(windowRef, name, updateSessionSummary),
            );
            listen(windowRef, 'overview-attention-change', event => {
                hostList?.setAttention(event.detail.items);
                if (page === 'hosts') renderColumn();
            });
            listen(windowRef, 'file-workspace-change', () => {
                const filled = windowRef.sftpFileManager?.bothSidesOccupied?.() === true;
                if (filled === filesFilled) return;
                filesFilled = filled;
                choosingFiles = false;
                render();
            });
            // A chosen host and work in the files give the width back.
            listen(documentRef, 'click', event => {
                // Captured, because a file row keeps its click to itself.
                const show = Boolean(event.target.closest?.('#fmShowHosts'));
                if (!show && !(choosingFiles && event.target.closest?.('#sftpFileManager, .compact-row-main'))) return;
                choosingFiles = show;
                if (show) {
                    page = 'hosts';
                    renderColumn();
                }
                render();
            }, true);
            listen(documentRef, 'workspace-context-change', event => {
                if (event.detail?.activeContext === 'files') setCommandOpen(false);
                syncToolAvailability();
            });
            listen(documentRef, 'workspace-context-availability-change', syncToolAvailability);
            listen(windowRef, 'primary-workspace-change', event => {
                primaryView = event.detail?.view || 'workspaces';
                // Phones start on the hosts; the Overview opens there only on request.
                if (primaryView === 'overview' && !overviewRequested) {
                    page = 'hosts';
                    pageShown = true;
                } else pageShown = false;
                overviewRequested = false;
                setMoreOpen(false, {restoreFocus: false});
                if (primaryView !== 'workspaces') setCommandOpen(false);
                renderColumn();
                render();
            });
            listen(windowRef, 'shared-hosts-change', renderColumn);
            listen(windowRef, 'form-factor-change', () => {
                // A window that became narrow keeps what it showed.
                if (isPhone()) pageShown = false;
                // Wide windows have neither the button of this menu nor its styles.
                elements.menu?.hidePopover?.();
                setMoreOpen(false, {restoreFocus: false});
                setCommandOpen(false);
                renderColumn();
                render();
            });
            listen(documentRef, 'keydown', event => {
                if (event.key !== 'Escape' || event.defaultPrevented) return;
                if (choosingFiles && primaryView === 'files') {
                    event.preventDefault();
                    choosingFiles = false;
                    render();
                    byId('fmShowHosts')?.focus();
                } else if (moreOpen) {
                    event.preventDefault();
                    setMoreOpen(false);
                } else if (commandOpen) {
                    event.preventDefault();
                    setCommandOpen(false);
                }
            });
            windowRef.CompactSheet?.install({document: documentRef, close: () => windowRef.workspaceLayoutController?.closeContext('user')});
            const terminals = byId('terminalsContainer');
            if (terminals) windowRef.CompactSessions?.bindSwipe(windowRef, terminals, switchSession);
            // A direct link opens its view before the shell starts.
            const opened = body.dataset.primaryWorkspace;
            if (opened && !['workspaces', 'overview'].includes(opened)) {
                primaryView = opened;
                pageShown = false;
            }
            updateSessionSummary();
            return controller;
        }

        function destroy() {
            listeners.splice(0).forEach(dispose => dispose());
            initialized = false;
            setMoreOpen(false, {restoreFocus: false});
            setCommandOpen(false);
            sessionList?.setVisible(false);
        }

        const controller = {
            init,
            destroy,
            isPhone,
            isCompact,
            showPage,
            setCommandOpen,
            closeMoreMenu: closeOptions => setMoreOpen(false, closeOptions),
            getState: () => ({commandOpen, moreOpen, page, view: currentView()}),
        };
        return controller;
    }

    return {createController};
}));
