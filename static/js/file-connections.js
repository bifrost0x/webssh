/* Connections of the file workspace. A host opens through its running SSH session
   or the connection dialog of the workspace. A tab outlives its connection: it
   keeps host and folder and connects again. Tabs, folders and layout survive a
   reload of the page; nothing secret is stored. */
(function(root) {
    'use strict';

    const SOURCE_ID = /^(?:sftp-session|sftp-quick|smb-quick|local):[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
    const KINDS = new Set(['sftp', 'smb', 'local']);
    const PANES = ['left', 'right'];
    const MAX_TABS = 20;
    const text = (value, limit = 512) => (typeof value === 'string' && value.length <= limit ? value : '');

    function savedAddress(value) {
        const port = Number(value?.port);
        if (!text(value?.host, 253) || !text(value?.username, 256) || !Number.isInteger(port) || port < 1 || port > 65535) return null;
        return {host: value.host, port, username: value.username,
            jumpHostId: text(value.jumpHostId, 128), socksProxyId: text(value.socksProxyId, 128)};
    }

    const flags = value => Object.fromEntries(Object.entries(value && typeof value === 'object' ? value : {})
        .filter(([key, item]) => /^[A-Za-z]{1,32}$/.test(key) && (typeof item === 'boolean' || ['granted', 'denied', 'unknown'].includes(item))));

    function savedSource(value) {
        if (!value || !SOURCE_ID.test(value.sourceId || '') || !KINDS.has(value.kind)) return null;
        return {
            sourceId: value.sourceId, kind: value.kind, label: text(value.label), endpoint: text(value.endpoint),
            protocol: text(value.protocol, 16), ephemeral: value.ephemeral === true,
            capabilities: (Array.isArray(value.capabilities) ? value.capabilities : []).filter(item => text(item, 32)).slice(0, 32),
            security: flags(value.security), access: flags(value.access),
            profileId: text(value.profileId, 128) || null, shareId: text(value.shareId, 128) || null,
            address: savedAddress(value.address),
        };
    }

    /** What a reload brings back: layout, sides, tabs and their folders. */
    function serialize(workspace) {
        return {
            layout: workspace.layout, activePane: workspace.activePane,
            panes: Object.fromEntries(PANES.map(pane => {
                const tabs = workspace.getTabs(pane);
                return [pane, {
                    active: tabs.indexOf(workspace.getActiveTab(pane)),
                    tabs: tabs.map(tab => ({...savedSource(tab.source), path: tab.paneState.path || '/'})).filter(tab => tab.sourceId),
                }];
            })),
        };
    }

    /** The stored record with only the members it may have, or null. */
    function parse(raw) {
        let value;
        try { value = JSON.parse(raw || ''); } catch { return null; }
        if (!value || typeof value !== 'object') return null;
        const panes = Object.fromEntries(PANES.map(pane => {
            const stored = value.panes?.[pane];
            const tabs = (Array.isArray(stored?.tabs) ? stored.tabs : []).slice(0, MAX_TABS).map(tab => {
                const source = savedSource(tab);
                const path = text(tab?.path, 4096);
                return source && {source, path: path.startsWith('/') ? path : '/'};
            }).filter(Boolean);
            return [pane, {tabs, active: Number.isInteger(stored?.active) ? stored.active : 0}];
        }));
        if (!PANES.some(pane => panes[pane].tabs.length) && value.layout !== 'split') return null;
        return {layout: value.layout === 'split' ? 'split' : 'single', activePane: value.activePane === 'right' ? 'right' : 'left', panes};
    }

    class FileConnections extends root.FileDirectoryRequests {
        // Opening ------------------------------------------------------------

        findProfile(profileId) {
            return [...(root.ProfileManager?.profiles || []), ...(this.qcProfiles || [])]
                .find(profile => String(profile.id) === String(profileId)) || null;
        }

        sessionSourceOf(profileId) {
            return profileId ? this.activeSessionSources().find(source => source.profileId === profileId) || null : null;
        }

        liveSourceOf(profileId) {
            return this.sessionSourceOf(profileId) || (profileId && this.quickSources().find(source => source.profileId === profileId)) || null;
        }

        sideOccupied(pane) {
            return Boolean(this.workspace.getActiveTab(pane) || this.pendingConnection?.pane === pane);
        }

        /** An open connection by its id. */
        openSource(sourceId) {
            const open = [...this.activeSessionSources(), ...this.quickSources(), ...(this.smbSources || []), ...(this.localSources || [])];
            return open.find(source => source.sourceId === sourceId) || null;
        }

        // A place on one side: its tab there, its running connection, or a new one.
        openPlace(pane, isPlace, live, connect) {
            this.closeSourceLauncher();
            const tab = this.workspace.getTabs(pane).find(item => isPlace(item.source));
            if (tab) {
                this.leaveHostList();
                tab.paneState.focusIfLost = true;
                this.activateSourceTab(pane, tab.id);
                return tab.paneState.lost && !this.pendingConnection ? this.reconnectSource(pane) : tab;
            }
            return live ? this.openWorkspaceSource(pane, live) : connect();
        }

        // The keyboard goes on from the chosen row to the files it opened.
        leaveHostList() {
            const row = document.activeElement;
            if (row?.closest?.('#shellGroups')) row.blur();
        }

        /** Shows the files of a saved host on one side. */
        openHost(profileId, pane = this.workspace.activePane) {
            return this.openPlace(pane, source => source.profileId === profileId, this.liveSourceOf(profileId),
                () => this.launchHost(profileId, {files: true, pane}));
        }

        openShare(share, pane) {
            return this.openPlace(pane, source => source.shareId === share.id, (this.smbSources || []).find(source => source.shareId === share.id),
                () => this.openSMBSourceDialog(share, {pane, connect: true}));
        }

        openLocalDirectory(sourceId, pane) {
            return this.openPlace(pane, source => source.sourceId === sourceId, (this.localSources || []).find(source => source.sourceId === sourceId),
                () => this.openLocalSource(sourceId, {pane}));
        }

        /** The saved network places of the catalogue, whatever their protocol. */
        networkPlaces() {
            return this.buildSourceCatalog().filter(group => group.network).flatMap(group => group.items);
        }

        /** Shows Files and opens a place of the catalogue in it. */
        openPlaceInFiles(place) {
            this.open();
            return this.openWorkspaceSource(this.workspace.activePane, place);
        }

        /** The host list of Files: the state of the saved hosts and every other place. */
        railModel() {
            const shown = this.workspace.getActiveTab(this.workspace.activePane)?.source;
            const groups = this.buildSourceCatalog();
            return {
                current: !shown ? null : this.findProfile(shown.profileId) ? `profile:${shown.profileId}`
                    : shown.shareId ? `smb-saved:${shown.shareId}` : shown.kind === 'local' ? `local-def:${shown.sourceId}` : shown.sourceId,
                hosts: new Map(groups.filter(group => group.hosts).flatMap(group => group.items).map(item => [item.profileId, item])),
                sections: groups.filter(group => !group.hosts && group.items.length),
            };
        }

        /** Both sides show files: there is nothing left to choose. */
        bothSidesOccupied() {
            return this.workspace.layout === 'split' && PANES.every(pane => this.sideOccupied(pane));
        }

        launchHost(profileId, target) {
            if (this.findProfile(profileId)?.auth_type === 'tailscale') {
                this.showNotification(this.t('fm.tailscaleNeedsSession',
                    'Files on a Tailscale SSH host open through its terminal session. Connect to the host in the Workspace first.'), 'info');
                return 'rejected';
            }
            return root.launchProfileForPane?.(profileId, target);
        }

        openQuickConnect(pane = this.workspace.activePane) {
            this.closeSourceLauncher();
            return root.openConnectionModalForPane?.({files: true, pane});
        }

        /** The attempt that runs for a side, or null once it ended. */
        setPendingConnection(pending) {
            const pane = (pending || this.pendingConnection)?.pane;
            this.pendingConnection = pending;
            if (pending) this.closeSourceLauncher();
            else queueMicrotask(() => this.reconnectQueued());
            if (!pane || !this.isOpen || this.displayMode !== 'modal') return;
            this.renderPane(pane);
            this.renderWorkspaceChrome();
        }

        pendingTabMarkup(pane) {
            if (this.pendingConnection?.pane !== pane || this.pendingConnection.lostSourceId) return '';
            return `
            <div class="fm-source-tab connecting" role="presentation">
                <span class="fm-source-tab-activate"><span class="fm-connection-dot" aria-hidden="true"></span><span class="fm-source-tab-copy"><span class="fm-source-tab-label">${this.escapeHtml(this.pendingConnection.label)}</span><span class="fm-source-tab-endpoint">${this.escapeHtml(this.t('fm.connecting', 'Connecting...'))}</span></span></span>
                <button type="button" class="fm-source-tab-close" data-cancel-connection aria-label="${this.escapeHtml(this.t('common.cancel', 'Cancel'))}"><span class="material-icons" aria-hidden="true">close</span></button>
            </div>`;
        }

        renderPendingPane(container) {
            container.innerHTML = trustedHTML(`
                <div class="fm-loading" role="status">
                    <div class="fm-loading-spinner"></div>
                    <strong>${this.escapeHtml(this.pendingConnection.label)}</strong>
                    ${this.escapeHtml(this.t('fm.connecting', 'Connecting...'))}
                    <button type="button" class="btn btn-secondary btn-sm">${this.escapeHtml(this.t('common.cancel', 'Cancel'))}</button>
                </div>`);
            container.querySelector('button')?.addEventListener('click', () => this.cancelPendingConnection());
        }

        cancelPendingConnection() {
            if (!this.pendingConnection) return;
            root.dispatchEvent(new CustomEvent('ssh-connection-cancel-requested', {detail: {requestId: this.pendingConnection.requestId}}));
        }

        handleQuickConnected(data, target, origin = {}) {
            const connection = {
                connectionId: data.connection_id, host: data.host, port: data.port, username: data.username,
                file_source: data.file_source, ...origin,
            };
            const source = this.sourceDescriptorForQuickConnection(connection);
            if (!source) {
                this.socket.emit('quick_disconnect', {connection_id: data.connection_id});
                this.showNotification(this.t('fm.sourceUnavailable', 'File source unavailable'), 'error');
                return null;
            }
            this.quickConnections.push(connection);
            this.updateSessionLists();
            this.showNotification(`${this.t('fm.connected', 'Connected')}: ${source.label}`, 'success');
            return this.placeSource(source, target);
        }

        // Puts a connected source in place of the tabs that lost it, or on its
        // side. Files that were closed meanwhile show it when they open again.
        placeSource(source, {pane, lostSourceId = null}) {
            if (lostSourceId) {
                if (this.rebindSource(lostSourceId, source)) return true;
                this.releaseQuickConnectionIfUnused(source);
                return null;
            }
            if (this.displayMode === 'modal') return this.openWorkspaceSource(pane, source);
            const state = this.createEmptyPaneState();
            Object.assign(state, this.paneSource(source), {directoryNeedsRefresh: true, autoHomeEligible: true});
            this.workspace.openTab(pane, source, state);
            this.rememberWorkspace();
            return true;
        }

        /** The members of a pane that belong to its source. */
        paneSource(source) {
            return {
                source: {
                    sourceId: source.sourceId, kind: source.kind, label: source.label, endpoint: source.endpoint,
                    protocol: source.protocol, capabilities: [...(source.capabilities || [])], ephemeral: source.ephemeral === true,
                    ...(source.notice ? {notice: source.notice} : {}),
                    security: {...(source.security || {})}, access: {...(source.access || {})},
                },
                hostInfo: source.address ? {host: source.address.host, username: source.address.username, port: source.address.port} : null,
            };
        }

        // Lost connections ---------------------------------------------------

        tabsOf(sourceId) {
            return PANES.flatMap(pane => this.workspace.getTabs(pane).filter(tab => tab.source.sourceId === sourceId)
                .map(tab => ({pane, tab, active: this.workspace.getActiveTab(pane) === tab})));
        }

        /** The tabs of a closed connection keep host and folder and offer to connect again. */
        markSourceLost(sourceId, message, {automatic = true} = {}) {
            if (!this.workspace) return false;
            if (this.movePicker?.sourceId === sourceId) this.closeMovePicker({restoreFocus: false});
            const entries = this.tabsOf(sourceId).filter(({tab}) => !tab.paneState.lost);
            entries.forEach(({tab}) => {
                // The folder that was being opened is where the user wants to go on.
                if (tab.paneState.pendingDirectoryPath) tab.paneState.path = tab.paneState.pendingDirectoryPath;
                this.cancelDirectoryListingForState(tab.paneState);
                tab.paneState.selected?.clear();
                Object.assign(tab.paneState, {lost: true, error: message, autoHomeEligible: false, pendingHomeRequestId: null});
                // A session that ended is opened again by the user, not by the page.
                if (!automatic) tab.paneState.reconnectTried = true;
            });
            this.forgetLostQuickSource(sourceId);
            if (entries.length && this.isOpen && this.displayMode === 'modal') {
                entries.filter(({active}) => active).forEach(({pane}) => this.renderPane(pane));
                this.renderWorkspaceChrome();
            }
            return entries.length > 0;
        }

        // Whether a lost source comes back without any input of the user.
        reconnectsSilently(source) {
            if (source.kind === 'local' || this.sessionSourceOf(source.profileId)) return true;
            if (source.kind !== 'sftp') return false;
            const profile = this.findProfile(source.profileId);
            return Boolean(profile) && profile.auth_type !== 'tailscale' && this.quickSftpReadiness(profile).state === 'saved';
        }

        // A folder the user opens on a connection the server closed meanwhile
        // (unused for five minutes) opens on a new one. Once per loss: a failed
        // attempt leaves the choice to the user.
        reconnectLostPanes() {
            if (!this.isOpen || this.displayMode !== 'modal') return;
            PANES.filter(pane => this.workspace.layout === 'split' || pane === this.workspace.activePane).forEach(pane => {
                const tab = this.workspace.getActiveTab(pane);
                const state = tab?.paneState;
                if (!state?.lost || state.reconnectTried || !this.reconnectsSilently(tab.source)) return;
                if (this.pendingConnection) {
                    state.reconnectQueued = true;
                    return;
                }
                state.reconnectTried = true;
                this.reconnectSource(pane);
            });
        }

        reconnectQueued() {
            const waiting = PANES.map(pane => this.workspace.getActiveTab(pane)?.paneState).filter(state => state?.reconnectQueued);
            waiting.forEach(state => { state.reconnectQueued = false; });
            if (waiting.length) this.reconnectLostPanes();
        }

        reconnectSource(pane) {
            const tab = this.workspace.getActiveTab(pane);
            if (!tab) return false;
            const {source} = tab;
            const target = {files: true, pane, lostSourceId: source.sourceId};
            if (source.kind === 'local') return this.openLocalSource(source.sourceId, target);
            if (source.kind === 'smb') {
                const share = (this.savedSmbShares || []).find(item => item.id === source.shareId) || null;
                return this.openSMBSourceDialog(share, {...target, connect: true});
            }
            const session = this.activeSessionSources().find(item => item.sourceId === source.sourceId) || this.sessionSourceOf(source.profileId);
            if (session) return this.rebindSource(source.sourceId, session);
            if (this.findProfile(source.profileId)) return this.launchHost(source.profileId, target);
            if (source.address) return root.openConnectionFormFor?.(source.address, target);
            return this.openQuickConnect(pane);
        }

        /** A host that has a terminal again shows its files through it. */
        followNewSessions() {
            if (!this.workspace) return;
            PANES.flatMap(pane => this.workspace.getTabs(pane)).filter(tab => tab.paneState.lost).forEach(({source}) => {
                const session = this.sessionSourceOf(source.profileId);
                if (session && session.sourceId !== source.sourceId) this.rebindSource(source.sourceId, session);
            });
        }

        /** Every tab of the lost source goes on with the new one, each in its folder. */
        rebindSource(lostSourceId, source) {
            const entries = this.tabsOf(lostSourceId);
            entries.forEach(({tab}) => {
                this.cancelDirectoryListingForState(tab.paneState);
                tab.source = this.workspace.normalizeSource(source);
                Object.assign(tab.paneState, this.paneSource(source),
                    {lost: false, error: null, homePath: null, directoryNeedsRefresh: true, focusIfLost: true});
            });
            if (entries.length && this.isOpen && this.displayMode === 'modal') {
                entries.filter(({active}) => active).forEach(({pane, tab}) => {
                    this.syncPaneFromWorkspace(pane);
                    this.resumeDirectoryListingIfNeeded(pane, tab.paneState);
                    this.updatePathInput(pane, tab.paneState.path || '/');
                    this.updatePaneBadge(pane);
                    this.renderPane(pane);
                });
                this.renderWorkspaceChrome();
            }
            this.rememberWorkspace();
            return entries.length > 0;
        }

        resumeDirectoryListingIfNeeded(pane, state) {
            if (!super.resumeDirectoryListingIfNeeded(pane, state)) return false;
            if (state.homePath === null && state === this.panes[pane]) this.requestHomeDirectory(pane);
            return true;
        }

        // Reload -------------------------------------------------------------

        // Per browser tab and account, like the window layout of the workspace.
        workspaceStorageKey() {
            const scope = document.querySelector?.('meta[name="background-scope"]')?.content;
            return /^[a-f0-9]{64}$/.test(scope || '') ? `webssh:file-workspace:${scope}` : null;
        }

        rememberWorkspace() {
            const key = this.workspaceStorageKey();
            if (!key || !this.workspace) return;
            try { root.sessionStorage.setItem(key, JSON.stringify(serialize(this.workspace))); } catch { /* Optional storage. */ }
        }

        /** Signing out leaves no host names behind in this browser tab. */
        forgetWorkspace() {
            const key = this.workspaceStorageKey();
            this.rememberWorkspace = () => {};
            try { if (key) root.sessionStorage.removeItem(key); } catch { /* Optional storage. */ }
        }

        restoreWorkspace() {
            const key = this.workspaceStorageKey();
            if (!key) return false;
            let record = null;
            try { record = parse(root.sessionStorage.getItem(key)); } catch { /* Optional storage. */ }
            if (!record) return false;
            PANES.forEach(pane => {
                const tabs = record.panes[pane].tabs.map(({source, path}) => {
                    const state = this.createEmptyPaneState();
                    Object.assign(state, this.paneSource(source), {path, directoryNeedsRefresh: true});
                    this.restoreConnection(source);
                    return this.workspace.openTab(pane, source, state);
                });
                const active = tabs[record.panes[pane].active] || tabs[0];
                if (active) this.workspace.activateTab(pane, active.id);
                this.syncPaneFromWorkspace(pane);
            });
            this.workspace.setLayout(record.layout);
            this.workspace.setActivePane(record.activePane);
            return true;
        }

        // The server may still hold the connection: closing its last tab then
        // closes it. The first listing tells whether it is gone.
        restoreConnection(source) {
            const list = source.sourceId.startsWith('smb-quick:') ? (this.smbSources ||= [])
                : source.sourceId.startsWith('local:') ? (this.localSources ||= []) : null;
            if (list) {
                if (!list.some(item => item.sourceId === source.sourceId)) list.push(source);
            } else if (source.sourceId.startsWith('sftp-quick:')) {
                const connectionId = source.sourceId.slice('sftp-quick:'.length);
                if (this.quickConnections.some(item => item.connectionId === connectionId)) return;
                this.quickConnections.push({connectionId, ...source.address, source, profileId: source.profileId, address: source.address});
            }
        }
    }

    FileConnections.serialize = serialize;
    FileConnections.parse = parse;
    root.FileConnections = FileConnections;
})(window);
