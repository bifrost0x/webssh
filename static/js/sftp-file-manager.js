
class SFTPFileManager extends window.FileDirectoryRequests {
    // Why a transfer failed where its code does not say (the reason of
    // the server or of the transfer client): translation key and English.
    static TRANSFER_REASON_TEXT = Object.freeze({
        read_only: ['transfer.reason.read_only', 'The destination is read-only. Nothing was written.'],
        no_space: ['transfer.reason.no_space', 'The destination has no free space left, or its quota is used up. Nothing was written.'],
        write_refused: ['transfer.reason.write_refused', 'The destination server refused to write the file. Nothing was written.'],
        name_refused: ['transfer.reason.name_refused', 'The destination does not accept this file name (for example a colon, * or ? on an SMB share). Nothing was written.'],
        transfer_quota: ['transfer.reason.transfer_quota', 'Too many transfers are running. Wait until one finishes, then try again.'],
        length_required: ['transfer.reason.length_required', 'The upload arrived without its size. A proxy in front of WebSSH may have changed the request.'],
        proxy_size: ['transfer.reason.proxy_size', 'A proxy in front of WebSSH refused the file size (HTTP 413). Nothing was uploaded.'],
        proxy_unavailable: ['transfer.reason.proxy_unavailable', 'The proxy in front of WebSSH got no answer from WebSSH.'],
        interrupted: ['transfer.reason.interrupted', 'The connection broke during the upload. A time limit of a proxy or the network may have ended it.'],
    });
    // A copy between sources publishes file by file: a folder copy that
    // stops keeps what it copied, so its texts promise nothing about the
    // destination.
    static COPY_REASON_TEXT = Object.freeze({
        read_only: ['transfer.reason.copy.read_only', 'The destination is read-only. A folder copy keeps the files it copied before it stopped.'],
        no_space: ['transfer.reason.copy.no_space', 'The destination has no free space left, or its quota is used up. A folder copy keeps the files it copied before it stopped.'],
        write_refused: ['transfer.reason.copy.write_refused', 'The destination server refused to write a file. A folder copy keeps the files it copied before it stopped.'],
        name_refused: ['transfer.reason.copy.name_refused', 'The destination does not accept a file name (for example a colon, * or ? on an SMB share). A folder copy keeps the files it copied before it stopped.'],
        case_collision: ['transfer.reason.copy.case_collision', 'The folder holds names that differ only in upper and lower case, and the destination does not tell them apart. Nothing was copied. Rename one of them and try again.'],
        overlap: ['transfer.reason.copy.overlap', 'A folder cannot be copied into itself, into one of its subfolders or onto a folder that contains it. Nothing was copied. Choose another destination.'],
    });
    static SOURCE_NOTICES = Object.freeze({
        local_unverified: ['fm.workspace.localUnverified', 'Not fully checked: folders cannot be renamed or deleted'],
        local_partly_checked: ['fm.workspace.localPartlyChecked', 'Partly checked: some folders cannot be renamed or deleted'],
    });
    static TRANSFER_STATUS_CLASSES = new Set([
        'pending', 'active', 'cancelling', 'complete', 'error', 'cancelled', 'skipped',
    ]);

    static TRANSFER_TYPE_CLASSES = new Set(['upload', 'download', 's2s', 's2s-queued']);

    constructor() {
        super();
        this.socket = window.socket;
        this.modal = null;
        this.isOpen = false;
        this.displayMode = 'closed';
        this.embeddedContainer = null;
        this.embeddedTarget = null;
        this.suspendedEmbeddedTarget = null;

        this.initializeWorkspaceState();

        this.availableSessions = [];
        this.quickConnections = [];
        this.smbSources = [];
        this.savedSmbShares = [];
        // Local directories the administrator shares with this account
        // (files.local.list) and the ones opened in this browser.
        this.localSourceList = [];
        this.localSources = [];
        this.smbEnabled = document.getElementById('smbSourceModal')?.dataset.enabled === 'true';
        this.smbSourceDialog = null;

        this.transferQueue = [];
        this.activeTransfers = new Map();
        this.isTransferring = false;
        this.uploadBatches = new Map();
        this.uploadRefreshes = new Map();
        this.s2sTerminalWaiters = new Map();
        this.s2sEarlyTerminals = new Map();
        this.pendingS2SRequests = new Map();
        this.transferConnectionHolds = new Map();
        this.pendingQuickDisconnects = new Set();
        this.pendingOperationRequests = new Map();

        this.conflictAction = null;
        this.applyToAll = false;

        this.contextMenu = null;
        this.movePicker = null;
        this.suppressedItemClick = null;
        this.actionSheetIndex = null;
        this.actionSheetPane = null;
        this.actionSheetTrigger = null;

        this.draggedItems = [];
        this.dragSource = null;
        this.requestSequence = 0;

        this.init();
    }

    createEmptyPaneState() {
        return {
            source: null,
            path: '/',
            files: [],
            selected: new Set(),
            lastSelected: -1,
            focusedIndex: null,
            focusAfterRender: false,
            // Focus a row after the next listing unless focus went elsewhere.
            focusIfLost: false,
            restoreFocusName: null,
            hostInfo: null,
            loading: false,
            loadingTimeout: null,
            error: null,
            homePath: null,
            pendingHomeRequestId: null,
            pendingDirectoryRequestId: null,
            pendingDirectoryPath: null,
            pendingDirectoryCursor: 0,
            nextDirectoryCursor: null,
            // Set when "Load more" reached the server's member limit.
            memberLimitReached: false,
            loadingMore: false,
            directoryContinuationView: null,
            directoryNeedsRefresh: false,
            autoHomeEligible: false
        };
    }

    normalizeSourceDescriptor(payload = {}) {
        if (!payload || typeof payload !== 'object'
                || typeof payload.source_id !== 'string'
                || !/^(?:sftp-session|sftp-quick|smb-quick|local):[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(payload.source_id)
                || typeof payload.kind !== 'string'
                || typeof payload.label !== 'string'
                || typeof payload.endpoint !== 'string'
                || typeof payload.protocol !== 'string'
                || !Array.isArray(payload.capabilities)) {
            return null;
        }
        const allowedSecurityFields = new Set([
            'encrypted', 'host_key_verified', 'secure_negotiate', 'signed',
        ]);
        const securityPayload = payload.security
            && typeof payload.security === 'object'
            && !Array.isArray(payload.security)
            ? payload.security
            : {};
        const security = Object.fromEntries(
            Object.entries(securityPayload)
                .filter(([key, value]) => (
                    allowedSecurityFields.has(key) && typeof value === 'boolean'
                ))
                .map(([key, value]) => [
                    key.replace(/_([a-z])/g, (_match, letter) => letter.toUpperCase()),
                    value,
                ]),
        );
        const allowedAccessFields = new Set([
            'list', 'create_file', 'create_directory', 'delete_children',
        ]);
        const allowedAccessStates = new Set(['granted', 'denied', 'unknown']);
        const accessPayload = payload.access
            && typeof payload.access === 'object'
            && !Array.isArray(payload.access)
            ? payload.access
            : {};
        const access = Object.fromEntries(
            Object.entries(accessPayload)
                .filter(([key, value]) => (
                    allowedAccessFields.has(key) && allowedAccessStates.has(value)
                ))
                .map(([key, value]) => [
                    key.replace(/_([a-z])/g, (_match, letter) => letter.toUpperCase()),
                    value,
                ]),
        );
        return {
            sourceId: payload.source_id,
            kind: payload.kind,
            label: payload.label,
            endpoint: payload.endpoint,
            protocol: payload.protocol,
            capabilities: Array.isArray(payload.capabilities)
                ? [...new Set(payload.capabilities.filter(value => typeof value === 'string'))]
                : [],
            ephemeral: payload.ephemeral === true,
            security,
            access,
            ...(Object.hasOwn(SFTPFileManager.SOURCE_NOTICES, payload.notice ?? '') ? {notice: payload.notice} : {}),
            // The server says when the admin switch alone keeps permission
            // changes off; the page value may predate a change.
            ...(payload.chmod === 'off' ? {chmodOff: true} : {}),
        };
    }

    // sourceNotice tells, before anyone tries, which folders of a local
    // directory cannot be changed because its check was not complete.
    sourceNotice(source) {
        const notice = SFTPFileManager.SOURCE_NOTICES[source?.notice ?? ''];
        return notice ? this.t(...notice) : '';
    }

    explainPermissionsAvailability(button, state) {
        button.hidden = false;
        const unavailable = !this.sourceCan(state, 'chmod');
        let wrapper = button.parentElement;
        if (!wrapper.classList.contains('fm-permission-access')) {
            wrapper = document.createElement('span');
            wrapper.className = 'fm-permission-access';
            button.before(wrapper);
            wrapper.append(button);
            const help = document.createElement('span');
            help.className = 'fm-permission-access-help';
            const message = document.createElement('span');
            const link = document.createElement('a');
            link.href = 'https://github.com/bifrost0x/webssh/wiki/SFTP-File-Workspace-and-Transfers#unix-permissions';
            link.target = '_blank'; link.rel = 'noopener noreferrer'; link.textContent = 'Wiki';
            help.append(message, document.createTextNode(' '), link);
            wrapper.append(help);
        }
        wrapper.classList.toggle('is-unavailable', unavailable);
        wrapper.tabIndex = unavailable ? 0 : -1;
        const reason = !state?.source
            ? this.t('fm.chmodNoSource', 'Connect a file source first.')
            : state.source.kind === 'local' && !state.source.capabilities?.includes('write')
                ? this.t('fm.localReadOnlyChmod', 'This local directory is shared read-only.')
            : state.source.chmodOff === true
                ? this.t('fm.chmodInstanceOff', 'Disabled for this instance. Enable in Administration → Features. Explicit Compose values take precedence.')
                : this.t('fm.chmodSourceUnsupported', 'This source does not support safe Unix permission changes. SFTP requires lsetstat@openssh.com; SMB is not supported.');
        wrapper.querySelector('.fm-permission-access-help > span').textContent = reason;
        if (unavailable) wrapper.setAttribute('aria-label', reason);
        else wrapper.removeAttribute('aria-label');
    }

    sourceCan(state, capability) {
        const supported = Boolean(
            state?.source
            && Array.isArray(state.source.capabilities)
            && state.source.capabilities.includes(capability),
        );
        if (!supported || state?.path !== '/' || state.source.kind !== 'smb') {
            return supported;
        }
        if (['write', 'create-file'].includes(capability) && state.source.access?.createFile === 'denied') {
            return false;
        }
        if (capability === 'mkdir' && state.source.access?.createDirectory === 'denied') {
            return false;
        }
        return true;
    }

    getPaneSourceId(paneOrState) {
        const state = typeof paneOrState === 'string'
            ? this.panes?.[paneOrState]
            : paneOrState;
        return typeof state?.source?.sourceId === 'string'
            ? state.source.sourceId
            : null;
    }

    sourceSecurityLabel(source) {
        if (source?.kind === 'local') {
            return this.t('fm.workspace.localServer', 'On the WebSSH server');
        }
        if (source?.security?.encrypted) {
            return this.t('fm.workspace.encrypted', 'Encrypted');
        }
        if (source?.security?.hostKeyVerified) {
            return this.t('fm.workspace.hostKeyTrusted', 'SSH host key trusted');
        }
        return '';
    }

    sourceAccessState(source) {
        if (source?.kind === 'local') {
            return source.capabilities?.includes('write') ? 'write' : 'readonly';
        }
        if (source?.kind !== 'smb') return '';
        const createFile = source.access?.createFile;
        const createDirectory = source.access?.createDirectory;
        if (createFile === 'granted' && createDirectory === 'granted') return 'write';
        if (createFile === 'denied' && createDirectory === 'denied') return 'readonly';
        return 'unknown';
    }

    sourceAccessLabel(source) {
        if (source?.kind === 'local') {
            return this.sourceAccessState(source) === 'write'
                ? this.t('fm.workspace.localReadWrite', 'Read and write')
                : this.t('fm.workspace.localReadOnly', 'Read-only');
        }
        return {
            write: this.t('fm.workspace.writeAccess', 'Write access at share root'),
            readonly: this.t('fm.workspace.readOnly', 'Read-only at share root'),
            unknown: this.t(
                'fm.workspace.writeAccessUnknown',
                'Write access at share root unknown',
            ),
        }[this.sourceAccessState(source)] || '';
    }

    resolveUploadConflict(details = {}, options = {}) {
        const allowReplace = options.allowReplace !== false;
        // A drop outside a Files batch never inherits an earlier "Apply to all" choice.
        const batch = options.batch !== false;
        const allowedActions = allowReplace
            ? ['replace', 'skip', 'cancel']
            : ['skip', 'cancel'];
        if (batch && this.applyToAll && allowedActions.includes(this.conflictAction)) {
            return Promise.resolve(this.conflictAction);
        }
        return new Promise(resolve => {
            const dialog = document.createElement('div');
            dialog.className = 'fm-conflict-dialog';
            dialog.setAttribute('role', 'dialog');
            dialog.setAttribute('aria-modal', 'true');
            dialog.setAttribute('aria-labelledby', 'fmConflictTitle');
            dialog.setAttribute('aria-describedby', 'fmConflictMessage');
            dialog.innerHTML = `
                <div class="fm-conflict-content">
                    <div class="fm-conflict-title" id="fmConflictTitle">
                        <span class="material-icons fm-conflict-title-icon" aria-hidden="true">warning</span>
                        ${this.escapeHtml(this.t('fm.fileExists', 'File already exists'))}
                    </div>
                    <p class="fm-conflict-message" id="fmConflictMessage">
                        ${this.escapeHtml(this.t('fm.conflictMessage', 'Choose what to do with the existing destination.'))}
                        <span class="fm-conflict-filename">${this.escapeHtml(this.visibleName(details.filename || ''))}</span>
                        <span class="fm-conflict-details">${this.escapeHtml((window.FileEntryText?.conflictLines(this, details) || []).join('\n'))}</span>
                    </p>
                    ${batch ? `<label class="fm-conflict-checkbox">
                        <input type="checkbox" data-conflict-apply-all>
                        <span>${this.escapeHtml(this.t('fm.applyToAll', 'Apply to all'))}</span>
                    </label>` : ''}
                    <div class="fm-conflict-actions">
                        <button type="button" class="btn btn-secondary" data-conflict-action="cancel">${this.escapeHtml(this.t('common.cancel', 'Cancel'))}</button>
                        <button type="button" class="btn btn-secondary" data-conflict-action="skip">${this.escapeHtml(this.t('fm.skip', 'Skip'))}</button>
                        ${allowReplace ? `<button type="button" class="btn btn-primary" data-conflict-action="replace">${this.escapeHtml(this.t('fm.overwrite', 'Overwrite'))}</button>` : ''}
                    </div>
                </div>`;
            const previousFocus = document.activeElement;
            const buttons = Array.from(dialog.querySelectorAll('[data-conflict-action]'));
            const applyAll = dialog.querySelector('[data-conflict-apply-all]');
            let settled = false;
            const finish = action => {
                if (settled) return;
                settled = true;
                if (applyAll?.checked) {
                    this.applyToAll = true;
                    this.conflictAction = action;
                }
                document.removeEventListener('keydown', onKeyDown, true);
                dialog.remove();
                previousFocus?.focus?.();
                resolve(action);
            };
            const onKeyDown = event => {
                if (event.key === 'Escape') {
                    event.preventDefault();
                    finish('cancel');
                    return;
                }
                if (event.key !== 'Tab' || buttons.length === 0) return;
                const focusable = [applyAll, ...buttons].filter(Boolean);
                const first = focusable[0];
                const last = focusable.at(-1);
                if (event.shiftKey && document.activeElement === first) {
                    event.preventDefault();
                    last.focus();
                } else if (!event.shiftKey && document.activeElement === last) {
                    event.preventDefault();
                    first.focus();
                }
            };
            buttons.forEach(button => button.addEventListener(
                'click',
                () => finish(button.dataset.conflictAction),
            ));
            document.addEventListener('keydown', onKeyDown, true);
            document.body.appendChild(dialog);
            dialog.querySelector(
                allowReplace
                    ? '[data-conflict-action="replace"]'
                    : '[data-conflict-action="skip"]',
            )?.focus?.();
        });
    }

    uploadConflictOptions() {
        return { onConflict: details => this.resolveUploadConflict(details) };
    }

    // A named session keeps its name in Files; its address moves to the
    // second line, so two sessions on one host stay distinguishable.
    sourceDescriptorForSession(session) {
        const source = this.normalizeSourceDescriptor(session?.file_source || session?.fileSource);
        if (!source || typeof SessionManager === 'undefined') return source;
        const address = `${session.username}@${session.host}`;
        const name = SessionManager.getDisplayLabel?.(session.id, session.username, session.host);
        if (!name || name === address) return source;
        return { ...source, label: name, endpoint: `${session.username}@${source.endpoint}` };
    }

    // Open tabs follow a session that was renamed meanwhile.
    refreshSessionSourceNames() {
        const sources = new Map(this.availableSessions.map(session => {
            const source = this.sourceDescriptorForSession(session);
            return [source?.sourceId, source];
        }));
        const rename = target => {
            const source = sources.get(target?.sourceId);
            if (source) Object.assign(target, { label: source.label, endpoint: source.endpoint });
        };
        ['left', 'right'].flatMap(pane => this.workspace?.getTabs?.(pane) || []).forEach(tab => rename(tab.source));
        this.getPaneStateEntries().forEach(({ state }) => rename(state.source));
    }

    sourceDescriptorForQuickConnection(connection) {
        return this.normalizeSourceDescriptor(
            connection?.file_source || connection?.fileSource,
        );
    }

    initializeWorkspaceState() {
        const WorkspaceState = window.FileWorkspaceState;
        if (typeof WorkspaceState !== 'function') {
            throw new Error('FileWorkspaceState must be loaded before SFTPFileManager');
        }
        this.workspace = new WorkspaceState(() => this.createEmptyPaneState());
        this.workspaceEmptyPanes = {
            left: this.createEmptyPaneState(),
            right: this.createEmptyPaneState(),
        };
        this.panes = { ...this.workspaceEmptyPanes };
        this.standalonePanes = this.panes;
        this.embeddedPanes = null;
        this.activePane = 'left';
    }

    syncPaneFromWorkspace(pane) {
        const tab = this.workspace.getActiveTab(pane);
        this.panes[pane] = tab?.paneState || this.workspaceEmptyPanes[pane];
        this.standalonePanes = this.panes;
        return this.panes[pane];
    }

    enterEmbeddedPaneState() {
        if (this.embeddedPanes) return this.embeddedPanes;
        this.standalonePanes = this.panes;
        this.embeddedPanes = {
            left: this.createEmptyPaneState(),
            right: this.createEmptyPaneState(),
        };
        this.panes = this.embeddedPanes;
        return this.embeddedPanes;
    }

    restoreStandalonePaneState() {
        if (!this.embeddedPanes) return this.panes;
        this.panes = this.standalonePanes;
        this.embeddedPanes = null;
        ['left', 'right'].forEach(pane => this.syncPaneFromWorkspace(pane));
        return this.panes;
    }

    setWorkspaceLayout(layout) {
        const previousLayout = this.workspace.layout;
        this.workspace.setLayout(layout);
        if (layout === 'split' && previousLayout === 'single' && this.displayMode === 'modal') {
            const sourcePane = this.workspace.activePane;
            const targetPane = sourcePane === 'left' ? 'right' : 'left';
            const sourceTabs = this.workspace.getTabs(sourcePane);
            if (!this.workspace.getActiveTab(targetPane) && sourceTabs.length > 1) {
                const activeTab = this.workspace.getActiveTab(sourcePane);
                this.workspace.moveTab(sourcePane, targetPane, activeTab.id);
                this.syncPaneFromWorkspace(sourcePane);
                this.syncPaneFromWorkspace(targetPane);
                this.updatePathInput(sourcePane, this.panes[sourcePane].path || '/');
                this.updatePathInput(targetPane, this.panes[targetPane].path || '/');
                this.updatePaneBadge(sourcePane);
                this.updatePaneBadge(targetPane);
                this.renderPane(sourcePane);
                this.renderPane(targetPane);
                this.setActivePane(targetPane);
            }
        }
        this.renderWorkspaceChrome();
        return layout;
    }

    activeSessionSources() {
        return (this.availableSessions || [])
            .filter(session => session.connected !== false)
            .map(session => {
                const source = this.sourceDescriptorForSession(session);
                if (!source) return null;
                return {
                    ...source,
                    key: source.sourceId,
                    status: this.t('fm.workspace.connected', 'Connected'),
                    securityLabel: this.sourceSecurityLabel(source),
                };
            })
            .filter(Boolean);
    }

    buildSourceCatalog() {
        const active = this.activeSessionSources();
        const saved = (this.qcProfiles || []).map(profile => {
            const readiness = this.quickSftpReadiness(profile);
            return {
                key: `profile:${profile.id}`,
                disabled: readiness.pending === true,
                label: profile.name || `${profile.username}@${profile.host}`,
                endpoint: `${profile.username}@${profile.host}:${profile.port || 22}`,
                protocol: 'SFTP',
                status: this.t(readiness.labelKey, readiness.label),
                readiness: readiness.state || 'review',
                favorite: profile.favorite === true,
                group: profile.group || '',
                actionLabel: this.t(readiness.actionKey, readiness.action),
                security: '',
                profileId: profile.id,
            };
        });
        const quick = (this.quickConnections || []).map(connection => {
            const source = this.sourceDescriptorForQuickConnection(connection);
            if (!source) return null;
            return {
                ...source,
                key: source.sourceId,
                status: this.t('fm.workspace.connected', 'Connected'),
                securityLabel: this.sourceSecurityLabel(source),
            };
        }).filter(Boolean);
        const sections = window.ProfileLauncherUtils?.buildProfileSections(this.qcProfiles || [], '', {
            favorites: this.t('profiles.favorites', 'Favorites'),
            ungrouped: this.t('profiles.ungrouped', 'Ungrouped'),
        });
        const savedById = new Map(saved.map(source => [source.profileId, source]));
        const savedGroups = sections
            ? sections.map((section, index) => ({
                id: `saved-${index}`, label: section.label,
                items: section.profiles.map(profile => savedById.get(profile.id)),
            }))
            : [{ id: 'saved', label: this.t('fm.workspace.savedHosts', 'Saved SSH hosts'), items: saved }];
        const groups = [
            { id: 'active', label: this.t('fm.workspace.activeSessions', 'Active SSH sessions'), items: active },
            ...savedGroups,
            { id: 'quick', label: this.t('fm.workspace.quickConnections', 'SFTP quick connections'), items: quick },
        ];
        const savedSmb = (this.savedSmbShares || []).map(share => ({
            key: `smb-saved:${share.id}`,
            label: share.name,
            endpoint: `${share.username}@${share.host}/${share.share}`,
            protocol: 'SMB',
            status: this.t('connection.readinessPassword', 'Password needed'),
            readiness: 'password-needed',
            actionLabel: this.t('connection.actionConnect', 'Connect'),
            security: this.t(
                'fm.workspace.authenticationRequired',
                'Authentication required'
            ),
            savedSmbShare: share,
        }));
        if (savedSmb.length > 0) {
            groups.push({
                id: 'saved-smb',
                label: this.t('fm.workspace.savedSmbShares', 'Saved SMB shares'),
                items: savedSmb,
            });
        }
        const smb = (this.smbSources || []).map(source => ({
            ...source,
            key: source.sourceId,
            status: this.t('fm.workspace.connected', 'Connected'),
            securityLabel: this.sourceSecurityLabel(source),
            accessLabel: this.sourceAccessLabel(source),
        }));
        if (smb.length > 0) {
            groups.push({
                id: 'smb',
                label: this.t('fm.workspace.smbConnections', 'SMB connections'),
                items: smb,
            });
        }
        const local = (this.localSourceList || []).map(entry => {
            const open = (this.localSources || []).find(source => source.sourceId === entry.sourceId);
            const access = entry.readOnly
                ? this.t('fm.workspace.localReadOnly', 'Read-only')
                : this.t('fm.workspace.localReadWrite', 'Read and write');
            return {
                key: `local-def:${entry.sourceId}`,
                label: `Local: ${entry.name}`,
                endpoint: '',
                protocol: 'Local',
                status: open
                    ? this.t('fm.workspace.connected', 'Connected')
                    : this.t('fm.workspace.localOpen', 'Open'),
                readiness: open ? 'connected' : 'ready',
                security: this.t('fm.workspace.localServer', 'On the WebSSH server'),
                accessLabel: access,
                localSourceId: entry.sourceId,
            };
        });
        if (local.length > 0) {
            groups.push({
                id: 'local',
                label: this.t('fm.workspace.localSources', 'Local directories'),
                items: local,
            });
        }
        return groups;
    }

    async openWorkspaceSource(pane, source, options = {}) {
        if (!source || source.disabled) return null;
        if (source.localSourceId) {
            const open = (this.localSources || []).find(candidate => candidate.sourceId === source.localSourceId);
            if (!open) return this.openLocalSource(source.localSourceId, pane);
            source = {
                ...open,
                key: open.sourceId,
                status: this.t('fm.workspace.connected', 'Connected'),
                securityLabel: this.sourceSecurityLabel(open),
                accessLabel: this.sourceAccessLabel(open),
            };
        }
        if (source.savedSmbShare) {
            return this.openSMBSourceDialog(source.savedSmbShare, pane);
        }
        if (source.profileId) {
            this.pendingQuickConnectPane = pane;
            this.openQuickConnect(source.profileId);
            return null;
        }

        const paneState = this.createEmptyPaneState();
        const tab = this.workspace.openTab(pane, source, paneState);
        this.syncPaneFromWorkspace(pane);
        this.workspace.setActivePane(pane);
        this.setActivePane(pane);
        this.closeSourceLauncher();
        this.renderWorkspaceChrome();
        await this.onSourceChange(pane, source.sourceId, options);
        if (this.panes[pane]?.loading) this.panes[pane].focusIfLost = true;
        this.renderWorkspaceChrome();
        return tab;
    }

    loadWorkspaceProfiles() {
        if (!this.socket || this.workspaceProfilesPending) return;
        this.workspaceProfilesPending = true;
        if (!this.workspaceCredentialsPending) {
            this.workspaceCredentialsPending = true;
            this.socket.once('keys_list', data => {
                this.workspaceCredentialsPending = false;
                this.qcKeys = data?.keys || [];
                if (this.sourceLauncherPane) this.renderSourceLauncher();
            });
            this.socket.emit('list_keys');
        }
        if (!this.workspaceJumpHostsPending) {
            this.workspaceJumpHostsPending = true;
            this.socket.once('jump_hosts_list', () => {
                this.workspaceJumpHostsPending = false;
                if (this.sourceLauncherPane) this.renderSourceLauncher();
            });
            this.socket.emit('list_jump_hosts');
        }
        this.socket.emit('list_profiles');
        this.socket.once('profiles_list', data => {
            this.workspaceProfilesPending = false;
            this.qcProfiles = data?.profiles || [];
            if (this.sourceLauncherPane) this.renderSourceLauncher();
        });
        this.loadCredentialState();
    }

    // The saved-password assignments of the user, for the readiness of saved
    // hosts and the SOCKS5 route of Quick SFTP. Saved passwords need HTTPS
    // (U98), so a plain HTTP page does not ask for them.
    loadCredentialState() {
        if (!window.NativeCredentials?.load || window.isSecureContext !== true) return;
        window.NativeCredentials.load().then(state => {
            this.credentialState = state;
            if (this.sourceLauncherPane) this.renderSourceLauncher();
            this.updateQuickJumpField();
        }).catch(() => { this.credentialState = null; });
    }

    // The readiness of a saved host in the chooser. Quick SFTP connects
    // through the host's jump host like the terminal, so the jump host's key
    // or saved password counts as well.
    quickSftpReadiness(profile) {
        if (typeof ProfileLauncherUtils === 'undefined') {
            return { labelKey: 'connection.readinessSaved', label: 'Saved', actionKey: 'connection.actionReview', action: 'Review' };
        }
        return ProfileLauncherUtils.getProfileReadiness(profile, {
            keys: window.ProfileManager?.keys || this.qcKeys || [],
            keysLoaded: window.ProfileManager?.keysLoaded,
            jumpHostsLoaded: window.JumpHostManager?.loaded,
            jumpHosts: window.JumpHostManager?.jumpHosts || [],
            socksProxies: window.SocksProxyManager?.socksProxies || [],
            socksProxiesLoaded: window.SocksProxyManager?.loaded,
            savedPasswordReady: id => this.savedPasswordReady(id),
        });
    }

    // Whether the saved password assigned to a saved host ("<id>"), jump host
    // ("jump:<id>") or SOCKS5 proxy ("socks:<id>") can be used as it is now.
    savedPasswordReady(resourceId) {
        return (this.credentialState?.profiles || []).some(item => String(item.id) === String(resourceId)
            && item.credential_status === 'ready');
    }

    // The route of the saved host picked for Quick SFTP, which connects
    // through its jump host or SOCKS5 proxy like the terminal. A jump host
    // that signs in with a password uses the password saved for it when
    // that one is usable, otherwise the one typed for this connection; the
    // server checks the route either way, also a host that names both.
    quickSftpRoute(profile, jumpPassword = '') {
        const route = {};
        if (profile?.jump_host_id) {
            route.jump_host_id = profile.jump_host_id;
            const jumpHost = window.JumpHostManager?.getById?.(profile.jump_host_id);
            if (jumpHost?.auth_type === 'password') {
                if (this.quickSftpJumpSaved(jumpHost)) route.jump_saved_password = true;
                else if (jumpPassword) route.jump_password = jumpPassword;
                else return {error: this.t('fm.qc.jumpPasswordRequired', 'Enter the password of jump host {name}.')
                    .replace('{name}', () => jumpHost.name || jumpHost.host || '')};
            }
        }
        if (profile?.socks_proxy_id) {
            route.socks_proxy_id = profile.socks_proxy_id;
            const proxy = window.SocksProxyManager?.getById?.(profile.socks_proxy_id);
            if (proxy?.auth_type === 'password') {
                const error = this.quickSftpSavedPassword(`socks:${profile.socks_proxy_id}`,
                    ['connection.socksProxyQuickSftpHttps', 'This SOCKS5 proxy signs in with a saved password, and saved passwords require HTTPS.'],
                    ['connection.socksProxyQuickSftp', 'Save a password for this SOCKS5 proxy to use it for an SFTP quick connection.']);
                if (error) return {error};
                route.socks_saved_password = true;
            }
        }
        return {route};
    }

    // Whether saved passwords can be used on this page: the browser has a
    // secure context and the server saw the page over HTTPS (a plain HTTP
    // page on localhost is a secure context, yet the server refuses saved
    // passwords there, U98).
    quickSftpSavedPasswordsUsable() {
        return window.isSecureContext === true
            && !(document.body?.dataset?.reachedOverHttps === 'false' && window.location?.protocol !== 'https:');
    }

    // Whether Quick SFTP signs in to jumpHost with its saved password.
    quickSftpJumpSaved(jumpHost) {
        return this.quickSftpSavedPasswordsUsable() && this.savedPasswordReady(`jump:${jumpHost.id}`);
    }

    // The jump host of the saved host picked for Quick SFTP that needs a
    // password typed for this connection, or null.
    quickSftpJumpNeedingPassword(profile) {
        if (!profile?.jump_host_id) return null;
        const jumpHost = window.JumpHostManager?.getById?.(profile.jump_host_id);
        if (jumpHost?.auth_type !== 'password' || this.quickSftpJumpSaved(jumpHost)) return null;
        return jumpHost;
    }

    // The saved host picked in the Quick SFTP form, or null.
    quickConnectProfile() {
        const selectedId = document.getElementById('fmQcProfile')?.value || this.pendingQuickConnectProfileId;
        if (selectedId === null || selectedId === undefined || selectedId === '') return null;
        return (this.qcProfiles || []).find(item => String(item.id) === String(selectedId))
            || (window.ProfileManager?.profiles || []).find(item => String(item.id) === String(selectedId))
            || null;
    }

    // Shows the jump host password field when the picked host connects
    // through a jump host whose saved password cannot be used. Over plain
    // HTTP it explains why no password can be saved; over HTTPS it offers
    // to save one. A typed password belongs to the jump host it was typed
    // for: it is cleared when another one is picked, so it never goes to a
    // different server.
    updateQuickJumpField() {
        const group = document.getElementById('fmQcJumpGroup');
        if (!group) return;
        const jumpHost = this.quickSftpJumpNeedingPassword(this.quickConnectProfile());
        group.classList.toggle('hidden', !jumpHost);
        const owner = jumpHost ? String(jumpHost.id) : null;
        if (owner === null || owner !== this.quickJumpPasswordOwner) {
            document.getElementById('fmQcJumpPassword').value = '';
        }
        this.quickJumpPasswordOwner = owner;
        if (!jumpHost) return;
        const secure = this.quickSftpSavedPasswordsUsable();
        document.getElementById('fmQcJumpLabel').textContent = this.t('fm.qc.jumpPassword', 'Password for jump host {name}')
            .replace('{name}', () => jumpHost.name || jumpHost.host || '');
        document.getElementById('fmQcJumpHint').textContent = secure
            ? this.t('fm.qc.jumpPasswordHint', 'Used for this connection only and not stored.')
            : this.t('fm.qc.jumpPasswordHttp', 'Saved passwords need HTTPS: over plain HTTP anyone on the network can read your WebSSH session and connect with every saved password. That is why this page neither saves nor uses them. The password typed here is used for this connection only and not stored.');
        document.getElementById('fmQcJumpSave').classList.toggle('hidden', !secure);
    }

    // Opens the jump host of the picked host to save a password for it.
    saveQuickJumpPassword() {
        const jumpHost = this.quickSftpJumpNeedingPassword(this.quickConnectProfile());
        if (!jumpHost) return;
        this.closeQuickConnect();
        window.dispatchEvent(new CustomEvent('webssh:credential-resource', {detail: {resource_id: `jump:${jumpHost.id}`}}));
    }

    // The empty first choice of a Quick SFTP list, in the page language.
    quickConnectPlaceholder(key, fallback) {
        const option = document.createElement('option');
        option.value = '';
        option.textContent = this.t(key, fallback);
        return option;
    }

    // Whether requestId is the Quick SFTP attempt this page is waiting for.
    // Only that attempt may ask the user to trust a host key.
    awaitsQuickConnect(requestId) {
        return typeof requestId === 'string' && requestId !== '' && requestId === this.quickConnectRequestId;
    }

    // Why the saved password of a route hop cannot be used now, or null.
    // Over plain HTTP no saved password is loaded or used (U98); saving one
    // would not help.
    quickSftpSavedPassword(resourceId, httpsText, missingText) {
        if (!this.quickSftpSavedPasswordsUsable()) return this.t(...httpsText);
        if (!this.savedPasswordReady(resourceId)) return this.t(...missingText);
        return null;
    }

    loadWorkspaceSmbShares() {
        if (!this.smbEnabled || !this.socket) return;
        this.socket.emit('list_smb_shares');
    }

    // The local directories this account may open. The server decides;
    // the list only offers them.
    loadLocalSources() {
        if (!this.socket) return;
        this.socket.emit('list_local_sources');
    }

    handleLocalSourcesList(data = {}) {
        const pattern = /^local:[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
        this.localSourceList = (Array.isArray(data.local_sources) ? data.local_sources : [])
            .filter(entry => entry && typeof entry.source_id === 'string' && pattern.test(entry.source_id)
                && typeof entry.name === 'string')
            .map(entry => ({sourceId: entry.source_id, name: entry.name, readOnly: entry.read_only !== false}));
        if (this.sourceLauncherPane) this.renderSourceLauncher();
    }

    openLocalSource(sourceId, pane) {
        if (!this.socket) return null;
        const requestId = `local-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
        this.pendingLocalOpens = this.pendingLocalOpens || new Map();
        this.pendingLocalOpens.set(requestId, pane);
        this.socket.emit('open_local_source', {source_id: sourceId, request_id: requestId});
        return null;
    }

    async handleLocalSourceOpened(data = {}) {
        const pane = this.pendingLocalOpens?.get(data.request_id);
        if (!pane) return false;
        this.pendingLocalOpens.delete(data.request_id);
        const source = this.normalizeSourceDescriptor(data.file_source);
        if (!source || source.kind !== 'local' || !source.sourceId.startsWith('local:')) {
            this.showNotification(this.t('fm.sourceUnavailable', 'File source unavailable'), 'error');
            return false;
        }
        this.localSources = (this.localSources || []).filter(candidate => candidate.sourceId !== source.sourceId);
        this.localSources.push(source);
        await this.openWorkspaceSource(pane, {
            ...source,
            key: source.sourceId,
            status: this.t('fm.workspace.connected', 'Connected'),
            securityLabel: this.sourceSecurityLabel(source),
            accessLabel: this.sourceAccessLabel(source),
        });
        return true;
    }

    handleLocalSourceError(data = {}) {
        if (!this.pendingLocalOpens?.delete(data.request_id)) return false;
        this.showNotification(
            this.fileRefusalText(data) || this.t(
                'fm.localSourceUnavailable',
                'The local directory is not available. An administrator can check its status in Administration.',
            ),
            'error',
        );
        return true;
    }

    openSourceLauncher(pane = this.workspace.activePane) {
        if (this.displayMode === 'embedded') return false;
        this.sourceLauncherPane = pane;
        this.sourceLauncherReturnFocus = document.activeElement;
        this.loadWorkspaceProfiles();
        this.loadWorkspaceSmbShares();
        this.loadLocalSources();
        this.renderSourceLauncher('');

        const launcher = document.getElementById('fmSourceLauncher');
        launcher.classList.add('show');
        launcher.setAttribute('aria-hidden', 'false');
        const single = this.workspace.layout === 'single';
        const actionLabel = document.getElementById('fmSourceLauncherAction');
        const paneLabel = document.getElementById('fmSourceLauncherPane');
        actionLabel.textContent = single
            ? this.t('fm.workspace.openSource', 'Choose connection')
            : this.t('fm.workspace.openSourceIn', 'Choose connection for');
        paneLabel.hidden = single;
        paneLabel.textContent = single
            ? ''
            : pane === 'left'
                ? this.t('fm.workspace.leftPane', 'Left side')
                : this.t('fm.workspace.rightPane', 'Right side');
        const search = document.getElementById('fmSourceSearch');
        search.value = '';
        search.focus();
        return true;
    }

    closeSourceLauncher() {
        const launcher = document.getElementById('fmSourceLauncher');
        if (!launcher) return;
        launcher.classList.remove('show');
        launcher.setAttribute('aria-hidden', 'true');
        this.sourceLauncherPane = null;
        if (this.sourceLauncherReturnFocus?.isConnected) this.sourceLauncherReturnFocus.focus();
        this.sourceLauncherReturnFocus = null;
    }

    openSMBSourceDialog(savedShare = null, requestedPane = null) {
        if (!this.smbEnabled || !this.smbSourceDialog) return false;
        const pane = requestedPane
            || this.sourceLauncherPane
            || this.workspace?.activePane
            || 'left';
        const returnFocus = this.sourceLauncherReturnFocus
            || document.querySelector?.(`[data-source-target="${pane}"]`)
            || this.modal;
        if (this.sourceLauncherPane) this.closeSourceLauncher();
        this.loadWorkspaceSmbShares();
        return this.smbSourceDialog.open({ pane, returnFocus, savedShare });
    }

    async handleSMBSourceConnected({ pane, descriptor } = {}) {
        const source = this.normalizeSourceDescriptor(descriptor);
        if (!source || source.kind !== 'smb' || !source.sourceId.startsWith('smb-quick:')) {
            this.showNotification(
                this.t('fm.sourceUnavailable', 'File source unavailable'),
                'error',
            );
            return false;
        }
        this.smbSources = (this.smbSources || []).filter(
            candidate => candidate.sourceId !== source.sourceId
        );
        this.smbSources.push(source);
        await this.openWorkspaceSource(pane, {
            ...source,
            key: source.sourceId,
            status: this.t('fm.workspace.connected', 'Connected'),
            securityLabel: this.sourceSecurityLabel(source),
        });
        this.showNotification(
            `${this.t('fm.connected', 'Connected')}: ${source.label}`,
            'success',
        );
        return true;
    }

    trapSourceLauncherFocus(event) {
        const launcher = document.getElementById('fmSourceLauncher');
        if (!launcher?.classList.contains('show')) return false;
        const focusable = Array.from(launcher.querySelectorAll(
            'button:not([disabled]), input:not([disabled]), [href], [tabindex]:not([tabindex="-1"])',
        )).filter(element => (
            element.getClientRects().length > 0
            && element.getAttribute('aria-hidden') !== 'true'
        ));
        if (focusable.length === 0) {
            event.preventDefault();
            return true;
        }

        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        const active = document.activeElement;
        if (event.shiftKey && (active === first || !launcher.contains(active))) {
            event.preventDefault();
            last.focus();
            return true;
        }
        if (!event.shiftKey && (active === last || !launcher.contains(active))) {
            event.preventDefault();
            first.focus();
            return true;
        }
        return false;
    }

    renderSourceLauncher(query = document.getElementById('fmSourceSearch')?.value || '') {
        const container = document.getElementById('fmSourceGroups');
        if (!container) return;
        const normalizedQuery = query.trim().toLocaleLowerCase();
        const groups = this.buildSourceCatalog();
        const hasAvailableSources = groups.some(group => group.items.length > 0);
        this.sourceCatalogByKey = new Map();
        const renderedGroups = groups.map(group => {
            const items = group.items.filter(source => {
                this.sourceCatalogByKey.set(source.key, source);
                if (!normalizedQuery) return true;
                return [source.group, source.label, source.endpoint, source.protocol, source.status, source.securityLabel || source.security, source.accessLabel]
                    .some(value => String(value || '').toLocaleLowerCase().includes(normalizedQuery));
            });
            if (items.length === 0) return null;
            const rows = items.map(source => {
                const icon = source.localSourceId ? 'folder' : source.favorite ? 'star' : source.profileId || source.savedSmbShare
                    ? 'bookmark'
                    : 'terminal';
                const disabled = source.disabled ? ' disabled aria-disabled="true"' : '';
                const assurance = [
                    source.securityLabel || source.security,
                    source.accessLabel,
                ].filter(Boolean).join(' · ');
                return `
                    <button type="button" class="fm-source-row${source.disabled ? ' is-disabled' : ''}" data-readiness="${this.escapeHtml(source.readiness || 'connected')}" data-source-key="${this.escapeHtml(source.key)}"${disabled}>
                        <span class="material-icons fm-source-row-icon" data-icon="${icon}" aria-hidden="true">${icon}</span>
                        <span class="fm-source-row-main">
                            <strong>${this.escapeHtml(source.label)}</strong>
                            <small>${this.escapeHtml(source.endpoint || '')}</small>
                        </span>
                        <span class="fm-protocol-badge">${this.escapeHtml(source.protocol || '')}</span>
                        <span class="fm-source-row-status">
                            <strong>${this.escapeHtml(this.sourceLauncherStatus(source))}</strong>
                            ${source.actionLabel ? `<span class="fm-source-action">${this.escapeHtml(source.actionLabel)}</span>` : ''}
                            ${assurance ? `<small><span class="material-icons" aria-hidden="true">verified_user</span>${this.escapeHtml(assurance)}</small>` : ''}
                        </span>
                    </button>`;
            }).join('');
            return { id: group.id, html: `<section class="fm-source-group" aria-labelledby="fm-source-group-${this.escapeHtml(group.id)}">
                <h4 id="fm-source-group-${this.escapeHtml(group.id)}"><span>${this.escapeHtml(group.label)}</span><span class="fm-source-group-count">${this.escapeHtml(items.length)}</span></h4>
                <div class="fm-source-group-items">${rows}</div>
            </section>` };
        }).filter(Boolean);
        container.innerHTML = renderedGroups.length > 0
            ? `<div class="fm-source-primary-groups">${renderedGroups.map(group => group.html).join('')}</div>`
            : hasAvailableSources
                ? `<div class="fm-source-no-results">${this.escapeHtml(this.t('fm.workspace.noSources', 'No matching sources'))}</div>`
                : `<div class="fm-source-no-sources">
                    <span class="material-icons" aria-hidden="true">link_off</span>
                    <strong>${this.escapeHtml(this.t('fm.workspace.noAvailableSources', 'No sources available'))}</strong>
                    <span>${this.escapeHtml(this.t('fm.workspace.noAvailableSourcesHint', 'Open an SSH session or create a new SFTP connection below.'))}</span>
                </div>`;
    }

    sourceLauncherStatus(source) {
        const otherPane = this.sourceLauncherPane === 'left' ? 'right' : 'left';
        const otherSourceId = this.getPaneSourceId(this.panes?.[otherPane]);
        if (source?.sourceId && source.sourceId === otherSourceId) {
            return this.t(
                'fm.workspace.sameConnectionMove',
                'Same connection · enables Move',
            );
        }
        return source?.status || '';
    }

    renderWorkspaceChrome() {
        if (!this.modal || this.displayMode === 'embedded') return;
        const single = this.workspace.layout === 'single';
        this.modal.classList.toggle('fm-workspace-single', single);
        this.modal.classList.toggle('fm-workspace-split', !single);
        this.modal.classList.toggle('fm-single-right', single && this.workspace.activePane === 'right');
        const singleButton = document.getElementById('fmLayoutSingle');
        const splitButton = document.getElementById('fmLayoutSplit');
        singleButton?.classList.toggle('active', single);
        splitButton?.classList.toggle('active', !single);
        singleButton?.setAttribute('aria-pressed', String(single));
        splitButton?.setAttribute('aria-pressed', String(!single));
        ['left', 'right'].forEach(pane => {
            this.renderSourceTabs(pane);
            this.renderSourceIdentity(pane);
            const sideLabel = pane === 'left'
                ? this.t('fm.workspace.leftPane', 'Left side')
                : this.t('fm.workspace.rightPane', 'Right side');
            const sourceButton = document.querySelector(`[data-source-target="${pane}"]`);
            sourceButton?.setAttribute(
                'aria-label',
                single
                    ? this.t('fm.workspace.openSource', 'Choose connection')
                    : `${this.t('fm.workspace.openSource', 'Choose connection')}: ${sideLabel}`,
            );
            const activeTab = this.workspace.getActiveTab(pane);
            const legacySelect = document.getElementById(`fm${this.capitalize(pane)}Source`);
            if (legacySelect) legacySelect.value = activeTab?.source.sourceId || '';
        });
        this.updateWorkspaceActions();
    }

    renderSourceTabs(pane) {
        const container = document.getElementById(`fm${this.capitalize(pane)}Tabs`);
        if (!container) return;
        const activeTab = this.workspace.getActiveTab(pane);
        container.innerHTML = this.workspace.getTabs(pane).map(tab => `
            <div class="fm-source-tab${activeTab?.id === tab.id ? ' active' : ''}" role="tab" aria-selected="${activeTab?.id === tab.id}">
                <button type="button" class="fm-source-tab-activate" data-tab-id="${this.escapeHtml(tab.id)}">
                    <span class="fm-connection-dot" aria-hidden="true"></span>
                    <span class="fm-source-tab-copy"><span class="fm-source-tab-label">${this.escapeHtml(tab.source.label || this.t('fm.workspace.untitledSource', 'Source'))}</span><span class="fm-source-tab-endpoint">${this.escapeHtml(tab.source.endpoint || '')}</span></span>
                    <span class="fm-source-tab-protocol">${this.escapeHtml(tab.source.protocol || '')}</span>
                </button>
                <button type="button" class="fm-source-tab-close" data-close-tab="${this.escapeHtml(tab.id)}" aria-label="${this.escapeHtml(this.t('fm.workspace.closeSource', 'Close source'))}">
                    <span class="material-icons" aria-hidden="true">close</span>
                </button>
            </div>`).join('');
        this.revealActiveSourceTab(pane);
    }

    revealActiveSourceTab(pane) {
        const container = document.getElementById(`fm${this.capitalize(pane)}Tabs`);
        const active = container?.querySelector('.fm-source-tab.active');
        if (!active || !container.clientWidth) return;
        const bounds = container.getBoundingClientRect();
        const target = active.getBoundingClientRect();
        if (target.left < bounds.left) container.scrollLeft += target.left - bounds.left;
        else if (target.right > bounds.right) container.scrollLeft += target.right - bounds.right;
    }

    renderSourceIdentity(pane) {
        const container = document.getElementById(`fm${this.capitalize(pane)}Identity`);
        if (!container) return;
        const tab = this.workspace.getActiveTab(pane);
        const paneLabel = pane === 'left'
            ? this.t('fm.workspace.leftPane', 'Left side')
            : this.t('fm.workspace.rightPane', 'Right side');
        const paneBadge = this.workspace.layout === 'split'
            ? `<span class="fm-pane-label">${this.escapeHtml(paneLabel)}</span>`
            : '';
        if (!tab) {
            container.innerHTML = `
                ${paneBadge}
                <span class="fm-source-identity-empty">${this.escapeHtml(this.t('fm.selectSourceAbove', 'Select a source above'))}</span>`;
            return;
        }
        container.innerHTML = `
            ${paneBadge}
            <span class="fm-source-identity-name">${this.escapeHtml(tab.source.label || '')}</span>
            <span class="fm-protocol-badge">${this.escapeHtml(tab.source.protocol || '')}</span>
            <span class="fm-source-identity-endpoint">${this.escapeHtml(tab.source.endpoint || '')}</span>
            <span class="fm-source-identity-security"><span class="material-icons" aria-hidden="true">verified_user</span>${this.escapeHtml(this.sourceSecurityLabel(tab.source))}</span>
            ${this.sourceAccessLabel(tab.source) ? `<span class="fm-source-identity-access" data-state="${this.escapeHtml(this.sourceAccessState(tab.source))}"><span class="material-icons" aria-hidden="true">${this.sourceAccessState(tab.source) === 'readonly' ? 'lock' : this.sourceAccessState(tab.source) === 'write' ? 'edit' : 'help_outline'}</span>${this.escapeHtml(this.sourceAccessLabel(tab.source))}</span>` : ''}
            ${this.sourceNotice(tab.source) ? `<span class="fm-source-identity-access fm-source-identity-notice" data-state="notice"><span class="material-icons" aria-hidden="true">info</span>${this.escapeHtml(this.sourceNotice(tab.source))}</span>` : ''}`;
    }

    activateSourceTab(pane, tabId) {
        this.mutationDialog?.close();
        const tab = this.workspace.activateTab(pane, tabId);
        if (!tab) return null;
        this.syncPaneFromWorkspace(pane);
        this.setActivePane(pane);
        this.resumeDirectoryListingIfNeeded(pane, tab.paneState);
        this.updatePathInput(pane, tab.paneState.path || '/');
        this.updatePaneBadge(pane);
        this.renderPane(pane);
        this.renderWorkspaceChrome();
        return tab;
    }

    closeSourceTab(pane, tabId) {
        const result = this.workspace.closeTab(pane, tabId);
        if (!result.closed) return null;
        this.cancelDirectoryListingForState(result.closed.paneState);
        this.releaseQuickConnectionIfUnused(result.closed.source);
        this.syncPaneFromWorkspace(pane);
        this.resumeDirectoryListingIfNeeded(pane, result.active?.paneState);
        this.updatePathInput(pane, this.panes[pane].path || '/');
        this.updatePaneBadge(pane);
        this.renderPane(pane);
        this.renderWorkspaceChrome();
        return result.closed;
    }

    releaseQuickConnectionIfUnused(source) {
        const sourceId = source?.sourceId;
        const isSftpQuick = sourceId?.startsWith('sftp-quick:');
        const isSmbQuick = sourceId?.startsWith('smb-quick:');
        const isLocal = sourceId?.startsWith('local:');
        if (!isLocal && (!source?.ephemeral || (!isSftpQuick && !isSmbQuick))) return false;

        const stillInUse = ['left', 'right'].some(pane => (
            this.workspace.getTabs(pane).some(tab => tab.source.sourceId === sourceId)
        ));
        if (stillInUse) return false;

        if (this.hasOutstandingTransferForSource(sourceId)) {
            if (!this.pendingQuickDisconnects) this.pendingQuickDisconnects = new Set();
            this.pendingQuickDisconnects.add(sourceId);
            return false;
        }

        this.pendingQuickDisconnects?.delete(sourceId);
        if (isSftpQuick) {
            const connectionId = sourceId.substring('sftp-quick:'.length);
            this.quickConnections = (this.quickConnections || []).filter(
                connection => connection.connectionId !== connectionId
            );
            this.socket.emit('quick_disconnect', { connection_id: connectionId });
        } else {
            this.smbSources = (this.smbSources || []).filter(
                candidate => candidate.sourceId !== sourceId
            );
            this.localSources = (this.localSources || []).filter(
                candidate => candidate.sourceId !== sourceId
            );
            this.socket.emit('file_source_disconnect', { source_id: sourceId });
        }
        this.updateSessionLists();
        return true;
    }

    // The server closes a quick source on its own (unused for five minutes,
    // a lost connection). Forget it, so the chooser offers a new connection
    // to the host instead of the closed one.
    forgetLostQuickSource(sourceId) {
        if (typeof sourceId !== 'string') return false;
        if (sourceId.startsWith('sftp-quick:')) {
            const connectionId = sourceId.substring('sftp-quick:'.length);
            const before = (this.quickConnections || []).length;
            this.quickConnections = (this.quickConnections || []).filter(
                connection => connection.connectionId !== connectionId
            );
            if (this.quickConnections.length === before) return false;
        } else if (sourceId.startsWith('smb-quick:')) {
            const before = (this.smbSources || []).length;
            this.smbSources = (this.smbSources || []).filter(
                candidate => candidate.sourceId !== sourceId
            );
            if (this.smbSources.length === before) return false;
        } else if (sourceId.startsWith('local:')) {
            const before = (this.localSources || []).length;
            this.localSources = (this.localSources || []).filter(
                candidate => candidate.sourceId !== sourceId
            );
            if (this.localSources.length === before) return false;
        } else {
            return false;
        }
        this.pendingQuickDisconnects?.delete(sourceId);
        this.updateSessionLists();
        return true;
    }

    getTransferSourceIds(transfer = {}) {
        const ids = Array.isArray(transfer.sourceIds)
            ? transfer.sourceIds
            : [transfer.sourceId, transfer.originSourceId, transfer.targetSourceId];
        return [...new Set(ids.filter(Boolean))];
    }

    retainTransferSources(sourceIds) {
        if (!this.transferConnectionHolds) this.transferConnectionHolds = new Map();
        [...new Set((sourceIds || []).filter(Boolean))].forEach(sourceId => {
            const current = this.transferConnectionHolds.get(sourceId) || 0;
            this.transferConnectionHolds.set(sourceId, current + 1);
        });
    }

    releaseTransferSources(sourceIds) {
        if (!this.transferConnectionHolds) return;
        [...new Set((sourceIds || []).filter(Boolean))].forEach(sourceId => {
            const remaining = (this.transferConnectionHolds.get(sourceId) || 0) - 1;
            if (remaining > 0) this.transferConnectionHolds.set(sourceId, remaining);
            else this.transferConnectionHolds.delete(sourceId);
        });
    }

    hasOutstandingTransferForSource(sourceId) {
        if ((this.transferConnectionHolds?.get(sourceId) || 0) > 0) return true;
        return (this.transferQueue || []).some(transfer => (
            ['pending', 'active', 'cancelling'].includes(transfer.status)
            && this.getTransferSourceIds(transfer).includes(sourceId)
        ));
    }

    flushPendingQuickDisconnects() {
        Array.from(this.pendingQuickDisconnects || []).forEach(sourceId => {
            this.releaseQuickConnectionIfUnused({
                sourceId,
                kind: sourceId.startsWith('smb-quick:') ? 'smb' : sourceId.startsWith('local:') ? 'local' : 'sftp',
                ephemeral: true,
            });
        });
    }

    previewSelected() {
        if (this.fileOperationBlocked()) return false;
        const state = this.panes[this.activePane];
        if (!state || state.selected.size !== 1) return false;
        const index = Array.from(state.selected)[0];
        const file = state.files[index];
        if (!file || file.is_dir) return false;
        this.handleItemDblClick(this.activePane, index);
        return true;
    }

    workspaceOperationBetweenPanes(sourcePane, targetPane) {
        if (!this.workspace || this.workspace.layout !== 'split') {
            return 'unavailable';
        }
        if (!this.workspace.getActiveTab(sourcePane)
                || !this.workspace.getActiveTab(targetPane)) {
            return 'unavailable';
        }

        const source = this.panes[sourcePane];
        const target = this.panes[targetPane];
        const sourceId = this.getPaneSourceId(source);
        const targetId = this.getPaneSourceId(target);
        const ready = !source.loading
            && !target.loading
            && !source.autoHomeEligible
            && !target.autoHomeEligible
            && !source.pendingHomeRequestId
            && !target.pendingHomeRequestId
            && !source.error
            && !target.error
            && Boolean(sourceId)
            && Boolean(targetId)
            && typeof source.path === 'string'
            && typeof target.path === 'string';
        if (!ready) return 'unavailable';
        if (sourceId === targetId) {
            return this.sourceCan(source, 'rename')
                && this.sourceCan(target, 'write')
                && source.path !== target.path
                ? 'move'
                : 'unavailable';
        }
        return this.sourceCan(source, 'read')
            && this.sourceCan(source, 'remote-transfer')
            && this.sourceCan(target, 'write')
            && this.sourceCan(target, 'remote-transfer')
            ? 'copy'
            : 'unavailable';
    }

    canTransferBetweenPanes(sourcePane, targetPane) {
        return this.workspaceOperationBetweenPanes(sourcePane, targetPane)
            !== 'unavailable';
    }

    updateWorkspaceOperationButton(button, operation, direction = null) {
        if (!button) return;
        const moving = operation === 'move';
        const available = operation !== 'unavailable';
        const label = moving
            ? this.t('fm.move', 'Move')
            : this.t('fm.transfer', 'Transfer');
        const icon = button.querySelector?.('.material-icons');
        const text = button.querySelector?.('.btn-text');
        if (icon) {
            icon.textContent = direction === 'RightToLeft'
                ? 'arrow_back'
                : direction === 'LeftToRight' ? 'arrow_forward'
                    : moving ? 'drive_file_move' : 'swap_horiz';
        }
        if (text) text.textContent = label;
        button.classList?.toggle?.('is-move', moving);
        button.dataset.operation = available ? operation : 'unavailable';
        if (direction) {
            const key = moving
                ? `fm.workspace.move${direction}`
                : `fm.workspace.transfer${direction}`;
            const fallback = moving
                ? `Move ${direction === 'LeftToRight' ? 'left to right' : 'right to left'}`
                : `Transfer ${direction === 'LeftToRight' ? 'left to right' : 'right to left'}`;
            const accessible = this.t(key, fallback);
            button.title = accessible;
            button.setAttribute?.('aria-label', accessible);
        } else {
            button.title = label;
            button.setAttribute?.('aria-label', label);
        }
    }

    updateWorkspaceActions() {
        if (!['modal', 'embedded'].includes(this.displayMode) || !this.workspace) return;
        const state = this.panes[this.activePane];
        const transferLocked = Boolean(this.transferExecutionInProgress);
        const operationLocked = transferLocked || Boolean(state?.loading || state?.error);
        const selectedCount = state?.selected?.size || 0;
        const selectedFile = selectedCount === 1 ? state.files[Array.from(state.selected)[0]] : null;
        const targetPane = this.activePane === 'left' ? 'right' : 'left';
        const activeOperation = this.workspaceOperationBetweenPanes(
            this.activePane, targetPane,
        );
        const activeTransferAvailable = activeOperation !== 'unavailable'
            && selectedCount > 0;
        const activeTransferBlocked = operationLocked && activeOperation !== 'copy';
        const transferSourcePane = selectedCount > 0
            ? this.activePane
            : (this.panes[targetPane]?.selected?.size || 0) > 0
                ? targetPane : this.activePane;
        const transferTargetPane = transferSourcePane === 'left' ? 'right' : 'left';
        const transferSelectedCount = this.panes[transferSourcePane]?.selected?.size || 0;
        const transferOperation = this.workspaceOperationBetweenPanes(
            transferSourcePane, transferTargetPane,
        );
        const transferAvailable = transferOperation !== 'unavailable'
            && transferSelectedCount > 0;
        const transferBlocked = operationLocked && transferOperation !== 'copy';
        const setDisabled = (id, disabled) => {
            const element = document.getElementById(id);
            if (element) element.disabled = disabled;
        };
        setDisabled('fmNewFolder', operationLocked || !this.sourceCan(state, 'mkdir'));
        setDisabled('fmNewFile', operationLocked || !this.sourceCan(state, 'create-file'));
        setDisabled('fmPermissions', operationLocked || selectedCount === 0 || !this.sourceCan(state, 'chmod'));
        const permissionsButton = document.getElementById('fmPermissions');
        if (permissionsButton) {
            this.explainPermissionsAvailability(permissionsButton, state);
            permissionsButton.title = this.t('fm.permissions', 'Permissions');
        }
        setDisabled('fmEmbeddedUpload', operationLocked || !this.sourceCan(state, 'write'));
        setDisabled('fmDownload', operationLocked || !this.sourceCan(state, 'read') || selectedCount === 0);
        setDisabled('fmPreview', operationLocked || !this.sourceCan(state, 'preview') || !selectedFile || selectedFile.is_dir);
        setDisabled('fmRename', operationLocked || !this.sourceCan(state, 'rename') || selectedCount !== 1);
        setDisabled('fmMove', operationLocked || !this.canOpenMovePickerForState(state));
        setDisabled('fmDelete', operationLocked || !this.sourceCan(state, 'delete') || selectedCount === 0);
        setDisabled('fmTransfer', activeTransferBlocked || !activeTransferAvailable);
        this.updateWorkspaceOperationButton(
            document.getElementById('fmTransfer'), activeOperation,
        );
        const betweenButton = document.getElementById('fmTransferBetween');
        if (betweenButton) {
            betweenButton.disabled = transferBlocked || !transferAvailable;
            betweenButton.hidden = transferBlocked || !transferAvailable;
            betweenButton.dataset.sourcePane = transferSourcePane;
        }
        this.updateWorkspaceOperationButton(
            betweenButton,
            transferOperation,
            transferSourcePane === 'left' ? 'LeftToRight' : 'RightToLeft',
        );
        ['left', 'right'].forEach(pane => {
            const paneState = this.panes[pane];
            const paneLocked = transferLocked || Boolean(paneState?.loading || paneState?.error);
            const paneSelection = paneState?.selected?.size || 0;
            const onlyFile = paneSelection === 1
                ? paneState.files[Array.from(paneState.selected)[0]]
                : null;
            document.querySelectorAll(`[data-pane-toolbar="${pane}"] [data-pane-action]`).forEach(button => {
                const action = button.dataset.paneAction;
                const disabled = {
                    newfolder: paneLocked || !this.sourceCan(paneState, 'mkdir'),
                    newfile: paneLocked || !this.sourceCan(paneState, 'create-file'),
                    permissions: paneLocked || paneSelection === 0 || !this.sourceCan(paneState, 'chmod'),
                    upload: paneLocked || !this.sourceCan(paneState, 'write'),
                    download: paneLocked || !this.sourceCan(paneState, 'read') || paneSelection === 0,
                    preview: paneLocked || !this.sourceCan(paneState, 'preview') || !onlyFile || onlyFile.is_dir,
                    rename: paneLocked || !this.sourceCan(paneState, 'rename') || paneSelection !== 1,
                    move: paneLocked || !this.canOpenMovePickerForState(paneState),
                    delete: paneLocked || !this.sourceCan(paneState, 'delete') || paneSelection === 0,
                }[action];
                button.disabled = Boolean(disabled);
                if (action === 'permissions') {
                    this.explainPermissionsAvailability(button, paneState);
                    button.title = this.t('fm.permissions', 'Permissions');
                }
            });
            const selectAll = document.querySelector(`[data-pane-select-all="${pane}"]`);
            if (selectAll) {
                selectAll.disabled = paneLocked
                    || !this.sourceCan(paneState, 'list')
                    || paneState.files.length === 0;
                selectAll.checked = paneState.files.length > 0 && paneSelection === paneState.files.length;
                selectAll.indeterminate = paneSelection > 0 && paneSelection < paneState.files.length;
            }
        });
        const hint = document.getElementById('fmTransferHint');
        if (hint) {
            hint.textContent = transferAvailable
                ? `${this.t(
                    transferOperation === 'move' ? 'fm.move' : 'fm.transfer',
                    transferOperation === 'move' ? 'Move' : 'Transfer',
                )} ${transferSelectedCount} ${this.t('fm.selected', 'selected')}`
                : this.t('fm.workspace.selectFiles', 'Select files');
        }
    }

    init() {
        this.createModal();
        if (typeof window.SMBSourceDialog === 'function') {
            this.smbSourceDialog = new window.SMBSourceDialog({
                enabled: this.smbEnabled,
                socket: this.socket,
                t: (key, fallback) => this.t(key, fallback),
                onConnected: result => this.handleSMBSourceConnected(result),
                onSharesChanged: shares => {
                    this.savedSmbShares = shares;
                    if (this.sourceLauncherPane) this.renderSourceLauncher();
                },
                closeModal: modal => {
                    if (window.ModalManager) {
                        window.ModalManager.close(modal);
                        if (this.modal?.classList.contains('show')) {
                            window.ModalManager.activeModal = this.modal;
                        }
                    }
                },
            });
        }
        this.setupSocketListeners();
        this.setupKeyboardShortcuts();
        this.loadWorkspaceSmbShares();
        this.loadLocalSources();
        window.addEventListener('languageChanged', () => {
            this.applyTranslations();
            ['left', 'right'].forEach(pane => this.updatePaneStatus(pane));
            if (this.workspace) { this.renderWorkspaceChrome(); }
            if (this.sourceLauncherPane) { this.renderSourceLauncher(); }
        });
    }

    createModal() {
        const modal = document.createElement('div');
        modal.id = 'sftpFileManager';
        modal.className = 'modal modal-xlarge';
        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');
        modal.setAttribute('aria-labelledby', 'fmModalTitle');
        modal.setAttribute('aria-hidden', 'true');
        modal.innerHTML = `
            <div class="modal-content fm-modal-fullwidth">
                <div class="modal-header fm-workspace-header">
                    <h2 id="fmModalTitle">
                        <span class="fm-workspace-title-icon"><span class="material-icons" aria-hidden="true">folder_open</span></span>
                        <span class="fm-workspace-title-copy">
                            <span class="fm-workspace-brand">WebSSH</span>
                            <span data-i18n="fm.title">File Manager</span>
                        </span>
                    </h2>
                    <div class="fm-workspace-controls">
                    <details class="fm-permissions-help">
                        <summary data-i18n-title="fm.chmodHelpTitle" title="Permissions help"><span class="material-icons" aria-hidden="true">help_outline</span><span data-i18n="fm.chmodHelpTitle">Permissions help</span></summary>
                        <div>
                            <p data-i18n="fm.chmodHelpOperator">Disabled by default. A WebSSH operator can enable it for the whole instance: uncomment this line under environment in docker-compose.yml, then recreate the webssh container.</p>
                            <code>- SFTP_CHMOD_ENABLED=true</code>
                            <code>docker compose up -d --force-recreate webssh</code>
                            <p data-i18n="fm.chmodHelpRequirement">Reconnect and open an SFTP directory. The server must advertise lsetstat@openssh.com version 1; SMB is not supported. This is not a per-user switch.</p>
                            <p data-i18n="fm.chmodHelpUsage">Select files or folders and open Permissions. Choose separate rwx or three-digit modes for files and folders (for example 644 and 755). Including folder contents recursively is optional and off by default. Review the preview, then apply the changes. Your remote account must be allowed to change these permissions.</p>
                        </div>
                    </details>
                        <div class="fm-layout-switch" role="group" aria-label="File Manager layout" data-i18n-aria-label="fm.workspace.layout">
                            <button type="button" class="fm-layout-btn active" id="fmLayoutSingle" data-layout="single" aria-pressed="true" aria-label="1 pane" data-i18n-aria-label="fm.workspace.onePane">
                                <span class="material-icons" aria-hidden="true">crop_7_5</span>
                                <span data-i18n="fm.workspace.onePane">1 pane</span>
                            </button>
                            <button type="button" class="fm-layout-btn" id="fmLayoutSplit" data-layout="split" aria-pressed="false" aria-label="2 panes" data-i18n-aria-label="fm.workspace.twoPanes">
                                <span class="material-icons" aria-hidden="true">view_column</span>
                                <span data-i18n="fm.workspace.twoPanes">2 panes</span>
                            </button>
                        </div>
                    </div>
                    <button type="button" class="fm-workspace-close" id="fmClose" aria-label="Close" data-i18n-aria-label="common.close">
                        <span class="material-icons" aria-hidden="true">close</span>
                    </button>
                </div>
                <div class="modal-body">
                    <!-- File actions share the existing selection and capability checks. -->
                    <div class="fm-toolbar">
                        <div class="fm-toolbar-left"><details class="fm-action-menu fm-action-menu-new"><summary><span class="material-icons" aria-hidden="true">add</span><span data-i18n="fm.new">New</span><span class="material-icons fm-menu-chevron" aria-hidden="true">expand_more</span></summary><div class="fm-action-menu-items"><button class="btn btn-secondary btn-sm" id="fmNewFile" aria-label="New file" data-i18n-aria-label="fm.newFile"><span class="material-icons" aria-hidden="true">note_add</span><span class="btn-text" data-i18n="fm.newFile">New file</span></button>
<button class="btn btn-secondary btn-sm" id="fmNewFolder" data-i18n-title="fm.newFolder" aria-label="New folder" data-i18n-aria-label="fm.newFolder">
                                <span class="material-icons" aria-hidden="true">create_new_folder</span>
                                <span class="btn-text" data-i18n="fm.newFolder">New Folder</span>
                            </button></div></details></div>
                        <div class="fm-toolbar-center"><button class="btn btn-primary btn-sm" id="fmTransfer" data-i18n-title="fm.transfer">
                                <span class="material-icons">swap_horiz</span>
                                <span class="btn-text" data-i18n="fm.transfer">Transfer</span>
                            </button></div>
                        <div class="fm-toolbar-right"><button class="btn btn-secondary btn-sm fm-embedded-upload" id="fmEmbeddedUpload" data-i18n-title="fm.upload" aria-label="Upload" data-i18n-aria-label="fm.upload">
                                <span class="material-icons" aria-hidden="true">upload</span>
                                <span class="btn-text" data-i18n="fm.upload">Upload</span>
                            </button><button class="btn btn-secondary btn-sm" id="fmDownload" data-i18n-title="fm.download" aria-label="Download" data-i18n-aria-label="fm.download">
                                <span class="material-icons" aria-hidden="true">download</span>
                                <span class="btn-text" data-i18n="fm.download">Download</span>
                            </button><button class="btn btn-secondary btn-sm" id="fmPreview" data-i18n-title="fm.preview" aria-label="Preview" data-i18n-aria-label="fm.preview">
                                <span class="material-icons" aria-hidden="true">preview</span>
                                <span class="btn-text" data-i18n="fm.preview">Preview</span>
                            </button><details class="fm-action-menu fm-action-menu-more"><summary aria-label="More…" data-i18n-aria-label="fm.more"><span class="material-icons" aria-hidden="true">more_horiz</span><span data-i18n="fm.more">More…</span></summary><div class="fm-action-menu-items"><button class="btn btn-secondary btn-sm" id="fmRefresh" data-i18n-title="fm.refresh" aria-label="Refresh" data-i18n-aria-label="fm.refresh">
                                <span class="material-icons">refresh</span>
                            </button>
<button class="btn btn-secondary btn-sm fm-session-folder-action" id="fmOpenTerminalFolder" type="button" title="Open folder in Files" aria-label="Open folder in Files" data-i18n-title="terminalFiles.openFolder" data-i18n-aria-label="terminalFiles.openFolder">
                                <span class="material-icons" aria-hidden="true">folder_open</span>
                            </button>
<button class="btn btn-secondary btn-sm" id="fmRename" data-i18n-title="fm.rename" aria-label="Rename" data-i18n-aria-label="fm.rename">
                                <span class="material-icons" aria-hidden="true">drive_file_rename_outline</span>
                                <span class="btn-text" data-i18n="fm.rename">Rename</span>
                            </button>
<button class="btn btn-secondary btn-sm" id="fmMove" data-i18n-title="fm.moveAction" aria-label="Move selected items" data-i18n-aria-label="fm.movePickerTitle">
                                <span class="material-icons" aria-hidden="true">drive_file_move</span>
                                <span class="btn-text" data-i18n="fm.moveAction">Move…</span>
                            </button>
<button class="btn btn-secondary btn-sm" id="fmPermissions" aria-label="Permissions" data-i18n-aria-label="fm.permissions" hidden><span class="material-icons" aria-hidden="true">lock</span><span class="btn-text" data-i18n="fm.permissions">Permissions</span></button>
<button class="btn btn-danger btn-sm" id="fmDelete" data-i18n-title="fm.delete" aria-label="Delete" data-i18n-aria-label="fm.delete">
                                <span class="material-icons" aria-hidden="true">delete</span>
                                <span class="btn-text" data-i18n="fm.delete">Delete</span>
                            </button></div></details></div>
                    </div>

                    <!-- Mobile Pane Tabs -->
                    <div class="fm-pane-tabs" id="fmPaneTabs" role="tablist" aria-label="File Manager panes" data-i18n-aria-label="fm.workspace.layout">
                        <button class="fm-pane-tab active" data-pane="left" role="tab" aria-selected="true">
                            <span class="material-icons" aria-hidden="true">vertical_split</span>
                            <span data-i18n="fm.workspace.leftPane">Left side</span>
                        </button>
                        <button class="fm-pane-tab" data-pane="right" role="tab" aria-selected="false">
                            <span class="material-icons" aria-hidden="true">vertical_split</span>
                            <span data-i18n="fm.workspace.rightPane">Right side</span>
                        </button>
                    </div>

                    <!-- Dual Pane -->
                    <div class="fm-panes">
                        <!-- Left Pane -->
                        ${this.paneMarkup('left', true)}

                        <div class="fm-transfer-rail" aria-label="Transfer between panes" data-i18n-aria-label="fm.workspace.transferBetween">
                            <span class="fm-transfer-hint" id="fmTransferHint" aria-live="polite">Select files</span>
                            <button type="button" class="fm-transfer-direction" id="fmTransferBetween" aria-label="Transfer left to right" title="Transfer left to right" data-i18n-aria-label="fm.workspace.transferLeftToRight" data-i18n-title="fm.workspace.transferLeftToRight" hidden>
                                <span class="material-icons" aria-hidden="true">arrow_forward</span>
                                <span class="btn-text" data-i18n="fm.transfer">Transfer</span>
                            </button>
                        </div>

                        <!-- Right Pane -->
                        ${this.paneMarkup('right', false)}
                    </div>

                    <!-- Transfer Queue -->
                    <div class="fm-queue collapsed" id="fmQueue">
                        <button type="button" class="fm-queue-header" id="fmQueueHeader" aria-expanded="false" aria-controls="fmQueueList">
                            <span class="fm-queue-title">
                                <span class="material-icons" aria-hidden="true">sync</span>
                                <span data-i18n="fm.transfers">Transfers</span> <span class="fm-queue-badge" id="fmQueueBadge">0</span>
                                <span class="fm-queue-summary" id="fmQueueSummary" role="status" aria-live="polite"></span>
                            </span>
                            <span class="fm-queue-toggle material-icons" id="fmQueueToggle" aria-hidden="true">expand_more</span>
                        </button>
                        <div class="fm-queue-controls" id="fmQueueControls">
                            <label>${this.escapeHtml(this.t('trustFiles.filter', 'Show'))} <select id="fmQueueFilter" class="form-control">
                                <option value="all">${this.escapeHtml(this.t('trustFiles.all', 'All · active and failed first'))}</option>
                                <option value="active">${this.escapeHtml(this.t('trustFiles.active', 'Active'))}</option>
                                <option value="error">${this.escapeHtml(this.t('trustFiles.errors', 'Failed / unconfirmed'))}</option>
                                <option value="history">${this.escapeHtml(this.t('trustFiles.history', 'Finished'))}</option>
                            </select></label>
                            <button type="button" id="fmQueuePrevious" class="btn btn-secondary">${this.escapeHtml(this.t('trustFiles.previous', 'Previous'))}</button>
                            <span id="fmQueuePage" role="status"></span>
                            <button type="button" id="fmQueueNext" class="btn btn-secondary">${this.escapeHtml(this.t('trustFiles.next', 'Next'))}</button>
                        </div>
                        <div class="fm-queue-list" id="fmQueueList"></div>
                    </div>

                    <!-- Mobile Upload Button -->
                    <div class="fm-mobile-upload" id="fmMobileUpload">
                        <span class="material-icons">cloud_upload</span>
                        <span>Tap to upload files</span>
                        <input type="file" id="fmMobileUploadInput" multiple hidden>
                    </div>
                </div>

                <div class="fm-source-launcher" id="fmSourceLauncher" role="dialog" aria-modal="true" aria-labelledby="fmSourceLauncherTitle" aria-hidden="true">
                    <div class="fm-source-launcher-panel">
                        <div class="fm-source-launcher-header">
                            <div>
                                <h3 id="fmSourceLauncherTitle"><span id="fmSourceLauncherAction" data-i18n="fm.workspace.openSourceIn">Open source in</span> <span id="fmSourceLauncherPane">Left side</span></h3>
                                <p data-i18n="fm.workspace.sourceHint">Choose an active SSH session or a saved host.</p>
                            </div>
                            <button type="button" class="fm-source-launcher-close" id="fmSourceLauncherClose" aria-label="Close" data-i18n-aria-label="common.close">
                                <span class="material-icons" aria-hidden="true">close</span>
                            </button>
                        </div>
                        <label class="fm-source-search">
                            <span class="material-icons" aria-hidden="true">search</span>
                            <input type="search" id="fmSourceSearch" aria-label="${this.escapeHtml(this.t('fm.workspace.searchSources', 'Search sources'))}" data-i18n-aria-label="fm.workspace.searchSources" autocomplete="off" placeholder="Search sources" data-i18n-placeholder="fm.workspace.searchSources">
                        </label>
                        <div class="fm-source-groups" id="fmSourceGroups"></div>
                        <div class="fm-source-launcher-actions">
                            <button type="button" class="btn btn-secondary" id="fmNewSftpSource">
                                <span class="material-icons" aria-hidden="true">add</span>
                                <span><strong data-i18n="fm.workspace.newSftp">New SFTP connection</strong><small data-i18n="fm.workspace.sftpOverSsh">SFTP over SSH</small></span>
                            </button>
                            <button type="button" class="btn btn-secondary" id="fmNewSmbSource"${this.smbEnabled ? '' : ' disabled aria-disabled="true"'}>
                                <span class="material-icons" aria-hidden="true">add</span>
                                <span><strong data-i18n="fm.workspace.newSmb">New SMB share</strong><small><span class="${this.smbEnabled ? '' : 'hidden'}" data-i18n="fm.workspace.smbSecure">SMB 3.1.1 · encrypted</span><span class="${this.smbEnabled ? 'hidden' : ''}" data-i18n="fm.workspace.disabledByAdmin">Disabled by administrator</span></small></span>
                            </button>
                        </div>
                    </div>
                </div>

                <!-- Mobile Action Sheet -->
                <div class="fm-action-sheet" id="fmActionSheet" role="dialog" aria-label="File actions" aria-hidden="true" data-i18n-aria-label="fm.workspace.fileActions" inert>
                    <button type="button" class="fm-action-sheet-item" data-action="open">
                        <span class="material-icons" aria-hidden="true">folder_open</span>
                        <span data-i18n="fm.ctx.open">Open</span>
                    </button>
                    <button type="button" class="fm-action-sheet-item" data-action="insert-terminal-path">
                        <span class="material-icons" aria-hidden="true">terminal</span>
                        <span data-i18n="terminalFiles.insertPath">Insert path into terminal</span>
                    </button>
                    <button type="button" class="fm-action-sheet-item" data-action="download">
                        <span class="material-icons" aria-hidden="true">download</span>
                        <span data-i18n="fm.download">Download</span>
                    </button>
                    <button type="button" class="fm-action-sheet-item" data-action="transfer">
                        <span class="material-icons" aria-hidden="true">swap_horiz</span>
                        <span data-i18n="fm.transfer">Transfer</span>
                    </button>
                    <button type="button" class="fm-action-sheet-item" data-action="move">
                        <span class="material-icons" aria-hidden="true">drive_file_move</span>
                        <span data-i18n="fm.moveAction">Move…</span>
                    </button>
                    <button type="button" class="fm-action-sheet-item" data-action="rename">
                        <span class="material-icons" aria-hidden="true">edit</span>
                        <span data-i18n="fm.rename">Rename</span>
                    </button>
                    <button type="button" class="fm-action-sheet-item" data-action="newfolder">
                        <span class="material-icons" aria-hidden="true">create_new_folder</span>
                        <span data-i18n="fm.newFolder">New Folder</span>
                    </button>
<button type="button" class="fm-action-sheet-item" data-action="newfile"><span class="material-icons" aria-hidden="true">note_add</span><span data-i18n="fm.newFile">New file</span></button>
<button type="button" class="fm-action-sheet-item" data-action="permissions" hidden><span class="material-icons" aria-hidden="true">lock</span><span data-i18n="fm.permissions">Permissions</span></button>
                    <button type="button" class="fm-action-sheet-item danger" data-action="delete">
                        <span class="material-icons" aria-hidden="true">delete</span>
                        <span data-i18n="fm.delete">Delete</span>
                    </button>
                    <button type="button" class="fm-action-sheet-cancel fm-action-sheet-item" data-action="cancel">
                        <span class="material-icons" aria-hidden="true">close</span>
                        <span data-i18n="common.cancel">Cancel</span>
                    </button>
                </div>
            </div>
        `;

        document.body.appendChild(modal);
        this.modal = modal;
        this.modalContent = modal.querySelector('.modal-content');
        this.modalBody = modal.querySelector('.modal-body');
        this.permissionsHelp = modal.querySelector('.fm-permissions-help');
        this.permissionsHelp.hidden = document.body.dataset.sftpChmodEnabled === 'true';
        this.actionSheet = modal.querySelector('.fm-action-sheet');

        this.createQuickConnectModal();

        this.setupEventListeners();
    }

    paneMarkup(paneSide, active) {
        if (paneSide !== 'left' && paneSide !== 'right') throw new Error(`Unknown pane side: ${paneSide}`);
        const paneIdPrefix = paneSide === 'left' ? 'Left' : 'Right';
        const sourcesLabel = paneSide === 'left'
            ? 'aria-label="Left side sources" data-i18n-aria-label="fm.workspace.leftSources"'
            : 'aria-label="Right side sources" data-i18n-aria-label="fm.workspace.rightSources"';
        return `<div class="fm-pane${active ? ' active' : ''}" id="fm${paneIdPrefix}Pane" data-pane="${paneSide}">
                            <div class="fm-pane-header">
                                <div class="fm-source-tabs" id="fm${paneIdPrefix}Tabs" role="tablist" ${sourcesLabel}></div>
                                <button type="button" class="fm-source-tab-add" data-source-target="${paneSide}" aria-label="Open source" title="Open source" data-i18n-aria-label="fm.workspace.openSource" data-i18n-title="fm.workspace.openSource">
                                    <span class="material-icons" aria-hidden="true">add</span><span data-i18n="fm.workspace.openSource">Open source</span>
                                </button>
                                <select class="fm-source-select form-control fm-legacy-source-select" id="fm${paneIdPrefix}Source" tabindex="-1" aria-hidden="true">
                                    <option value="" data-i18n="fm.selectSource">-- Select Source --</option>
                                    <optgroup data-i18n-label="fm.sshSessions" label="SSH Sessions" id="fm${paneIdPrefix}Sessions"></optgroup>
                                    <option value="quick-connect" data-i18n="fm.newConnection">+ Quick Connect...</option>
                                </select>
                            </div>
                            <div class="fm-source-identity" id="fm${paneIdPrefix}Identity"></div>
                            <div class="fm-pane-nav">
                                <button type="button" class="fm-nav-btn" id="fm${paneIdPrefix}Up" aria-label="Go up" title="Go up" data-i18n-aria-label="fm.goUp" data-i18n-title="fm.goUp">
                                    <span class="material-icons" aria-hidden="true">arrow_upward</span>
                                </button>
                                <button type="button" class="fm-nav-btn" id="fm${paneIdPrefix}Home" aria-label="Go home" title="Go home" data-i18n-aria-label="fm.goHome" data-i18n-title="fm.goHome">
                                    <span class="material-icons" aria-hidden="true">home</span>
                                </button>
                                <div class="fm-breadcrumb" id="fm${paneIdPrefix}Breadcrumb">
                                    <input type="text" class="fm-path-input" id="fm${paneIdPrefix}Path" aria-label="${this.escapeHtml(this.t('terminalFiles.path', 'Absolute path'))}" data-i18n-aria-label="terminalFiles.path" value="/" placeholder="/path" spellcheck="false" autocomplete="off">
                                </div>
                                <button type="button" class="fm-nav-btn" id="fm${paneIdPrefix}Refresh" aria-label="Refresh" title="Refresh" data-i18n-aria-label="fm.refresh" data-i18n-title="fm.refresh">
                                    <span class="material-icons" aria-hidden="true">refresh</span>
                                </button>
                            </div>
                            <div class="fm-pane-toolbar" data-pane-toolbar="${paneSide}"><details class="fm-action-menu fm-action-menu-new"><summary><span class="material-icons" aria-hidden="true">add</span><span data-i18n="fm.new">New</span><span class="material-icons fm-menu-chevron" aria-hidden="true">expand_more</span></summary><div class="fm-action-menu-items"><button type="button" data-pane-action="newfile" aria-label="New file" data-i18n-aria-label="fm.newFile"><span class="material-icons" aria-hidden="true">note_add</span><span data-i18n="fm.newFile">New file</span></button>
<button type="button" data-pane-action="newfolder" aria-label="New Folder" title="New Folder" data-i18n-aria-label="fm.newFolder" data-i18n-title="fm.newFolder"><span class="material-icons" aria-hidden="true">create_new_folder</span><span data-i18n="fm.newFolder">New Folder</span></button></div></details><button type="button" data-pane-action="upload" aria-label="Upload" title="Upload" data-i18n-aria-label="fm.upload" data-i18n-title="fm.upload"><span class="material-icons" aria-hidden="true">upload</span><span data-i18n="fm.upload">Upload</span></button><button type="button" data-pane-action="download" aria-label="Download" title="Download" data-i18n-aria-label="fm.download" data-i18n-title="fm.download"><span class="material-icons" aria-hidden="true">download</span><span data-i18n="fm.download">Download</span></button><button type="button" data-pane-action="preview" aria-label="Preview" title="Preview" data-i18n-aria-label="fm.preview" data-i18n-title="fm.preview"><span class="material-icons" aria-hidden="true">preview</span><span data-i18n="fm.preview">Preview</span></button><details class="fm-action-menu fm-action-menu-more"><summary aria-label="More…" data-i18n-aria-label="fm.more"><span class="material-icons" aria-hidden="true">more_horiz</span><span data-i18n="fm.more">More…</span></summary><div class="fm-action-menu-items"><button type="button" data-pane-action="rename" aria-label="Rename" title="Rename" data-i18n-aria-label="fm.rename" data-i18n-title="fm.rename"><span class="material-icons" aria-hidden="true">drive_file_rename_outline</span><span data-i18n="fm.rename">Rename</span></button>
<button type="button" data-pane-action="move" aria-label="Move…" title="Move…" data-i18n-aria-label="fm.moveAction" data-i18n-title="fm.moveAction"><span class="material-icons" aria-hidden="true">drive_file_move</span><span data-i18n="fm.moveAction">Move…</span></button>
<button type="button" data-pane-action="permissions" aria-label="Permissions" data-i18n-aria-label="fm.permissions" hidden><span class="material-icons" aria-hidden="true">lock</span><span data-i18n="fm.permissions">Permissions</span></button>
<button type="button" class="is-danger" data-pane-action="delete" aria-label="Delete" title="Delete" data-i18n-aria-label="fm.delete" data-i18n-title="fm.delete"><span class="material-icons" aria-hidden="true">delete</span><span data-i18n="fm.delete">Delete</span></button></div></details></div>
                            <div class="fm-file-list-header">
                                <input type="checkbox" data-pane-select-all="${paneSide}" aria-label="Select all files" data-i18n-aria-label="fm.workspace.selectAll">
                                <span><button type="button" class="fm-sort" data-sort="name" data-sort-pane="${paneSide}"><span data-i18n="fm.name">Name</span><span class="material-icons fm-sort-icon" aria-hidden="true"></span></button></span>
                                <span><button type="button" class="fm-sort" data-sort="size" data-sort-pane="${paneSide}"><span data-i18n="fm.size">Size</span><span class="material-icons fm-sort-icon" aria-hidden="true"></span></button></span>
                                <span><button type="button" class="fm-sort" data-sort="modified" data-sort-pane="${paneSide}"><span data-i18n="fm.modified">Modified</span><span class="material-icons fm-sort-icon" aria-hidden="true"></span></button></span>
                                <span data-i18n="fm.permissions">Permissions</span>
                            </div>
                            <div class="fm-file-list" id="fm${paneIdPrefix}List">
                                <div class="fm-empty">
                                    <span class="material-icons fm-empty-icon">folder_open</span>
                                    <div class="fm-empty-text" data-i18n="fm.selectSourceAbove">Select a source above</div>
                                </div>
                            </div>
                            <div class="fm-pane-footer">
                                <span class="fm-host-badge" id="fm${paneIdPrefix}Badge"></span>
                                <div class="fm-pane-status">
                                    <span id="fm${paneIdPrefix}Count">0 items</span>
                                    <button type="button" class="fm-footer-load-more" data-footer-load-more="${paneSide}" data-i18n="fm.loadMore" hidden>Load more</button>
                                    <span id="fm${paneIdPrefix}Selected"></span>
                                </div>
                            </div>
                        </div>`;
    }

    createQuickConnectModal() {
        const qcModal = document.createElement('div');
        qcModal.id = 'fmQuickConnectModal';
        qcModal.className = 'modal modal-small';
        qcModal.setAttribute('role', 'dialog');
        qcModal.setAttribute('aria-modal', 'true');
        qcModal.setAttribute('aria-labelledby', 'fmQcModalTitle');
        qcModal.setAttribute('aria-hidden', 'true');
        qcModal.innerHTML = `
            <div class="modal-content fm-qc-modal">
                <div class="modal-header">
                    <h2 id="fmQcModalTitle" data-i18n="fm.qc.title">Connect to Server</h2>
                    <button type="button" class="close material-icons" id="fmQcClose" aria-label="Close" data-i18n-aria-label="common.close">close</button>
                </div>
                <div class="modal-body">
                    <form id="fmQcForm">
                        <!-- Profile Selector -->
                        <div class="form-group">
                            <label for="fmQcProfile" data-i18n="fm.qc.savedProfiles">Saved Connections</label>
                            <select id="fmQcProfile" class="form-control">
                                <option value="" data-i18n="fm.qc.enterManually">-- Enter manually --</option>
                            </select>
                        </div>

                        <div class="fm-qc-divider">
                            <span data-i18n="fm.qc.orEnterDetails">or enter connection details</span>
                        </div>

                        <div class="form-row">
                            <div class="form-group flex-2">
                                <label for="fmQcHost" data-i18n="fm.qc.host">Host</label>
                                <input type="text" id="fmQcHost" class="form-control" placeholder="Hostname or IP" data-i18n-placeholder="fm.qc.hostPlaceholder" required>
                            </div>
                            <div class="form-group flex-1">
                                <label for="fmQcPort" data-i18n="fm.qc.port">Port</label>
                                <input type="number" id="fmQcPort" class="form-control" value="22" min="1" max="65535">
                            </div>
                        </div>

                        <div class="form-group">
                            <label for="fmQcUsername" data-i18n="fm.qc.username">Username</label>
                            <input type="text" id="fmQcUsername" class="form-control" required>
                        </div>

                        <div class="form-group">
                            <label data-i18n="fm.qc.authentication">Authentication</label>
                            <div class="auth-type-selector">
                                <label class="radio-label">
                                    <input type="radio" name="fmQcAuth" value="password" checked>
                                    <span data-i18n="fm.qc.password">Password</span>
                                </label>
                                <label class="radio-label">
                                    <input type="radio" name="fmQcAuth" value="key">
                                    <span data-i18n="fm.qc.sshKey">SSH Key</span>
                                </label>
                            </div>
                        </div>

                        <div class="form-group" id="fmQcPasswordGroup">
                            <label for="fmQcPassword" data-i18n="fm.qc.password">Password</label>
                            <div class="input-wrapper with-toggle">
                                <input type="password" id="fmQcPassword" class="form-control" placeholder="Enter password" data-i18n-placeholder="fm.qc.passwordPlaceholder">
                                <button type="button" class="password-toggle" id="fmQcPwToggle" aria-label="Toggle password visibility" data-i18n-aria-label="auth.togglePasswordVisibility">
                                    <span class="material-icons" aria-hidden="true">visibility</span>
                                </button>
                            </div>
                        </div>

                        <div class="form-group hidden" id="fmQcKeyGroup">
                            <label for="fmQcKeySelect" data-i18n="fm.qc.sshKey">SSH Key</label>
                            <select id="fmQcKeySelect" class="form-control">
                                <option value="" data-i18n="fm.qc.selectKey">-- Select Key --</option>
                            </select>
                        </div>

                        <div class="form-group hidden" id="fmQcJumpGroup">
                            <label for="fmQcJumpPassword" id="fmQcJumpLabel">Password for jump host</label>
                            <input type="password" id="fmQcJumpPassword" class="form-control" autocomplete="off">
                            <div class="field-hint" id="fmQcJumpHint"></div>
                            <button type="button" class="btn btn-secondary btn-sm hidden" id="fmQcJumpSave" data-i18n="fm.qc.jumpSavePassword">Save a password for this jump host</button>
                        </div>

                        <div class="form-actions">
                            <button type="button" class="btn btn-secondary" id="fmQcCancel" data-i18n="common.cancel">Cancel</button>
                            <button type="submit" class="btn btn-primary" id="fmQcConnectBtn">
                                <span class="btn-label" data-i18n="fm.qc.connect">Connect</span>
                                <span class="btn-spinner hidden"></span>
                            </button>
                        </div>
                    </form>
                </div>
            </div>
        `;
        document.body.appendChild(qcModal);
        this.qcModal = qcModal;
        window.CredentialPicker?.install();
        this.pendingQuickConnectPane = null;

        document.getElementById('fmQcClose').addEventListener('click', () => this.closeQuickConnect());
        document.getElementById('fmQcCancel').addEventListener('click', () => this.closeQuickConnect());
        qcModal.addEventListener('click', (e) => {
            if (e.target === qcModal) this.closeQuickConnect();
        });

        document.getElementById('fmQcProfile').addEventListener('change', (e) => {
            this.onProfileSelect(e.target.value);
        });
        document.getElementById('fmQcJumpSave').addEventListener('click', () => this.saveQuickJumpPassword());

        document.getElementById('fmQcPwToggle').addEventListener('click', () => {
            const pwInput = document.getElementById('fmQcPassword');
            const icon = document.querySelector('#fmQcPwToggle .material-icons');
            if (pwInput.type === 'password') {
                pwInput.type = 'text';
                icon.textContent = 'visibility_off';
            } else {
                pwInput.type = 'password';
                icon.textContent = 'visibility';
            }
        });

        qcModal.querySelectorAll('input[name="fmQcAuth"]').forEach(radio => {
            radio.addEventListener('change', (e) => {
                document.getElementById('fmQcPasswordGroup').classList.toggle('hidden', e.target.value !== 'password');
                document.getElementById('fmQcKeyGroup').classList.toggle('hidden', e.target.value !== 'key');
            });
        });

        document.getElementById('fmQcForm').addEventListener('submit', (e) => {
            e.preventDefault();
            this.submitQuickConnect();
        });
    }

    setupEventListeners() {
        document.getElementById('sessionFilesOpenManager')?.addEventListener('click', () => this.openEmbeddedInWorkspace());
        document.addEventListener('pointerdown', event => {
            this.modalBody.querySelectorAll('.fm-action-menu[open]').forEach(menu => {
                if (!menu.contains(event.target)) menu.open = false;
            });
        }, true);
        document.addEventListener('keydown', event => {
            const menu = this.modalBody.querySelector('.fm-action-menu[open]');
            if (event.key !== 'Escape' || !menu || this.permissionsHelp?.open) return;
            event.preventDefault();
            event.stopImmediatePropagation();
            menu.open = false;
            menu.querySelector('summary')?.focus();
        }, true);
        this.permissionsHelp.addEventListener('toggle', () => this.positionPermissionsHelp());
        window.addEventListener('resize', () => {
            if (this.displayMode === 'modal') {
                this.modal.classList.toggle('fm-mobile-mode', this.isMobile());
                ['left', 'right'].forEach(pane => this.revealActiveSourceTab(pane));
            }
            this.positionPermissionsHelp();
        });
        document.addEventListener('pointerdown', event => {
            if (this.permissionsHelp.open && !this.permissionsHelp.contains(event.target)) this.permissionsHelp.open = false;
        }, true);
        document.addEventListener('keydown', event => {
            if (event.key === 'Escape' && this.permissionsHelp.open) {
                event.preventDefault();
                event.stopPropagation();
                this.permissionsHelp.open = false;
                this.permissionsHelp.querySelector('summary').focus();
            }
        }, true);
        document.getElementById('fmClose').addEventListener('click', () => this.close());
        this.modal.addEventListener('click', (e) => {
            if (
                e.target === this.modal
                && !window.primaryWorkspaceController?.isElementActive(this.modal)
            ) this.close();
        });

        document.getElementById('fmRefresh').addEventListener('click', () => this.refreshBothPanes());
        this.modalBody.addEventListener('click', event => {
            const button = event.target.closest('.fm-action-menu-items button');
            if (button && !button.disabled) button.closest('.fm-action-menu').open = false;
        });
        document.getElementById('fmNewFolder').addEventListener('click', () => this.createNewFolder());
        document.getElementById('fmNewFile')?.addEventListener('click', () => this.createNewFile());
        document.getElementById('fmPermissions')?.addEventListener('click', () => this.changePermissions());
        document.getElementById('fmOpenTerminalFolder').addEventListener('click', () => {
            window.TerminalFileBridge?.openSelection(this.embeddedTarget?.sessionId);
        });
        document.getElementById('fmTransfer').addEventListener('click', () => this.executeTransfer());
        document.getElementById('fmDownload').addEventListener('click', () => this.downloadSelected());
        document.getElementById('fmPreview').addEventListener('click', () => this.previewSelected());
        document.getElementById('fmRename').addEventListener('click', () => this.renameSelected());
        document.getElementById('fmMove').addEventListener('click', () => this.openMovePicker());
        document.getElementById('fmDelete').addEventListener('click', () => this.deleteSelected());
        document.getElementById('fmLayoutSingle').addEventListener('click', () => this.setWorkspaceLayout('single'));
        document.getElementById('fmLayoutSplit').addEventListener('click', () => this.setWorkspaceLayout('split'));
        document.querySelectorAll('[data-source-target]').forEach(button => {
            button.addEventListener('click', () => this.openSourceLauncher(button.dataset.sourceTarget));
        });
        document.getElementById('fmTransferBetween').addEventListener('click', event => {
            const sourcePane = event.currentTarget.dataset.sourcePane;
            if (!['left', 'right'].includes(sourcePane)) return;
            this.setActivePane(sourcePane);
            this.executeTransfer();
        });
        document.querySelector('.fm-panes').addEventListener('focusin', event => {
            if (!event.target.closest?.('.fm-file-list, .fm-pane-nav, .fm-pane-toolbar')) return;
            const paneElement = event.target.closest('.fm-pane');
            const pane = paneElement?.id === 'fmLeftPane' ? 'left'
                : paneElement?.id === 'fmRightPane' ? 'right' : null;
            if (pane && pane !== this.activePane) this.setActivePane(pane);
        });
        document.querySelector('.fm-panes').addEventListener('click', event => {
            const actionButton = event.target.closest('[data-pane-action]');
            if (!actionButton || actionButton.disabled) return;
            const pane = actionButton.closest('[data-pane-toolbar]')?.dataset.paneToolbar;
            if (!pane) return;
            const menu = actionButton.closest('.fm-action-menu');
            if (menu) menu.open = false;
            this.setActivePane(pane);
            const actions = {
                newfolder: () => this.createNewFolder(),
                newfile: () => this.createNewFile(),
                permissions: () => this.changePermissions(),
                upload: () => this.openUploadPicker(document.getElementById('fmMobileUploadInput')),
                download: () => this.downloadSelected(),
                preview: () => this.previewSelected(),
                rename: () => this.renameSelected(),
                move: () => this.openMovePicker(pane),
                delete: () => this.deleteSelected(),
            };
            actions[actionButton.dataset.paneAction]?.();
        });
        document.querySelectorAll('[data-footer-load-more]').forEach(button => {
            button.addEventListener('click', () => {
                if (this.requestNextDirectoryPage(button.dataset.footerLoadMore)) this.updatePaneStatus(button.dataset.footerLoadMore);
            });
        });
        document.querySelectorAll('[data-sort-pane]').forEach(button => {
            button.addEventListener('click', () => this.sortPane(button.dataset.sortPane, button.dataset.sort));
        });
        document.querySelectorAll('[data-pane-select-all]').forEach(checkbox => {
            checkbox.addEventListener('click', event => event.stopPropagation());
            checkbox.addEventListener('change', () => {
                const pane = checkbox.dataset.paneSelectAll;
                const checked = checkbox.checked;
                this.setPaneSelection(pane, checked);
            });
        });

        document.getElementById('fmSourceLauncherClose').addEventListener('click', () => this.closeSourceLauncher());
        document.getElementById('fmSourceLauncher').addEventListener('click', event => {
            if (event.target.id === 'fmSourceLauncher') this.closeSourceLauncher();
        });
        document.getElementById('fmSourceSearch').addEventListener('input', event => {
            this.renderSourceLauncher(event.target.value);
        });
        document.getElementById('fmSourceGroups').addEventListener('click', event => {
            const sourceButton = event.target.closest('[data-source-key]');
            if (!sourceButton || sourceButton.disabled) return;
            const source = this.sourceCatalogByKey?.get(sourceButton.dataset.sourceKey);
            if (source) this.openWorkspaceSource(this.sourceLauncherPane, source);
        });
        document.getElementById('fmNewSftpSource').addEventListener('click', () => {
            this.pendingQuickConnectPane = this.sourceLauncherPane;
            this.closeSourceLauncher();
            this.openQuickConnect();
        });
        document.getElementById('fmNewSmbSource').addEventListener(
            'click',
            () => this.openSMBSourceDialog(),
        );

        ['left', 'right'].forEach(pane => {
            const pathInput = document.getElementById(`fm${this.capitalize(pane)}Path`);
            pathInput.addEventListener('blur', () => {
                pathInput.scrollLeft = pathInput.scrollWidth;
            });
            document.getElementById(`fm${this.capitalize(pane)}Tabs`).addEventListener('click', event => {
                const closeButton = event.target.closest('[data-close-tab]');
                if (closeButton) {
                    event.stopPropagation();
                    this.closeSourceTab(pane, closeButton.dataset.closeTab);
                    return;
                }
                const tabButton = event.target.closest('[data-tab-id]');
                if (tabButton) this.activateSourceTab(pane, tabButton.dataset.tabId);
            });
        });

        document.getElementById('fmLeftSource').addEventListener('change', (e) => this.onSourceChange('left', e.target.value));
        document.getElementById('fmLeftUp').addEventListener('click', () => this.navigatePaneUp('left'));
        document.getElementById('fmLeftHome').addEventListener('click', () => this.navigatePaneHome('left'));
        document.getElementById('fmLeftRefresh').addEventListener('click', () => this.refreshPane('left'));
        document.getElementById('fmLeftPath').addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                e.target.title = e.target.value;
                this.navigatePaneTo('left', e.target.value);
            }
        });
        document.getElementById('fmLeftPane').addEventListener('click', (e) => {
            if (!e.target.closest('.fm-file-item') && !e.target.closest('.fm-pane-header') && !e.target.closest('.fm-pane-nav')) {
                this.setActivePane('left');
            }
        });

        document.getElementById('fmRightSource').addEventListener('change', (e) => this.onSourceChange('right', e.target.value));
        document.getElementById('fmRightUp').addEventListener('click', () => this.navigatePaneUp('right'));
        document.getElementById('fmRightHome').addEventListener('click', () => this.navigatePaneHome('right'));
        document.getElementById('fmRightRefresh').addEventListener('click', () => this.refreshPane('right'));
        document.getElementById('fmRightPath').addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                e.target.title = e.target.value;
                this.navigatePaneTo('right', e.target.value);
            }
        });
        document.getElementById('fmRightPane').addEventListener('click', (e) => {
            if (!e.target.closest('.fm-file-item') && !e.target.closest('.fm-pane-header') && !e.target.closest('.fm-pane-nav')) {
                this.setActivePane('right');
            }
        });

        this.setupDropZones();

        document.getElementById('fmQueueHeader').addEventListener('click', () => this.toggleQueue());
        document.getElementById('fmQueueFilter').addEventListener('change', event => {
            this.transferQueueFilter = event.target.value;
            this.transferQueuePage = 0;
            this.renderTransferQueue();
        });
        for (const [id, direction] of [['fmQueuePrevious', -1], ['fmQueueNext', 1]]) {
            document.getElementById(id).addEventListener('click', () => {
                this.transferQueuePage = (this.transferQueuePage || 0) + direction;
                this.renderTransferQueue();
                document.getElementById('fmQueueList').scrollTop = 0;
            });
        }
        document.getElementById('fmQueueList').addEventListener('click', (event) => {
            const recovery = event.target.closest('[data-transfer-recover]');
            if (recovery) {
                this.recoverTransfer(recovery.dataset.transferRecover);
                return;
            }
            const button = event.target.closest('[data-transfer-cancel]');
            if (!button) return;
            this.cancelQueuedTransfer(button.dataset.transferCancel);
        });

        document.addEventListener('click', () => this.closeContextMenu());

        document.querySelectorAll('.fm-pane-tab').forEach(tab => {
            tab.addEventListener('click', (e) => {
                const pane = e.currentTarget.dataset.pane;
                this.setActivePane(pane);
                this.updateMobilePaneTabs(pane);
            });
        });

        const mobileUpload = document.getElementById('fmMobileUpload');
        const mobileUploadInput = document.getElementById('fmMobileUploadInput');
        const embeddedUpload = document.getElementById('fmEmbeddedUpload');
        if (mobileUpload && mobileUploadInput) {
            mobileUpload.addEventListener('click', event => {
                if (event.target !== mobileUploadInput) this.openUploadPicker(mobileUploadInput);
            });
            mobileUploadInput.addEventListener('change', (e) => this.handleMobileUpload(e));
            embeddedUpload?.addEventListener('click', () => this.openUploadPicker(mobileUploadInput));
            mobileUploadInput.addEventListener('cancel', () => { this.pendingUploadTarget = null; });
        }

        document.querySelectorAll('.fm-action-sheet-item').forEach(item => {
            item.addEventListener('click', (e) => {
                const action = e.currentTarget.dataset.action;
                this.handleActionSheetAction(action);
            });
        });

        this.setupLongPress();
    }

    setupDropZones() {
        ['left', 'right'].forEach(pane => {
            const paneEl = document.getElementById(`fm${this.capitalize(pane)}Pane`);

            paneEl.addEventListener('dragenter', (e) => {
                if (window.dragDropManager && e.dataTransfer?.types?.includes('Files')) {
                    window.dragDropManager.dragCounter = 0;
                    window.dragDropManager.hideOverlay();
                }
            });

            paneEl.addEventListener('dragover', (e) => {
                e.preventDefault();
                e.stopPropagation();
                if (this.dragSource && this.dragSource !== pane) {
                    paneEl.classList.add('drop-target');
                    const operation = this.workspaceOperationBetweenPanes(
                        this.dragSource, pane,
                    );
                    if (e.dataTransfer) {
                        e.dataTransfer.dropEffect = operation === 'move'
                            ? 'move'
                            : operation === 'copy' ? 'copy' : 'none';
                    }
                }
                if (e.dataTransfer?.types?.includes('Files')) {
                    paneEl.classList.add('drop-target');
                }
            });

            paneEl.addEventListener('dragleave', (e) => {
                if (!paneEl.contains(e.relatedTarget)) {
                    paneEl.classList.remove('drop-target');
                }
            });

            paneEl.addEventListener('drop', (e) => {
                e.preventDefault();
                e.stopPropagation();
                paneEl.classList.remove('drop-target');
                this.handleDrop(e, pane);

                if (window.dragDropManager) {
                    window.dragDropManager.dragCounter = 0;
                    window.dragDropManager.hideOverlay();
                }
            });
        });
    }

    setupSocketListeners() {
        if (!this.socket) return;

        this.socket.on('directory_listing', (data) => {
            let consumed = this.consumeMovePickerListing(data);
            this.getPaneStateEntries().forEach(({ pane, state, visible }) => {
                if (!consumed &&
                    this.getPaneSourceId(state) === data.source_id &&
                    state.pendingDirectoryRequestId === data.request_id &&
                    state.pendingDirectoryPath === data.path &&
                    state.pendingDirectoryCursor === (data.cursor ?? 0)) {
                    if (state.loadingTimeout) {
                        clearTimeout(state.loadingTimeout);
                        state.loadingTimeout = null;
                    }
                    const cursor = data.cursor ?? 0;
                    state.files = cursor !== 0
                        ? [...state.files, ...(data.files || [])]
                        : (data.files || []);
                    state.path = data.path;
                    if (visible && this.displayMode === 'embedded') {
                        this.embeddedPaths ||= new Map();
                        this.embeddedPaths.set(data.source_id, data.path);
                    }
                    state.loading = false;
                    state.loadingMore = false;
                    state.error = null;
                    state.directoryNeedsRefresh = false;
                    state.nextDirectoryCursor = this.isDirectoryContinuationCursor(
                        data.next_cursor,
                    )
                        ? data.next_cursor
                        : null;
                    state.pendingDirectoryRequestId = null;
                    state.pendingDirectoryPath = null;
                    state.pendingDirectoryCursor = 0;
                    if (cursor === 0) {
                        const restoredIndex = state.restoreFocusName === null
                            ? null
                            : state.files.findIndex(file => file.name === state.restoreFocusName);
                        state.focusedIndex = restoredIndex >= 0 ? restoredIndex : null;
                        state.lastSelected = -1;
                        state.restoreFocusName = null;
                        state.memberLimitReached = false;
                    }
                    if (visible) {
                        this.updatePathInput(pane, data.path, {preserveDraft: true});
                        this.renderPane(pane);
                        this.restorePaneContinuationView(pane, state, data);
                    } else {
                        state.directoryContinuationView = null;
                    }
                    consumed = true;
                }
            });
            if (!consumed && this.isDirectoryContinuationCursor(data?.next_cursor)) {
                // A page-zero or continuation response can arrive after its
                // tab, path, or picker was abandoned. Retire the exact server
                // snapshot instead of holding its SFTP/SMB channel until TTL.
                this.cancelDirectoryCursor(data?.source_id, data.next_cursor);
            }
        });

        this.socket.on('home_directory', (data) => {
            if (!this.isOpen) return;
            this.getPaneStateEntries().forEach(({ pane, state, visible }) => {
                if (this.getPaneSourceId(state) === data.source_id &&
                    state.pendingHomeRequestId === data.request_id) {
                    state.pendingHomeRequestId = null;
                    state.homePath = data.path;
                    if (state.autoHomeEligible && state.path === '/') {
                        state.autoHomeEligible = false;
                        state.focusIfLost ||= Boolean(visible
                            && document.activeElement?.closest?.(`#fm${this.capitalize(pane)}List`));
                        if (visible) this.navigatePaneTo(pane, data.path, { directorySync: true });
                        else this.requestDirectoryForState(pane, state, data.path);
                    }
                }
            });
        });

        this.socket.on('directory_created', (data) => {
            if (window.FileMutationDialog?.handle(this, data, 'create_directory')) return;
            const pending = this.consumeOperationResponse(data, 'create_directory');
            if (!pending || pending.quiet || this.uploadBatches?.size > 0) return;
            this.showNotification(`${this.t('fm.folderCreated', 'Folder created')}: ${data.path}`, 'success');
            this.refreshSource(data.source_id);
        });

        this.socket.on('file_permissions_job', data => window.PermissionJobDialog?.handle(this, data));
        for (const [event, operation] of [['file_created', 'create_file'], ['file_permissions', 'get_file_permissions'], ['file_permissions_changed', 'set_file_permissions']]) {
            this.socket.on(event, data => window.FileMutationDialog?.handle(this, data, operation));
        }
        this.socket.on('file_mutation_capabilities', data => {
            this.getPaneStateEntries().forEach(({ state }) => {
                if (state.pendingDirectoryRequestId === data.request_id && this.getPaneSourceId(state) === data.source_id) {
                    const source = this.normalizeSourceDescriptor(data.file_source);
                    if (source?.sourceId !== data.source_id) return;
                    // The name shown in Files is the page's own; the open tab
                    // keeps a copy of the source for later panes.
                    const named = state.source?.sourceId === source.sourceId
                        ? { label: state.source.label, endpoint: state.source.endpoint } : {};
                    state.source = { ...source, ...named };
                    ['left', 'right'].flatMap(pane => this.workspace?.getTabs?.(pane) || [])
                        .filter(tab => tab.source?.sourceId === source.sourceId)
                        .forEach(tab => { tab.source.capabilities = [...source.capabilities]; });
                }
            });
            this.updateWorkspaceActions();
        });

        this.socket.on('file_renamed', (data) => {
            if (window.FileMutationDialog?.handle(this, data, 'rename_file')) return;
            if (!this.consumeOperationResponse(data, 'rename_file')) return;
            this.showNotification(this.t('fm.renamedSuccess', 'Renamed successfully'), 'success');
            this.refreshSource(data.source_id);
        });

        this.socket.on('item_deleted', (data) => {
            const pending = this.consumeOperationResponse(data, 'delete_item');
            if (!pending || pending.quiet) return;
            this.showNotification(`${this.t('fm.deleted', 'Deleted')}: ${data.path}`, 'success');
            this.refreshSource(data.source_id);
        });

        this.socket.on('s2s_transfer_started', (data) => {
            if (!this.matchesS2SResponse(data)) return;
            this.showNotification(this.t('fm.transferStarted', 'Server-to-server transfer started'), 'info');
        });

        this.socket.on('s2s_transfer_progress', (data) => {
            if (!this.matchesS2SResponse(data)) return;
            this.updateTransferProgress(data);
        });

        this.socket.on('s2s_transfer_complete', (data) => {
            if (!this.matchesS2SResponse(data)) return;
            this.showNotification(`${this.t('fm.transferComplete', 'Transfer complete')}: ${data.filename}`, 'success');
            new Set([data.source_id, data.destination_source_id]).forEach(sourceId => this.refreshSource(sourceId));
            this.completeS2STransfer(data);
        });

        this.socket.on('s2s_transfer_error', (data) => {
            if (!this.matchesS2SResponse(data)) return;
            this.notifyS2SFailure(data);
            this.failS2STransfer(data);
        });

        this.socket.on('quick_connect_success', (data) => {
            this.handleQuickConnectSuccess(data);
        });

        this.socket.on('local_sources_list', data => this.handleLocalSourcesList(data));
        this.socket.on('local_source_opened', data => { this.handleLocalSourceOpened(data); });
        this.socket.on('local_source_error', data => this.handleLocalSourceError(data));

        this.socket.on('disconnect', () => {
            this.quickConnectRequestId = null;
            this.gatewayQuickRequestId = null;
            this.interruptS2STransfers();
        });

        this.socket.on('quick_connect_error', (data) => {
            if (!data.client_request_id || data.client_request_id !== (this.quickConnectRequestId || this.gatewayQuickRequestId)) return;
            this.quickConnectRequestId = null;
            this.gatewayQuickRequestId = null;
            const presentation = window.SSHErrorUI?.describeSSHError?.(
                data,
                key => this.t(key, key),
                window.APP_ROOT || '',
                {jumpHostName: this.quickConnectJumpName || ''},
            );
            this.showNotification(
                presentation || `${this.t('fm.qc.connectionFailed', 'Connection failed')}: ${data.error}`,
                'error'
            );
            const btn = document.getElementById('fmQcConnectBtn');
            if (btn) {
                btn.disabled = false;
                btn.querySelector('.btn-label').textContent = this.t('fm.qc.connect', 'Connect');
                btn.querySelector('.btn-spinner')?.classList.add('hidden');
            }
        });

        this.socket.on('error', (data) => {
            if (window.PermissionJobDialog?.handle(this, data, true)) return;
            if (window.FileMutationDialog?.handle(this, data, data?.operation, true)) return;
            if (!this.handlesSocketError(data)) return;
            if (data.code === 'SOURCE_UNAVAILABLE') this.forgetLostQuickSource(data.source_id);
            const errorMsg = this.fileRefusalText(data) || data.error || data.message || 'Unknown error';
            if (data.operation !== 'list_directory') {
                const pending = this.consumeOperationResponse(data, data.operation);
                if (!pending || pending.quiet) return;
                if (this.isOpen !== false) this.showNotification(errorMsg, 'error');
                return;
            }
            if (this.consumeMovePickerError(
                data,
                this.t(
                    'fm.movePickerListFailed',
                    'The destination folder could not be opened.',
                ),
            )) return;
            // Only a continuation that expired is invalid with a cursor; the
            // folder is then loaded again from the start.
            this.consumePaneDirectoryError(data, data.cursor && data.code === 'INVALID_REQUEST'
                ? this.t('fm.listExpired', 'This list was open too long. The folder is loaded again from the start.')
                : errorMsg);
        });

        this.socket.on('file_exists_result', (data) => {
            if (this.pendingConflictCheck) {
                this.pendingConflictCheck(data);
                this.pendingConflictCheck = null;
            }
        });
    }

    setupKeyboardShortcuts() {
        document.addEventListener('workspace-context-change', event => {
            if (this.displayMode === 'embedded' && event.detail?.activeContext !== 'files') {
                this.hideActionSheet({ restoreFocus: false });
            }
        });
        // Capture Escape before the workspace and app-level handlers so the
        // topmost Files layer always closes first.
        document.addEventListener(
            'keydown',
            e => this.handleKeyboardShortcut(e),
            true,
        );
    }

    handlesSocketError(data) {
        const pending = this.pendingOperationRequests?.get(data?.request_id);
        if (data?.operation === 'list_directory' && !pending) {
            if (this.matchesMovePickerRequest(data)) return true;
            return this.getPaneStateEntries().some(({ state }) => {
                return this.getPaneSourceId(state) === data.source_id
                    && state.pendingDirectoryRequestId === data.request_id
                    && state.pendingDirectoryPath === data.path
                    && state.pendingDirectoryCursor === (data.cursor ?? 0);
            });
        }
        return Boolean(
            pending
            && pending.operation === data.operation
            && pending.sourceId === data.source_id
        );
    }

    consumePaneDirectoryError(data, errorMessage) {
        let consumed = false;
        this.getPaneStateEntries().forEach(({ pane, state, visible }) => {
            if (consumed
                || !(state.loading || state.loadingMore)
                || this.getPaneSourceId(state) !== data?.source_id
                || state.pendingDirectoryRequestId !== data?.request_id
                || state.pendingDirectoryPath !== data?.path
                || state.pendingDirectoryCursor !== (data?.cursor ?? 0)) return;

            if (state.loadingTimeout) {
                clearTimeout(state.loadingTimeout);
                state.loadingTimeout = null;
            }
            const wasLoadingMore = state.loadingMore;
            // The server ends the listing at its member limit. The pages
            // already loaded stay; a restart would only reach the limit again.
            const atMemberLimit = wasLoadingMore && data?.code === 'LIMIT_EXCEEDED';
            if (!wasLoadingMore && state.pendingDirectoryCursor === 0) {
                this.cancelDirectoryRequest(
                    this.getPaneSourceId(state),
                    state.pendingDirectoryRequestId,
                );
            }
            state.loading = false;
            state.loadingMore = false;
            state.error = wasLoadingMore ? null : errorMessage;
            state.pendingDirectoryRequestId = null;
            state.pendingDirectoryPath = null;
            state.pendingDirectoryCursor = 0;
            const continuationView = atMemberLimit ? state.directoryContinuationView : null;
            state.directoryContinuationView = null;
            if (atMemberLimit) {
                state.nextDirectoryCursor = null;
                state.memberLimitReached = true;
            } else if (wasLoadingMore) {
                // Continuation handles are intentionally short-lived. Restart
                // once from page zero so an expired or retired snapshot cannot
                // strand the pane on a dead cursor.
                const recoveryRequestId = this.requestDirectoryForState(
                    pane,
                    state,
                    state.path,
                );
                if (state.loading
                    && state.pendingDirectoryRequestId === recoveryRequestId) {
                    this.setLoadingTimeout(pane, 10000, state);
                }
            }
            if (visible) {
                this.renderPane(pane);
                if (continuationView) {
                    state.directoryContinuationView = continuationView;
                    this.restorePaneContinuationView(pane, state, data);
                }
            }
            // The recovery notice of the Files panel names the error itself; a
            // toast would lie over its Reload button.
            const inPanel = this.displayMode === 'embedded' && pane === 'left' && this.embeddedRecovery && state.error;
            if (this.isOpen !== false && !inPanel) this.showNotification(errorMessage, 'error');
            consumed = true;
        });
        return consumed;
    }

    getPaneStateEntries() {
        if (this.displayMode === 'embedded' || !this.workspace) {
            return ['left', 'right']
                .filter(pane => this.panes?.[pane])
                .map(pane => ({
                    pane,
                    state: this.panes[pane],
                    visible: this.isOpen !== false && this.displayMode !== 'closed',
                }));
        }
        return ['left', 'right'].flatMap(pane => {
            const activeTab = this.workspace.getActiveTab(pane);
            return this.workspace.getTabs(pane).map(tab => ({
                pane,
                state: tab.paneState,
                visible: this.isOpen
                    && this.displayMode === 'modal'
                    && activeTab?.id === tab.id,
            }));
        });
    }

    handleKeyboardShortcut(e) {
        if (this.displayMode === 'embedded' && this.embeddedRecovery) return;
        if (!this.isOpen) return;

        if (e.key === 'Escape') {
            if (
                window.TerminalSearch?.isOpen
                && e.target?.closest?.('#terminalSearchBar')
            ) return;
            const connectionModalOpen = document.getElementById(
                'connectionModal'
            )?.classList.contains('show');
            if (connectionModalOpen) return;
            const mobileShellState = window.mobileAppShell?.getState?.();
            if (mobileShellState?.moreOpen || mobileShellState?.commandOpen) {
                return;
            }

            const consumeEscape = callback => {
                e.preventDefault();
                callback();
                e.stopImmediatePropagation?.();
            };

            const contextMenuOpen = Boolean(this.contextMenu);
            if (contextMenuOpen) {
                consumeEscape(() => this.closeContextMenu());
                return;
            }
            if (this.actionSheet?.classList?.contains('visible')) {
                consumeEscape(() => this.hideActionSheet());
                return;
            }
            const conflictDialog = document.querySelector('.fm-conflict-dialog');
            if (conflictDialog) {
                consumeEscape(() => conflictDialog.querySelector(
                    '[data-conflict-action="cancel"]'
                )?.click?.());
                return;
            }
            if (this.movePicker) {
                consumeEscape(() => this.closeMovePicker());
                return;
            }
            if (this.qcModal?.classList.contains('show')) {
                consumeEscape(() => this.closeQuickConnect());
                return;
            }
            if (this.sourceLauncherPane) {
                consumeEscape(() => this.closeSourceLauncher());
                return;
            }
            const targetInsideFiles = Boolean(
                this.modalBody?.contains?.(e.target)
                || (
                    this.displayMode === 'modal'
                    && this.modal?.contains?.(e.target)
                )
            );
            if (!targetInsideFiles) return;
            const foregroundModalOpen = Array.from(
                document.querySelectorAll('.modal.show')
            ).some(modal => (
                modal !== this.modal
                && !modal.classList.contains('primary-workspace-view')
            ));
            if (foregroundModalOpen) return;
            const launcherOpen = typeof SessionManager !== 'undefined'
                && SessionManager.isConnectionLauncherOpen?.();
            const focusedLauncher = e.target?.closest?.('.profile-launcher')
                || document.activeElement?.closest?.('.profile-launcher');
            if (launcherOpen && focusedLauncher) return;
            if (
                this.displayMode === 'embedded'
                && window.workspaceLayoutController?.getState?.().activeContext !== 'files'
            ) return;
            if (!this.hasOpenDialogs()) {
                if (this.displayMode === 'embedded') {
                    document.dispatchEvent?.(new CustomEvent(
                        'session-sftp-request-close',
                        { detail: { reason: 'user' } },
                    ));
                    if (this.displayMode === 'embedded') this.closeEmbedded();
                } else if (!window.primaryWorkspaceController?.isElementActive(this.modal)) {
                    this.close();
                }
                e.preventDefault();
                e.stopImmediatePropagation?.();
            }
        }

        if (e.key === 'Tab' && this.sourceLauncherPane && this.trapSourceLauncherFocus(e)) {
            return;
        }

        const interactiveTarget = e.target?.closest?.(
            'input, textarea, select, button, a[href], [contenteditable="true"], [role="button"], [role="checkbox"]',
        );
        if (interactiveTarget) return;
        // File actions belong to the focused file area, never the terminal,
        // another tool, or a dialog layered above the file manager.
        const insideFiles = this.modalBody?.contains?.(e.target)
            || (this.displayMode === 'modal' && this.modal?.contains?.(e.target));
        if (!insideFiles || e.defaultPrevented) return;
        const contextState = window.workspaceLayoutController?.getState?.();
        if (this.displayMode === 'embedded' && contextState && contextState.activeContext !== 'files') return;
        if (this.hasOpenDialogs()) return;
        const foregroundDialog = Array.from(document.querySelectorAll?.('.modal.show') || [])
            .some(modal => modal !== this.modal && !modal.classList.contains('primary-workspace-view'));
        if (foregroundDialog) return;

        if (
            e.key === 'Tab'
            && this.displayMode !== 'embedded'
            && this.workspace.layout === 'split'
            && !e.target.matches('input, textarea, select')
            // Shift+Tab in the left pane leaves the lists.
            && !(e.shiftKey && this.activePane === 'left')
        ) {
            e.preventDefault();
            const pane = this.activePane === 'left' ? 'right' : 'left';
            this.setActivePane(pane);
            const list = document.getElementById(`fm${this.capitalize(pane)}List`);
            const target = list?.querySelector('.fm-file-item[tabindex="0"], .fm-empty-source-cta, .fm-error-retry') || list;
            if (target === list) list?.setAttribute('tabindex', '-1');
            target?.focus({preventScroll: true});
        }

        if (e.ctrlKey && e.key.toLocaleLowerCase() === 'k' && this.displayMode === 'modal') {
            e.preventDefault();
            this.openSourceLauncher(this.workspace.activePane);
        }

        const activeState = this.panes?.[this.activePane];
        if (activeState?.loading || activeState?.error) {
            if (e.key === 'F5' && this.displayMode === 'embedded') {
                e.preventDefault();
                this.refreshPane(this.activePane);
            }
            return;
        }

        if (e.ctrlKey && e.key === 'a' && !e.target.matches('input, textarea')) {
            e.preventDefault();
            this.selectAll();
        }

        if (e.key === 'Delete' && !e.target.matches('input, textarea')) {
            e.preventDefault();
            this.deleteSelected();
        }

        if (e.key === 'F5') {
            e.preventDefault();
            if (this.displayMode === 'embedded') this.refreshPane(this.activePane);
            else this.executeTransfer();
        }

        if (e.key === 'F7') {
            e.preventDefault();
            this.createNewFolder();
        }

        if (e.key === 'F2') {
            e.preventDefault();
            this.renameSelected();
        }

        if (e.key === 'Enter' && !e.target.matches('input, textarea')) {
            e.preventDefault();
            const state = this.panes[this.activePane];
            if (state.selected.size === 1) {
                const index = Array.from(state.selected)[0];
                this.handleItemDblClick(this.activePane, index);
            }
        }
    }

    async openEmbeddedInWorkspace() {
        const state = this.displayMode === 'embedded' ? this.panes.left : null;
        const source = state?.source;
        const path = state?.path || '/';
        this.open();
        if (!source?.sourceId) return;
        const pane = this.workspace.activePane || 'left';
        const existing = this.workspace.getTabs(pane).find(tab => (
            tab.source.sourceId === source.sourceId && tab.paneState.path === path
        ));
        if (existing) this.activateSourceTab(pane, existing.id);
        else await this.openWorkspaceSource(pane, source, {path});
    }

    open() {
        if (this.displayMode === 'embedded') {
            this.suspendEmbedded();
        }
        this.isOpen = true;
        this.displayMode = 'modal';
        this.modal.classList.add('fm-workspace-mode');
        if (this.isMobile()) this.modal.classList.add('fm-mobile-mode');
        else this.modal.classList.remove('fm-mobile-mode');
        if (window.primaryWorkspaceController?.open('files', this.modal)) {
            // The full manager is a top-level application view.
        } else if (window.ModalManager) {
            window.ModalManager.open(this.modal);
        } else {
            this.modal.classList.add('show');
            this.modal.setAttribute('aria-hidden', 'false');
        }
        this.applyTranslations();
        this.updateSessionLists();
        this.loadWorkspaceProfiles();
        ['left', 'right'].forEach(pane => {
            this.syncPaneFromWorkspace(pane);
            this.resumeDirectoryListingIfNeeded(pane, this.panes[pane]);
            this.updatePathInput(pane, this.panes[pane].path || '/');
            this.updatePaneBadge(pane);
            this.renderPane(pane);
        });
        this.setActivePane(this.workspace.activePane || 'left');
        this.renderWorkspaceChrome();
    }

    close(options = {}) {
        this.mutationDialog?.close();
        if (this.displayMode === 'embedded') {
            this.closeEmbedded();
            return;
        }
        const primaryWorkspace = window.primaryWorkspaceController;
        const wasPrimaryWorkspace = primaryWorkspace?.isElementActive(this.modal) === true;
        const embeddedTarget = this.suspendedEmbeddedTarget;
        this.suspendedEmbeddedTarget = null;
        this.getPaneStateEntries().forEach(({ state }) => {
            this.cancelDirectoryListingForState(state, {
                refreshOnNextOpen: true,
            });
        });
        this.hideActionSheet({ restoreFocus: false });
        this.isOpen = false;
        this.displayMode = 'closed';
        this.closeMovePicker({ restoreFocus: false });
        this.closeSourceLauncher();
        if (!wasPrimaryWorkspace && window.ModalManager) {
            window.ModalManager.close(this.modal);
        } else if (!wasPrimaryWorkspace) {
            this.modal.classList.remove('show');
            this.modal.setAttribute('aria-hidden', 'true');
        }
        this.closeContextMenu();

        if (window.dragDropManager) {
            window.dragDropManager.reset();
        }

        ['left', 'right'].forEach(pane => {
            const paneEl = document.getElementById(`fm${this.capitalize(pane)}Pane`);
            if (paneEl) {
                paneEl.classList.remove('drop-target');
            }
        });

        if (this.uploadProgressNotification) {
            this.uploadProgressNotification.remove();
            this.uploadProgressNotification = null;
        }

        if (embeddedTarget) {
            void this.openEmbedded(
                embeddedTarget.container,
                embeddedTarget.sessionId,
                embeddedTarget.session,
            );
        }
        if (wasPrimaryWorkspace && options.restorePrimaryWorkspace !== false) {
            primaryWorkspace.showWorkspaces({skipFileManagerClose: true});
        }
    }

    setEmbeddedTransportReady(ready) {
        if (this.displayMode !== 'embedded') return;
        const state = this.panes.left;
        if (!ready) {
            if (this.embeddedRecovery === 'reconnecting') return;
            this.embeddedRecovery = 'reconnecting';
            if (state.loadingTimeout) clearTimeout(state.loadingTimeout);
            state.loadingTimeout = null;
            state.pendingDirectoryRequestId = null;
            state.pendingHomeRequestId = null;
            state.loading = false;
            state.loadingMore = false;
            this.modalBody.inert = true;
            this.hideActionSheet({ restoreFocus: false });
            this.closeMovePicker({ restoreFocus: false });
            this.closeContextMenu();
            this.onEmbeddedRecoveryChange?.('reconnecting');
        } else if (this.embeddedRecovery === 'reconnecting') {
            this.embeddedRecovery = 'refreshing';
            this.refreshPane('left');
        }
    }

    positionPermissionsHelp() {
        if (!this.permissionsHelp?.open) return;
        const panel = this.permissionsHelp.querySelector('div');
        const anchor = this.permissionsHelp.getBoundingClientRect();
        const top = Math.max(12, Math.min(anchor.bottom + 8, window.innerHeight - 160));
        panel.style.left = `${Math.max(12, Math.min(anchor.right - panel.offsetWidth, window.innerWidth - panel.offsetWidth - 12))}px`;
        panel.style.top = `${top}px`;
        panel.style.maxHeight = `${Math.max(100, window.innerHeight - top - 12)}px`;
    }

    movePermissionsHelp(embedded) {
        if (!this.permissionsHelp) return;
        this.permissionsHelp.open = false;
        const target = embedded ? this.modalBody.querySelector('.fm-toolbar .fm-action-menu-more .fm-action-menu-items') : this.modal.querySelector('.fm-workspace-controls');
        if (embedded) target?.appendChild(this.permissionsHelp);
        else target?.prepend(this.permissionsHelp);
    }

    async openEmbedded(container, sessionId, session = {}) {
        if (!container || !sessionId) return false;
        this.embeddedRecovery = null;
        this.modalBody.inert = false;
        if (this.displayMode === 'modal') {
            this.suspendedEmbeddedTarget = null;
            this.close();
        }

        this.enterEmbeddedPaneState();
        this.isOpen = true;
        this.displayMode = 'embedded';
        this.modal?.classList.remove('fm-workspace-mode', 'fm-workspace-single', 'fm-workspace-split', 'fm-single-right');
        this.embeddedContainer = container;
        this.modalBody.classList.add('fm-embedded-mode');
        this.movePermissionsHelp(true);
        this.applyTranslations();
        container.replaceChildren(this.modalBody);
        this.updateSessionLists();

        const sessionRecord = {
            ...session,
            id: sessionId,
            connected: session.connected !== false,
        };
        this.embeddedTarget = {
            container,
            sessionId,
            session: sessionRecord,
        };
        const index = this.availableSessions.findIndex(item => item.id === sessionId);
        if (index >= 0) this.availableSessions[index] = sessionRecord;
        else this.availableSessions.push(sessionRecord);

        this.setActivePane('left');
        const sourceId = `sftp-session:${sessionId}`;
        await this.onSourceChange('left', sourceId, {
            path: this.embeddedPaths?.get(sourceId),
        });
        return true;
    }

    async followEmbedded(sessionId, session = {}) {
        if (!sessionId) return false;
        if (this.displayMode === 'modal' && this.suspendedEmbeddedTarget) {
            const sessionRecord = {
                ...session,
                id: sessionId,
                connected: session.connected !== false,
            };
            this.suspendedEmbeddedTarget = {
                ...this.suspendedEmbeddedTarget,
                sessionId,
                session: sessionRecord,
            };
            this.embeddedTarget = this.suspendedEmbeddedTarget;
            return true;
        }
        if (this.displayMode !== 'embedded') return false;
        if (this.getPaneSourceId('left') === `sftp-session:${sessionId}`) {
            this.panes.left.hostInfo = {
                host: session.host,
                username: session.username,
                port: session.port,
            };
            if (this.embeddedTarget) {
                this.embeddedTarget = {
                    ...this.embeddedTarget,
                    session: {
                        ...this.embeddedTarget.session,
                        ...session,
                        id: sessionId,
                    },
                };
            }
            this.updatePaneBadge('left');
            return true;
        }
        return this.openEmbedded(this.embeddedContainer, sessionId, session);
    }

    suspendEmbedded() {
        if (this.displayMode !== 'embedded') return false;
        const sessionId = this.embeddedTarget?.sessionId;
        const session = this.availableSessions.find(item => item.id === sessionId)
            || this.embeddedTarget?.session
            || { id: sessionId, ...this.panes.left.hostInfo, connected: true };
        this.suspendedEmbeddedTarget = {
            container: this.embeddedContainer,
            sessionId,
            session,
        };
        this.detachEmbedded();
        return true;
    }

    detachEmbedded() {
        if (this.displayMode !== 'embedded') return;
        this.embeddedRecovery = null;
        this.modalBody.inert = false;
        this.onEmbeddedRecoveryChange?.('ready');
        this.hideActionSheet({ restoreFocus: false });
        this.closeMovePicker({ restoreFocus: false });
        this.closeContextMenu();
        this.resetPane('left');
        this.modalBody.classList.remove('fm-embedded-mode');
        this.movePermissionsHelp(false);
        this.modalContent.insertBefore(this.modalBody, this.actionSheet);
        this.embeddedContainer = null;
        this.displayMode = 'closed';
        this.isOpen = false;
        this.restoreStandalonePaneState();
    }

    closeEmbedded() {
        this.suspendedEmbeddedTarget = null;
        this.embeddedTarget = null;
        this.detachEmbedded();
    }

    isEmbeddedOpen() {
        return this.displayMode === 'embedded';
    }

    handleEmbeddedDisconnect(sessionId) {
        if (this.suspendedEmbeddedTarget?.sessionId === sessionId) {
            this.suspendedEmbeddedTarget = null;
            this.embeddedTarget = null;
        }
        if (
            this.displayMode === 'embedded'
            && this.getPaneSourceId('left') === `sftp-session:${sessionId}`
        ) {
            this.embeddedTarget = null;
            this.resetPane('left');
        }
    }

    handleSessionDisconnected(sessionId) {
        this.embeddedPaths?.delete(`sftp-session:${sessionId}`);
        const disconnectedSourceIds = new Set([
            `sftp-session:${sessionId}`,
            `sftp-quick:${sessionId}`,
        ]);
        if (disconnectedSourceIds.has(this.movePicker?.sourceId)) {
            this.closeMovePicker({ restoreFocus: false });
        }
        if (this.displayMode !== 'embedded' && this.workspace) {
            ['left', 'right'].forEach(pane => {
                const matchingTabs = this.workspace.getTabs(pane).filter(tab => {
                    const sourceId = this.getPaneSourceId(tab.paneState);
                    return sourceId === `sftp-session:${sessionId}`
                        || sourceId === `sftp-quick:${sessionId}`;
                });
                matchingTabs.forEach(tab => {
                    this.cancelDirectoryListingForState(tab.paneState);
                    this.workspace.closeTab(pane, tab.id);
                });
                this.syncPaneFromWorkspace(pane);
                if (this.isOpen && this.displayMode === 'modal') {
                    this.updatePathInput(pane, this.panes[pane].path || '/');
                    this.updatePaneBadge(pane);
                    this.renderPane(pane);
                }
            });
            if (this.isOpen && this.displayMode === 'modal') {
                this.updateSessionLists();
                this.renderWorkspaceChrome();
            }
            return;
        }
        this.getPaneStateEntries().forEach(({ pane, state, visible }) => {
            const sourceId = this.getPaneSourceId(state);
            if (sourceId === `sftp-session:${sessionId}`
                || sourceId === `sftp-quick:${sessionId}`) {
                if (visible) this.resetPane(pane);
                else {
                    this.cancelDirectoryListingForState(state);
                    Object.assign(state, this.createEmptyPaneState());
                }
            }
        });
        this.updateSessionLists();
        this.renderWorkspaceChrome();
    }

    hasOpenDialogs() {
        return document.querySelector('.fm-conflict-dialog') !== null ||
               document.querySelector('.fm-move-picker') !== null ||
               this.qcModal.classList.contains('show') ||
               document.getElementById('smbSourceModal')?.classList.contains('show') ||
               document.getElementById('fmSourceLauncher')?.classList.contains('show');
    }

    updateSessionLists() {
        const sessions = typeof SessionManager !== 'undefined' ? SessionManager.getAllSessions() : [];
        // The files of a container session would be those of its host.
        this.availableSessions = sessions.filter(s => s.connected && !s.guest);
        this.refreshSessionSourceNames();

        ['Left', 'Right'].forEach(side => {
            const group = document.getElementById(`fm${side}Sessions`);
            group.innerHTML = '';

            this.availableSessions.forEach(session => {
                const source = this.sourceDescriptorForSession(session);
                if (!source) return;
                const option = document.createElement('option');
                option.value = source.sourceId;
                option.textContent = `${session.username}@${session.host}`;
                group.appendChild(option);
            });

            this.quickConnections.forEach(qc => {
                const source = this.sourceDescriptorForQuickConnection(qc);
                if (!source) return;
                const option = document.createElement('option');
                option.value = source.sourceId;
                option.textContent = `${qc.username}@${qc.host} (quick)`;
                group.appendChild(option);
            });
        });
        // An empty pane offers the open sessions; keep that offer current.
        if (this.displayMode !== 'embedded') {
            ['left', 'right'].forEach(pane => {
                const state = this.panes?.[pane];
                if (state && !state.loading && !state.error && !this.getPaneSourceId(state)
                    && document.getElementById(`fm${this.capitalize(pane)}List`)) this.renderPane(pane);
            });
        }
    }

    async onSourceChange(pane, sourceId, options = {}) {
        const state = this.panes[pane];

        if (sourceId === 'quick-connect') {
            this.pendingQuickConnectPane = pane;
            this.openQuickConnect();
            const select = document.getElementById(`fm${this.capitalize(pane)}Source`);
            if (select) {
                select.value = this.getPaneSourceId(state) || '';
            }
            return;
        }

        this.cancelDirectoryListingForState(state);
        Object.keys(state).forEach(key => delete state[key]);
        Object.assign(state, this.createEmptyPaneState());
        state.loading = true;
        this.renderPane(pane);

        if (!sourceId) {
            state.loading = false;
            this.renderPane(pane);
            this.updatePaneBadge(pane);
            return;
        }

        const activeTabSource = this.workspace?.getActiveTab(pane)?.source;
        const catalogSource = this.buildSourceCatalog()
            .flatMap(group => group.items)
            .find(source => source.sourceId === sourceId);
        const source = activeTabSource?.sourceId === sourceId
            ? activeTabSource
            : catalogSource;
        if (!source || !source.sourceId) {
            state.loading = false;
            state.error = this.t('fm.sourceUnavailable', 'File source unavailable');
            this.renderPane(pane);
            this.updatePaneBadge(pane);
            return;
        }

        state.source = {
            sourceId: source.sourceId,
            kind: source.kind,
            label: source.label,
            endpoint: source.endpoint,
            protocol: source.protocol,
            capabilities: [...(source.capabilities || [])],
            ephemeral: source.ephemeral === true,
            security: { ...(source.security || {}) },
            access: { ...(source.access || {}) },
        };
        state.autoHomeEligible = !options.path;
        const matchingSession = this.availableSessions.find(
            session => this.sourceDescriptorForSession(session)?.sourceId === sourceId,
        );
        const matchingQuick = this.quickConnections.find(
            connection => this.sourceDescriptorForQuickConnection(connection)?.sourceId === sourceId,
        );
        const connection = matchingSession || matchingQuick;
        if (connection) {
            state.hostInfo = {
                host: connection.host,
                username: connection.username,
                port: connection.port,
            };
        }

        if (!options.path) this.requestHomeDirectory(pane);
        const requestId = this.requestDirectory(pane, options.path || '/');
        this.updatePaneBadge(pane);
        if (requestId) this.setLoadingTimeout(pane);
    }

    nextRequestId(pane, operation) {
        this.requestSequence = (this.requestSequence || 0) + 1;
        return `${pane}:${operation}:${this.requestSequence}`;
    }

    registerOperationRequest(sourceId, operation) {
        this.pendingOperationRequests ||= new Map();
        const requestId = this.nextRequestId('workspace', operation);
        this.pendingOperationRequests.set(requestId, { sourceId, operation });
        return requestId;
    }

    consumeOperationResponse(data, operation) {
        const pending = this.pendingOperationRequests?.get(data?.request_id);
        if (!pending
                || pending.sourceId !== data?.source_id
                || pending.operation !== operation) return null;
        this.pendingOperationRequests.delete(data.request_id);
        return pending;
    }

    matchesS2SResponse(data) {
        if (!data || typeof data.transfer_id !== 'string'
                || typeof data.request_id !== 'string'
                || typeof data.source_id !== 'string'
                || typeof data.destination_source_id !== 'string') {
            return false;
        }
        const transfer = this.transferQueue?.find(item => (
            item.type === 's2s' && item.id === data.transfer_id
        ));
        if (transfer) {
            return transfer.requestId === data.request_id
                && transfer.sourceIds?.[0] === data.source_id
                && transfer.sourceIds?.[1] === data.destination_source_id;
        }
        const pending = this.pendingS2SRequests?.get(data.request_id);
        return Boolean(
            pending
            && pending.sourceId === data.source_id
            && pending.destinationSourceId === data.destination_source_id,
        );
    }

    updatePaneBadge(pane) {
        const state = this.panes[pane];
        const badge = document.getElementById(`fm${this.capitalize(pane)}Badge`);

        if (!this.getPaneSourceId(state)) {
            badge.textContent = '';
            badge.className = 'fm-host-badge';
            return;
        }

        if (state.hostInfo) {
            badge.textContent = `${state.hostInfo.username}@${state.hostInfo.host}`;
            badge.className = 'fm-host-badge ssh';
            return;
        }
        badge.textContent = state.source?.endpoint || state.source?.label || '';
        badge.className = `fm-host-badge ${state.source?.kind || ''}`.trim();
    }

    openQuickConnect(profileId = null) {
        this.pendingQuickConnectProfileId = profileId;
        this.loadCredentialState();
        if (this.socket) {
            this.socket.emit('list_profiles');
            this.socket.once('profiles_list', (data) => {
                const select = document.getElementById('fmQcProfile');
                select.innerHTML = '';
                select.appendChild(this.quickConnectPlaceholder('fm.qc.enterManually', '-- Enter manually --'));
                this.qcProfiles = data.profiles || [];
                this.qcProfiles.forEach(profile => {
                    const option = document.createElement('option');
                    option.value = profile.id;
                    option.textContent = `${profile.name} (${profile.username}@${profile.host})`;
                    select.appendChild(option);
                });
                if (this.pendingQuickConnectProfileId != null) {
                    select.value = String(this.pendingQuickConnectProfileId);
                    this.onProfileSelect(this.pendingQuickConnectProfileId);
                }
            });

            this.socket.emit('list_keys');
            this.socket.once('keys_list', (data) => {
                const select = document.getElementById('fmQcKeySelect');
                const selectedProfileId = document.getElementById('fmQcProfile').value;
                const profile = (this.qcProfiles || []).find(item => String(item.id) === selectedProfileId);
                const selectedKeyId = select.value || profile?.key_id || '';
                select.innerHTML = '';
                select.appendChild(this.quickConnectPlaceholder('fm.qc.selectKey', '-- Select Key --'));
                this.qcKeys = data.keys || [];
                this.qcKeys.forEach(key => {
                    const option = document.createElement('option');
                    option.value = key.id;
                    option.textContent = `${key.name} (${key.key_type || this.t('fm.qc.unknownKeyType', 'unknown')})`;
                    select.appendChild(option);
                });
                // Populate keys without replaying the profile over an edited form.
                select.value = String(selectedKeyId);
            });
        }

        if (window.ModalManager) {
            window.ModalManager.open(this.qcModal);
        } else {
            this.qcModal.classList.add('show');
            this.qcModal.setAttribute('aria-hidden', 'false');
        }
        document.getElementById('fmQcHost').focus();
    }

    onProfileSelect(profileId) {
        this.pendingQuickConnectProfileId = profileId || null;
        window.CredentialPicker?.clear('fmQcPassword');
        if (!profileId) {
            document.getElementById('fmQcHost').value = '';
            document.getElementById('fmQcPort').value = '22';
            document.getElementById('fmQcUsername').value = '';
            document.getElementById('fmQcPassword').value = '';
            this.updateQuickJumpField();
            return;
        }

        const profile = (this.qcProfiles || []).find(p => String(p.id) === String(profileId));
        this.updateQuickJumpField();
        if (!profile) return;
        document.getElementById('fmQcHost').value = profile.host || '';
        document.getElementById('fmQcPort').value = profile.port || 22;
        document.getElementById('fmQcUsername').value = profile.username || '';
        window.CredentialPicker?.restore?.('fmQcPassword');

        const authType = profile.key_id ? 'key' : 'password';
        document.querySelector(`input[name="fmQcAuth"][value="${authType}"]`).checked = true;
        document.getElementById('fmQcPasswordGroup').classList.toggle('hidden', authType !== 'password');
        document.getElementById('fmQcKeyGroup').classList.toggle('hidden', authType !== 'key');

        if (profile.key_id) {
            document.getElementById('fmQcKeySelect').value = profile.key_id;
        }

        if (authType === 'password') {
            document.getElementById('fmQcPassword').focus();
        }
    }

    closeQuickConnect() {
        this.quickConnectRequestId = null;
        const returnPane = this.pendingQuickConnectPane || this.workspace.activePane;
        if (this.gatewayQuickRequestId) {
            const id = this.gatewayQuickRequestId;
            this.socket.emit('ssh_gateway_quick_cancel', {client_request_id: id}, result => {
                if (result?.success) window.SSHGatewayDialog?.close(id);
            });
            this.gatewayQuickRequestId = null;
        }
        if (window.ModalManager) {
            window.ModalManager.close(this.qcModal);
            if (this.modal.classList.contains('show')) {
                window.ModalManager.activeModal = this.modal;
            }
        } else {
            this.qcModal.classList.remove('show');
            this.qcModal.setAttribute('aria-hidden', 'true');
        }
        this.pendingQuickConnectPane = null;
        this.pendingQuickConnectProfileId = null;
        document.getElementById('fmQcForm').reset();
        document.getElementById('fmQcProfile').value = '';
        document.getElementById('fmQcPasswordGroup').classList.remove('hidden');
        document.getElementById('fmQcKeyGroup').classList.add('hidden');
        this.updateQuickJumpField();
        const focused = document.activeElement;
        if (this.modal.getClientRects().length > 0
                && (!focused || focused === document.body
                    || focused.getClientRects().length === 0
                    || this.qcModal.contains(focused))) {
            const list = document.getElementById(`fm${this.capitalize(returnPane)}List`);
            const target = list?.querySelector('.fm-empty-source-cta, .fm-file-item[tabindex="0"], .fm-error-retry')
                || this.modal.querySelector(`[data-source-target="${returnPane}"]`);
            target?.focus({preventScroll: true});
        }
    }

    submitQuickConnect() {
        const profile = this.quickConnectProfile();
        const jumpPasswordInput = document.getElementById('fmQcJumpPassword');
        // Only a password typed for this host's jump host is sent with it.
        const jumpOwner = profile?.jump_host_id == null ? null : String(profile.jump_host_id);
        const typedJump = jumpOwner !== null && jumpOwner === this.quickJumpPasswordOwner ? jumpPasswordInput?.value || '' : '';
        const {route, error: routeError} = this.quickSftpRoute(profile, typedJump);
        if (routeError) {
            this.showNotification(routeError, 'warning');
            if (jumpPasswordInput && !document.getElementById('fmQcJumpGroup')?.classList.contains('hidden')) jumpPasswordInput.focus();
            return;
        }
        const host = document.getElementById('fmQcHost').value.trim();
        const port = parseInt(document.getElementById('fmQcPort').value) || 22;
        const rawUsername = document.getElementById('fmQcUsername').value;
        const username = rawUsername.includes(':') ? rawUsername : rawUsername.trim();
        const authType = document.querySelector('input[name="fmQcAuth"]:checked').value;
        const password = document.getElementById('fmQcPassword').value;
        const credentialId = window.CredentialPicker?.get('fmQcPassword');
        const keyId = document.getElementById('fmQcKeySelect').value;

        if (!host || !username) {
            this.showNotification(this.t('fm.qc.hostRequired', 'Host and username are required'), 'warning');
            return;
        }

        if (authType === 'password' && !password && !credentialId && !window.ConnectionValidation.isGateway(username)) {
            this.showNotification(this.t('fm.qc.passwordRequired', 'Password is required'), 'warning');
            return;
        }

        if (authType === 'key' && !keyId) {
            this.showNotification(this.t('fm.qc.selectSshKey', 'Please select an SSH key'), 'warning');
            return;
        }

        const data = { host, port, username, ...route };
        if (authType === 'password') {
            if (credentialId) { data.credential_id = credentialId; const token = window.CredentialPicker?.token?.('fmQcPassword'); if (token) data.credential_target_token = token; }
            else data.password = password;
        } else {
            data.key_id = keyId;
        }

        if (this.quickConnectRequestId || this.gatewayQuickRequestId) return;
        data.client_request_id = 'quick_' + window.crypto.randomUUID();
        this.quickConnectRequestId = data.client_request_id;
        const jumpHost = route.jump_host_id ? window.JumpHostManager?.getById?.(route.jump_host_id) : null;
        this.quickConnectJumpName = jumpHost ? (jumpHost.name || jumpHost.host || '') : '';
        window.SSHGatewayDialog?.prepare(data, true, () => {
            if (this.gatewayQuickRequestId === data.client_request_id) {
                this.gatewayQuickRequestId = null;
                this.closeQuickConnect();
            }
        });
        this.gatewayQuickRequestId = data.gateway_interaction ? data.client_request_id : null;
        this.socket.emit('quick_connect', data);
        this.showNotification(this.t('fm.connecting', 'Connecting...'), 'info');
    }

    handleQuickConnectSuccess(data) {
        if (!data.client_request_id || data.client_request_id !== (this.quickConnectRequestId || this.gatewayQuickRequestId)) {
            this.socket.emit('quick_disconnect', {connection_id: data.connection_id});
            return;
        }
        this.quickConnectRequestId = null;
        this.gatewayQuickRequestId = null;
        this.showNotification(`${this.t('fm.connected', 'Connected')}: ${data.host}`, 'success');

        const qc = {
            connectionId: data.connection_id,
            host: data.host,
            port: data.port,
            username: data.username,
            file_source: data.file_source,
        };
        this.quickConnections.push(qc);

        this.updateSessionLists();

        const pane = this.pendingQuickConnectPane;
        this.closeQuickConnect();
        if (pane && this.displayMode === 'modal') {
            const source = this.sourceDescriptorForQuickConnection(qc);
            if (!source) {
                this.showNotification(
                    this.t('fm.sourceUnavailable', 'File source unavailable'),
                    'error',
                );
                return;
            }
            this.openWorkspaceSource(pane, {
                ...source,
                key: source.sourceId,
                status: this.t('fm.workspace.connected', 'Connected'),
                securityLabel: this.sourceSecurityLabel(source),
            });
        } else if (pane) {
            this.onSourceChange(pane, `sftp-quick:${data.connection_id}`);
        }
    }

    async navigatePaneTo(pane, path, options = {}) {
        const state = this.panes[pane];
        state.mutationViewVersion = (state.mutationViewVersion || 0) + 1;
        this.mutationDialog?.close();

        if (!options.directorySync && this.displayMode === 'embedded'
                && pane === 'left'
                && this.onDirectorySyncNavigate?.(this.embeddedTarget?.sessionId, path)) return;

        if (!this.sourceCan(state, 'list')) {
            this.showNotification(this.t('fm.selectSourceFirst', 'Please select a source first'), 'warning');
            return;
        }

        state.autoHomeEligible = false;
        state.selected.clear();
        if (!options.preserveFocus) state.focusedIndex = null;
        state.loading = true;
        this.renderPane(pane);

        const requestId = this.requestDirectory(pane, path);
        if (requestId) this.setLoadingTimeout(pane);
    }

    async navigatePaneUp(pane) {
        const state = this.panes[pane];

        if (!this.sourceCan(state, 'list') || state.path === '/') return;
        state.restoreFocusName = state.path.split('/').filter(Boolean).pop() || null;
        state.focusAfterRender = true;
        const parentPath = state.path.split('/').slice(0, -1).join('/') || '/';
        this.navigatePaneTo(pane, parentPath, { preserveFocus: true });
    }

    navigatePaneHome(pane) {
        const state = this.panes[pane];

        if (!this.sourceCan(state, 'list')) return;
        const homePath = state.homePath || '/';
        this.navigatePaneTo(pane, homePath);
    }

    async navigateIntoDir(pane, dirName) {
        const state = this.panes[pane];

        if (!this.sourceCan(state, 'list')) return;
        const newPath = state.path === '/' ? '/' + dirName : state.path + '/' + dirName;
        state.focusAfterRender = true;
        this.navigatePaneTo(pane, newPath);
    }

    async refreshPane(pane) {
        if (this.displayMode === 'embedded' && this.embeddedRecovery === 'reconnecting') return;
        const state = this.panes[pane];

        const sourceId = this.getPaneSourceId(state);
        if (!sourceId || !this.sourceCan(state, 'list')) return;

            if (sourceId.startsWith('sftp-session:') && typeof SessionManager !== 'undefined') {
                const sessions = SessionManager.getAllSessions();
                const sessionExists = sessions.some(
                    session => this.sourceDescriptorForSession(session)?.sourceId === sourceId
                        && session.connected,
                );
                if (!sessionExists) {
                    this.resetPane(pane);
                    return;
                }
            }

            state.autoHomeEligible = false;
            state.restoreFocusName = state.focusedIndex >= 0
                ? state.files[state.focusedIndex]?.name || null
                : null;
            state.focusAfterRender = Boolean(
                document.activeElement?.closest?.(`#fm${this.capitalize(pane)}Pane`),
            );
            state.loading = true;
            this.renderPane(pane);
            const requestId = this.requestDirectory(pane, state.path);
            if (requestId) this.setLoadingTimeout(pane);
    }

    refreshBothPanes() {
        this.refreshPane('left');
        this.refreshPane('right');
    }

    refreshSource(sourceId) {
        this.getPaneStateEntries().forEach(({ pane, state, visible }) => {
            if (this.getPaneSourceId(state) !== sourceId
                    || !this.sourceCan(state, 'list')) return;
            const requestId = this.requestDirectoryForState(
                pane,
                state,
                state.path || '/',
            );
            if (visible) {
                this.renderPane(pane);
                if (requestId) this.setLoadingTimeout(pane);
            }
        });
    }

    resetPane(pane) {
        const state = this.panes[pane];
        this.cancelDirectoryListingForState(state);
        Object.keys(state).forEach(key => delete state[key]);
        Object.assign(state, this.createEmptyPaneState());
        const select = document.getElementById(`fm${this.capitalize(pane)}Source`);
        if (select) select.value = '';
        this.updatePathInput(pane, '/');
        this.updatePaneBadge(pane);
        this.renderPane(pane);
    }

    updatePathInput(pane, path, options = {}) {
        const input = document.getElementById(`fm${this.capitalize(pane)}Path`);
        const editing = options.preserveDraft && document.activeElement === input
            && input.value !== input.title;
        if (!editing) input.value = path;
        input.title = path;
        this.updatePathHint(input, path);
        if (pane === 'left' && this.displayMode === 'embedded') {
            const heading = document.getElementById('sessionFilesHeading');
            const source = this.panes[pane]?.source || this.workspace.getActiveTab(pane)?.source;
            if (heading) heading.textContent = source?.label || this.t('workspaceContext.files', 'Files');
        }
        if (document.activeElement !== input) input.scrollLeft = input.scrollWidth;
    }

    // The field keeps the true path; characters that hide or reorder it are
    // shown below.
    updatePathHint(input, path) {
        const nav = input.closest?.('.fm-pane-nav');
        if (!nav) return;
        const shown = this.visibleName(path);
        let hint = nav.nextElementSibling?.classList.contains('fm-path-hint') ? nav.nextElementSibling : null;
        if (shown === path) {
            hint?.remove();
            return;
        }
        if (!hint) {
            hint = document.createElement('div');
            hint.className = 'fm-path-hint';
            nav.after(hint);
        }
        hint.textContent = this.t('fm.pathHiddenCharacters', 'Contains hidden characters: {path}').replace('{path}', () => shown);
    }

    // A typed path that was not opened is replaced by the folder shown, unless
    // the field already holds something else.
    restorePathInput(pane, attempted) {
        const input = document.getElementById(`fm${this.capitalize(pane)}Path`);
        if (input && input.value.trim() === String(attempted).trim()) this.updatePathInput(pane, this.panes[pane].path);
    }

    renderPane(pane) {
        const state = this.panes[pane];
        const container = document.getElementById(`fm${this.capitalize(pane)}List`);
        container.setAttribute?.('aria-busy', String(state.loading || state.loadingMore));
        if (this.displayMode === 'embedded' && pane === 'left' && this.embeddedRecovery) {
            if (this.embeddedRecovery === 'reconnecting') return;
            if (state.loading || state.error) {
                this.onEmbeddedRecoveryChange?.(state.loading ? 'refreshing' : 'error', state.error);
                return;
            }
            this.embeddedRecovery = null;
            this.modalBody.inert = false;
            this.onEmbeddedRecoveryChange?.('ready');
        }


        if (state.loading || state.error || !this.getPaneSourceId(state)) {
            container.removeAttribute?.('role');
            container.removeAttribute?.('aria-multiselectable');
            container.removeAttribute?.('aria-label');
        }
        if (state.loading) {
            container.innerHTML = `
                <div class="fm-loading" role="status">
                    <div class="fm-loading-spinner"></div>
                    ${this.escapeHtml(this.t('fm.loading', 'Loading...'))}
                </div>
            `;
            this.updatePaneStatus(pane);
            return;
        }

        if (state.error) {
            container.innerHTML = `
                <div class="fm-error" role="alert">
                    <span class="material-icons fm-error-icon">error_outline</span>
                    <div class="fm-error-text">${this.escapeHtml(state.error)}</div>
                    <button class="btn btn-secondary btn-sm fm-error-retry" data-pane="${this.escapeHtml(pane)}">
                        <span class="material-icons">refresh</span>
                        ${this.escapeHtml(this.t('fm.retry', 'Retry'))}
                    </button>
                </div>
            `;
            container.querySelector('.fm-error-retry')?.addEventListener('click', () => {
                state.error = null;
                this.refreshPane(pane);
            });
            this.updatePaneStatus(pane);
            return;
        }

        if (!this.getPaneSourceId(state)) {
            const paneLabel = pane === 'left'
                ? this.t('fm.workspace.leftPane', 'Left side')
                : this.t('fm.workspace.rightPane', 'Right side');
            const openSourceLabel = this.t('fm.workspace.openSource', 'Choose connection');
            const chooseLabel = this.workspace.layout === 'split'
                ? `${openSourceLabel}: ${paneLabel}`
                : openSourceLabel;
            // Open SSH sessions come first: their files are one click away.
            const otherSourceId = this.getPaneSourceId(this.panes?.[pane === 'left' ? 'right' : 'left']);
            const suggestions = this.displayMode === 'embedded' ? [] : this.activeSessionSources()
                .filter(source => source.sourceId !== otherSourceId)
                .slice(0, 3);
            const openLabel = this.t('fm.workspace.openSession', 'Open {label}');
            const suggestionButtons = suggestions.map(source => `
                    <button type="button" class="btn btn-primary fm-empty-session" data-session-source="${this.escapeHtml(source.sourceId)}">
                        <span class="material-icons" aria-hidden="true">terminal</span>
                        <span>${this.escapeHtml(openLabel.replace('{label}', () => source.label || source.endpoint || ''))}</span>
                    </button>`).join('');
            container.innerHTML = `
                <div class="fm-empty fm-source-empty-state">
                    <strong>${this.escapeHtml(this.t('fm.workspace.emptyTitle', 'Choose a connection to browse files'))}</strong>
                    <p>${this.escapeHtml(this.t('fm.workspace.sourceHint', 'Choose an active SSH session or a saved host.'))}</p>
                    ${suggestionButtons}
                    <button type="button" class="btn ${suggestions.length ? 'btn-secondary' : 'btn-primary'} fm-empty-source-cta" aria-label="${this.escapeHtml(chooseLabel)}">
                        <span class="material-icons" aria-hidden="true">folder_open</span>
                        <span>${this.escapeHtml(openSourceLabel)}</span>
                    </button>
                </div>
            `;
            container.querySelector('.fm-empty-source-cta')?.addEventListener('click', () => this.openSourceLauncher(pane));
            container.querySelectorAll('[data-session-source]').forEach(button => button.addEventListener('click', () => {
                const source = this.activeSessionSources().find(item => item.sourceId === button.dataset.sessionSource);
                if (source) this.openWorkspaceSource(pane, source);
            }));
            this.updatePaneStatus(pane);
            return;
        }

        const sortedFiles = this.sortedPaneFiles(pane);
        state.shownFiles = sortedFiles;

        // First position of each entry, as indexOf would report it, without
        // rescanning the whole listing for every row.
        const firstIndexes = new Map();
        state.files.forEach((file, index) => {
            if (!firstIndexes.has(file)) firstIndexes.set(file, index);
        });
        const indexMap = new Map();
        sortedFiles.forEach((file, sortedIndex) => {
            indexMap.set(sortedIndex, firstIndexes.get(file));
        });

        const renderedIndexes = sortedFiles.map((file) => firstIndexes.get(file));
        const renderedIndexSet = new Set(renderedIndexes);
        const defaultFocusIndex = state.path !== '/' ? -1 : (renderedIndexes[0] ?? null);
        if (state.focusedIndex === null
                || (state.focusedIndex !== -1 && !renderedIndexSet.has(state.focusedIndex))) {
            state.focusedIndex = defaultFocusIndex;
        }

        let html = '';

        if (state.path !== '/') {
            html += `
                <div class="fm-file-item directory" data-index="-1" data-type="parent"
                     role="option" aria-selected="false" tabindex="${state.focusedIndex === -1 ? '0' : '-1'}"
                     aria-label="${this.escapeHtml(this.t('fm.parentDirectory', 'Parent directory'))}">
                    <span class="fm-file-checkbox" aria-hidden="true"></span>
                    <span class="material-icons fm-file-icon parent" aria-hidden="true">arrow_upward</span>
                    <div class="fm-file-info">
                        <div class="fm-file-name">..</div>
                    </div>
                    <div class="fm-file-size">-</div>
                    <div class="fm-file-modified">-</div>
                    <div class="fm-file-permissions">-</div>
                </div>
            `;
        }

        if (state.files.length === 0) {
            html += `
                <div class="fm-empty">
                    <span class="material-icons fm-empty-icon" aria-hidden="true">folder_off</span>
                    <div class="fm-empty-text">${this.escapeHtml(this.t('fm.emptyDirectory', 'Empty directory'))}</div>
                </div>
            `;
        }

        html += sortedFiles.map((file, sortedIndex) => {
            const originalIndex = indexMap.get(sortedIndex);
            const icon = file.is_dir ? 'folder' : this.getFileIcon(file.name);
            const shownName = this.visibleName(file.name);
            return `
                <div class="fm-file-item ${file.is_dir ? 'directory' : ''} ${state.selected.has(originalIndex) ? 'selected' : ''}"
                     data-index="${this.escapeHtml(originalIndex)}"
                     data-type="${file.is_dir ? 'directory' : 'file'}"
                     role="option"
                     aria-selected="${state.selected.has(originalIndex)}"
                     tabindex="${state.focusedIndex === originalIndex ? '0' : '-1'}"
                     draggable="${this.supportsNativeFileDrag()}">
                    <button type="button" class="fm-file-checkbox material-icons" role="checkbox"
                            tabindex="-1"
                            aria-checked="${state.selected.has(originalIndex)}"
                            aria-label="${this.escapeHtml(this.t('fm.workspace.selectItem', 'Select'))}: ${this.escapeHtml(shownName)}">${state.selected.has(originalIndex) ? 'check_box' : 'check_box_outline_blank'}</button>
                    <span class="material-icons fm-file-icon ${file.is_dir ? 'folder' : 'file'}" aria-hidden="true">${this.escapeHtml(icon)}</span>
                    <div class="fm-file-info">
                        <div class="fm-file-name" title="${this.escapeHtml(shownName)}">${this.escapeHtml(shownName)}</div>
                    </div>
                    <div class="fm-file-size">${this.escapeHtml(file.is_dir ? '-' : this.formatSize(file.size || 0))}</div>
                    <div class="fm-file-modified">${this.escapeHtml(this.formatModified(file.modified))}</div>
                    <div class="fm-file-permissions">${this.escapeHtml(this.formatPermissions(file))}</div>
                </div>
            `;
        }).join('');

        if (this.isDirectoryContinuationCursor(state.nextDirectoryCursor)) {
            html += `
                <button type="button" class="btn btn-secondary btn-sm fm-load-more" data-load-more>
                    ${this.escapeHtml(state.loadingMore
                        ? this.t('fm.loading', 'Loading...')
                        : this.t('fm.loadMore', 'Load more'))}
                </button>
            `;
        }

        container.innerHTML = html;
        container.setAttribute?.('role', 'listbox');
        container.setAttribute?.('aria-multiselectable', 'true');
        container.setAttribute?.('aria-label', [state.source?.label, state.path].filter(Boolean).join(': '));

        const loadMore = container.querySelector?.('[data-load-more]') || null;
        if (loadMore) {
            loadMore.disabled = state.loadingMore;
            loadMore.setAttribute?.('aria-busy', String(state.loadingMore));
            loadMore.addEventListener('click', () => {
                this.requestNextDirectoryPage(pane);
            });
        }

        container.querySelectorAll('.fm-file-item').forEach(item => {
            const index = parseInt(item.dataset.index);
            item.addEventListener('click', (e) => this.handleItemClick(e, pane, index));
            item.addEventListener('dblclick', (e) => this.handleItemDoubleClickEvent(e, pane, index));
            item.addEventListener('contextmenu', (e) => this.showContextMenu(e, pane, index));
            item.addEventListener('dragstart', (e) => this.handleDragStart(e, pane, index));
            item.addEventListener('dragend', () => this.clearInternalDragState());
            if (item.dataset.type === 'directory') {
                this.setupDirectoryDropTarget(item, pane, index);
            }
        });

        if (state.focusAfterRender || (state.focusIfLost && document.activeElement === document.body)) {
            state.focusAfterRender = false;
            container.querySelector(`.fm-file-item[data-index="${state.focusedIndex}"]`)
                ?.focus?.({ preventScroll: false });
        }
        state.focusIfLost = false;

        this.updatePaneStatus(pane);
    }

    // The panel beside a terminal has no column headings and sorts by name.
    sortedPaneFiles(pane) {
        const sort = this.displayMode === 'embedded' ? undefined : this.paneSort?.[pane];
        return [...this.panes[pane].files].sort(window.FileEntryText.compare(sort));
    }

    sortPane(pane, key) {
        const current = this.paneSort?.[pane] || { key: 'name', descending: false };
        this.paneSort = {
            ...this.paneSort,
            [pane]: { key, descending: current.key === key && !current.descending },
        };
        const state = this.panes[pane];
        if (!state.loading && !state.error && this.getPaneSourceId(state)) this.renderPane(pane);
        else this.updateSortHeaders(pane);
    }

    updateSortHeaders(pane) {
        const { key, descending } = this.paneSort?.[pane] || { key: 'name', descending: false };
        const partial = this.paneHasUnloadedEntries(this.panes[pane]);
        document.querySelectorAll?.(`[data-sort-pane="${pane}"]`).forEach(button => {
            const active = button.dataset.sort === key;
            const label = button.querySelector('[data-i18n]')?.textContent || '';
            const order = descending ? this.t('fm.sortDescending', 'descending') : this.t('fm.sortAscending', 'ascending');
            button.querySelector('.fm-sort-icon').textContent = active ? (descending ? 'arrow_downward' : 'arrow_upward') : '';
            button.setAttribute('aria-label', active ? `${label}, ${order}` : label);
            button.title = partial
                ? this.t('fm.sortLoaded', 'Sorts only the loaded entries')
                : this.t('fm.sortBy', 'Sort by {column}').replace('{column}', () => label);
        });
    }

    handleItemClick(e, pane, index, { ignoreSuppression = false } = {}) {
        if (!ignoreSuppression && this.shouldSuppressItemClick(pane, index)) {
            e.preventDefault?.();
            e.stopPropagation?.();
            return;
        }
        e.stopPropagation();
        if (pane !== this.activePane) this.setActivePane(pane);
        this.setPaneFocus(pane, index, false);

        if (index === -1) return;

        const state = this.panes[pane];

        const checkboxClicked = Boolean(e.target?.closest?.('.fm-file-checkbox'));
        if (checkboxClicked || e.ctrlKey || e.metaKey) {
            if (state.selected.has(index)) {
                state.selected.delete(index);
            } else {
                state.selected.add(index);
            }
        } else if (e.shiftKey && state.lastSelected !== -1) {
            // The range runs in the order shown, not in that of the server.
            const order = new Map(state.files.map((file, i) => [file, i]));
            const shown = (state.shownFiles || this.sortedPaneFiles(pane))
                .map(file => order.get(file)).filter(i => i !== undefined);
            const to = shown.indexOf(index);
            const from = shown.includes(state.lastSelected) ? shown.indexOf(state.lastSelected) : to;
            if (to === -1) state.selected.add(index);
            else shown.slice(Math.min(from, to), Math.max(from, to) + 1).forEach(i => state.selected.add(i));
        } else {
            state.selected.clear();
            state.selected.add(index);
        }

        state.lastSelected = index;
        this.updateSelectionVisual(pane);
    }

    handleItemDoubleClickEvent(e, pane, index) {
        if (this.shouldSuppressItemClick(pane, index)) {
            e.preventDefault?.();
            e.stopPropagation?.();
            return;
        }
        if (e.target?.closest?.('.fm-file-checkbox')) return;
        e.preventDefault();
        e.stopPropagation();
        this.handleItemDblClick(pane, index);
    }

    handleItemDblClick(pane, index) {
        const state = this.panes[pane];
        if (index === -1) {
            this.navigatePaneUp(pane);
            return;
        }

        const file = state.files[index];
        if (!file) {
            return;
        }

        if (file.is_dir) {
            this.navigateIntoDir(pane, file.name);
        } else {
            if (this.sourceCan(state, 'preview')) {
                const sourceId = this.getPaneSourceId(state);
                const filePath = this.joinPath(state.path, file.name);
                if (window.FilePreview) {
                    window.FilePreview.open(sourceId, filePath, file.name);
                } else {
                    console.error('[SFTP] FilePreview not available');
                }
            }
        }
    }

    updateSelectionVisual(pane) {
        const state = this.panes[pane];
        const container = document.getElementById(`fm${this.capitalize(pane)}List`);

        container.querySelectorAll('.fm-file-item').forEach(item => {
            const idx = parseInt(item.dataset.index);
            if (idx >= 0) {
                const isSelected = state.selected.has(idx);
                // Row state is only ever written here and in renderPane, all
                // three parts together, so an unchanged row is skipped.
                if (item.getAttribute('aria-selected') === String(isSelected)) return;
                item.classList.toggle('selected', isSelected);
                item.setAttribute('aria-selected', String(isSelected));
                const checkbox = item.querySelector('.fm-file-checkbox.material-icons');
                if (checkbox) {
                    checkbox.textContent = isSelected ? 'check_box' : 'check_box_outline_blank';
                    checkbox.setAttribute('aria-checked', String(isSelected));
                }
            }
        });

        this.updatePaneStatus(pane);
    }

    setPaneFocus(pane, index, shouldFocus = true) {
        const state = this.panes[pane];
        const container = document.getElementById(`fm${this.capitalize(pane)}List`);
        const target = container?.querySelector?.(`.fm-file-item[data-index="${index}"]`);
        if (!target) return false;
        state.focusedIndex = index;
        container.querySelectorAll('.fm-file-item[tabindex="0"]').forEach(item => {
            if (item !== target) item.tabIndex = -1;
        });
        if (target.tabIndex !== 0) target.tabIndex = 0;
        if (shouldFocus) target.focus({ preventScroll: false });
        return true;
    }

    handlePaneKeydown(event, pane) {
        const item = event.target.closest?.('.fm-file-item');
        if (!item) return;
        const rows = Array.from(
            document.getElementById(`fm${this.capitalize(pane)}List`)
                ?.querySelectorAll?.('.fm-file-item') || [],
        );
        const position = rows.indexOf(item);
        const index = Number(item.dataset.index);
        let next = null;
        if (event.key === 'ArrowDown') next = Math.min(rows.length - 1, position + 1);
        else if (event.key === 'ArrowUp') next = Math.max(0, position - 1);
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = rows.length - 1;
        if (next !== null) {
            event.preventDefault();
            if (pane !== this.activePane) this.setActivePane(pane);
            this.setPaneFocus(pane, Number(rows[next]?.dataset.index));
            return;
        }
        if (event.key === 'Enter') {
            event.preventDefault();
            this.handleItemDblClick(pane, index);
            return;
        }
        if (event.key === ' ' || event.code === 'Space') {
            event.preventDefault();
            if (index < 0) return;
            const state = this.panes[pane];
            if (state.selected.has(index)) state.selected.delete(index);
            else state.selected.add(index);
            state.lastSelected = index;
            this.updateSelectionVisual(pane);
        }
    }

    setActivePane(pane) {
        if (this.displayMode === 'embedded') pane = 'left';

        this.activePane = pane;
        if (this.displayMode === 'modal' && this.workspace) this.workspace.setActivePane(pane);
        document.getElementById('fmLeftPane')?.classList.toggle('active', pane === 'left');
        document.getElementById('fmRightPane')?.classList.toggle('active', pane === 'right');
        this.updateMobilePaneTabs(pane);
        if (this.displayMode === 'modal') this.renderWorkspaceChrome();
    }

    isMobile() {
        return window.innerWidth < 768;
    }

    supportsNativeFileDrag() {
        return typeof window.matchMedia !== 'function'
            || !window.matchMedia('(pointer: coarse)').matches;
    }

    suppressItemClick(pane, index, duration = 800) {
        this.suppressedItemClick = {
            pane,
            index,
            until: Date.now() + duration,
        };
    }

    shouldSuppressItemClick(pane, index) {
        const suppressed = this.suppressedItemClick;
        if (!suppressed) return false;
        if (suppressed.until <= Date.now()) {
            this.suppressedItemClick = null;
            return false;
        }
        return suppressed.pane === pane && suppressed.index === index;
    }

    handleTouchItemTap(event, pane, index) {
        const state = this.panes[pane];
        const checkboxTapped = Boolean(event.target?.closest?.('.fm-file-checkbox'));
        const file = index >= 0 ? state.files[index] : null;
        if (!checkboxTapped && (index === -1 || file?.is_dir)) {
            event.preventDefault?.();
            event.stopPropagation?.();
            this.setActivePane(pane);
            this.handleItemDblClick(pane, index);
            return;
        }
        this.handleItemClick(event, pane, index, { ignoreSuppression: true });
    }

    updateMobilePaneTabs(pane) {
        document.querySelectorAll('.fm-pane-tab').forEach(tab => {
            const active = tab.dataset.pane === pane;
            tab.classList.toggle('active', active);
            tab.setAttribute('aria-selected', String(active));
        });
    }

    setupLongPress() {
        let gesture = null;
        let longPressTimer = null;
        const longPressDuration = 500;
        const movementTolerance = 10;

        const clearLongPressTimer = () => {
            if (longPressTimer) clearTimeout(longPressTimer);
            longPressTimer = null;
        };

        const resetGesture = () => {
            clearLongPressTimer();
            gesture = null;
        };

        ['left', 'right'].forEach(pane => {
            const listEl = document.getElementById(`fm${this.capitalize(pane)}List`);

            listEl.addEventListener('keydown', event => {
                this.handlePaneKeydown(event, pane);
                if (event.defaultPrevented) return;
                if (event.key !== 'ContextMenu' && !(event.key === 'F10' && event.shiftKey)) return;
                const item = event.target.closest('.fm-file-item');
                if (!item) return;
                event.preventDefault();
                const index = Number(item.dataset.index);
                this.setActivePane(pane);
                this.panes[pane].selected.clear();
                if (index >= 0) this.panes[pane].selected.add(index);
                this.updateSelectionVisual(pane);
                this.showActionSheet(pane, index, { trigger: item.querySelector('.fm-file-checkbox') });
                // Closing returns to the row, which takes the file keys.
                this.actionSheetTrigger = item;
            });

            listEl.addEventListener('pointerdown', event => {
                if (event.pointerType !== 'touch' || gesture) return;
                const item = event.target.closest('.fm-file-item');
                if (!item) return;
                const index = parseInt(item.dataset.index);
                gesture = {
                    pane,
                    index,
                    item,
                    pointerId: event.pointerId,
                    startX: event.clientX,
                    startY: event.clientY,
                    moved: false,
                    longPressed: false,
                };
                longPressTimer = setTimeout(() => {
                    if (!gesture || gesture.moved) return;
                    gesture.longPressed = true;
                    this.setActivePane(pane);
                    this.panes[pane].selected.clear();
                    if (index >= 0) {
                        this.panes[pane].selected.add(index);
                    }
                    this.updateSelectionVisual(pane);
                    this.suppressItemClick(pane, index);
                    this.showActionSheet(pane, index, {
                        gestureActive: true,
                        trigger: item.querySelector('.fm-file-checkbox'),
                    });
                }, longPressDuration);
            });

            listEl.addEventListener('pointermove', event => {
                if (!gesture || gesture.pointerId !== event.pointerId) return;
                const deltaX = Math.abs(event.clientX - gesture.startX);
                const deltaY = Math.abs(event.clientY - gesture.startY);
                if (Math.max(deltaX, deltaY) <= movementTolerance) return;
                gesture.moved = true;
                clearLongPressTimer();
            });

            listEl.addEventListener('pointerup', event => {
                if (!gesture || gesture.pointerId !== event.pointerId) return;
                const completedGesture = gesture;
                resetGesture();
                if (completedGesture.moved) return;
                if (completedGesture.longPressed) {
                    this.releaseActionSheetGesture();
                    return;
                }
                const releasedItem = event.target.closest('.fm-file-item');
                if (releasedItem !== completedGesture.item) return;
                this.handleTouchItemTap(event, pane, completedGesture.index);
                this.suppressItemClick(pane, completedGesture.index);
            });

            listEl.addEventListener('pointercancel', () => {
                const completedGesture = gesture;
                resetGesture();
                if (completedGesture?.longPressed) this.releaseActionSheetGesture();
            });
        });
    }

    canInsertActionSheetPath(pane, index) {
        const state = this.panes[pane];
        const sessionId = state && window.TerminalFileBridge?.sourceSession(this.getPaneSourceId(state));
        return Boolean(state?.selected?.size === 1 && state.selected.has(index)
            && state.files[index] && sessionId
            && this.availableSessions.some(session => session.id === sessionId && session.connected === true));
    }

    showActionSheet(
        pane = this.activePane,
        index = null,
        { gestureActive = false, trigger = null } = {},
    ) {
        const sheet = document.getElementById('fmActionSheet');
        if (sheet) {
            if (this.displayMode === 'embedded') document.body.appendChild(sheet);
            const state = this.panes[pane];
            const selectedCount = state?.selected?.size || 0;
            const targetPane = pane === 'left' ? 'right' : 'left';
            const setDisabled = (action, disabled) => {
                const button = sheet.querySelector(`[data-action="${action}"]`);
                if (button) button.disabled = Boolean(disabled);
            };
            this.actionSheetIndex = index;
            this.actionSheetPane = pane;
            setDisabled('insert-terminal-path', !this.canInsertActionSheetPath(pane, index));
            this.actionSheetTrigger = trigger || document.activeElement;
            setDisabled('open', index === null || (index >= 0 && selectedCount !== 1));
            setDisabled('download', selectedCount === 0 || !this.sourceCan(state, 'read'));
            setDisabled('transfer', selectedCount === 0 || !this.canTransferBetweenPanes(pane, targetPane));
            setDisabled('move', !this.canOpenMovePickerForState(state));
            setDisabled('rename', selectedCount !== 1 || !this.sourceCan(state, 'rename'));
            setDisabled('newfolder', !this.sourceCan(state, 'mkdir'));
            setDisabled('newfile', !this.sourceCan(state, 'create-file'));
            setDisabled('permissions', selectedCount === 0 || !this.sourceCan(state, 'chmod'));
            const permissionsAction = sheet.querySelector('[data-action="permissions"]');
            if (permissionsAction) {
                this.explainPermissionsAvailability(permissionsAction, state);
                permissionsAction.title = this.t('fm.permissions', 'Permissions');
            }
            setDisabled('delete', selectedCount === 0 || !this.sourceCan(state, 'delete'));
            sheet.classList.toggle('gesture-active', gestureActive);
            sheet.classList.add('visible');
            sheet.removeAttribute('inert');
            sheet.setAttribute('aria-hidden', 'false');
            if (!gestureActive) {
                sheet.querySelector('.fm-action-sheet-item:not(:disabled)')?.focus();
            }
        }
    }

    releaseActionSheetGesture() {
        const sheet = document.getElementById('fmActionSheet');
        if (!sheet?.classList.contains('visible')) return;
        setTimeout(() => {
            if (!sheet.classList.contains('visible')) return;
            sheet.classList.remove('gesture-active');
            sheet.querySelector('.fm-action-sheet-item:not(:disabled)')?.focus();
        }, 150);
    }

    hideActionSheet({ restoreFocus = true } = {}) {
        const sheet = document.getElementById('fmActionSheet');
        const trigger = this.actionSheetTrigger;
        if (sheet) {
            sheet.classList.remove('visible');
            sheet.classList.remove('gesture-active');
            sheet.setAttribute('inert', '');
            sheet.setAttribute('aria-hidden', 'true');
            if (this.modalContent && sheet.parentElement !== this.modalContent) {
                this.modalContent.appendChild(sheet);
            }
        }
        this.actionSheetPane = null;
        this.actionSheetIndex = null;
        this.actionSheetTrigger = null;
        if (restoreFocus && trigger?.isConnected !== false) trigger?.focus?.();
    }

    handleActionSheetAction(action) {
        const actionSheetIndex = this.actionSheetIndex;
        const actionSheetPane = this.actionSheetPane || this.activePane;
        this.hideActionSheet();
        if (action === 'newfile' || action === 'permissions') {
            this.setActivePane(actionSheetPane);
            if (action === 'newfile') this.createNewFile();
            else this.changePermissions(actionSheetPane, actionSheetIndex);
            return;
        }
        if (action === 'insert-terminal-path') {
            if (this.canInsertActionSheetPath(actionSheetPane, actionSheetIndex)) {
                this.handleContextAction(action, actionSheetPane, actionSheetIndex);
            }
            return;
        }

        switch (action) {
            case 'open':
                const state = this.panes[this.activePane];
                if (Number.isInteger(actionSheetIndex)) {
                    this.handleItemDblClick(this.activePane, actionSheetIndex);
                } else if (state.selected.size === 1) {
                    const index = Array.from(state.selected)[0];
                    this.handleItemDblClick(this.activePane, index);
                }
                break;
            case 'download':
                this.downloadSelected();
                break;
            case 'transfer':
                this.executeTransfer();
                break;
            case 'move':
                this.openMovePicker(this.activePane);
                break;
            case 'rename':
                this.renameSelected();
                break;
            case 'newfolder':
                this.createNewFolder();
                break;
            case 'delete':
                this.deleteSelected();
                break;
            case 'cancel':
                break;
        }
    }

    openUploadPicker(input) {
        if (this.fileOperationBlocked()) return;
        const state = this.panes[this.activePane];
        if (!this.getPaneSourceId(state) || !this.sourceCan(state, 'write')) {
            this.showNotification(this.t('fm.uploadUnavailable', 'Upload is unavailable for this source'), 'warning');
            return;
        }
        this.pendingUploadTarget = {state, sourceId:this.getPaneSourceId(state), path:state.path};
        input.value = '';
        input.click();
    }

    handleMobileUpload(e) {
        const target = this.pendingUploadTarget;
        this.pendingUploadTarget = null;
        const files = Array.from(e.target.files || []);
        e.target.value = '';
        if (!files.length || this.fileOperationBlocked()) return;
        const state = this.panes[this.activePane];
        if (!target || target.state !== state || target.sourceId !== this.getPaneSourceId(state)
            || target.path !== state.path) {
            this.showNotification(this.t('fm.uploadTargetChanged', 'Upload destination changed. Select the intended host and folder, then choose the files again.'), 'warning');
            return;
        }
        if (!this.getPaneSourceId(state)) {
            this.showNotification(this.t('fm.selectConnectionFirst', 'Please select a connection first'), 'warning');
            return;
        }

        if (this.sourceCan(state, 'write')) {
            const sourceId = this.getPaneSourceId(state);
            if (!sourceId) {
                this.showNotification(this.t('fm.noActiveConnection', 'No active connection'), 'error');
                return;
            }

            const batch = this.startUploadBatch(files.length, sourceId, state);

            Array.from(files).forEach(file => {
                const remotePath = this.joinPath(state.path, file.name);
                const transferId = this.getTransferClient().uploadFile(
                    file, remotePath, sourceId, this.uploadConflictOptions(),
                );
                this.queueTransfer({
                    id: transferId,
                    type: 'upload',
                    filename: file.name,
                    targetPath: remotePath,
                    size: file.size,
                    sourceId,
                    batchId: batch.id
                });
            });
        } else {
            this.showNotification(this.t('fm.uploadUnavailable', 'Upload is unavailable for this source'), 'warning');
        }

        e.target.value = '';
    }

    selectAll() {
        this.setPaneSelection(this.activePane, true);
    }

    setPaneSelection(pane, selected) {
        this.setActivePane(pane);
        const state = this.panes[pane];
        if (selected) {
            state.files.forEach((_, index) => state.selected.add(index));
            if (this.paneHasUnloadedEntries(state)) {
                this.showNotification(this.t('fm.selectedLoadedOnly', 'Only loaded entries are selected. This folder contains more.'), 'info');
            }
        } else {
            state.selected.clear();
        }
        this.updateSelectionVisual(pane);
    }

    createNewFolder() {
        if (this.fileOperationBlocked()) return;
        const state = this.panes[this.activePane];

        if (!this.sourceCan(state, 'mkdir')) {
            this.showNotification(this.t('fm.selectSourceFirst', 'Please select a source first'), 'warning');
            return;
        }

        if (!window.FileMutationDialog) return;
        this.mutationDialog?.close();
        this.mutationDialog = new window.FileMutationDialog(this, this.activePane, null, { createDirectory: true });
    }

    createNewFile() {
        if (this.fileOperationBlocked()) return;
        const state = this.panes[this.activePane];
        if (!this.sourceCan(state, 'create-file') || !window.FileMutationDialog) return;
        this.mutationDialog?.close();
        this.mutationDialog = new window.FileMutationDialog(this, this.activePane);
    }

    changePermissions(pane = this.activePane, index = null) {
        if (this.fileOperationBlocked()) return;
        const state = this.panes[pane];
        if (!this.sourceCan(state, 'chmod') || !window.PermissionJobDialog) return;
        const indices = index === null || state.selected.has(index) ? Array.from(state.selected) : [index];
        const files = indices.map(value => state.files[value]).filter(Boolean);
        if (files.length === 0) return;
        this.mutationDialog?.close();
        this.mutationDialog = new window.PermissionJobDialog(this, pane, files);
    }

    async deleteSelected() {
        if (this.fileOperationBlocked()) return;
        const pane = this.activePane;
        const state = this.panes[pane];

        if (state.selected.size === 0) {
            this.showNotification(this.t('fm.noItemsSelected', 'No items selected'), 'warning');
            return;
        }

        const items = Array.from(state.selected).map(i => state.files[i]).filter(f => f);
        const path = state.path;
        const sourceId = this.getPaneSourceId(state);
        if (!await window.WebSSHConfirm.ask({...window.FileEntryText.deleteQuestion(this, state, items),
            confirmLabel: this.t('common.delete', 'Delete')})) {
            return;
        }
        // The pane may have moved on or lost its connection meanwhile.
        if (this.panes[pane] !== state || this.getPaneSourceId(state) !== sourceId || state.path !== path || this.fileOperationBlocked()) return;

        if (this.sourceCan(state, 'delete')) {
            state.selected.clear();
            await window.FileBatchOperations.deletePaths(
                this, sourceId, items.map(item => this.joinPath(path, item.name)),
            );
        }
    }

    renameSelected() {
        if (this.fileOperationBlocked()) return;
        const state = this.panes[this.activePane];

        if (state.selected.size !== 1) {
            this.showNotification(this.t('fm.selectOneToRename', 'Select exactly one item to rename'), 'warning');
            return;
        }

        const index = Array.from(state.selected)[0];
        const file = state.files[index];
        if (!file) return;

        if (!this.sourceCan(state, 'rename') || !window.FileMutationDialog) return;
        this.mutationDialog?.close();
        this.mutationDialog = new window.FileMutationDialog(this, this.activePane, file, { rename: true });
    }

    canOpenMovePickerForState(state) {
        return Boolean(
            !this.transferExecutionInProgress
            && this.getPaneSourceId(state)
            && state?.selected?.size > 0
            && !state.loading
            && !state.error
            && this.sourceCan(state, 'list')
            && this.sourceCan(state, 'rename')
            && this.sourceCan(state, 'write'),
        );
    }

    fileOperationBlocked() {
        if (!this.transferExecutionInProgress) return false;
        this.showNotification(
            this.t(
                'fm.fileOperationInProgress',
                'Wait for the current file operation to finish.',
            ),
            'info',
        );
        return true;
    }

    canonicalMovePath(path) {
        if (
            typeof path !== 'string'
            || !path.startsWith('/')
            || path.includes('\0')
        ) return null;
        const segments = [];
        for (const segment of path.split('/')) {
            if (!segment || segment === '.') continue;
            if (segment === '..') return null;
            segments.push(segment);
        }
        return `/${segments.join('/')}`;
    }

    movePickerTargetReason(picker = this.movePicker) {
        if (!picker?.validTarget) return 'unavailable';
        const sourcePath = this.canonicalMovePath(picker.sourcePath);
        const targetPath = this.canonicalMovePath(picker.targetPath);
        if (!sourcePath || !targetPath) return 'unavailable';
        const fold = value => picker.sourceKind === 'smb'
            ? value.toLocaleLowerCase('en-US')
            : value;
        const comparableSource = fold(sourcePath);
        const comparableTarget = fold(targetPath);
        if (comparableSource === comparableTarget) return 'same-folder';
        for (const item of picker.selectedItems || []) {
            if (!this.isSafeEntryName(item?.name, picker.sourceId)) return 'unavailable';
            if (item?.is_dir !== true || typeof item.name !== 'string') continue;
            const itemPath = this.canonicalMovePath(
                this.joinPath(sourcePath, item.name),
            );
            if (!itemPath) return 'unavailable';
            const comparableItem = fold(itemPath);
            if (
                comparableTarget === comparableItem
                || comparableTarget.startsWith(`${comparableItem.replace(/\/$/, '')}/`)
            ) return 'inside-selection';
        }
        return null;
    }

    createMovePickerDialog(picker) {
        const dialog = document.createElement('div');
        dialog.className = 'fm-move-picker';
        dialog.setAttribute('role', 'dialog');
        dialog.setAttribute('aria-modal', 'true');
        dialog.setAttribute('aria-labelledby', 'fmMovePickerTitle');
        dialog.setAttribute('aria-describedby', 'fmMovePickerDescription');
        const selectedNames = picker.selectedItems
            .slice(0, 3)
            .map(item => item.name)
            .join(', ');
        const additionalCount = Math.max(0, picker.selectedItems.length - 3);
        const selectedSummary = additionalCount > 0
            ? `${selectedNames} +${additionalCount}`
            : selectedNames;
        dialog.innerHTML = `
            <div class="fm-move-picker-content">
                <header class="fm-move-picker-header">
                    <div>
                        <h3 id="fmMovePickerTitle">${this.escapeHtml(this.t('fm.movePickerTitle', 'Move selected items'))}</h3>
                        <p id="fmMovePickerDescription">${this.escapeHtml(this.t('fm.movePickerDescription', 'Choose a destination folder on this connection.'))}</p>
                    </div>
                    <button type="button" class="fm-move-picker-close material-icons" data-move-picker-close aria-label="${this.escapeHtml(this.t('common.close', 'Close'))}">close</button>
                </header>
                <div class="fm-move-picker-selection">
                    <span class="material-icons" aria-hidden="true">drive_file_move</span>
                    <span class="fm-move-picker-selection-copy">
                        <strong>${this.escapeHtml(`${picker.selectedItems.length} ${this.t('fm.selected', 'selected')}`)}</strong>
                        <small>${this.escapeHtml(selectedSummary)}</small>
                    </span>
                    <span class="fm-protocol-badge">${this.escapeHtml(picker.sourceLabel)}</span>
                </div>
                <div class="fm-move-picker-nav">
                    <button type="button" data-move-picker-up aria-label="${this.escapeHtml(this.t('fm.goUp', 'Go up'))}" title="${this.escapeHtml(this.t('fm.goUp', 'Go up'))}"><span class="material-icons" aria-hidden="true">arrow_upward</span></button>
                    <button type="button" data-move-picker-home aria-label="${this.escapeHtml(this.t('fm.goHome', 'Go home'))}" title="${this.escapeHtml(this.t('fm.goHome', 'Go home'))}"><span class="material-icons" aria-hidden="true">home</span></button>
                    <code data-move-picker-path>/</code>
                    <button type="button" data-move-picker-refresh aria-label="${this.escapeHtml(this.t('fm.refresh', 'Refresh'))}" title="${this.escapeHtml(this.t('fm.refresh', 'Refresh'))}"><span class="material-icons" aria-hidden="true">refresh</span></button>
                </div>
                <div class="fm-move-picker-status" data-move-picker-status aria-live="polite"></div>
                <div class="fm-move-picker-list" data-move-picker-list aria-label="${this.escapeHtml(this.t('fm.movePickerDestination', 'Destination folder'))}"></div>
                <footer class="fm-move-picker-actions">
                    <button type="button" class="btn btn-secondary" data-move-picker-close>${this.escapeHtml(this.t('common.cancel', 'Cancel'))}</button>
                    <button type="button" class="btn btn-primary" data-move-picker-confirm>
                        <span class="material-icons" aria-hidden="true">drive_file_move</span>
                        ${this.escapeHtml(this.t('fm.movePickerMoveHere', 'Move here'))}
                    </button>
                </footer>
            </div>`;
        dialog.querySelectorAll('[data-move-picker-close]').forEach(button => {
            button.addEventListener('click', () => this.closeMovePicker());
        });
        dialog.querySelector('[data-move-picker-up]').addEventListener('click', () => {
            const parentPath = this.parentRemotePath(this.movePicker?.targetPath);
            if (parentPath) this.requestMovePickerDirectory(parentPath);
        });
        dialog.querySelector('[data-move-picker-home]').addEventListener('click', () => {
            if (this.movePicker?.homePath) {
                this.requestMovePickerDirectory(this.movePicker.homePath);
            }
        });
        dialog.querySelector('[data-move-picker-refresh]').addEventListener('click', () => {
            if (this.movePicker?.targetPath) {
                this.requestMovePickerDirectory(this.movePicker.targetPath);
            }
        });
        dialog.querySelector('[data-move-picker-confirm]').addEventListener(
            'click', () => void this.confirmMovePicker(),
        );
        dialog.querySelector('[data-move-picker-list]').addEventListener('click', event => {
            if (event.target.closest('[data-move-picker-more]')) {
                const picker = this.movePicker;
                if (this.isDirectoryContinuationCursor(picker?.nextCursor)) {
                    this.requestMovePickerDirectory(
                        picker.targetPath,
                        picker.nextCursor,
                    );
                }
                return;
            }
            const button = event.target.closest('[data-move-picker-directory]');
            if (!button || !this.movePicker) return;
            const directory = this.movePicker.directories[
                Number(button.dataset.movePickerDirectory)
            ];
            if (directory?.path) {
                this.movePicker.focusListAfterRender = true;
                this.requestMovePickerDirectory(directory.path);
            }
        });
        dialog.addEventListener('click', event => {
            if (event.target === dialog) this.closeMovePicker();
        });
        dialog.addEventListener('keydown', event => {
            if (event.key === 'Escape') {
                event.preventDefault();
                event.stopPropagation();
                this.closeMovePicker();
                return;
            }
            if (event.key !== 'Tab') return;
            const focusable = Array.from(dialog.querySelectorAll(
                'button:not(:disabled), [href], input:not(:disabled), [tabindex]:not([tabindex="-1"])',
            ));
            if (focusable.length === 0) return;
            const first = focusable[0];
            const last = focusable.at(-1);
            if (event.shiftKey && document.activeElement === first) {
                event.preventDefault();
                last.focus();
            } else if (!event.shiftKey && document.activeElement === last) {
                event.preventDefault();
                first.focus();
            }
        });
        return dialog;
    }

    openMovePicker(pane = this.activePane) {
        const state = this.panes?.[pane];
        if (!this.canOpenMovePickerForState(state)) {
            this.showNotification(
                this.t(
                    'fm.movePickerUnavailable',
                    'Select movable items on an available source.',
                ),
                'warning',
            );
            return false;
        }
        const sourcePath = this.canonicalMovePath(state.path);
        const selectedItems = Array.from(state.selected)
            .map(index => state.files[index])
            .filter(item => (
                item
                && this.isSafeEntryName(item.name, this.getPaneSourceId(state))
            ))
            .map(item => ({ name: item.name, is_dir: item.is_dir === true }));
        if (!sourcePath || selectedItems.length === 0) {
            this.showNotification(
                this.t(
                    'fm.movePickerUnavailable',
                    'Select movable items on an available source.',
                ),
                'warning',
            );
            return false;
        }
        this.closeMovePicker({ restoreFocus: false });
        this.closeContextMenu();
        const picker = {
            pane,
            sourceId: this.getPaneSourceId(state),
            sourceKind: state.source.kind,
            sourceLabel: state.source.label || state.source.protocol || '',
            sourcePath,
            homePath: this.canonicalMovePath(state.homePath) || '/',
            targetPath: sourcePath,
            pendingPath: null,
            pendingRequestId: null,
            pendingCursor: 0,
            nextCursor: null,
            listingTimeout: null,
            loading: false,
            loadingMore: false,
            continuationView: null,
            error: null,
            continuationError: null,
            validTarget: false,
            directories: [],
            focusListAfterRender: false,
            selectedItems,
            previousFocus: document.activeElement,
            element: null,
        };
        picker.element = this.createMovePickerDialog(picker);
        this.movePicker = picker;
        document.body.appendChild(picker.element);
        picker.element.querySelector('[data-move-picker-close]')?.focus();
        this.requestMovePickerDirectory(sourcePath);
        return true;
    }

    closeMovePicker(options = {}) {
        const picker = this.movePicker;
        if (!picker) return false;
        this.cancelMovePickerDirectoryListing(picker);
        picker.element?.remove();
        this.movePicker = null;
        if (options.restoreFocus !== false) picker.previousFocus?.focus?.();
        return true;
    }

    parentRemotePath(path) {
        const normalized = this.canonicalMovePath(path);
        if (!normalized || normalized === '/') return null;
        return normalized.split('/').slice(0, -1).join('/') || '/';
    }

    cancelMovePickerDirectoryListing(picker = this.movePicker) {
        if (!picker) return false;
        let emitted = false;
        if (picker.pendingCursor === 0) {
            emitted = this.cancelDirectoryRequest(
                picker.sourceId,
                picker.pendingRequestId,
            ) || emitted;
        }
        const cursors = new Set([
            picker.nextCursor,
            picker.pendingCursor,
        ].filter(cursor => this.isDirectoryContinuationCursor(cursor)));
        cursors.forEach(cursor => {
            emitted = this.cancelDirectoryCursor(
                picker.sourceId,
                cursor,
            ) || emitted;
        });
        if (picker.listingTimeout) clearTimeout(picker.listingTimeout);
        picker.listingTimeout = null;
        picker.loading = false;
        picker.loadingMore = false;
        picker.pendingPath = null;
        picker.pendingRequestId = null;
        picker.pendingCursor = 0;
        picker.nextCursor = null;
        picker.continuationView = null;
        return emitted;
    }

    requestMovePickerDirectory(path, cursor = 0) {
        const picker = this.movePicker;
        const targetPath = this.canonicalMovePath(path);
        if (!picker || !targetPath || !this.socket?.emit) return false;
        const loadingMore = cursor !== 0;
        if (!loadingMore) this.cancelMovePickerDirectoryListing(picker);
        else if (picker.listingTimeout) clearTimeout(picker.listingTimeout);
        const requestId = this.nextRequestId('move-picker', 'directory');
        picker.pendingPath = targetPath;
        picker.pendingRequestId = requestId;
        picker.loading = true;
        picker.loadingMore = loadingMore;
        picker.error = null;
        picker.continuationError = null;
        if (!loadingMore) picker.validTarget = false;
        if (loadingMore) {
            this.captureMovePickerContinuationView(picker, requestId, cursor);
        } else {
            picker.directories = [];
            picker.nextCursor = null;
            picker.continuationView = null;
        }
        picker.pendingCursor = cursor;
        picker.listingTimeout = setTimeout(() => {
            this.consumeMovePickerError({
                operation: 'list_directory',
                source_id: picker.sourceId,
                path: targetPath,
                request_id: requestId,
                cursor,
            }, this.t(
                'fm.movePickerListFailed',
                'The destination folder could not be opened.',
            ));
        }, this.movePickerListingTimeoutMs || 10000);
        this.renderMovePicker({ preserveList: loadingMore });
        try {
            this.socket.emit('list_directory', {
                source_id: picker.sourceId,
                remote_path: targetPath,
                request_id: requestId,
                cursor,
            });
        } catch {
            this.consumeMovePickerError({
                operation: 'list_directory',
                source_id: picker.sourceId,
                path: targetPath,
                request_id: requestId,
                cursor,
            }, this.t(
                'fm.movePickerListFailed',
                'The destination folder could not be opened.',
            ));
        }
        return true;
    }

    captureMovePickerContinuationView(picker, requestId, cursor) {
        const list = picker.element?.querySelector?.('[data-move-picker-list]') || null;
        if (!list) {
            picker.continuationView = null;
            return;
        }
        const loadMore = list.querySelector?.('[data-move-picker-more]') || null;
        picker.continuationView = {
            requestId,
            cursor,
            scrollTop: Number(list.scrollTop) || 0,
            restoreFocus: document.activeElement === loadMore,
        };
    }

    restoreMovePickerContinuationView(picker, data) {
        const view = picker.continuationView;
        if (!view
            || view.requestId !== data?.request_id
            || view.cursor !== (data?.cursor ?? 0)) return false;
        picker.continuationView = null;
        const list = picker.element?.querySelector?.('[data-move-picker-list]') || null;
        if (!list) return false;
        list.scrollTop = view.scrollTop;
        if (view.restoreFocus) {
            const loadMore = list.querySelector?.('[data-move-picker-more]') || null;
            const focusTarget = loadMore || list;
            if (!loadMore) list.setAttribute?.('tabindex', '-1');
            focusTarget.focus?.({ preventScroll: true });
            list.scrollTop = view.scrollTop;
        }
        return true;
    }

    matchesMovePickerRequest(data) {
        const picker = this.movePicker;
        const responsePath = this.canonicalMovePath(data?.path);
        const fold = value => picker?.sourceKind === 'smb' && value
            ? value.toLocaleLowerCase('en-US')
            : value;
        return Boolean(
            picker
            && picker.loading
            && data?.source_id === picker.sourceId
            && data?.request_id === picker.pendingRequestId
            && (data?.cursor ?? 0) === picker.pendingCursor
            && responsePath
            && fold(responsePath) === fold(picker.pendingPath),
        );
    }

    consumeMovePickerListing(data) {
        if (!this.matchesMovePickerRequest(data)) return false;
        const picker = this.movePicker;
        if (picker.listingTimeout) clearTimeout(picker.listingTimeout);
        const targetPath = this.canonicalMovePath(data.path);
        picker.loading = false;
        picker.loadingMore = false;
        picker.error = null;
        picker.continuationError = null;
        picker.validTarget = Boolean(targetPath);
        picker.targetPath = targetPath || picker.targetPath;
        const cursor = picker.pendingCursor;
        picker.pendingPath = null;
        picker.pendingRequestId = null;
        picker.pendingCursor = 0;
        picker.listingTimeout = null;
        const directories = (Array.isArray(data.files) ? data.files : [])
            .filter(item => (
                item?.is_dir === true
                && this.isSafeEntryName(item.name, picker.sourceId)
            ))
            .map(item => ({
                name: item.name,
                path: this.canonicalMovePath(
                    this.joinPath(picker.targetPath, item.name),
                ),
            }))
            .filter(item => item.path)
            .sort((left, right) => left.name.localeCompare(right.name));
        picker.directories = cursor !== 0
            ? [...picker.directories, ...directories]
                .sort((left, right) => left.name.localeCompare(right.name))
            : directories;
        picker.nextCursor = this.isDirectoryContinuationCursor(data.next_cursor)
            ? data.next_cursor
            : null;
        this.renderMovePicker();
        this.restoreMovePickerContinuationView(picker, data);
        return true;
    }

    consumeMovePickerError(data, errorMessage) {
        if (!this.matchesMovePickerRequest(data)) return false;
        const picker = this.movePicker;
        if (picker.listingTimeout) clearTimeout(picker.listingTimeout);
        const wasLoadingMore = picker.loadingMore
            && this.isDirectoryContinuationCursor(picker.pendingCursor);
        const message = errorMessage || this.t(
            'fm.movePickerListFailed',
            'The destination folder could not be opened.',
        );
        if (wasLoadingMore) {
            const recoveryPath = picker.targetPath;
            this.cancelMovePickerDirectoryListing(picker);
            // The server retires a failed continuation. Restart once from
            // page zero so the picker cannot retain an enabled dead cursor.
            if (!this.requestMovePickerDirectory(recoveryPath)) {
                picker.error = message;
                picker.continuationError = null;
                picker.validTarget = false;
                picker.directories = [];
                this.renderMovePicker();
            }
            return true;
        }
        if (picker.pendingCursor === 0) {
            this.cancelDirectoryRequest(
                picker.sourceId,
                picker.pendingRequestId,
            );
        }
        picker.loading = false;
        picker.loadingMore = false;
        picker.error = message;
        picker.continuationError = null;
        picker.continuationView = null;
        picker.validTarget = false;
        picker.directories = [];
        picker.nextCursor = null;
        picker.pendingPath = null;
        picker.pendingRequestId = null;
        picker.pendingCursor = 0;
        picker.listingTimeout = null;
        this.renderMovePicker();
        return true;
    }

    renderMovePicker({ preserveList = false } = {}) {
        const picker = this.movePicker;
        if (!picker?.element) return;
        const displayPath = picker.pendingPath || picker.targetPath || '/';
        const path = picker.element.querySelector('[data-move-picker-path]');
        if (path) path.textContent = displayPath;
        const up = picker.element.querySelector('[data-move-picker-up]');
        const home = picker.element.querySelector('[data-move-picker-home]');
        const refresh = picker.element.querySelector('[data-move-picker-refresh]');
        if (up) up.disabled = picker.loading || displayPath === '/';
        if (home) home.disabled = picker.loading || displayPath === picker.homePath;
        if (refresh) refresh.disabled = picker.loading;

        const reason = this.movePickerTargetReason(picker);
        const listingError = picker.error || picker.continuationError;
        const status = picker.element.querySelector('[data-move-picker-status]');
        if (status) {
            status.dataset.state = listingError ? 'error' : reason || 'ready';
            status.textContent = picker.loading
                ? this.t('fm.loading', 'Loading...')
                : listingError
                    ? listingError
                    : reason === 'same-folder'
                        ? this.t(
                            'fm.movePickerChooseDifferent',
                            'Choose a different folder.',
                        )
                        : reason === 'inside-selection'
                            ? this.t(
                                'fm.movePickerInsideSelection',
                                'A folder cannot be moved into itself or one of its subfolders.',
                            )
                            : reason === 'unavailable'
                                ? this.t(
                                    'fm.movePickerListFailed',
                                    'The destination folder could not be opened.',
                                )
                                : this.t(
                                    'fm.movePickerDestination',
                                    'Destination folder',
                                );
        }
        const list = picker.element.querySelector('[data-move-picker-list]');
        if (list) {
            list.setAttribute('aria-busy', String(picker.loading));
            if (!preserveList) {
                list.innerHTML = picker.loading && !picker.loadingMore
                    ? `<div class="fm-move-picker-empty"><span class="spinner" aria-hidden="true"></span>${this.escapeHtml(this.t('fm.loading', 'Loading...'))}</div>`
                    : picker.error
                        ? `<div class="fm-move-picker-empty is-error"><span class="material-icons" aria-hidden="true">folder_off</span>${this.escapeHtml(this.t('fm.movePickerListFailed', 'The destination folder could not be opened.'))}</div>`
                        : picker.directories.length === 0
                            && !this.isDirectoryContinuationCursor(picker.nextCursor)
                            ? `<div class="fm-move-picker-empty"><span class="material-icons" aria-hidden="true">folder_open</span>${this.escapeHtml(this.t('fm.movePickerNoFolders', 'No subfolders'))}</div>`
                            : picker.directories.map((directory, index) => `
                                <button type="button" class="fm-move-picker-directory" data-move-picker-directory="${this.escapeHtml(index)}">
                                    <span class="material-icons" aria-hidden="true">folder</span>
                                    <span>${this.escapeHtml(this.visibleName(directory.name))}</span>
                                    <span class="material-icons" aria-hidden="true">chevron_right</span>
                                </button>`).join('') + (
                                    this.isDirectoryContinuationCursor(picker.nextCursor)
                                        ? `<button type="button" class="btn btn-secondary btn-sm fm-load-more" data-move-picker-more>${this.escapeHtml(this.t('fm.loadMore', 'Load more'))}</button>`
                                        : ''
                                );
            }
            const loadMore = list.querySelector?.('[data-move-picker-more]') || null;
            if (loadMore) {
                loadMore.disabled = picker.loadingMore;
                loadMore.setAttribute?.('aria-busy', String(picker.loadingMore));
                if (picker.loadingMore) {
                    loadMore.textContent = this.t('fm.loading', 'Loading...');
                }
            }
        }
        const confirm = picker.element.querySelector('[data-move-picker-confirm]');
        if (confirm) {
            confirm.disabled = picker.loading
                || Boolean(reason)
                || this.transferExecutionInProgress;
        }
        if (picker.focusListAfterRender && !picker.loading) {
            picker.focusListAfterRender = false;
            const nextFocus = picker.element.querySelector('[data-move-picker-directory]')
                || (confirm && !confirm.disabled ? confirm : null)
                || picker.element.querySelector('[data-move-picker-up]:not(:disabled)')
                || picker.element.querySelector('[data-move-picker-refresh]:not(:disabled)');
            nextFocus?.focus?.();
        }
    }

    async confirmMovePicker() {
        const picker = this.movePicker;
        if (
            !picker
            || picker.loading
            || this.transferExecutionInProgress
            || this.movePickerTargetReason(picker)
        ) return 'unavailable';
        const entries = this.getPaneStateEntries();
        const fold = value => picker.sourceKind === 'smb'
            ? value.toLocaleLowerCase('en-US')
            : value;
        const sourcePath = this.canonicalMovePath(picker.sourcePath);
        const sourceEntry = entries.find(({ pane, state, visible }) => {
            const currentPath = this.canonicalMovePath(state?.path);
            return pane === picker.pane
                && visible
                && !state.loading
                && !state.error
                && this.getPaneSourceId(state) === picker.sourceId
                && sourcePath
                && currentPath
                && fold(currentPath) === fold(sourcePath)
                && this.sourceCan(state, 'list')
                && this.sourceCan(state, 'rename')
                && this.sourceCan(state, 'write');
        });
        const availableItems = new Map(
            (sourceEntry?.state?.files || [])
                .filter(item => item && typeof item.name === 'string')
                .map(item => [fold(item.name), item.is_dir === true]),
        );
        const currentSelection = (sourceEntry
            ? Array.from(sourceEntry.state.selected || [])
                .map(index => sourceEntry.state.files[index])
                .filter(item => item && typeof item.name === 'string')
            : []);
        const currentSelectionTypes = new Map(
            currentSelection.map(item => [fold(item.name), item.is_dir === true]),
        );
        const selectionStillAvailable = (
            currentSelection.length === picker.selectedItems.length
            && picker.selectedItems.every(item => (
                availableItems.get(fold(item.name)) === (item.is_dir === true)
                && currentSelectionTypes.get(fold(item.name)) === (item.is_dir === true)
            ))
        );
        const matchingPanes = entries.filter(({ state, visible }) => (
            visible && this.getPaneSourceId(state) === picker.sourceId
        ));
        if (!sourceEntry || !selectionStillAvailable || matchingPanes.length === 0) {
            this.closeMovePicker();
            this.showNotification(
                this.t(
                    'fm.movePickerUnavailable',
                    'Select movable items on an available source.',
                ),
                'warning',
            );
            return 'unavailable';
        }
        const move = {
            sourceId: picker.sourceId,
            sourcePath: picker.sourcePath,
            targetPath: picker.targetPath,
            selectedItems: picker.selectedItems,
            panesToRefresh: matchingPanes.map(({ pane }) => pane),
        };
        this.closeMovePicker();
        return this.moveItemsWithinSource(
            move.sourceId,
            move.sourcePath,
            move.targetPath,
            move.selectedItems,
            move.panesToRefresh,
        );
    }

    async executeTransfer() {
        const sourcePane = this.activePane;
        const targetPane = sourcePane === 'left' ? 'right' : 'left';

        const source = this.panes[sourcePane];
        const target = this.panes[targetPane];

        const operation = this.workspaceOperationBetweenPanes(
            sourcePane, targetPane,
        );
        if (operation === 'unavailable') {
            this.showNotification(
                this.t(
                    'fm.workspace.operationUnavailable',
                    'Select two ready file areas with compatible permissions.',
                ),
                'warning',
            );
            return;
        }

        if (!this.getPaneSourceId(source) || !this.getPaneSourceId(target)) {
            this.showNotification(this.t('fm.bothPanesRequired', 'Both panes must have a source selected'), 'warning');
            return;
        }

        if (source.selected.size === 0) {
            this.showNotification(this.t('fm.noItemsForTransfer', 'No items selected for transfer'), 'warning');
            return;
        }

        const selectedItems = Array.from(source.selected)
            .map(i => source.files[i])
            .filter(f => f);

        if (selectedItems.length === 0) {
            this.showNotification(this.t('fm.noValidItems', 'No valid items selected'), 'warning');
            return;
        }
        if (operation === 'move') {
            return this.moveSelectedBetweenPanes(
                sourcePane, targetPane, selectedItems,
            );
        }
        if (!this.validateTransferEntryNames(selectedItems)) return 'unavailable';

        this.showNotification(`${this.t('fm.startingTransfer', 'Starting transfer of')} ${selectedItems.length} ${this.t('fm.items', 'item(s)')}...`, 'info');
        const sourceId = this.getPaneSourceId(source);
        const targetSourceId = this.getPaneSourceId(target);
        const sourceSnapshot = { source: { ...source.source } };
        const targetSnapshot = { source: { ...target.source } };
        const batchId = this.nextRequestId('queue', 'remote-transfer-batch');
        for (const item of selectedItems) {
            this.queueTransfer({
                id: this.nextRequestId('queue', 'remote-transfer'),
                type: 's2s-queued',
                batchId,
                filename: item.name,
                sourcePath: this.joinPath(source.path, item.name),
                targetPath: this.joinPath(target.path, item.name),
                size: item.size || 0,
                sourceIds: [sourceId, targetSourceId],
                sourcePane: sourceSnapshot,
                targetPane: targetSnapshot,
                item: { ...item },
            });
        }
        return this.drainQueuedServerTransfers();
    }

    async drainQueuedServerTransfers() {
        if (this.transferExecutionInProgress || this.isTransferring) return 'queued';
        this.transferExecutionInProgress = true;
        this.conflictAction = null;
        this.applyToAll = false;
        let currentBatchId = null;
        this.updateWorkspaceActions();
        try {
            while (true) {
                const pending = this.transferQueue.find(
                    transfer => transfer.status === 'pending'
                );
                if (!pending) return 'complete';
                if (pending.type !== 's2s-queued') return 'queued';
                if (pending.batchId !== currentBatchId) {
                    currentBatchId = pending.batchId;
                    this.conflictAction = null;
                    this.applyToAll = false;
                }
                pending.starting = true;
                this.renderTransferQueue();
                const outcome = await this.transferSSHtoSSH(
                    pending.sourcePath,
                    pending.sourcePane,
                    pending.targetPath,
                    pending.targetPane,
                    pending.item,
                    'error',
                    pending,
                );
                delete pending.starting;
                if (outcome === 'batch-cancelled') {
                    for (const transfer of this.transferQueue) {
                        if (
                            transfer.type === 's2s-queued'
                            && transfer.status === 'pending'
                            && transfer.batchId === pending.batchId
                        ) {
                            this.finalizeTransferById(transfer.id, 'cancelled');
                        }
                    }
                }
            }
        } finally {
            this.transferExecutionInProgress = false;
            this.updateWorkspaceActions();
            void this.processTransferQueue();
        }
    }

    async moveSelectedBetweenPanes(sourcePane, targetPane, selectedItems) {
        if (this.transferExecutionInProgress) return 'unavailable';
        const source = this.panes[sourcePane];
        const target = this.panes[targetPane];
        const sourceId = this.getPaneSourceId(source);
        if (
            !sourceId
            || sourceId !== this.getPaneSourceId(target)
            || source.path === target.path
        ) return 'unavailable';

        return this.moveItemsWithinSource(
            sourceId,
            source.path,
            target.path,
            selectedItems,
            [sourcePane, targetPane],
        );
    }

    async moveSelectedToDirectory(pane, targetIndex, selectedItems) {
        if (this.transferExecutionInProgress) return 'unavailable';
        const state = this.panes[pane];
        const directory = state?.files?.[targetIndex];
        const sourceId = this.getPaneSourceId(state);
        if (
            !sourceId
            || !directory?.is_dir
            || !this.sourceCan(state, 'rename')
            || !this.sourceCan(state, 'write')
            || !Array.isArray(selectedItems)
            || selectedItems.length === 0
        ) return 'unavailable';
        if (!this.validateTransferEntryNames([directory, ...selectedItems], sourceId)) return 'unavailable';
        if (selectedItems.some(item => item?.name === directory.name)) {
            this.showNotification(
                this.t(
                    'fm.workspace.cannotMoveIntoItself',
                    'A folder cannot be moved into itself.',
                ),
                'warning',
            );
            return 'unavailable';
        }

        return this.moveItemsWithinSource(
            sourceId,
            state.path,
            this.joinPath(state.path, directory.name),
            selectedItems,
            [pane],
        );
    }

    async moveItemsWithinSource(
        sourceId,
        sourcePath,
        targetPath,
        selectedItems,
        panesToRefresh,
    ) {
        if (
            this.transferExecutionInProgress
            || !sourceId
            || sourcePath === targetPath
            || !Array.isArray(selectedItems)
            || selectedItems.length === 0
        ) return 'unavailable';
        if (!this.validateTransferEntryNames(selectedItems, sourceId)) return 'unavailable';

        const retainedSourceIds = [sourceId];
        this.retainTransferSources(retainedSourceIds);
        this.transferExecutionInProgress = true;
        this.conflictAction = null;
        this.applyToAll = false;
        let outcome = 'complete';
        let movedCount = 0;
        let skippedCount = 0;
        let failedCount = 0;
        let failureMessage = null;
        try {
            this.updateWorkspaceActions();
            this.showNotification(
                this.t('fm.moveInProgress', 'Moving {count} item(s)...')
                    .replace('{count}', String(selectedItems.length)),
                'info',
            );
            for (const item of selectedItems) {
                const oldPath = this.joinPath(sourcePath, item.name);
                const newPath = this.joinPath(targetPath, item.name);
                const requestId = this.nextRequestId('workspace', 'move');
                const response = await new Promise(resolve => {
                    let settled = false;
                    const finish = value => {
                        if (settled) return;
                        settled = true;
                        clearTimeout(timeoutId);
                        resolve(value);
                    };
                    const timeoutId = setTimeout(
                        () => finish({ client_error: 'timeout' }),
                        this.moveAcknowledgementTimeoutMs || 10000,
                    );
                    try {
                        this.socket.emit('rename_file', {
                            source_id: sourceId,
                            old_path: oldPath,
                            new_path: newPath,
                            request_id: requestId,
                        }, acknowledgement => finish(acknowledgement));
                    } catch {
                        finish({ client_error: 'unavailable' });
                    }
                });
                const correlated = response
                    && response.source_id === sourceId
                    && response.request_id === requestId
                    && response.old_path === oldPath
                    && response.new_path === newPath;
                if (correlated && response.success) {
                    movedCount++;
                    continue;
                }
                if (correlated && response.code === 'CONFLICT') {
                    const action = await this.resolveUploadConflict(
                        { filename: item.name, remotePath: newPath, sourceId, size: item.is_dir ? undefined : item.size, modified: item.modified },
                        { allowReplace: false },
                    );
                    if (action === 'skip') {
                        skippedCount++;
                        continue;
                    }
                    outcome = 'cancelled';
                    break;
                }
                failureMessage = response?.client_error === 'timeout'
                    ? this.t(
                        'fm.moveTimeout',
                        'The move timed out before the server confirmed it. Refresh both folders before retrying.',
                    )
                    : response?.client_error === 'unavailable'
                        ? this.t(
                            'fm.moveUnavailable',
                            'The move request could not be sent. Check the connection and refresh both folders.',
                        )
                        : correlated && typeof response.error === 'string'
                            ? response.error
                            : this.t('fm.moveFailed', 'The item could not be moved.');
                failedCount++;
                outcome = 'error';
                break;
            }
        } finally {
            this.transferExecutionInProgress = false;
            try {
                this.updateWorkspaceActions();
                [...new Set(panesToRefresh)].forEach(pane => this.refreshPane(pane));
            } finally {
                this.releaseTransferSources(retainedSourceIds);
                this.flushPendingQuickDisconnects();
            }
        }
        const remainingCount = Math.max(
            0,
            selectedItems.length - movedCount - skippedCount - failedCount,
        );
        const summary = this.t(
            'fm.moveResultSummary',
            'Moved: {moved} · Skipped: {skipped} · Failed: {failed} · Not processed: {remaining}',
        )
            .replace('{moved}', String(movedCount))
            .replace('{skipped}', String(skippedCount))
            .replace('{failed}', String(failedCount))
            .replace('{remaining}', String(remainingCount));
        if (outcome === 'complete' && skippedCount === 0) {
            this.showNotification(
                this.t('fm.moveComplete', 'Move complete'),
                'success',
            );
        } else if (outcome === 'complete') {
            outcome = movedCount > 0 ? 'partial' : 'skipped';
            this.showNotification(
                `${this.t('fm.moveFinished', 'Move finished.')} ${summary}`,
                'warning',
            );
        } else if (outcome === 'cancelled') {
            this.showNotification(
                `${this.t('fm.moveCancelledResult', 'Move cancelled.')} ${summary}`,
                'warning',
            );
        } else if (outcome === 'error') {
            this.showNotification(`${failureMessage} ${summary}`, 'error');
        }
        return outcome;
    }

    async transferSSHtoSSH(
        sourcePath,
        sourcePane,
        targetPath,
        targetPane,
        item,
        conflictPolicy = 'error',
        queuedTransfer = null,
    ) {
        const sourceId = this.getPaneSourceId(sourcePane);
        const targetSourceId = this.getPaneSourceId(targetPane);
        const sourceIds = [sourceId, targetSourceId];

        if (sourceId === targetSourceId) {
            this.showNotification(this.t('fm.cannotTransferSameHost', 'Cannot transfer to same host. Use rename instead.'), 'warning');
            return;
        }

        if (!item.is_dir) {
            const preflight = this.knownTransferLimitFailure(
                'remote_transfer', item.size,
            );
            if (preflight) {
                const message = this.transferFailureMessage(
                    'LIMIT_EXCEEDED',
                    'The transfer exceeds the configured limit.',
                    preflight,
                );
                this.showNotification(
                    `${this.t('fm.transferFailed', 'Transfer failed')}: ${message}`,
                    'error',
                );
                if (queuedTransfer) {
                    this.finalizeTransferById(
                        queuedTransfer.id,
                        'error',
                        message,
                        'LIMIT_EXCEEDED',
                    );
                }
                return 'error';
            }
        }

        if (!queuedTransfer) this.retainTransferSources(sourceIds);
        const requestId = this.nextRequestId('workspace', 'remote-transfer');
        this.pendingS2SRequests ||= new Map();
        this.pendingS2SRequests.set(requestId, {
            sourceId,
            destinationSourceId: targetSourceId,
        });

        const acknowledgement = await new Promise(resolve => {
            this.s2sAcknowledgementWaiters ||= new Map();
            let settled = false;
            const timer = setTimeout(() => this.interruptS2STransfers(), 15000);
            timer?.unref?.();
            const finish = response => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                this.s2sAcknowledgementWaiters.delete(requestId);
                resolve(response);
            };
            this.s2sAcknowledgementWaiters.set(requestId, finish);
            this.socket.emit('transfer_server_to_server', {
                source_id: sourceId,
                source_path: sourcePath,
                destination_source_id: targetSourceId,
                dest_path: targetPath,
                is_dir: item.is_dir,
                conflict_policy: conflictPolicy,
                request_id: requestId,
            }, finish);
        });
        if (!acknowledgement || !acknowledgement.success
                || !this.matchesS2SResponse(acknowledgement)) {
            this.pendingS2SRequests.delete(requestId);
            const message = this.transferFailureMessage(
                acknowledgement?.error_code,
                acknowledgement?.error,
                { ...acknowledgement, copy: true },
            );
            if (queuedTransfer) {
                this.finalizeTransferById(
                    queuedTransfer.id,
                    'error',
                    message,
                    acknowledgement?.error_code,
                    acknowledgement?.retryable,
                    acknowledgement?.reason,
                );
            } else {
                this.releaseTransferSources(sourceIds);
                this.flushPendingQuickDisconnects();
            }
            this.showNotification(
                `${this.t('fm.transferFailed', 'Transfer failed')}: ${message}`,
                'error',
            );
            return 'error';
        }
        const transferId = acknowledgement.transfer_id;
        const terminal = this.waitForS2STerminal(transferId);
        this.pendingS2SRequests.delete(requestId);

        if (queuedTransfer) {
            this.activeTransfers.delete(queuedTransfer.id);
            queuedTransfer.id = transferId;
            queuedTransfer.type = 's2s';
            queuedTransfer.requestId = requestId;
            queuedTransfer.status = 'active';
            delete queuedTransfer.starting;
            this.activeTransfers.set(transferId, queuedTransfer);
            this.isTransferring = true;
            this.renderTransferQueue();
        } else {
            this.queueTransfer({
                id: transferId,
                type: 's2s',
                filename: item.name,
                sourcePath: sourcePath,
                targetPath: targetPath,
                sourcePane: {source: {...sourcePane.source}},
                targetPane: {source: {...targetPane.source}},
                size: item.size || 0,
                sourceIds,
                requestId,
                sourcesRetained: true,
            });
        }
        const earlyTerminal = this.s2sEarlyTerminals?.get(transferId);
        if (earlyTerminal) {
            this.s2sEarlyTerminals.delete(transferId);
            this.finalizeTransferById(
                transferId,
                earlyTerminal.status,
                earlyTerminal.error,
                earlyTerminal.errorCode,
                earlyTerminal.retryable,
                earlyTerminal.reason,
            );
        }
        if (queuedTransfer?.cancelRequested
                && queuedTransfer.status === 'active') {
            this.requestS2SCancellation(queuedTransfer);
        }
        const status = await terminal;
        const completedTransfer = this.transferQueue?.find(
            transfer => transfer.id === transferId
        );
        if (
            status === 'error'
            && completedTransfer?.errorCode === 'CONFLICT'
            && completedTransfer.reason !== 'case_collision'
            && conflictPolicy === 'error'
        ) {
            const action = await this.resolveUploadConflict({
                filename: item.name,
                remotePath: targetPath,
                sourceId: targetSourceId,
                size: item.is_dir ? undefined : item.size,
                modified: item.modified,
            });
            if (action === 'replace') {
                this.activeTransfers.delete(transferId);
                if (queuedTransfer) {
                    queuedTransfer.id = this.nextRequestId(
                        'queue', 'remote-transfer'
                    );
                    queuedTransfer.type = 's2s-queued';
                    queuedTransfer.status = 'pending';
                    queuedTransfer.progress = 0;
                    delete queuedTransfer.error;
                    delete queuedTransfer.errorCode;
                    delete queuedTransfer.retryable;
                    this.retainTransferSources(sourceIds);
                    queuedTransfer.starting = true;
                    this.renderTransferQueue();
                    return this.transferSSHtoSSH(
                        sourcePath,
                        sourcePane,
                        targetPath,
                        targetPane,
                        item,
                        'replace',
                        queuedTransfer,
                    );
                }
                this.transferQueue = this.transferQueue.filter(
                    transfer => transfer.id !== transferId
                );
                this.renderTransferQueue();
                return this.transferSSHtoSSH(
                    sourcePath,
                    sourcePane,
                    targetPath,
                    targetPane,
                    item,
                    'replace',
                );
            }
            completedTransfer.status = action === 'skip' ? 'skipped' : 'cancelled';
            completedTransfer.error = null;
            completedTransfer.errorCode = null;
            completedTransfer.retryable = false;
            this.renderTransferQueue();
            return action === 'cancel' && queuedTransfer?.batchId
                ? 'batch-cancelled'
                : completedTransfer.status;
        }
        return status;
    }

    handleDrop(e, targetPane) {
        if (this.displayMode === 'embedded' && this.embeddedRecovery) return;
        if (this.fileOperationBlocked()) {
            this.clearInternalDragState();
            return;
        }
        const files = e.dataTransfer.files;
        const items = e.dataTransfer.items;
        const target = this.panes[targetPane];

        if (this.dragSource && this.dragSource !== targetPane && this.draggedItems.length > 0) {
            this.activePane = this.dragSource;
            this.executeTransfer();
            this.clearInternalDragState();
            return;
        }

        if (this.sourceCan(target, 'write')) {
            const sourceId = this.getPaneSourceId(target);
            if (!sourceId) {
                this.showNotification(this.t('fm.noActiveSession', 'No active SSH session'), 'error');
                return;
            }

            if (items && items.length > 0) {
                const entries = Array.from(items)
                    .filter(item => item.kind === 'file')
                    .map(item => item.webkitGetAsEntry())
                    .filter(entry => entry !== null);

                if (entries.length > 0) {
                    this.uploadDesktopItemsToSSH(entries, target);
                } else if (files && files.length > 0) {
                    this.uploadDesktopFilesToSSH(Array.from(files), target);
                }
            } else if (files && files.length > 0) {
                this.uploadDesktopFilesToSSH(Array.from(files), target);
            }
        } else {
            this.showNotification(this.t('fm.selectSourceFirst', 'Please select a source first'), 'warning');
        }

        this.clearInternalDragState();
    }

    async uploadDesktopItemsToSSH(entries, targetPane) {
        await window.FileBatchOperations.uploadEntries(this, entries, targetPane);
    }

    uploadSingleFileToSSH(file, basePath, sourceId, batchId = null) {
        const remotePath = this.joinPath(basePath, file.name);
        const transferId = this.getTransferClient().uploadFile(
            file, remotePath, sourceId, this.uploadConflictOptions(),
        );
        this.queueTransfer({
            id: transferId,
            type: 'upload', filename: file.name, targetPath: remotePath,
            size: file.size,
            sourceId,
            batchId: batchId
        });
    }

    async readAllDirectoryEntries(directoryEntry) {
        const reader = directoryEntry.createReader();
        const entries = [];
        while (true) {
            const page = await new Promise((resolve, reject) => {
                reader.readEntries(resolve, reject);
            });
            if (!page || page.length === 0) return entries;
            entries.push(...page);
        }
    }

    async uploadDesktopFilesToSSH(files, targetPane) {
        const sourceId = this.getPaneSourceId(targetPane);
        const batch = this.startUploadBatch(files.length, sourceId, targetPane);

        for (const file of files) {
            this.uploadSingleFileToSSH(file, targetPane.path, sourceId, batch.id);
        }
    }

    startUploadBatch(total, sourceId, destinationState = null) {
        if (!Number.isInteger(total) || total <= 0) {
            return {
                id: null, total: 0, completed: 0, sourceId, destinationState,
            };
        }
        if (!this.uploadBatches) this.uploadBatches = new Map();
        const batch = {
            id: `batch_${Date.now()}_${Math.random().toString(36).slice(2, 11)}`,
            total: total,
            completed: 0,
            succeeded: 0,
            failed: 0,
            cancelled: 0,
            sourceId,
            destinationState,
        };
        this.conflictAction = null;
        this.applyToAll = false;
        this.uploadBatches.set(batch.id, batch);
        this.currentUploadBatch = batch;
        window._currentUploadBatchId = batch.id;
        this.showUploadProgress(batch);
        return batch;
    }

    recordUploadTerminal(transfer, status) {
        if (transfer.type !== 'upload' || transfer.uploadTerminalRecorded) return;
        transfer.uploadTerminalRecorded = true;

        const batch = transfer.batchId && this.uploadBatches
            ? this.uploadBatches.get(transfer.batchId)
            : null;
        if (!batch) {
            this.scheduleUploadRefresh(transfer.sourceId);
            return;
        }

        batch.completed++;
        if (status === 'complete') batch.succeeded++;
        else if (status === 'cancelled' || status === 'skipped') batch.cancelled++;
        else {
            batch.failed++;
            // The cause of the first failure goes into the summary, so it
            // is seen without opening the transfer panel.
            if (!batch.firstError && typeof transfer.error === 'string' && transfer.error) {
                batch.firstError = transfer.error;
            }
        }

        if (this.currentUploadBatch?.id === batch.id) {
            this.showUploadProgress(batch);
        }
        if (batch.completed < batch.total) return;

        this.uploadBatches.delete(batch.id);
        if (this.currentUploadBatch?.id === batch.id) {
            this.showUploadComplete(batch);
            this.currentUploadBatch = null;
            window._currentUploadBatchId = null;
        }
        this.scheduleUploadRefresh(batch.sourceId, batch.destinationState);
    }

    scheduleUploadRefresh(sourceId, destinationState = null) {
        if (!sourceId) return;
        const entry = this.findPaneStateEntry(sourceId, destinationState);
        if (!entry) return;
        if (!this.uploadRefreshes) this.uploadRefreshes = new Map();
        const key = entry.state;
        if (this.uploadRefreshes.has(key)) return;

        const scheduled = Promise.resolve().then(() => {
            this.uploadRefreshes.delete(key);
            const currentEntry = this.findPaneStateEntry(sourceId, entry.state);
            if (!currentEntry) return;
            if (currentEntry.visible) return this.refreshPane(currentEntry.pane);
            currentEntry.state.autoHomeEligible = false;
            return this.requestDirectoryForState(
                currentEntry.pane,
                currentEntry.state,
                currentEntry.state.path,
            );
        }).catch(() => {
            console.error('[FM] Failed to refresh upload destination');
        });
        this.uploadRefreshes.set(key, scheduled);
    }

    findPaneStateEntry(sourceId, destinationState = null) {
        return this.getPaneStateEntries().find(({ state }) => (
            (!destinationState || state === destinationState)
            && this.getPaneSourceId(state) === sourceId
        )) || null;
    }

    canDropDraggedItemsOnDirectory(pane, index) {
        const state = this.panes?.[pane];
        const directory = state?.files?.[index];
        if (
            this.transferExecutionInProgress
            || this.dragSource !== pane
            || !directory?.is_dir
            || this.draggedItems.length === 0
            || !this.sourceCan(state, 'rename')
            || !this.sourceCan(state, 'write')
        ) return false;
        return !this.draggedItems.some(item => item?.name === directory.name);
    }

    canStartSamePaneMove(pane) {
        const state = this.panes?.[pane];
        return Boolean(
            !this.transferExecutionInProgress
            && this.getPaneSourceId(state)
            && !state.loading
            && !state.error
            && typeof state.path === 'string'
            && this.sourceCan(state, 'rename')
            && this.sourceCan(state, 'write'),
        );
    }

    setupDirectoryDropTarget(element, pane, index) {
        element.addEventListener('dragover', event => {
            if (!this.canDropDraggedItemsOnDirectory(pane, index)) return;
            event.preventDefault();
            event.stopPropagation();
            if (event.dataTransfer) event.dataTransfer.dropEffect = 'move';
            element.classList.add('fm-directory-drop-target');
        });
        element.addEventListener('dragleave', event => {
            if (!element.contains(event.relatedTarget)) {
                element.classList.remove('fm-directory-drop-target');
            }
        });
        element.addEventListener('drop', event => {
            if (!this.canDropDraggedItemsOnDirectory(pane, index)) return;
            event.preventDefault();
            event.stopPropagation();
            element.classList.remove('fm-directory-drop-target');
            this.handleDirectoryDrop(pane, index);
        });
    }

    clearInternalDragState() {
        if (typeof document !== 'undefined' && document.querySelectorAll) {
            document.querySelectorAll('.fm-directory-drop-target').forEach(element => {
                element.classList.remove('fm-directory-drop-target');
            });
        }
        this.draggedItems = [];
        this.dragSource = null;
    }

    handleDirectoryDrop(pane, index) {
        const items = [...this.draggedItems];
        this.clearInternalDragState();
        return this.moveSelectedToDirectory(pane, index, items);
    }

    handleDragStart(e, pane, index) {
        this.dragSource = pane;
        const state = this.panes[pane];

        if (!state.selected.has(index)) {
            state.selected.clear();
            state.selected.add(index);
            this.updateSelectionVisual(pane);
        }

        this.draggedItems = Array.from(state.selected).map(i => state.files[i]).filter(f => f);
        const targetPane = pane === 'left' ? 'right' : 'left';
        const operation = this.workspaceOperationBetweenPanes(pane, targetPane);
        const samePaneMove = this.draggedItems.length > 0
            && this.canStartSamePaneMove(pane);
        e.dataTransfer.effectAllowed = samePaneMove && operation === 'copy'
            ? 'copyMove'
            : samePaneMove || operation === 'move'
                ? 'move'
                : operation === 'copy' ? 'copy' : 'none';
        e.dataTransfer.setData('text/plain', this.draggedItems.map(f => f.name).join(', '));
    }

    queueTransfer(transfer) {
        if (!transfer.id) {
            transfer.id = Date.now() + Math.random();
        }
        if (transfer.type === 'upload') {
            if (!Object.hasOwn(transfer, 'sourceId')) transfer.sourceId = null;
            if (!Object.hasOwn(transfer, 'batchId')) transfer.batchId = null;
        }
        const sourcesRetained = transfer.sourcesRetained === true;
        delete transfer.sourcesRetained;
        transfer.sourceIds = this.getTransferSourceIds(transfer);
        transfer.endpoints = this.describeTransferEndpoints(transfer);
        if (!sourcesRetained) this.retainTransferSources(transfer.sourceIds);
        transfer.status = 'pending';
        transfer.progress = 0;
        this.transferQueue.push(transfer);
        this.renderTransferQueue();
        if (transfer.type !== 's2s-queued') this.processTransferQueue();
    }

    async processTransferQueue() {
        if (this.isTransferring || this.transferExecutionInProgress) return;

        const pending = this.transferQueue.find(t => t.status === 'pending');
        if (!pending) return;
        if (pending.type === 's2s-queued') {
            return this.drainQueuedServerTransfers();
        }

        this.isTransferring = true;
        pending.status = 'active';
        this.renderTransferQueue();

        if (pending.type === 's2s') {
            this.activeTransfers.set(pending.id, pending);
            return;
        }

        this.activeTransfers.set(pending.id, pending);
    }

    updateTransferProgress(data) {
        this.s2sTerminalHeartbeats?.get(data.transfer_id)?.();
        const transfer = this.transferQueue.find(t =>
            t.status === 'active' &&
            t.id === data.transfer_id
        );

        if (transfer) {
            transfer.progress = Math.min(100, Math.max(0, Number(data.percent) || 0));
            this.renderTransferQueue();
        }
    }

    updateTransferById(data) {
        const transfer = this.transferQueue.find(t => t.id === data.transferId);
        if (!transfer) return;
        transfer.transferred = data.transferred || 0;
        transfer.total = data.total || transfer.size || 0;
        transfer.progress = Math.min(100, Math.max(0, Number(data.percent) || 0));
        this.renderTransferQueue();
    }

    completeS2STransfer(data) {
        this.finalizeOrBufferS2STerminal(data.transfer_id, 'complete');
    }

    // notifyS2SFailure shows the failure of a copy with the text of its
    // queue row. A conflict without a reason asks what to do instead, and
    // a cancel says nothing.
    notifyS2SFailure(data) {
        if (data.error_code === 'CANCELLED'
                || (data.error_code === 'CONFLICT' && data.reason !== 'case_collision')) {
            return;
        }
        const message = this.transferFailureMessage(data.error_code, data.error, { ...data, copy: true });
        this.showNotification(`${this.t('fm.transferFailed', 'Transfer failed')}: ${message}`, 'error');
    }

    failS2STransfer(data) {
        const message = this.transferFailureMessage(
            data.error_code,
            data.error,
            { ...data, copy: true },
        );
        this.finalizeOrBufferS2STerminal(
            data.transfer_id,
            data.error_code === 'CANCELLED' ? 'cancelled' : 'error',
            message,
            data.error_code,
            data.retryable,
            data.reason,
        );
    }

    finalizeOrBufferS2STerminal(
        transferId,
        status,
        error = null,
        errorCode = null,
        retryable = false,
        reason = null,
    ) {
        const transfer = this.transferQueue?.find(item => item.id === transferId);
        if (transfer) {
            this.finalizeTransferById(
                transferId, status, error, errorCode, retryable, reason
            );
            return;
        }
        if (!this.s2sEarlyTerminals) this.s2sEarlyTerminals = new Map();
        this.s2sEarlyTerminals.set(transferId, {
            status: status,
            error: error,
            errorCode: errorCode,
            retryable: retryable === true,
            reason: reason,
        });
    }

    waitForS2STerminal(transferId) {
        const transfer = this.transferQueue?.find(item => item.id === transferId);
        if (transfer && ['complete', 'error', 'cancelled'].includes(transfer.status)) {
            return Promise.resolve(transfer.status);
        }
        if (!this.s2sTerminalWaiters) this.s2sTerminalWaiters = new Map();
        this.s2sTerminalHeartbeats ||= new Map();
        return new Promise(resolve => {
            let timer;
            const heartbeat = () => {
                clearTimeout(timer);
                timer = setTimeout(() => this.interruptS2STransfers(), 120000);
                timer?.unref?.();
            };
            this.s2sTerminalHeartbeats.set(transferId, heartbeat);
            this.s2sTerminalWaiters.set(transferId, status => {
                clearTimeout(timer);
                this.s2sTerminalHeartbeats.delete(transferId);
                resolve(status);
            });
            heartbeat();
        });
    }

    interruptS2STransfers() {
        if (!(this.s2sAcknowledgementWaiters?.size || this.s2sTerminalWaiters?.size)) return;
        const errorCode = 'OUTCOME_UNKNOWN';
        const message = this.transferFailureMessage(errorCode);
        if (document.getElementById('fmQueue')?.classList.contains('collapsed')) this.toggleQueue();
        // Stop queued writes before settling the active promise. An unconfirmed
        // operation may already have changed the destination; never retry it.
        for (const transfer of this.transferQueue || []) {
            if (transfer.type === 's2s-queued' && transfer.status === 'pending' && !transfer.starting) {
                this.finalizeTransferById(transfer.id, 'cancelled');
            }
        }
        for (const finish of this.s2sAcknowledgementWaiters?.values() || []) {
            finish({success: false, error_code: errorCode, error: message, retryable: false});
        }
        for (const id of [...(this.s2sTerminalWaiters?.keys() || [])]) {
            this.finalizeTransferById(id, 'error', message, errorCode, false);
            this.resolveS2STerminal(id, 'error');
        }
    }

    resolveS2STerminal(transferId, status) {
        const resolve = this.s2sTerminalWaiters?.get(transferId);
        if (!resolve) return;
        this.s2sTerminalWaiters.delete(transferId);
        resolve(status);
    }

    completeTransferById(transferId) {
        this.finalizeTransferById(transferId, 'complete');
    }

    // A UI hint only; the server enforces every admin permission.
    currentUserIsAdmin() {
        return document.querySelector?.('meta[name="current-user-admin"]')?.content === 'true';
    }

    transferFailureMessage(errorCode, fallback = null, details = {}) {
        const messages = {
            PERMISSION_DENIED: 'Permission denied for this file operation.',
            CONFLICT: 'A file or folder already exists at the destination.',
            NOT_FOUND: 'The requested file or folder was not found.',
            SHARE_UNAVAILABLE: 'The SMB share is unavailable.',
            TIMEOUT: 'The file operation timed out.',
            SOURCE_UNAVAILABLE: 'The file source is no longer available. Reconnect and try again.',
            SOURCE_CHANGED: 'The source changed during the transfer. Try again.',
            LIMIT_EXCEEDED: 'The transfer exceeds the configured limit.',
            CANCELLED: 'The transfer was cancelled.',
            ATOMIC_REPLACE_UNAVAILABLE: 'Safe overwrite is unavailable for this destination.',
            TRANSFER_UNAVAILABLE: 'The transfer could not be completed.',
            OUTCOME_UNKNOWN: 'The transfer result could not be confirmed. Reconnect and inspect the destination before starting another copy. Queued copies were stopped.',
        };
        const code = Object.hasOwn(messages, errorCode)
            ? errorCode
            : 'TRANSFER_UNAVAILABLE';
        const limitKind = details?.limit_kind ?? details?.limitKind;
        const limitBytes = details?.limit_bytes ?? details?.limitBytes;
        const actualBytes = details?.actual_bytes ?? details?.actualBytes;
        if (
            code === 'LIMIT_EXCEEDED'
            && ['upload', 'download', 'archive', 'remote_transfer'].includes(limitKind)
            && Number.isSafeInteger(limitBytes)
            && limitBytes >= 0
            && Number.isSafeInteger(actualBytes)
            && actualBytes >= 0
        ) {
            const template = this.t(
                'transfer.limit.message',
                '{actual} exceeds the {limit} {kind} limit.',
            );
            const kind = this.t(
                `transfer.limit.kind.${limitKind}`,
                {
                    upload: 'upload',
                    download: 'download',
                    archive: 'folder download',
                    remote_transfer: 'server-to-server transfer',
                }[limitKind],
            );
            return template
                .replace('{actual}', this.formatTransferMiB(actualBytes))
                .replace('{limit}', this.formatTransferMiB(limitBytes))
                .replace('{kind}', kind);
        }
        const copyReasons = SFTPFileManager.COPY_REASON_TEXT;
        const reasons = details?.copy === true && Object.hasOwn(copyReasons, details?.reason ?? '')
            ? copyReasons
            : SFTPFileManager.TRANSFER_REASON_TEXT;
        const reason = Object.hasOwn(reasons, details?.reason ?? '') ? reasons[details.reason] : null;
        // A copy refused for names that differ only in case is a conflict.
        const reasonCodes = details?.reason === 'case_collision'
            ? ['CONFLICT']
            : ['TRANSFER_UNAVAILABLE', 'PERMISSION_DENIED'];
        const linkPath = details?.link_path ?? details?.linkPath;
        if (code === 'TRANSFER_UNAVAILABLE' && details?.reason === 'name_refused' && typeof linkPath === 'string' && linkPath) {
            return this.t(
                'transfer.error.nameRefused',
                'The destination does not accept the name "{path}" (for example a colon, * or ? on an SMB share). Nothing was copied. Rename it and try again.',
            ).replace('{path}', () => linkPath);
        }
        if (reason && reasonCodes.includes(code)) {
            return this.t(reason[0], reason[1]);
        }
        if (code === 'TRANSFER_UNAVAILABLE' && typeof linkPath === 'string' && linkPath && details?.reason === 'special_file') {
            return this.t(
                'transfer.error.special',
                'Folder downloads include only regular files and folders. "{path}" is a pipe, socket or device; move it out and try again.',
            ).replace('{path}', () => linkPath);
        }
        if (code === 'TRANSFER_UNAVAILABLE' && typeof linkPath === 'string' && linkPath) {
            return this.t(
                'transfer.error.link',
                'Folder downloads do not include symbolic links. Remove or move "{path}" and try again.',
            ).replace('{path}', () => linkPath);
        }
        return this.t(`transfer.error.${code}`, fallback || messages[code]);
    }

    formatTransferMiB(bytes) {
        const mib = bytes / (1024 * 1024);
        const rounded = Number.isInteger(mib)
            ? String(mib)
            : String(Math.round(mib * 10) / 10);
        return `${rounded} MiB`;
    }

    knownTransferLimitFailure(kind, actualBytes) {
        const key = {
            upload: 'uploadBytes',
            download: 'downloadBytes',
            archive: 'archiveBytes',
            remote_transfer: 'remoteTransferBytes',
        }[kind];
        const limits = typeof window !== 'undefined'
            ? window.WEBSSH_TRANSFER_LIMITS
            : null;
        const limitBytes = key ? limits?.[key] : null;
        if (
            !Number.isSafeInteger(actualBytes)
            || actualBytes < 0
            || !Number.isSafeInteger(limitBytes)
            || limitBytes < 0
            || actualBytes <= limitBytes
        ) return null;
        return {
            limit_kind: kind,
            limit_bytes: limitBytes,
            actual_bytes: actualBytes,
        };
    }

    failTransferById(
        transferId,
        error,
        errorCode = null,
        retryable = false,
        limitKind = null,
        limitBytes = null,
        actualBytes = null,
        linkPath = null,
        reason = null,
    ) {
        const displayError = errorCode
            ? this.transferFailureMessage(errorCode, error, {
                limitKind, limitBytes, actualBytes, linkPath, reason,
            })
            : error === 'Transfer unavailable'
                ? this.t('fm.transferUnavailable', 'Transfer unavailable')
                : error;
        if (errorCode) {
            this.finalizeTransferById(
                transferId,
                'error',
                displayError,
                errorCode,
                retryable,
                reason,
            );
        } else {
            this.finalizeTransferById(transferId, 'error', displayError);
        }
    }

    cancelTransferById(transferId) {
        this.finalizeTransferById(transferId, 'cancelled');
    }

    skipTransferById(transferId) {
        this.finalizeTransferById(transferId, 'skipped');
    }

    cancelQueuedTransfer(transferId) {
        const transfer = this.transferQueue.find(t => String(t.id) === transferId);
        if (!transfer || !['pending', 'active'].includes(transfer.status)) return;
        if (transfer.type === 's2s-queued') {
            if (transfer.starting) {
                transfer.cancelRequested = true;
                transfer.status = 'cancelling';
                this.renderTransferQueue();
            } else {
                this.finalizeTransferById(transfer.id, 'cancelled');
            }
            return;
        }
        if (transfer.type === 's2s') {
            this.requestS2SCancellation(transfer);
            return;
        }
        this.getTransferClient().cancelTransfer(transfer.id);
    }

    requestS2SCancellation(transfer) {
        transfer.cancelWasActive = transfer.status === 'active';
        transfer.status = 'cancelling';
        this.renderTransferQueue();
        this.socket.emit('cancel_transfer', {
            transfer_id: transfer.id
        }, acknowledgement => {
            if (
                acknowledgement?.success === true
                && acknowledgement.state === 'cancelled'
            ) {
                this.cancelTransferById(transfer.id);
            } else if (acknowledgement?.state === 'unavailable') {
                this.failTransferById(
                    transfer.id,
                    this.t(
                        'fm.cancelUnavailable',
                        'Cancellation could not be confirmed. Refresh the destination before retrying.',
                    ),
                    'TRANSFER_UNAVAILABLE',
                );
            }
        });
    }

    finalizeTransferById(
        transferId,
        status,
        error = null,
        errorCode = null,
        retryable = false,
        reason = null,
    ) {
        const transfer = this.transferQueue.find(t => t.id === transferId);
        if (!transfer) return;
        if (['complete', 'error', 'cancelled', 'skipped'].includes(transfer.status)) return;

        const wasActive = transfer.status === 'active'
            || (transfer.status === 'cancelling' && transfer.cancelWasActive === true);
        transfer.status = status;
        if (status === 'complete') {
            transfer.progress = 100;
        } else if (error) {
            transfer.error = error;
            transfer.errorCode = errorCode;
            transfer.retryable = retryable === true;
            transfer.reason = Object.hasOwn(SFTPFileManager.TRANSFER_REASON_TEXT, reason)
                || Object.hasOwn(SFTPFileManager.COPY_REASON_TEXT, reason) ? reason : null;
        }
        this.activeTransfers.delete(transfer.id);
        this.recordUploadTerminal(transfer, status);
        this.releaseTransferSources(this.getTransferSourceIds(transfer));
        if (transfer.type === 's2s') {
            this.resolveS2STerminal(transfer.id, status);
        }
        if (wasActive) {
            this.isTransferring = this.activeTransfers.size > 0;
            if (!this.isTransferring && !this.transferExecutionInProgress) {
                setTimeout(() => this.processTransferQueue(), 100);
            }
        }
        this.renderTransferQueue();
        this.flushPendingQuickDisconnects();
    }

    downloadSelected() {
        if (this.fileOperationBlocked()) return;
        const state = this.panes[this.activePane];

        if (state.selected.size === 0) {
            this.showNotification(this.t('fm.noItemsSelected', 'No items selected'), 'warning');
            return;
        }

        if (!this.sourceCan(state, 'read')) {
            this.showNotification(this.t('fm.downloadUnavailable', 'Download is unavailable for this source'), 'warning');
            return;
        }

        const sourceId = this.getPaneSourceId(state);
        const items = Array.from(state.selected).map(i => state.files[i]).filter(f => f);
        if (!this.validateTransferEntryNames(items, sourceId)) return;

        this.showNotification(`${this.t('fm.downloading', 'Downloading')} ${items.length} ${this.t('fm.items', 'item(s)')}...`, 'info');

        for (const item of items) {
            const filePath = this.joinPath(state.path, item.name);
            if (item.is_dir) {
                this.downloadFolderToBrowser(sourceId, filePath, item.name);
            } else {
                this.downloadFileToBrowser(
                    sourceId, filePath, item.name, item.size,
                );
            }
        }
    }

    downloadFileToBrowser(sourceId, remotePath, filename, size = 0) {
        this.showNotification(`${this.t('fm.downloading', 'Downloading')}: ${filename}...`, 'info');

        const transferId = this.getTransferClient().downloadFile(
            remotePath, sourceId, { size },
        );
        this.queueTransfer({
            id: transferId,
            type: 'download',
            filename: filename,
            sourcePath: remotePath,
            size,
            sourceId,
        });

    }

    downloadFolderToBrowser(sourceId, remotePath, folderName) {
        this.showNotification(`${this.t('fm.downloadingFolder', 'Downloading folder')}: ${folderName}...`, 'info');

        const transferId = this.getTransferClient().downloadFolder(remotePath, sourceId);
        this.queueTransfer({
            id: transferId,
            type: 'download',
            filename: `${folderName}.zip`,
            folderName,
            sourcePath: remotePath,
            size: 0,
            sourceId,
        });
    }

    getTransferClient() {
        if (!this.transferClient) {
            this.transferClient = this.createTransferClient
                ? this.createTransferClient()
                : BinaryTransferClient.forSocket(this.socket);
            this.transferClient.on('progress', data => this.updateTransferById(data));
            this.transferClient.on('complete', data => this.completeTransferById(data.transferId));
            this.transferClient.on('error', data => this.failTransferById(
                data.transferId,
                data.error,
                data.errorCode,
                data.retryable,
                data.limitKind,
                data.limitBytes,
                data.actualBytes,
                data.linkPath,
                data.reason,
            ));
            this.transferClient.on('cancelling', data => {
                const transfer = this.transferQueue.find(t => t.id === data.transferId);
                if (!transfer || transfer.status !== 'active') return;
                transfer.cancelWasActive = true;
                transfer.status = 'cancelling';
                this.renderTransferQueue();
            });
            this.transferClient.on('cancel', data => this.cancelTransferById(data.transferId));
            this.transferClient.on('skip', data => this.skipTransferById(data.transferId));
        }
        return this.transferClient;
    }

    getTransferRecovery(transfer) {
        if (transfer?.status !== 'error') return null;
        if (transfer.errorCode === 'SOURCE_UNAVAILABLE') {
            return this.displayMode === 'embedded' ? null : 'reconnect';
        }
        if (transfer.type !== 'download' || transfer.retryable !== true || !transfer.sourcePath) return null;
        const entry = this.findPaneStateEntry(transfer.sourceId);
        return entry && this.sourceCan(entry.state, 'read') ? 'download' : null;
    }

    recoverTransfer(id) {
        const transfer = this.transferQueue.find(item => String(item.id) === String(id));
        const recovery = this.getTransferRecovery(transfer);
        if (recovery === 'reconnect') {
            this.openSourceLauncher(this.activePane);
        } else if (recovery === 'download') {
            transfer.retryable = false;
            if (transfer.folderName) {
                this.downloadFolderToBrowser(transfer.sourceId, transfer.sourcePath, transfer.folderName);
            } else {
                this.downloadFileToBrowser(transfer.sourceId, transfer.sourcePath, transfer.filename, transfer.size);
            }
            this.renderTransferQueue();
        }
    }

    getTransferQueueSummary() {
        const active = this.transferQueue.filter(item => ['pending', 'active', 'cancelling'].includes(item.status)).length;
        const failed = this.transferQueue.filter(item => item.status === 'error' && item.errorCode !== 'OUTCOME_UNKNOWN').length;
        const unconfirmed = this.transferQueue.filter(item => item.status === 'error' && item.errorCode === 'OUTCOME_UNKNOWN').length;
        const total = this.transferQueue.length;
        const text = active || failed || unconfirmed
            ? [this.t('fm.activeTransfers', '{count} active').replace('{count}', String(active)),
                unconfirmed ? `${unconfirmed} ${this.t('transfer.unconfirmed', 'Unconfirmed')}` : '',
                failed ? this.t('fm.failedTransfers', '{count} failed').replace('{count}', String(failed)) : ''].filter(Boolean).join(' · ')
            : total === 1 ? this.t('fm.transferHistoryCountOne', '{count} previous transfer').replace('{count}', '1')
            : total ? this.t('fm.transferHistoryCount', '{count} previous transfers').replace('{count}', String(total))
            : this.t('fm.noTransfers', 'No transfers');
        return {active, failed, unconfirmed, total, text};
    }

    describeTransferEndpoints(transfer) {
        if (transfer.endpoints) return transfer.endpoints;
        const browser = this.t('trustFiles.browser', 'This browser');
        const endpoint = (id, pane, path) => {
            const source = pane?.source || (id ? this.findPaneStateEntry(id)?.state?.source : null);
            const label = source?.endpoint || source?.label || this.t('trustFiles.remote', 'Remote source');
            return [label, path].filter(Boolean).join(' · ');
        };
        if (transfer.type === 'upload') return {
            source: `${browser} · ${transfer.filename}`,
            destination: endpoint(transfer.sourceId, transfer.targetPane, transfer.targetPath)
        };
        if (transfer.type === 'download') return {
            source: endpoint(transfer.sourceId, transfer.sourcePane, transfer.sourcePath),
            destination: `${browser} · ${transfer.filename}`
        };
        return {
            source: endpoint(transfer.sourceIds?.[0], transfer.sourcePane, transfer.sourcePath),
            destination: endpoint(transfer.sourceIds?.[1], transfer.targetPane, transfer.targetPath)
        };
    }

    getTransferQueuePage() {
        const active = item => ['pending', 'active', 'cancelling'].includes(item.status);
        const filter = this.transferQueueFilter || 'all';
        const ordered = this.transferQueue.filter(item => filter === 'active' ? active(item)
            : filter === 'error' ? item.status === 'error'
                : filter === 'history' ? !active(item) && item.status !== 'error' : true);
        if (filter === 'all') {
            // Stable order keeps pending cancellation and failed outcomes ahead
            // of completed history, even when new transfers keep arriving.
            ordered.sort((a, b) => (active(a) ? 0 : a.status === 'error' ? 1 : 2)
                - (active(b) ? 0 : b.status === 'error' ? 1 : 2));
        }
        const pages = Math.max(1, Math.ceil(ordered.length / 20));
        const page = Math.max(0, Math.min(pages - 1, this.transferQueuePage || 0));
        this.transferQueuePage = page;
        return {entries: ordered.slice(page * 20, (page + 1) * 20), total: ordered.length, page, pages};
    }

    renderTransferQueue() {
        window.dispatchEvent?.(new CustomEvent('file-transfer-queue-change'));
        const container = document.getElementById('fmQueueList');
        const badge = document.getElementById('fmQueueBadge');
        const queue = document.getElementById('fmQueue');
        if (!container || !badge) return;
        const page = this.getTransferQueuePage();
        const pageLabel = document.getElementById('fmQueuePage');
        if (pageLabel) pageLabel.textContent = `${page.page + 1} / ${page.pages} · ${page.total}`;
        const previous = document.getElementById('fmQueuePrevious');
        const next = document.getElementById('fmQueueNext');
        if (previous) previous.disabled = page.page === 0;
        if (next) next.disabled = page.page + 1 >= page.pages;
        const summary = this.getTransferQueueSummary();
        const summaryElement = document.getElementById('fmQueueSummary');
        if (summaryElement && summaryElement.textContent !== summary.text) summaryElement.textContent = summary.text;
        queue?.classList?.toggle('has-transfer-errors', summary.failed > 0 || summary.unconfirmed > 0);
        const nearBottom = (
            Number(container.scrollHeight || 0)
            - Number(container.scrollTop || 0)
            - Number(container.clientHeight || 0)
        ) <= 24;
        const previousScrollTop = container.scrollTop;
        const tailId = this.transferQueue.length > 0
            ? String(this.transferQueue[this.transferQueue.length - 1].id)
            : null;
        const appended = tailId !== null && tailId !== this.renderedQueueTailId;
        this.renderedQueueTailId = tailId;

        badge.textContent = summary.total;
        badge.style.display = summary.total > 0 ? 'inline' : 'none';

        if (page.entries.length === 0) {
            container.innerHTML = `<div class="fm-empty" style="padding: 20px;">${this.escapeHtml(this.t('fm.noTransfers', 'No transfers'))}</div>`;
            return;
        }

        const focused = document.activeElement?.dataset;
        const focusedId = focused?.transferCancel || focused?.transferRecover;
        const openDetails = new Set(Array.from(container.querySelectorAll?.('details[open]') || [], node => node.closest('[data-transfer-id]')?.dataset.transferId));
        container.innerHTML = page.entries.map(t => {
            const endpoints = this.describeTransferEndpoints(t);
            const reason = t.status === 'error'
                ? this.escapeHtml(t.error || this.transferFailureMessage(t.errorCode))
                : '';
            const recovery = this.getTransferRecovery(t);
            const recoveryLabel = recovery === 'download'
                ? this.t('transfer.retryDownload', 'Retry download')
                : this.t('transfer.chooseSource', 'Reconnect source');
            const retryHint = t.status === 'error' && t.retryable === true && t.type !== 'download'
                ? this.t('transfer.reviewDestination', 'Check the destination before starting the transfer again.')
                : '';
            // Class names come from fixed sets; anything else renders without one.
            const statusClass = SFTPFileManager.TRANSFER_STATUS_CLASSES.has(t.status) ? t.status : '';
            const typeClass = SFTPFileManager.TRANSFER_TYPE_CLASSES.has(t.type) ? t.type : '';
            const progress = Math.max(0, Math.min(100, Number(t.progress) || 0));
            const cancelLabel = this.escapeHtml(this.t('fm.cancelTransfer', 'Cancel transfer'));
            return `
            <div class="fm-transfer-item ${statusClass}" data-transfer-id="${this.escapeHtml(String(t.id))}"${reason ? ` title="${reason}"` : ''}>
                <div class="fm-transfer-icon ${typeClass}">
                    ${t.type === 'upload' ? '⬆️' : t.type === 'download' ? '⬇️' : '↔️'}
                </div>
                <div class="fm-transfer-info">
                    <div class="fm-transfer-name">${this.escapeHtml(this.visibleName(t.filename))}</div>
                    <div class="fm-transfer-endpoints">${this.escapeHtml(endpoints.source)} → ${this.escapeHtml(endpoints.destination)}</div>
                    ${reason ? `<div class="fm-transfer-error" role="status">${reason}</div>` : ''}
                    ${t.status === 'error' && window.CustomerWorkflows ? `<details class="fm-recovery-guidance"><summary>${this.escapeHtml(this.t('customer.nextSteps', 'What can I do?'))}</summary><p>${this.escapeHtml(this.t('customer.' + window.CustomerWorkflows.adviceKey(t.errorCode, t.reason, this.currentUserIsAdmin()), 'Inspect the destination before repeating this operation.'))}</p><p>${this.escapeHtml([t.sourcePath, t.targetPath].filter(Boolean).join(' → '))}</p></details>` : ''}
                    ${retryHint ? `<div class="fm-transfer-error">${this.escapeHtml(retryHint)}</div>` : ''}
                    ${t.status === 'active' ? `
                        <div class="fm-transfer-progress-bar" role="progressbar" aria-label="${this.escapeHtml(this.visibleName(t.filename))}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${this.escapeHtml(progress)}">
                            <div class="fm-transfer-progress-fill" style="width: ${this.escapeHtml(progress)}%"></div>
                        </div>
                    ` : ''}
                </div>
                <div class="fm-transfer-status ${statusClass}">${this.escapeHtml(this.getStatusText(t))}</div>
                ${recovery ? `<button type="button" class="btn btn-secondary" data-transfer-recover="${this.escapeHtml(String(t.id))}">${this.escapeHtml(recoveryLabel)}</button>` : ''}
                ${t.status === 'pending' || t.status === 'active' ? `
                    <div class="fm-transfer-actions">
                        <button type="button" class="fm-transfer-btn cancel"
                                data-transfer-cancel="${this.escapeHtml(String(t.id))}"
                                title="${cancelLabel}" aria-label="${cancelLabel}"><span class="material-icons" aria-hidden="true">close</span></button>
                    </div>
                ` : ''}
            </div>
        `;
        }).join('');
        container.scrollTop = previousScrollTop;
        for (const row of container.querySelectorAll?.('[data-transfer-id]') || []) {
            if (openDetails.has(row.dataset.transferId)) row.querySelector('details')?.setAttribute('open', '');
            if (focusedId === row.dataset.transferId) row.querySelector(focused?.transferCancel ? '[data-transfer-cancel]' : '[data-transfer-recover]')?.focus({preventScroll:true});
        }
        if (!focusedId && page.page === 0 && !queue?.classList?.contains('collapsed') && (appended || nearBottom)) {
            this.scrollTransferQueueToEnd(tailId);
        }
    }

    getStatusText(transfer) {
        if (transfer.errorCode === 'OUTCOME_UNKNOWN') return this.t('transfer.unconfirmed', 'Unconfirmed');
        switch (transfer.status) {
            case 'pending': return this.t('fm.waiting', 'Waiting...');
            case 'active': return `${transfer.progress}%`;
            case 'cancelling': return this.t('fm.cancelling', 'Cancelling...');
            case 'complete': return this.t('fm.done', 'Done');
            case 'error': return this.t('fm.failed', 'Failed');
            case 'cancelled': return this.t('fm.cancelled', 'Cancelled');
            case 'skipped': return this.t('fm.skipped', 'Skipped');
            default: return '';
        }
    }

    toggleQueue() {
        const collapsed = document.getElementById('fmQueue').classList.toggle('collapsed');
        const toggle = document.getElementById('fmQueueToggle');
        toggle.textContent = collapsed ? 'expand_more' : 'expand_less';
        document.getElementById('fmQueueHeader').setAttribute('aria-expanded', String(!collapsed));
        if (!collapsed) this.scrollTransferQueueToEnd();
    }

    scrollTransferQueueToEnd(expectedTailId = null) {
        const schedule = typeof requestAnimationFrame === 'function'
            ? requestAnimationFrame
            : callback => callback();
        schedule(() => {
            const queue = document.getElementById('fmQueue');
            const container = document.getElementById('fmQueueList');
            if (!container || queue?.classList?.contains('collapsed')) return;
            if (
                expectedTailId !== null
                && this.renderedQueueTailId !== expectedTailId
            ) return;
            const prioritized = (!this.transferQueueFilter || this.transferQueueFilter === 'all')
                && this.transferQueue?.length > 20
                && this.transferQueue.some(item => ['pending', 'active', 'cancelling', 'error'].includes(item.status));
            container.scrollTop = prioritized ? 0 : container.scrollHeight;
        });
    }

    showContextMenu(e, pane, index) {
        e.preventDefault();
        e.stopPropagation();
        this.closeContextMenu();

        const state = this.panes[pane];
        const file = index >= 0 ? state.files[index] : null;

        const menu = document.createElement('div');
        menu.className = 'fm-context-menu';

        const items = this.getContextMenuItems(file, state, pane);

        menu.innerHTML = items.map(item => {
            if (item.divider) {
                return '<div class="fm-context-divider"></div>';
            }
            return `
                <div class="fm-context-item ${item.danger ? 'danger' : ''}" data-action="${this.escapeHtml(item.action)}">
                    <span class="fm-context-icon material-icons" aria-hidden="true">${this.escapeHtml(item.icon)}</span> ${this.escapeHtml(item.text)}
                </div>
            `;
        }).join('');

        document.body.appendChild(menu);
        this.contextMenu = menu;

        menu.style.left = `${Math.min(e.clientX, window.innerWidth - 200)}px`;
        menu.style.top = `${Math.min(e.clientY, window.innerHeight - 200)}px`;

        menu.querySelectorAll('.fm-context-item').forEach(item => {
            item.addEventListener('click', (ev) => {
                ev.stopPropagation();
                this.handleContextAction(item.dataset.action, pane, index);
                this.closeContextMenu();
            });
        });
    }

    getContextMenuItems(file, state, pane = this.activePane) {
        const items = [];

        const bridgeSession = window.TerminalFileBridge?.sourceSession(this.getPaneSourceId(state));
        if (file && bridgeSession && this.availableSessions.some(session => session.id === bridgeSession && session.connected !== false)) {
            items.push({ action: 'insert-terminal-path', icon: 'terminal', text: this.t('terminalFiles.insertPath', 'Insert path into terminal') });
            items.push({ divider: true });
        }

        if (file) {
            if (file.is_dir) {
                items.push({ action: 'open', icon: 'folder_open', text: this.t('fm.ctx.open', 'Open') });
                if (this.sourceCan(state, 'read') && this.sourceCan(state, 'recursive')) {
                    items.push({ action: 'download', icon: 'download', text: this.t('fm.ctx.download', 'Download') });
                }
            } else {
                if (this.sourceCan(state, 'preview')) {
                    items.push({ action: 'preview', icon: 'visibility', text: this.t('fm.ctx.preview', 'Preview') });
                }
                if (this.sourceCan(state, 'read')) {
                    items.push({ action: 'download', icon: 'download', text: this.t('fm.ctx.download', 'Download') });
                }
            }
            const otherPane = pane === 'left' ? 'right' : 'left';
            const operation = this.displayMode === 'modal' && !this.isMobile()
                ? this.workspaceOperationBetweenPanes(pane, otherPane)
                : 'unavailable';
            if (operation !== 'unavailable') {
                items.push({
                    action: 'transfer',
                    icon: operation === 'move' ? 'drive_file_move' : 'swap_horiz',
                    text: operation === 'move'
                        ? this.t('fm.ctx.moveToOther', 'Move to other pane')
                        : this.t('fm.ctx.transferToOther', 'Transfer to other pane'),
                });
            }
            if (this.sourceCan(state, 'rename')) {
                items.push({ divider: true });
                items.push({ action: 'rename', icon: 'edit', text: this.t('fm.rename', 'Rename') });
            }
        }

        if (this.sourceCan(state, 'mkdir')) {
            items.push({ action: 'newfolder', icon: 'create_new_folder', text: this.t('fm.newFolder', 'New Folder') });
        }
        if (this.sourceCan(state, 'create-file')) {
            items.push({ action: 'newfile', icon: 'note_add', text: this.t('fm.newFile', 'New file') });
        }
        if (file && this.sourceCan(state, 'chmod')) {
            items.push({ action: 'permissions', icon: 'lock', text: this.t('fm.permissions', 'Permissions') });
        }
        if (this.sourceCan(state, 'list')) {
            items.push({ action: 'refresh', icon: 'refresh', text: this.t('fm.refresh', 'Refresh') });
        }

        if (file && this.sourceCan(state, 'delete')) {
            items.push({ divider: true });
            items.push({ action: 'delete', icon: 'delete', text: this.t('fm.delete', 'Delete'), danger: true });
        }
        return items;
    }

    handleContextAction(action, pane, index) {
        const state = this.panes[pane];
        this.activePane = pane;

        const ensureSelection = () => {
            if (index >= 0 && !state.selected.has(index)) {
                state.selected.clear();
                state.selected.add(index);
                this.updateSelectionVisual(pane);
            }
        };

        switch (action) {
            case 'newfile':
                this.createNewFile();
                break;
            case 'permissions':
                this.changePermissions(pane, index);
                break;
            case 'insert-terminal-path': {
                const file = state.files[index];
                const sessionId = window.TerminalFileBridge?.sourceSession(this.getPaneSourceId(state));
                if (file && sessionId) window.TerminalFileBridge.open(sessionId, this.joinPath(state.path, file.name), 'insert');
                break;
            }
            case 'open':
                this.handleItemDblClick(pane, index);
                break;
            case 'preview':
                if (index >= 0) {
                    const file = state.files[index];
                    if (file && !file.is_dir) {
                        const sourceId = this.getPaneSourceId(state);
                        const filePath = this.joinPath(state.path, file.name);
                        if (window.FilePreview) {
                            window.FilePreview.open(sourceId, filePath, file.name);
                        }
                    }
                }
                break;
            case 'download':
                ensureSelection();
                this.downloadSelected();
                break;
            case 'transfer':
                ensureSelection();
                this.executeTransfer();
                break;
            case 'rename':
                if (index >= 0) {
                    state.selected.clear();
                    state.selected.add(index);
                    this.renameSelected();
                }
                break;
            case 'newfolder':
                this.createNewFolder();
                break;
            case 'refresh':
                this.refreshPane(pane);
                break;
            case 'delete':
                ensureSelection();
                this.deleteSelected();
                break;
        }
    }

    closeContextMenu() {
        if (this.contextMenu) {
            this.contextMenu.remove();
            this.contextMenu = null;
        }
    }

    updatePaneStatus(pane) {
        const state = this.panes[pane];
        const count = state.files.length;
        const selected = state.selected.size;
        const totalSize = Array.from(state.selected)
            .reduce((sum, i) => sum + (state.files[i]?.size || 0), 0);

        const ready = Boolean(this.getPaneSourceId(state)) && !state.loading && !state.error;
        const more = ready && this.isDirectoryContinuationCursor(state.nextDirectoryCursor);
        const partial = ready && this.paneHasUnloadedEntries(state);
        this.updateSortHeaders(pane);
        document.getElementById(`fm${this.capitalize(pane)}Count`).textContent = state.loading
            ? this.t('fm.loading', 'Loading...')
            : !ready ? ''
                : partial ? this.t('fm.loadedMoreAvailable', '{count} loaded, more available').replace('{count}', String(count))
                    : `${count} ${this.t('fm.items', 'items')}`;
        const footerLoadMore = document.querySelector?.(`[data-footer-load-more="${pane}"]`);
        if (footerLoadMore) {
            footerLoadMore.hidden = !more;
            footerLoadMore.disabled = state.loadingMore === true;
        }

        document.getElementById(`fm${this.capitalize(pane)}Selected`).textContent = ready && selected > 0
            ? `${selected} ${this.t('fm.selected', 'selected')} (${this.formatSize(totalSize)})`
            : '';
        this.updateWorkspaceActions();
    }

    t(key, fallback = '') {
        return window.i18n?.t(key, fallback) ?? fallback;
    }

    applyTranslations() {
        if (!window.i18n || typeof window.i18n.t !== 'function') return;

        this.modal.querySelectorAll('[data-i18n]').forEach(el => {
            const key = el.getAttribute('data-i18n');
            const translation = window.i18n.t(key);
            if (translation) el.textContent = translation;
        });

        this.modal.querySelectorAll('[data-i18n-title]').forEach(el => {
            const key = el.getAttribute('data-i18n-title');
            const translation = window.i18n.t(key);
            if (translation) el.title = translation;
        });

        this.modal.querySelectorAll('[data-i18n-label]').forEach(el => {
            const key = el.getAttribute('data-i18n-label');
            const translation = window.i18n.t(key);
            if (translation) el.label = translation;
        });
        this.modal.querySelectorAll('[data-i18n-aria-label]').forEach(el => {
            const key = el.getAttribute('data-i18n-aria-label');
            const translation = window.i18n.t(key);
            if (translation) el.setAttribute('aria-label', translation);
        });
        this.modal.querySelectorAll('[data-i18n-placeholder]').forEach(el => {
            const key = el.getAttribute('data-i18n-placeholder');
            const translation = window.i18n.t(key);
            if (translation) el.setAttribute('placeholder', translation);
        });

        if (this.qcModal) {
            this.qcModal.querySelectorAll('[data-i18n]').forEach(el => {
                const key = el.getAttribute('data-i18n');
                const translation = window.i18n.t(key);
                if (translation) el.textContent = translation;
            });

            this.qcModal.querySelectorAll('[data-i18n-title]').forEach(el => {
                const key = el.getAttribute('data-i18n-title');
                const translation = window.i18n.t(key);
                if (translation) el.title = translation;
            });
            this.qcModal.querySelectorAll('[data-i18n-aria-label]').forEach(el => {
                const key = el.getAttribute('data-i18n-aria-label');
                const translation = window.i18n.t(key);
                if (translation) el.setAttribute('aria-label', translation);
            });
            this.qcModal.querySelectorAll('[data-i18n-placeholder]').forEach(el => {
                const key = el.getAttribute('data-i18n-placeholder');
                const translation = window.i18n.t(key);
                if (translation) el.setAttribute('placeholder', translation);
            });
        }
    }

    capitalize(str) {
        return str.charAt(0).toUpperCase() + str.slice(1);
    }

    formatSize(bytes) {
        return window.ByteSize.formatBytes(bytes);
    }

    formatModified(value) {
        if (!value) return '-';
        const timestamp = Number(value);
        const date = new Date(timestamp < 1e12 ? timestamp * 1000 : timestamp);
        if (Number.isNaN(date.getTime())) return '-';
        const locale = typeof navigator !== 'undefined' ? navigator.language : undefined;
        // Creating a formatter is far more expensive than using one, and a
        // listing formats every row.
        if (!this.modifiedFormatter || this.modifiedFormatterLocale !== locale) {
            this.modifiedFormatter = new Intl.DateTimeFormat(locale, {
                year: 'numeric', month: 'short', day: '2-digit',
                hour: '2-digit', minute: '2-digit',
            });
            this.modifiedFormatterLocale = locale;
        }
        return this.modifiedFormatter.format(date);
    }

    formatPermissions(file = {}) {
        if (file.permissions) return String(file.permissions);
        const mode = Number(file.mode);
        if (!Number.isFinite(mode)) return '-';
        const type = file.is_dir ? 'd' : file.is_symlink ? 'l' : '-';
        const masks = [0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001];
        const symbols = ['r', 'w', 'x', 'r', 'w', 'x', 'r', 'w', 'x'];
        return type + masks.map((mask, index) => (mode & mask) ? symbols[index] : '-').join('');
    }

    isSafeEntryName(name, sourceId = null) {
        // A backslash is literal on SFTP. Copies between sources retain the
        // stricter portable policy by omitting the single-source identity.
        const posixSource = typeof sourceId === 'string'
            && /^sftp-(?:session|quick):.+$/.test(sourceId);
        return typeof name === 'string'
            && name !== '' && name !== '.' && name !== '..'
            && !name.includes('/') && !name.includes('\0')
            && (posixSource || !name.includes('\\'));
    }

    validateTransferEntryNames(items, sourceId = null) {
        if (items.every(item => this.isSafeEntryName(item?.name, sourceId))) return true;
        this.showNotification(this.t('fm.invalidName', 'Invalid name'), 'error');
        return false;
    }

    joinPath(basePath, filename) {
        if (!basePath || basePath === '/') {
            return '/' + filename;
        }
        const cleanBase = basePath.endsWith('/') ? basePath.slice(0, -1) : basePath;
        return cleanBase + '/' + filename;
    }

    getFileIcon(filename) {
        const ext = filename.split('.').pop()?.toLowerCase();
        const iconMap = {
            'pdf': 'picture_as_pdf',
            'doc': 'description', 'docx': 'description',
            'xls': 'table_chart', 'xlsx': 'table_chart', 'csv': 'table_chart',
            'ppt': 'slideshow', 'pptx': 'slideshow',
            'txt': 'article', 'md': 'article', 'rtf': 'article',
            'js': 'javascript', 'ts': 'javascript', 'jsx': 'javascript', 'tsx': 'javascript',
            'py': 'code', 'rb': 'code', 'go': 'code', 'rs': 'code', 'c': 'code', 'cpp': 'code', 'h': 'code',
            'java': 'code', 'php': 'code', 'swift': 'code', 'kt': 'code',
            'html': 'html', 'htm': 'html',
            'css': 'css', 'scss': 'css', 'sass': 'css', 'less': 'css',
            'json': 'data_object', 'xml': 'data_object', 'yaml': 'data_object', 'yml': 'data_object',
            'sql': 'storage',
            'sh': 'terminal', 'bash': 'terminal', 'zsh': 'terminal',
            'jpg': 'image', 'jpeg': 'image', 'png': 'image', 'gif': 'image',
            'svg': 'image', 'webp': 'image', 'ico': 'image', 'bmp': 'image',
            'mp3': 'audio_file', 'wav': 'audio_file', 'ogg': 'audio_file', 'flac': 'audio_file',
            'mp4': 'video_file', 'mkv': 'video_file', 'avi': 'video_file', 'mov': 'video_file', 'webm': 'video_file',
            'zip': 'folder_zip', 'tar': 'folder_zip', 'gz': 'folder_zip', 'rar': 'folder_zip', '7z': 'folder_zip',
            'env': 'settings', 'ini': 'settings', 'conf': 'settings', 'config': 'settings',
            'lock': 'lock',
            'log': 'receipt_long',
            'key': 'key', 'pem': 'key', 'pub': 'key',
        };
        return Object.hasOwn(iconMap, ext) ? iconMap[ext] : 'insert_drive_file';
    }

    // For display only; the server always gets the true name.
    visibleName(name) {
        return window.VisibleText?.mark(name) ?? String(name ?? '');
    }

    escapeHtml(text) {
        // Used in both text and quoted attributes in the file workspace.
        return window.escapeHtml(text);
    }

    showUploadProgress(batch = this.currentUploadBatch) {
        if (!batch) return;

        const { completed, total } = batch;
        const percent = Math.round((completed / total) * 100);

        if (!this.uploadProgressNotification) {
            this.uploadProgressNotification = document.createElement('div');
            this.uploadProgressNotification.className = 'upload-progress-notification';
            this.uploadProgressNotification.innerHTML = `
                <div class="upload-progress-content">
                    <div class="upload-progress-icon">
                        <span class="material-icons spinning">cloud_upload</span>
                    </div>
                    <div class="upload-progress-info">
                        <div class="upload-progress-text">${this.escapeHtml(this.t('fm.uploadingFiles', 'Uploading files'))}...</div>
                        <div class="upload-progress-stats">
                            <span class="upload-progress-count">${this.escapeHtml(completed)} / ${this.escapeHtml(total)}</span>
                            <span class="upload-progress-percent">${this.escapeHtml(percent)}%</span>
                        </div>
                        <div class="upload-progress-bar">
                            <div class="upload-progress-fill" style="width: ${this.escapeHtml(percent)}%"></div>
                        </div>
                    </div>
                </div>
            `;

            if (!document.getElementById('upload-progress-styles')) {
                const style = document.createElement('style');
                style.id = 'upload-progress-styles';
                style.textContent = `
                    .upload-progress-notification {
                        position: fixed;
                        top: 80px;
                        right: 20px;
                        background: var(--bg-secondary);
                        border: 1px solid var(--border-color);
                        border-radius: 8px;
                        padding: 16px;
                        min-width: 300px;
                        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.3);
                        z-index: 10000;
                        animation: slideInRight 0.3s ease;
                    }
                    .upload-progress-notification.success {
                        background: color-mix(in srgb, var(--success-color) 15%, var(--bg-secondary));
                        border-color: var(--success-color, #4ade80);
                    }
                    .upload-progress-notification.error {
                        background: color-mix(in srgb, var(--error-color) 15%, var(--bg-secondary));
                        border-color: var(--error-color, #f87171);
                    }
                    .upload-progress-notification.warning {
                        background: color-mix(in srgb, var(--warning-color) 15%, var(--bg-secondary));
                        border-color: var(--warning-color, #fbbf24);
                    }
                    .upload-progress-content {
                        display: flex;
                        gap: 12px;
                        align-items: flex-start;
                    }
                    .upload-progress-icon {
                        font-size: 32px;
                        color: var(--accent-primary);
                    }
                    .upload-progress-icon.success {
                        color: var(--success-color, #4ade80);
                    }
                    .upload-progress-icon.error {
                        color: var(--error-color, #f87171);
                    }
                    .upload-progress-icon.warning {
                        color: var(--warning-color, #fbbf24);
                    }
                    .upload-progress-icon .spinning {
                        animation: spin 1s linear infinite;
                    }
                    .upload-progress-info {
                        flex: 1;
                    }
                    .upload-progress-text {
                        font-weight: 500;
                        margin-bottom: 8px;
                    }
                    .upload-progress-stats {
                        display: flex;
                        justify-content: space-between;
                        font-size: 12px;
                        color: var(--text-secondary);
                        margin-bottom: 8px;
                    }
                    .upload-progress-cause {
                        font-size: 12px;
                        color: var(--text-secondary);
                        margin-top: 6px;
                        overflow-wrap: anywhere;
                    }
                    .upload-progress-bar {
                        height: 6px;
                        background: var(--bg-primary);
                        border-radius: 3px;
                        overflow: hidden;
                    }
                    .upload-progress-fill {
                        height: 100%;
                        background: var(--accent-primary);
                        transition: width 0.3s ease;
                    }
                    @keyframes slideInRight {
                        from {
                            transform: translateX(400px);
                            opacity: 0;
                        }
                        to {
                            transform: translateX(0);
                            opacity: 1;
                        }
                    }
                    @keyframes spin {
                        to { transform: rotate(360deg); }
                    }
                    @keyframes slideOutRight {
                        from {
                            transform: translateX(0);
                            opacity: 1;
                        }
                        to {
                            transform: translateX(400px);
                            opacity: 0;
                        }
                    }
                `;
                document.head.appendChild(style);
            }

            document.body.appendChild(this.uploadProgressNotification);
        } else {
            const countEl = this.uploadProgressNotification.querySelector('.upload-progress-count');
            const percentEl = this.uploadProgressNotification.querySelector('.upload-progress-percent');
            const fillEl = this.uploadProgressNotification.querySelector('.upload-progress-fill');

            if (countEl) countEl.textContent = `${completed} / ${total}`;
            if (percentEl) percentEl.textContent = `${percent}%`;
            if (fillEl) fillEl.style.width = `${percent}%`;
        }
    }

    uploadBatchPresentation(batch) {
        const succeeded = batch?.succeeded || 0;
        const failed = batch?.failed || 0;
        const cancelled = batch?.cancelled || 0;
        const total = batch?.total || 0;
        const complete = total > 0 && succeeded === total;
        const onlyCancelled = total > 0 && cancelled === total;
        const heading = complete
            ? this.t('fm.uploadComplete', 'Upload complete')
            : onlyCancelled
                ? this.t('fm.uploadCancelled', 'Upload cancelled')
                : succeeded > 0
                    ? this.t('fm.uploadFinishedWithIssues', 'Upload finished with issues')
                    : this.t('fm.uploadFailed', 'Upload failed');
        const details = [
            `${succeeded} / ${total} ${this.t('fm.filesUploaded', 'files uploaded')}`,
        ];
        if (failed > 0) details.push(`${failed} ${this.t('fm.failed', 'Failed')}`);
        if (cancelled > 0) {
            details.push(`${cancelled} ${this.t('fm.cancelled', 'Cancelled')}`);
        }
        const presentation = {
            state: complete ? 'success' : onlyCancelled ? 'warning' : 'error',
            icon: complete ? 'check_circle' : onlyCancelled ? 'cancel' : 'error',
            heading,
            details: details.join(' · '),
        };
        if (failed > 0 && typeof batch?.firstError === 'string' && batch.firstError) {
            presentation.cause = batch.firstError;
        }
        return presentation;
    }

    showUploadComplete(batch = this.currentUploadBatch) {
        if (!this.uploadProgressNotification) return;

        const presentation = this.uploadBatchPresentation(batch);
        this.uploadProgressNotification.classList.remove('success', 'warning', 'error');
        this.uploadProgressNotification.classList.add(presentation.state);
        this.uploadProgressNotification.innerHTML = `
            <div class="upload-progress-content">
                <div class="upload-progress-icon ${this.escapeHtml(presentation.state)}">
                    <span class="material-icons">${this.escapeHtml(presentation.icon)}</span>
                </div>
                <div class="upload-progress-info">
                    <div class="upload-progress-text">${this.escapeHtml(presentation.heading)}</div>
                    <div class="upload-progress-stats">
                        <span>${this.escapeHtml(presentation.details)}</span>
                    </div>
                    ${presentation.cause ? `<div class="upload-progress-cause">${this.escapeHtml(presentation.cause)}</div>` : ''}
                </div>
            </div>
        `;

        // A failure stays longer: its cause is meant to be read.
        setTimeout(() => {
            if (this.uploadProgressNotification) {
                this.uploadProgressNotification.style.animation = 'slideOutRight 0.3s ease';
                setTimeout(() => {
                    if (this.uploadProgressNotification) {
                        this.uploadProgressNotification.remove();
                        this.uploadProgressNotification = null;
                    }
                }, 300);
            }
        }, presentation.cause ? 10000 : 3000);
    }

    showNotification(message, type = 'info') {
        if (window.showNotification) {
            window.showNotification(typeof message === 'string' && window.VisibleText
                ? window.VisibleText.markLines(message) : message, type);
        }
    }
}

let sftpFileManager = null;

function getSFTPFileManager() {
    if (!sftpFileManager) {
        sftpFileManager = new SFTPFileManager();
        window.sftpFileManager = sftpFileManager;
    }
    return sftpFileManager;
}

function openFileManager() {
    getSFTPFileManager().open();
}

window.SFTPFileManager = SFTPFileManager;
window.getSFTPFileManager = getSFTPFileManager;
window.openFileManager = openFileManager;
