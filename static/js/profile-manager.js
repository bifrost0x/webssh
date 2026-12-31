// Automatic retries of a refused key list; the rate limit window of the
// list is one minute, so the last retries fall into a fresh window.
const KEY_LIST_MAX_RETRIES = 6;
const KEY_LIST_RETRY_MAX_MS = 60000;
// Sends of one key change: the request, a step-up, up to three passphrases.
const KEY_CHANGE_MAX_ATTEMPTS = 5;

// The fingerprint and authorized_keys line of a listed key, when they have
// the shape the server sends; anything else is not shown or copied.
function keyFingerprint(key) {
    const value = key?.fingerprint;
    return typeof value === 'string' && /^SHA256:[A-Za-z0-9+/]{43}$/.test(value) ? value : '';
}

function authorizedKeyLine(key) {
    const value = key?.authorized_key;
    return typeof value === 'string' && /^[a-z0-9@.-]{1,64} [A-Za-z0-9+/]+={0,2}$/.test(value) && value.length <= 16384 ? value : '';
}

const ProfileManager = {
    profiles: [],
    keys: [],
    keysLoaded: false,
    // A refused key list (rate limit, storage) is shown and retried, so the
    // views that wait for the inventory do not wait forever.
    keysLoadFailed: false,
    keyLoadAttempts: 0,
    keyLoadTimer: null,
    profilesLoaded: false,
    selectedProfileId: null,
    // The host whose details are beside the list.
    shownProfileId: null,
    editingProfileId: null,
    editorBaseline: null,
    editingKeyId: null,
    editingKeyName: null,
    keyRenamePending: false,
    replacingKeyId: null,
    replacementKeyContent: '',
    keyReplacePending: false,
    keyReplaceError: null,
    inlineKeyUploadPending: false,
    profileSearchQuery: '',
    organizationPending: new Set(),
    favoritePending: new Set(),
    collapsedGroups: new Set(),
    activeProfileDragId: null,
    activeProfileDropSlot: null,
    pendingProfileMove: null,

    init() {
        const densityButton = document.getElementById('profileDensityBtn');
        const densityList = document.getElementById('profileManagementList');
        const densityKey = `webssh.profileDensity.${document.body.dataset.connectionHistoryScope || 'local'}`;
        let compact = false;
        try { compact = window.localStorage.getItem(densityKey) === 'compact'; } catch { /* Optional preference. */ }
        const renderDensity = () => {
            densityList?.classList.toggle('is-compact', compact);
            densityButton?.setAttribute('aria-pressed', String(compact));
        };
        densityButton?.addEventListener('click', () => {
            compact = !compact;
            renderDensity();
            try { window.localStorage.setItem(densityKey, compact ? 'compact' : 'comfortable'); } catch { /* Optional preference. */ }
        });
        renderDensity();
        document.getElementById('manageProfilesBtn')?.addEventListener('click', () => {
            window.openConnectionAssetManager?.('hosts');
        });
        document.getElementById('closeProfileManagementModal')?.addEventListener('click', () => {
            const view = document.getElementById('profileManagementModal');
            if (!window.primaryWorkspaceController?.close(view)) {
                window.ModalManager?.close(view);
            }
        });
        document.getElementById('newProfileBtn')?.addEventListener('click', () => {
            this.openEditor();
        });
        document.getElementById('collapseAllProfilesBtn')?.addEventListener('click', () => {
            this.collapseAllGroups();
        });
        document.getElementById('profileSearchInput')?.addEventListener('input', event => {
            this.profileSearchQuery = event.target.value;
            this.renderManagementList();
        });
        document.getElementById('cancelProfileEditorBtn')?.addEventListener('click', () => {
            this.requestManagementList();
        });
        document.getElementById('profileEditorForm')?.addEventListener('keydown', event => {
            // Escape that ends an input method composition is not a cancel.
            if (event.key !== 'Escape' || event.defaultPrevented || event.isComposing) return;
            event.preventDefault();
            event.stopPropagation();
            this.requestManagementList();
        });
        document.getElementById('profileEditorForm')?.addEventListener('submit', event => {
            event.preventDefault();
            this.saveFromEditor({connect: event.submitter?.id === 'saveConnectProfileBtn'});
        });
        document.getElementById('profileEditorAuthType')?.addEventListener('change', () => {
            this.updateEditorVisibility();
        });
        document.getElementById('profileEditorPostConnectMode')?.addEventListener('change', () => {
            this.updateEditorVisibility();
            this.syncHerdrEditor();
        });
        this.herdrEnabled = document.querySelector('meta[name="herdr-enabled"]')?.content === 'true';
        ['profileEditorHerdr', 'profileEditorModeShell', 'profileEditorModeTmux', 'profileEditorModeHerdr'].forEach(id => {
            document.getElementById(id)?.addEventListener('change', () => this.syncHerdrEditor());
        });
        document.getElementById('profileEditorUseDefaultParameters')?.addEventListener('change', () => {
            this.updateEditorVisibility();
        });
        [
            'profileEditorCommandSelect',
            'profileEditorCommandSetSelect',
            'profileEditorCommandParameters',
            'profileEditorStartupCommands',
        ].forEach(id => {
            document.getElementById(id)?.addEventListener('input', () => {
                this.renderEditorCommandPreview();
            });
            document.getElementById(id)?.addEventListener('change', () => {
                this.renderEditorCommandPreview();
            });
        });
        document.getElementById('profileManagementList')?.addEventListener('click', event => {
            const groupToggle = event.target.closest('[data-profile-group-toggle]');
            if (groupToggle) {
                this.toggleGroupCollapsed(groupToggle.dataset.profileGroupToggle);
                return;
            }
            const button = event.target.closest('[data-profile-action]');
            if (button) { this.runProfileAction(button); return; }
            const row = event.target.closest('[data-profile-card-id]');
            if (row && !event.target.closest('button, summary, details')) this.showProfile(row.dataset.profileCardId);
        });
        document.getElementById('profileDetailView')?.addEventListener('click', event => {
            const button = event.target.closest('[data-profile-action]');
            if (button) this.runProfileAction(button);
        });
        document.getElementById('profileDetailView')?.addEventListener('keydown', event => {
            if (event.key !== 'Escape' || event.defaultPrevented || !this.shownProfileId) return;
            event.preventDefault();
            event.stopPropagation();
            this.hideProfile(this.shownProfileId);
        });
        document.getElementById('profileManagementList')?.addEventListener('dragstart', event => {
            const handle = event.target.closest('[data-profile-drag-handle]');
            const card = handle?.closest('[data-profile-card-id]');
            const profileId = card?.dataset.profileCardId;
            if (!handle || !card || !profileId || !this.isProfileSortingEnabled()
                    || this.organizationPending.has(profileId)) {
                event.preventDefault();
                return;
            }
            this.activeProfileDragId = profileId;
            event.dataTransfer?.setData('application/x-webssh-profile-id', profileId);
            if (event.dataTransfer) event.dataTransfer.effectAllowed = 'move';
            card.classList.add('is-dragging');
        });
        document.getElementById('profileManagementList')?.addEventListener('dragover', event => {
            const target = this.profileDropSlotForEvent(event);
            if (!target || !this.activeProfileDragId) return;
            event.preventDefault();
            if (event.dataTransfer) event.dataTransfer.dropEffect = 'move';
            if (this.activeProfileDropSlot !== target) {
                this.activeProfileDropSlot?.classList.remove('is-active');
                this.activeProfileDropSlot = target;
                target.classList.add('is-active');
            }
        });
        document.getElementById('profileManagementList')?.addEventListener('drop', event => {
            const target = this.profileDropSlotForEvent(event)
                || this.activeProfileDropSlot;
            if (!target || !this.activeProfileDragId) return;
            event.preventDefault();
            const profileId = event.dataTransfer?.getData(
                'application/x-webssh-profile-id'
            ) || this.activeProfileDragId;
            const move = window.ProfileLauncherUtils?.resolveProfileDrop(
                this.profiles,
                profileId,
                target.dataset.profileDropGroup,
                Number(target.dataset.profileDropIndex),
            );
            this.clearProfileDragState(event.currentTarget);
            if (move) this.requestProfileMove(move);
        });
        document.getElementById('profileManagementList')?.addEventListener('dragend', event => {
            this.clearProfileDragState(event.currentTarget);
        });
        document.getElementById('cancelProfileMoveBtn')?.addEventListener('click', () => {
            this.cancelPendingProfileMove();
        });
        document.getElementById('confirmProfileMoveBtn')?.addEventListener('click', () => {
            this.confirmPendingProfileMove();
        });
        document.getElementById('closeProfileMoveConfirmation')?.addEventListener('click', () => {
            this.cancelPendingProfileMove();
        });
        document.getElementById('profileMoveConfirmationModal')?.addEventListener('click', event => {
            if (event.target !== event.currentTarget) return;
            event.stopPropagation();
            this.cancelPendingProfileMove();
        });
        document.addEventListener('keydown', event => {
            const modal = document.getElementById('profileMoveConfirmationModal');
            if (event.key !== 'Escape' || !modal?.classList.contains('show')) return;
            event.preventDefault();
            event.stopImmediatePropagation();
            this.cancelPendingProfileMove();
        }, true);
        document.getElementById('profileEditorAddKeyBtn')?.addEventListener('click', () => {
            this.setInlineKeyPanelExpanded(true);
            document.getElementById('profileEditorNewKeyName')?.focus();
        });
        document.getElementById('profileEditorCancelKeyBtn')?.addEventListener('click', () => {
            // Cancel discards the draft; a pasted private key must not stay
            // in the hidden form until the editor is opened again.
            for (const id of ['profileEditorNewKeyName', 'profileEditorNewKeyContent']) {
                const field = document.getElementById(id);
                if (field) field.value = '';
            }
            this.setInlineKeyPanelExpanded(false);
        });
        document.getElementById('profileEditorUploadKeyBtn')?.addEventListener('click', () => {
            this.submitInlineKeyUpload();
        });
        document.getElementById('keysList')?.addEventListener('click', event => {
            const button = event.target.closest('[data-key-action]');
            if (!button) return;
            const keyId = button.dataset.keyId;
            if (button.dataset.keyAction === 'rename') this.beginKeyRename(keyId);
            if (button.dataset.keyAction === 'cancel-rename') this.cancelKeyRename();
            if (button.dataset.keyAction === 'save-rename') {
                const input = button.closest('.key-item')?.querySelector('.key-rename-input');
                this.submitKeyRename(keyId, input?.value || '');
            }
            if (button.dataset.keyAction === 'replace') this.beginKeyReplacement(keyId);
            if (button.dataset.keyAction === 'cancel-replace') this.cancelKeyReplacement();
            if (button.dataset.keyAction === 'confirm-replace') {
                const input = button.closest('.key-item')?.querySelector('.key-replace-input');
                this.submitKeyReplacement(keyId, input?.value || '');
            }
            if (button.dataset.keyAction === 'delete') this.deleteKey(keyId);
            if (button.dataset.keyAction === 'copy-public') this.copyPublicKey(keyId);
        });
        document.getElementById('keysList')?.addEventListener('keydown', event => {
            const replacementInput = event.target.closest('.key-replace-input');
            if (replacementInput) {
                if (event.key === 'Escape') {
                    event.preventDefault();
                    event.stopPropagation();
                    this.cancelKeyReplacement();
                }
                if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
                    event.preventDefault();
                    event.stopPropagation();
                    this.submitKeyReplacement(
                        replacementInput.dataset.keyId,
                        replacementInput.value,
                    );
                }
                return;
            }
            const input = event.target.closest('.key-rename-input');
            if (!input) return;
            if (event.key === 'Enter') {
                event.preventDefault();
                event.stopPropagation();
                this.submitKeyRename(input.dataset.keyId, input.value);
            }
            if (event.key === 'Escape') {
                event.preventDefault();
                event.stopPropagation();
                this.cancelKeyRename();
            }
        });
        document.getElementById('keysList')?.addEventListener('input', event => {
            const replacementInput = event.target.closest('.key-replace-input');
            if (replacementInput?.dataset.keyId === this.replacingKeyId) {
                this.replacementKeyContent = replacementInput.value;
                this.keyReplaceError = null;
                return;
            }
            const input = event.target.closest('.key-rename-input');
            if (input?.dataset.keyId === this.editingKeyId) {
                this.editingKeyName = input.value;
            }
        });
        window.addEventListener('languageChanged', () => {
            this.renderProfileSelect();
            this.renderManagementList();
            this.renderKeysList();
        });
        window.addEventListener('webssh:credentials-state', () => this.refreshEmptyPanes());
    },

    loadProfiles() {
        if (window.socket) {
            window.socket.emit('list_profiles');
        }
    },

    loadKeys() {
        this.keyLoadAttempts = 0;
        this.requestKeys();
    },

    requestKeys() {
        clearTimeout(this.keyLoadTimer);
        this.keyLoadTimer = null;
        const socket = window.socket;
        if (!socket) return;
        // The page asks for the keys while the realtime connection is still
        // being set up. Socket.IO buffered such a request; the realtime
        // client of 3.4 refuses it, which delayed the list until the first
        // retry. The request waits for the connection instead.
        if (socket.connected === false && typeof socket.once === 'function') {
            if (!this.keysAwaitConnect) {
                this.keysAwaitConnect = true;
                socket.once('connect', () => {
                    this.keysAwaitConnect = false;
                    this.requestKeys();
                });
            }
            return;
        }
        // The list itself arrives as keys_list; the acknowledgement only
        // reports a refusal.
        socket.emit('list_keys', acknowledgement => {
            if (acknowledgement?.success === false) this.keyListFailed(acknowledgement);
        });
    },

    keyListFailed(acknowledgement) {
        this.keysLoadFailed = true;
        this.keyLoadAttempts += 1;
        if (this.keyLoadAttempts <= KEY_LIST_MAX_RETRIES) {
            const hinted = Number(acknowledgement?.retry_after_ms);
            const backoff = Math.min(KEY_LIST_RETRY_MAX_MS, 2000 * 2 ** (this.keyLoadAttempts - 1));
            const delay = Number.isFinite(hinted) && hinted > 0 ? Math.min(hinted + 250, KEY_LIST_RETRY_MAX_MS) : backoff;
            this.keyLoadTimer = setTimeout(() => this.requestKeys(), delay);
        }
        this.renderKeysList();
        this.renderEditorSelects();
        this.refreshEmptyPanes();
    },

    runProfileAction(button) {
        button.closest('details')?.removeAttribute('open');
        const {profileAction: action, profileId} = button.dataset;
        const profile = this.profiles.find(item => item.id === profileId);
        if (action === 'show') this.showProfile(profileId);
        if (action === 'back') this.hideProfile(profileId);
        if (action === 'connect') this.connect(profileId);
        if (action === 'files') window.openHostFiles?.(profileId);
        if (action === 'favorite') this.toggleFavorite(profileId);
        if (action === 'edit') this.openEditor(profileId);
        if (action === 'context' && profile) window.HostContext?.open(profile.id, `${profile.name} · ${profile.username}@${profile.host}:${profile.port}`);
        if (action === 'copy-address' && profile) window.HostDetails?.copyAddress(profile);
        if (action === 'duplicate') this.duplicateProfile(profileId);
        if (action === 'service-map' && profile) window.ServiceMap?.openHost(profileId, button);
        if (action === 'share' && profile) window.HostSharing?.open(profile);
        if (action === 'key-setup' && profile) window.KeySetup?.open(profile);
        if (action === 'delete') this.deleteProfile(profileId);
    },

    // Choosing a host shows its details; an open editor with changes asks first.
    async showProfile(profileId) {
        const modal = document.getElementById('profileManagementModal');
        if (modal?.classList.contains('has-profile-editor')) {
            await this.requestManagementList();
            if (modal.classList.contains('has-profile-editor')) return;
        }
        this.shownProfileId = profileId;
        // On a narrow screen the list and the details take turns.
        modal?.classList.add('has-host-details');
        this.renderManagementList();
        const list = document.getElementById('profileManagementList');
        if (list?.getClientRects().length) this.inspectButton(profileId)?.focus({preventScroll: true});
        else document.getElementById('profileDetailView')?.focus({preventScroll: true});
    },

    hideProfile(profileId) {
        this.shownProfileId = null;
        this.renderManagementList();
        this.inspectButton(profileId)?.focus();
    },

    inspectButton(profileId) {
        return Array.from(document.querySelectorAll('#profileManagementList .profile-inspect-button'))
            .find(button => button.dataset.profileId === profileId);
    },

    setProfiles(profiles) {
        this.profiles = Array.isArray(profiles) ? profiles : [];
        this.profilesLoaded = true;
        window.HostPlatform?.refreshSessionIcons(typeof SessionManager !== 'undefined' ? SessionManager : null, this.profiles);
        if (typeof SessionManager !== 'undefined') SessionManager.refreshSessionLabels?.();
        this.renderProfileSelect();
        this.renderManagementList();
        // The other resources name the hosts that use them.
        if (!this.editingKeyId && !this.replacingKeyId) this.renderKeysList();
        window.JumpHostManager?.renderList?.();
        window.SocksProxyManager?.renderList?.();
        this.refreshEmptyPanes();
        if (
            typeof window.dispatchEvent === 'function'
            && typeof window.CustomEvent === 'function'
        ) {
            window.dispatchEvent(new window.CustomEvent('profile-list-change'));
        }
    },

    upsertProfile(profile) {
        if (!profile || !profile.id) return;
        this.setProfiles(this.profiles.some(item => item.id === profile.id)
            ? this.profiles.map(item => item.id === profile.id
                ? profile
                : item)
            : [...this.profiles, profile]);
    },

    removeProfile(profileId) {
        if (!profileId) return;
        this.setProfiles(this.profiles.filter(item => item.id !== profileId));
    },

    setKeys(keys) {
        this.keysLoaded = true;
        this.keysLoadFailed = false;
        this.keyLoadAttempts = 0;
        clearTimeout(this.keyLoadTimer);
        this.keyLoadTimer = null;
        this.keys = Array.isArray(keys) ? keys : [];
        this.renderKeySelect();
        this.renderKeysList();
        this.renderEditorSelects();
        this.renderManagementList();
        this.refreshEmptyPanes();
    },

    upsertKeySummary(summary) {
        if (!summary || !summary.id) return;
        const exists = this.keys.some(key => key.id === summary.id);
        this.setKeys(exists
            ? this.keys.map(key => key.id === summary.id
                ? {...key, ...summary}
                : key)
            : [...this.keys, summary]);
    },

    refreshEmptyPanes() {
        if (typeof SessionManager !== 'undefined') {
            SessionManager.refreshEmptyPanes();
        }
    },

    // Whether a saved password assigned to the host, jump host ("jump:<id>")
    // or SOCKS5 proxy ("socks:<id>") is ready, so the host cards say "Saved"
    // instead of "Password needed". The password state is loaded once, when a
    // card first needs it; later loads and changes announce themselves.
    savedPasswordReady(resourceId) {
        const credentials = window.NativeCredentials;
        const ready = credentials?.savedPasswordReady?.(resourceId);
        if (ready === null && !this.credentialStateRequested && credentials?.load && window.isSecureContext === true) {
            this.credentialStateRequested = true;
            credentials.load().catch(() => {});
        }
        return ready === true;
    },

    // Whether the password assigned to the saved host of a session is usable
    // and the host still is the destination the session connected to.
    savedPasswordFits(session) {
        const profile = session.profileId ? this.getProfile(session.profileId) : null;
        return profile?.auth_type === 'password' && window.SavedHostRoute.sameEndpoint({...session, guest: 0}, profile)
            && this.savedPasswordReady(session.profileId);
    },

    getProfile(profileId) {
        return this.profiles.find(profile => profile && profile.id === profileId) || null;
    },

    createEmptyPaneContent(paneIndex, options = {}) {
        const empty = document.createElement('div');
        empty.className = 'pane-empty profile-launcher';
        const returnLabel = typeof options.returnLabel === 'string'
            ? options.returnLabel.trim()
            : '';
        const canReturn = returnLabel && typeof options.onReturn === 'function';
        if (canReturn) {
            empty.classList.add('profile-launcher-replacement');
        }

        const profiles = this.profilesLoaded ? this.profiles : [];
        const icon = document.createElement('div');
        icon.className = 'pane-empty-icon material-icons';
        icon.setAttribute('aria-hidden', 'true');
        icon.textContent = 'dns';
        const title = document.createElement('div');
        title.className = 'profile-launcher-title';
        title.textContent = canReturn
            ? this.t('panes.selectSession', 'Select a session or use Quick Connect')
            : profiles.length
            ? this.t('panes.whereTo', 'Where do you want to connect?')
            : this.t('panes.emptyPane', 'Empty pane');
        empty.append(icon, title);

        if (canReturn || !profiles.length) {
            const hint = document.createElement('div');
            hint.className = 'profile-launcher-hint';
            hint.textContent = canReturn
                ? this.t(
                    'panes.sessionPreserved',
                    '{label} remains open. This pane changes only after another connection succeeds.',
                ).replace('{label}', () => returnLabel)
                : this.t('panes.selectSession', 'Select a session or open a connection');
            empty.appendChild(hint);
        }

        if (canReturn) {
            const returnButton = document.createElement('button');
            returnButton.type = 'button';
            returnButton.className = 'btn btn-secondary profile-launcher-return';
            const returnText = this.t(
                'panes.returnToSession',
                'Back to {label}',
            ).replace('{label}', () => returnLabel);
            const returnIcon = document.createElement('span');
            returnIcon.className = 'material-icons';
            returnIcon.setAttribute('aria-hidden', 'true');
            returnIcon.textContent = 'arrow_back';
            const returnCopy = document.createElement('span');
            returnCopy.textContent = returnText;
            returnButton.append(returnIcon, returnCopy);
            returnButton.addEventListener('click', event => {
                event.stopPropagation();
                options.onReturn();
            });
            empty.appendChild(returnButton);
        }

        if (profiles.length) {
            const search = document.createElement('input');
            search.type = 'search';
            search.className = 'form-control profile-launcher-search';
            search.value = typeof options.searchQuery === 'string' ? options.searchQuery : '';
            search.autocomplete = 'off';
            search.spellcheck = false;
            search.placeholder = this.t('panes.whereToPlaceholder', 'Find a host or type user@host');
            search.setAttribute('aria-label', this.t('profiles.search', 'Search saved connections'));
            search.addEventListener('click', event => event.stopPropagation());
            const sectionContainer = document.createElement('div');
            sectionContainer.className = 'profile-launcher-sections';

            const createProfileCard = profile => {
                const button = document.createElement('button');
                button.type = 'button';
                button.className = 'profile-launcher-card';
                button.dataset.profileId = profile.id;
                button.dataset.tone = window.ConnectionOverview?.groupTone(profile.group || '') || '3';

                const name = document.createElement('span');
                name.className = 'profile-launcher-name';
                name.textContent = profile.name;
                if (window.HostPlatform) name.prepend(window.HostPlatform.render(profile));
                const endpoint = document.createElement('span');
                endpoint.className = 'profile-launcher-endpoint';
                endpoint.textContent = ProfileLauncherUtils.formatEndpoint(profile);
                endpoint.title = endpoint.textContent;

                const readiness = ProfileLauncherUtils.getProfileReadiness(profile, {
                    keys: this.keys,
                    keysLoaded: this.keysLoaded || this.keysLoadFailed,
                    jumpHostsLoaded: window.JumpHostManager?.loaded,
                    jumpHosts: window.JumpHostManager?.jumpHosts || [],
                    socksProxies: window.SocksProxyManager?.socksProxies || [],
                    socksProxiesLoaded: window.SocksProxyManager?.loaded,
                    savedPasswordReady: id => this.savedPasswordReady(id),
                });
                const label = this.t(readiness.labelKey, readiness.label);
                const summary = readiness.pending
                    ? label : `${label} · ${this.t(readiness.actionKey, readiness.action)}`;
                button.disabled = readiness.pending === true;
                button.dataset.readiness = readiness.state;
                button.setAttribute(
                    'aria-label',
                    `${String(profile.name || '')}, ${endpoint.textContent}, ${summary}`,
                );
                button.append(name, endpoint);
                if (profile.favorite === true) {
                    const favorite = document.createElement('span');
                    favorite.className = 'material-icons profile-launcher-favorite';
                    favorite.setAttribute('aria-hidden', 'true');
                    favorite.textContent = 'star';
                    button.appendChild(favorite);
                }
                // A host that connects right away needs no remark.
                if (readiness.state !== 'saved') {
                    const locked = readiness.state === 'password-needed';
                    const action = document.createElement('span');
                    action.className = `profile-launcher-action${locked ? ' material-icons' : ''}`;
                    action.setAttribute('aria-hidden', 'true');
                    action.textContent = locked ? 'lock' : label;
                    if (locked) button.title = label;
                    button.appendChild(action);
                }
                button.addEventListener('click', event => {
                    event.stopPropagation();
                    if (window.launchProfileForPane) {
                        window.launchProfileForPane(profile.id, paneIndex);
                    }
                });
                return button;
            };

            const createSection = (label, cards, className = '') => {
                const section = document.createElement('section');
                section.className = `profile-launcher-section ${className}`.trim();
                const heading = document.createElement('h3');
                heading.className = 'profile-launcher-section-title';
                heading.textContent = label;
                heading.title = label;
                const list = document.createElement('div');
                list.className = 'profile-launcher-list';
                list.append(...cards);
                section.append(heading, list);
                return section;
            };
            const createEntry = (className, iconName, text, detail, onClick) => {
                const button = document.createElement('button');
                button.type = 'button';
                button.className = `profile-launcher-card ${className}`;
                const name = document.createElement('span');
                name.className = 'profile-launcher-name';
                const entryIcon = document.createElement('span');
                entryIcon.className = 'material-icons';
                entryIcon.setAttribute('aria-hidden', 'true');
                entryIcon.textContent = iconName;
                name.append(entryIcon, text);
                const endpoint = document.createElement('span');
                endpoint.className = 'profile-launcher-endpoint';
                endpoint.textContent = detail;
                button.append(name, endpoint);
                button.addEventListener('click', event => {
                    event.stopPropagation();
                    onClick();
                });
                return button;
            };
            const groupLabels = {
                favorites: this.t('profiles.favorites', 'Favorites'),
                ungrouped: this.t('profiles.ungrouped', 'Ungrouped'),
            };
            const groupSections = list => ProfileLauncherUtils.buildProfileSections(list, '', groupLabels)
                .map(section => createSection(section.label, section.profiles.map(createProfileCard)));

            const renderMatches = () => {
                const destination = ProfileLauncherUtils.parseDestination(search.value);
                // Without a typed port the saved host decides about it.
                const exact = destination ? profiles.filter(profile => window.SavedHostRoute?.sameEndpoint(
                    {...destination, port: destination.port || profile.port}, profile,
                )) : [];
                if (destination && !exact.length) {
                    const target = {...destination, port: destination.port || 22};
                    sectionContainer.append(createEntry('profile-launcher-typed', 'terminal',
                        this.t('panes.connectTo', 'Connect to {target}').replace('{target}', () => search.value.trim()),
                        this.t('connection.newConnection', 'Quick Connect'),
                        () => window.openConnectionFormFor?.(target, paneIndex)));
                }
                // The endpoint decides too: a typed [address] is saved without brackets.
                const shown = new Set([...ProfileLauncherUtils.filterAndSortProfiles(profiles, search.value), ...exact]);
                sectionContainer.append(...groupSections(profiles.filter(profile => shown.has(profile))));
                if (!sectionContainer.childElementCount) {
                    const noMatches = document.createElement('p');
                    noMatches.className = 'no-items';
                    noMatches.textContent = this.t(
                        'profiles.noMatches',
                        'No saved connections match this search.',
                    );
                    sectionContainer.appendChild(noMatches);
                }
                return exact.map(profile => profile.id);
            };
            const renderStart = () => {
                const {resume, recent, favorites, rest} = this.launcherStart(profiles);
                if (resume.length) {
                    sectionContainer.append(createSection(this.t('workFirst.title', 'Continue working'), resume.map(offer => {
                        const entry = createEntry('profile-launcher-resume', 'pause_circle', offer.name, offer.destination,
                            () => SessionManager.resumeDetached(offer.detachedId));
                        const action = document.createElement('span');
                        action.className = 'profile-launcher-action';
                        action.textContent = this.t('panes.resume', 'Resume');
                        entry.append(action);
                        const label = this.t('session.offerRemove', 'Remove from WebSSH');
                        const remove = document.createElement('button');
                        remove.type = 'button';
                        remove.className = 'material-icons profile-launcher-remove';
                        remove.textContent = 'close';
                        remove.title = label;
                        remove.setAttribute('aria-label', `${label}: ${offer.name}`);
                        remove.addEventListener('click', event => {
                            event.stopPropagation();
                            this.removeKeptSession(offer.detachedId, paneIndex);
                        });
                        const row = document.createElement('div');
                        row.className = 'profile-launcher-kept';
                        row.append(entry, remove);
                        return row;
                    }), 'profile-launcher-waiting'));
                }
                if (recent.length) sectionContainer.append(createSection(this.t('panes.recent', 'Recently connected'), recent.map(createProfileCard)));
                if (favorites.length) sectionContainer.append(createSection(groupLabels.favorites, favorites.map(createProfileCard)));
                // The host list beside the terminals shows the same hosts; the
                // stylesheet leaves this part out while that list is open.
                const others = document.createElement('div');
                others.className = 'profile-launcher-all';
                others.append(...groupSections(rest));
                sectionContainer.append(others);
            };
            let exactIds = [];
            const renderSections = () => {
                sectionContainer.replaceChildren();
                exactIds = (search.value.trim() ? renderMatches() : renderStart()) || [];
            };
            search.addEventListener('keydown', event => {
                if (event.key !== 'Enter' || event.isComposing || !search.value.trim()) return;
                event.preventDefault();
                const cards = [...sectionContainer.querySelectorAll('.profile-launcher-card')];
                (cards.find(card => exactIds.includes(card.dataset.profileId)) || cards[0])?.click();
            });
            search.addEventListener('input', renderSections);
            renderSections();
            empty.append(search, sectionContainer);
        }

        if (profiles.length) return empty;
        const newConnection = document.createElement('button');
        newConnection.type = 'button';
        newConnection.className = 'btn btn-secondary profile-launcher-new';
        newConnection.textContent = window.i18n
            ? i18n.t('connection.newConnection')
            : 'Quick Connect';
        newConnection.addEventListener('click', event => {
            event.stopPropagation();
            window.openConnectionModalForPane?.(paneIndex);
        });
        empty.appendChild(newConnection);
        return empty;
    },

    // The pane is drawn again; the focus goes on to the next kept session,
    // else to the search field.
    async removeKeptSession(sessionId, paneIndex) {
        const buttons = () => [...document.querySelectorAll(`.terminal-pane[data-pane-index="${paneIndex}"] .profile-launcher-remove`)];
        const index = Math.max(0, buttons().indexOf(document.activeElement));
        if (!await SessionManager.removeDetached(sessionId)) return;
        const left = buttons();
        (left[Math.min(index, left.length - 1)]
            || document.querySelector(`.terminal-pane[data-pane-index="${paneIndex}"] .profile-launcher-search`))?.focus();
    },

    // What an empty pane offers first: detached tmux sessions, then the hosts
    // this browser connected to last or, before there are any, the favorites.
    launcherStart(profiles) {
        const model = window.OverviewModel;
        if (!model) return {resume: [], recent: [], favorites: [], rest: profiles};
        const {resume} = model.workFirst({detached: SessionManager.getDetachedSessions?.() || []});
        // With the classic Overview the empty pane adds only the kept sessions
        // to the hosts: no other place shows them.
        if (!window.OverviewWorkspace) return {resume, recent: [], favorites: [], rest: profiles};
        const hostList = model.hosts({profiles}).map(host => ({...host, favorite: false}));
        const recent = model.workFirst({hostList, history: window.ConnectionHistory?.getHistory?.() || []})
            .recent.map(host => host.profile);
        const favorites = recent.length ? [] : profiles.filter(profile => profile.favorite === true).slice(0, 6);
        const shown = new Set([...recent, ...favorites]);
        return {resume, recent, favorites, rest: profiles.filter(profile => !shown.has(profile))};
    },

    renderProfileSelect() {
        const select = document.getElementById('profileSelect');
        if (!select) return;

        const current = select.value;
        select.replaceChildren();
        const placeholder = document.createElement('option');
        placeholder.value = '';
        placeholder.textContent = this.t(
            'connection.selectProfile',
            '-- Select Saved Connection --',
        );
        select.appendChild(placeholder);

        this.profiles.forEach(profile => {
            const option = document.createElement('option');
            option.value = profile.id;
            option.textContent = profile.name;
            select.appendChild(option);
        });
        if (current && this.profiles.some(profile => profile.id === current)) {
            select.value = current;
        }
    },

    renderKeySelect() {
        const selects = [
            document.getElementById('keySelect'),
            document.getElementById('jhKeySelect')
        ].filter(Boolean);

        selects.forEach(select => {
            const current = select.value;
            select.replaceChildren();
            const placeholder = document.createElement('option');
            placeholder.value = '';
            placeholder.textContent = this.t(
                'connection.selectSSHKey',
                '-- Select SSH Key --',
            );
            select.appendChild(placeholder);
            this.keys.forEach(key => {
                const option = document.createElement('option');
                option.value = key.id;
                option.textContent = `${key.name} (${key.key_type})`;
                select.appendChild(option);
            });
            if (current) select.value = current;
        });
    },

    // copyPublicKey puts the public key of a stored key on the clipboard as
    // one authorized_keys line, for the target host's ~/.ssh/authorized_keys.
    async copyPublicKey(keyId) {
        const line = authorizedKeyLine(this.keys.find(key => key.id === keyId));
        if (!line) return;
        try {
            // Over plain HTTP the Clipboard API is missing; the terminal's
            // copy helper falls back to a hidden textarea there.
            const copy = window.TerminalManager?.writeTextToClipboard
                ? text => window.TerminalManager.writeTextToClipboard(text)
                : text => navigator.clipboard.writeText(text);
            await copy(line + '\n');
            window.showNotification?.(this.t('keys.publicKeyCopied', 'Public key copied. Add the line to ~/.ssh/authorized_keys on the host.'), 'success');
        } catch {
            window.showNotification?.(this.t('keys.publicKeyCopyFailed', 'The public key could not be copied.'), 'error');
        }
    },

    renderKeysList() {
        const container = document.getElementById('keysList');
        if (!container) return;

        if (this.keys.length === 0 && this.keysLoadFailed && !this.keysLoaded) {
            const notice = document.createElement('p');
            notice.className = 'no-items';
            notice.setAttribute('role', 'status');
            notice.textContent = this.t('keys.loadFailed', 'SSH keys could not be loaded. WebSSH tries again shortly.');
            const retry = document.createElement('button');
            retry.type = 'button';
            retry.className = 'btn btn-sm btn-secondary';
            retry.textContent = this.t('keys.loadRetry', 'Try again');
            retry.addEventListener('click', () => this.loadKeys());
            container.replaceChildren(notice, retry);
            return;
        }

        if (this.keys.length === 0) {
            const empty = document.createElement('p');
            empty.className = 'no-items';
            empty.textContent = this.t('empty.keys', 'No SSH keys stored. Use the upload form to add a key for your connections.');
            container.replaceChildren(empty);
            return;
        }

        container.replaceChildren();
        this.keys.forEach((key, index) => {
            const keyItem = document.createElement('div');
            keyItem.className = 'key-item';
            const replacing = this.replacingKeyId === key.id;
            keyItem.classList.toggle('replacing', replacing);

            const keyInfo = document.createElement('div');
            keyInfo.className = 'key-info';

            if (this.editingKeyId === key.id) {
                const renameEditor = document.createElement('div');
                renameEditor.className = 'key-rename-editor';
                const input = document.createElement('input');
                input.type = 'text';
                input.className = 'form-control key-rename-input';
                input.id = 'keyRenameInput';
                input.dataset.keyId = key.id;
                input.value = this.editingKeyName ?? key.name;
                input.maxLength = 128;
                input.disabled = this.keyRenamePending;
                renameEditor.appendChild(input);
                keyInfo.appendChild(renameEditor);
            } else {
                const nameStrong = document.createElement('strong');
                nameStrong.textContent = key.name;
                keyInfo.appendChild(nameStrong);
            }

            const typeSpan = document.createElement('span');
            typeSpan.className = 'key-type';
            typeSpan.textContent = key.key_type;

            const dateSpan = document.createElement('span');
            dateSpan.className = 'key-date';
            dateSpan.textContent = `${this.t('keys.uploadedAt', 'Uploaded')}: ${new Date(key.uploaded_at).toLocaleString(window.i18n?.getLanguage() || undefined)}`;

            keyInfo.appendChild(typeSpan);
            keyInfo.appendChild(dateSpan);
            const fingerprint = keyFingerprint(key);
            if (fingerprint) {
                const fingerprintSpan = document.createElement('span');
                fingerprintSpan.className = 'key-fingerprint';
                const fingerprintLabel = document.createElement('span');
                fingerprintLabel.className = 'sr-only';
                fingerprintLabel.textContent = `${this.t('keys.fingerprint', 'Fingerprint')}: `;
                fingerprintSpan.append(fingerprintLabel, fingerprint);
                fingerprintSpan.title = this.t('keys.fingerprint', 'Fingerprint');
                keyInfo.appendChild(fingerprintSpan);
            }

            const actions = document.createElement('div');
            actions.className = 'key-item-actions';
            const addAction = (action, label, style) => {
                const button = document.createElement('button');
                button.type = 'button';
                button.className = `btn btn-sm ${style}`;
                button.dataset.keyAction = action;
                button.dataset.keyId = key.id;
                button.textContent = label;
                button.disabled = (
                    this.editingKeyId === key.id && this.keyRenamePending
                ) || (replacing && this.keyReplacePending);
                actions.appendChild(button);
                return button;
            };

            if (this.editingKeyId === key.id) {
                addAction(
                    'save-rename',
                    this.t('keys.saveName', 'Save name'),
                    'btn-primary',
                );
                addAction(
                    'cancel-rename',
                    this.t('common.cancel', 'Cancel'),
                    'btn-secondary',
                );
            } else if (replacing) {
                addAction(
                    'confirm-replace',
                    this.t('keys.replaceConfirm', 'Replace stored key'),
                    'btn-danger',
                );
                addAction(
                    'cancel-replace',
                    this.t('common.cancel', 'Cancel'),
                    'btn-secondary',
                );
            } else {
                if (authorizedKeyLine(key)) {
                    const copyButton = addAction(
                        'copy-public',
                        this.t('keys.copyPublicKey', 'Copy public key'),
                        'btn-secondary',
                    );
                    copyButton.setAttribute(
                        'aria-label',
                        this.t('keys.copyPublicKeyNamed', 'Copy public key: {name}').replace('{name}', () => key.name),
                    );
                }
                const renameButton = addAction(
                    'rename',
                    this.t('keys.rename', 'Rename'),
                    'btn-secondary',
                );
                renameButton.setAttribute(
                    'aria-label',
                    this.t('keys.renameNamed', 'Rename {name}').replace('{name}', () => key.name),
                );
                const replaceButton = addAction(
                    'replace',
                    this.t('keys.replace', 'Replace'),
                    'btn-secondary',
                );
                replaceButton.setAttribute(
                    'aria-label',
                    this.t('keys.replaceNamed', 'Replace {name}').replace('{name}', () => key.name),
                );
                addAction('delete', this.t('common.delete', 'Delete'), 'btn-danger');
            }

            if (window.DetailView) keyItem.append(window.DetailView.icon('key', 'key-item-icon'));
            keyItem.appendChild(keyInfo);
            if (window.DetailView) {
                keyItem.append(window.DetailView.usedBy([...this.profiles, ...(window.JumpHostManager?.jumpHosts || [])]
                    .filter(entry => entry.auth_type === 'key' && entry.key_id === key.id)));
            }
            keyItem.appendChild(actions);

            if (replacing) {
                const replacementEditor = document.createElement('div');
                replacementEditor.className = 'key-replace-editor';
                const inputId = `key-replacement-${index}`;
                const warningId = `key-replacement-warning-${index}`;
                const statusId = `key-replacement-status-${index}`;

                const warning = document.createElement('p');
                warning.id = warningId;
                warning.className = 'key-replace-warning';
                warning.textContent = this.t(
                    'keys.replaceWarning',
                    'Install the matching public key on every target first. The replacement must be another {type} private key. Future connections using this key will switch immediately; active sessions stay connected.',
                ).replace('{type}', key.key_type);

                const label = document.createElement('label');
                label.htmlFor = inputId;
                label.textContent = this.t(
                    'keys.replacementPrivateKey',
                    'Replacement private key',
                );

                const textarea = document.createElement('textarea');
                textarea.id = inputId;
                textarea.className = 'form-control key-replace-input';
                textarea.dataset.keyId = key.id;
                textarea.rows = 7;
                textarea.maxLength = 64 * 1024;
                textarea.value = this.replacementKeyContent;
                textarea.disabled = this.keyReplacePending;
                textarea.setAttribute('aria-describedby', `${warningId} ${statusId}`);

                const status = document.createElement('div');
                status.id = statusId;
                status.className = 'key-replace-status';
                status.setAttribute('role', 'status');
                status.setAttribute('aria-live', 'polite');
                status.classList.toggle('error', Boolean(this.keyReplaceError));
                status.textContent = this.keyReplacePending
                    ? this.t('keys.replacing', 'Replacing key...')
                    : (this.keyReplaceError || '');

                replacementEditor.append(warning, label, textarea, status);
                keyItem.appendChild(replacementEditor);
            }

            container.appendChild(keyItem);
        });

        if (this.editingKeyId && !this.keyRenamePending) {
            container.querySelector(
                `.key-rename-input[data-key-id="${CSS.escape(this.editingKeyId)}"]`
            )?.focus();
        }
        if (this.replacingKeyId && !this.keyReplacePending) {
            container.querySelector(
                `.key-replace-input[data-key-id="${CSS.escape(this.replacingKeyId)}"]`
            )?.focus();
        }
    },

    selectProfile(profileId) {
        const profile = this.profiles.find(p => p.id === profileId);
        if (!profile) return;
        this.selectedProfileId = profile.id;

        document.getElementById('hostInput').value = profile.host;
        document.getElementById('portInput').value = profile.port;
        document.getElementById('usernameInput').value = profile.username;
        window.ConnectionCommandManager?.applyProfile(profile);
        const legacyNotice = document.getElementById('legacyCommandsNotice');
        const convertButton = document.getElementById('convertLegacyCommandsBtn');
        const hasLegacyCommands = !profile.startup_mode
            && !profile.command_set_id
            && typeof profile.startup_commands === 'string'
            && profile.startup_commands.trim();
        legacyNotice?.classList.toggle('hidden', !hasLegacyCommands);
        if (convertButton) {
            convertButton.onclick = hasLegacyCommands
                ? () => CommandSetManager.openLegacyConversion(profile)
                : null;
        }

        document.getElementById('authTypeSelect').value = profile.auth_type;

        this.handleAuthTypeChange(profile.auth_type);

        document.getElementById('keySelect').value =
            profile.auth_type === 'key' ? profile.key_id || '' : '';

        // Jump host (bastion) reference — the password is entered at connect time.
        const jumpHostSelect = document.getElementById('jumpHostSelect');
        if (jumpHostSelect) {
            jumpHostSelect.value = profile.jump_host_id || '';
            document.getElementById('jumpHostPasswordInput').value = '';
            if (window.JumpHostManager) {
                window.JumpHostManager.updatePasswordVisibility();
            }
        }
        document.getElementById('passwordInput').value = '';
        window.CredentialPicker?.restore?.('passwordInput');
        window.CredentialPicker?.restore?.('jumpHostPasswordInput');
        window.SocksProxyManager?.selectReference(document.getElementById('socksProxySelect'), profile.socks_proxy_id);
        const socksPassword = document.getElementById('socksProxyPasswordInput');
        if (socksPassword) socksPassword.value = '';
        window.SocksProxyManager?.updatePasswordVisibility();
        window.SocksProxyManager?.updateRouteControls();
        window.CredentialPicker?.restore?.('socksProxyPasswordInput');
        const useTmuxCheck = document.getElementById('useTmuxCheck');
        if (useTmuxCheck) useTmuxCheck.checked = profile.use_tmux === true;
        window.setConnectionAdvancedExpanded?.(
            ProfileLauncherUtils.usesAdvancedConnectionSettings(profile)
        );
    },

    connectionProfileId(data) {
        const profile = this.profiles.find(item => item.id === this.selectedProfileId);
        return profile && window.SavedHostRoute.sameEndpoint(data, profile) ? profile.id : null;
    },

    clearLegacyCommands() {
        document.getElementById('legacyCommandsNotice')?.classList.add('hidden');
    },

    handleAuthTypeChange(authType) {
        window.SocksProxyManager?.updateRouteControls();
        const passwordGroup = document.getElementById('passwordGroup');
        const keyGroup = document.getElementById('keyGroup');

        if (authType === 'password') {
            passwordGroup.classList.remove('hidden');
            keyGroup.classList.add('hidden');
            document.getElementById('passwordInput').required = !window.ConnectionValidation?.isGateway(document.getElementById('usernameInput').value);
            document.getElementById('keySelect').required = false;
        } else if (authType === 'key') {
            passwordGroup.classList.add('hidden');
            keyGroup.classList.remove('hidden');
            document.getElementById('passwordInput').required = false;
            document.getElementById('keySelect').required = true;
        } else {
            passwordGroup.classList.add('hidden');
            keyGroup.classList.add('hidden');
            document.getElementById('passwordInput').required = false;
            document.getElementById('keySelect').required = false;
        }
        window.CredentialPicker?.sync?.('passwordInput');
    },

    t(key, fallback) {
        return window.i18n?.t(key, fallback) ?? fallback;
    },

    failureText(failed, fallback) {
        return window.WebSSHServerText?.message(failed) || failed?.error || fallback;
    },

    inferPostConnectMode(profile) {
        return window.ConnectionCommandManager?.inferProfileMode(profile)
            || (profile.command_set_id ? 'command_set'
                : profile.command_id ? 'command'
                    : profile.startup_commands ? 'free_text' : 'none');
    },

    openManagement() {
        const modal = document.getElementById('profileManagementModal');
        const retainEditor = modal?.classList.contains('has-profile-editor')
            && this.editorBaseline !== null;
        window.HostDetails?.forgetNotes();
        if (!retainEditor) {
            this.editingProfileId = null;
            modal?.classList.remove('has-host-details');
            this.showManagementList();
        }
        this.loadProfiles();
        this.loadKeys();
        window.JumpHostManager?.load();
        window.SocksProxyManager?.load();
        if (!window.primaryWorkspaceController?.open('hosts', modal)) {
            window.ModalManager?.open(modal);
        }
        modal?.querySelector(retainEditor ? '#profileEditorName' : '#profileSearchInput')?.focus();
    },

    // The host form is open and differs from what it was opened with.
    hasUnsavedEditor() {
        return Boolean(document.getElementById('profileManagementModal')?.classList.contains('has-profile-editor')
            && this.editorBaseline !== null && this.editorSnapshot() !== this.editorBaseline);
    },

    async requestManagementList() {
        const modal = document.getElementById('profileManagementModal');
        const snapshot = this.editorSnapshot();
        const profileId = this.editingProfileId;
        if (modal?.classList.contains('has-profile-editor') && this.editorBaseline !== null
            && snapshot !== this.editorBaseline) {
            const accepted = await window.CommandSetManager?.confirmDialog?.({
                title: this.t('commandSets.discardTitle', 'Discard changes?'),
                message: this.t('commandSets.discardHint', 'Your unsaved changes will be lost.'),
                confirmLabel: this.t('commandSets.discard', 'Discard'),
                cancelLabel: this.t('commandSets.keepEditing', 'Keep editing'),
            });
            if (!accepted || profileId !== this.editingProfileId || snapshot !== this.editorSnapshot()) return;
        }
        this.showManagementList();
        const back = this.returnAfterClose;
        this.returnAfterSave = null;
        this.returnAfterClose = null;
        if (back) { back(); return; }
        const list = document.getElementById('profileManagementList');
        const target = list?.getClientRects().length
            ? this.inspectButton(profileId) || document.getElementById('newProfileBtn')
            : document.querySelector('#profileDetailView [data-profile-action="edit"]');
        target?.focus({preventScroll: true});
    },

    showManagementList() {
        this.nativeCredentialSaveGeneration = (this.nativeCredentialSaveGeneration || 0) + 1;
        const credentialPassword = document.getElementById('profileEditorCredentialPassword');
        if (credentialPassword) credentialPassword.value = '';
        this.editorBaseline = null;
        document.getElementById('profileManagementModal')?.classList.remove('has-profile-editor');
        document.getElementById('profileEditorView')?.classList.add('hidden');
        document.getElementById('profileManagementView')?.classList.remove('hidden');
        this.renderManagementList();
    },

    isGroupCollapsed(sectionKey) {
        if (String(this.profileSearchQuery || '').trim()) return false;
        return this.collapsedGroups.has(sectionKey);
    },

    toggleGroupCollapsed(sectionKey) {
        if (!sectionKey) return;
        if (this.collapsedGroups.has(sectionKey)) {
            this.collapsedGroups.delete(sectionKey);
        } else {
            this.collapsedGroups.add(sectionKey);
        }
        this.renderManagementList();
    },

    buildManagementSections() {
        return window.ProfileLauncherUtils?.buildProfileSections(
            this.profiles,
            this.profileSearchQuery,
            {
                favorites: this.t('profiles.favorites', 'Favorites'),
                ungrouped: this.t('profiles.ungrouped', 'Ungrouped'),
            },
        ) || [];
    },

    collapseAllGroups() {
        if (!this.isProfileSortingEnabled()) return false;
        const sections = this.buildManagementSections();
        const changed = sections.some(section => !this.collapsedGroups.has(section.key));
        if (!changed) return false;
        sections.forEach(section => this.collapsedGroups.add(section.key));
        this.renderManagementList();
        return true;
    },

    updateCollapseAllState(sections) {
        const button = document.getElementById('collapseAllProfilesBtn');
        if (!button) return;
        button.disabled = (
            !this.isProfileSortingEnabled()
            || !sections.some(section => !this.collapsedGroups.has(section.key))
        );
    },

    isProfileSortingEnabled() {
        return !String(this.profileSearchQuery || '').trim();
    },

    profileDropSlotForEvent(event) {
        const explicit = event.target.closest?.('[data-profile-drop-index]');
        if (explicit) return explicit;

        const card = event.target.closest?.('[data-profile-position]');
        if (!card) return null;
        const bounds = card.getBoundingClientRect();
        // Cards stand beside each other, the rows of the compact view below each other.
        const compact = document.getElementById('profileManagementList')?.classList.contains('is-compact');
        const after = compact ? Number(event.clientY) >= bounds.top + (bounds.height / 2)
            : Number(event.clientX) >= bounds.left + (bounds.width / 2);
        const index = Number(card.dataset.profilePosition) + Number(after);
        return card.parentElement?.querySelector(
            `[data-profile-drop-index="${index}"]`,
        ) || null;
    },

    clearProfileDragState(container) {
        container?.querySelectorAll('.is-dragging, [data-profile-drop-index].is-active').forEach(element => {
            element.classList.remove('is-dragging', 'is-active');
        });
        this.activeProfileDragId = null;
        this.activeProfileDropSlot = null;
    },

    renderManagementList() {
        const container = document.getElementById('profileManagementList');
        if (!container) return;
        const openMenus = new Set(Array.from(container.querySelectorAll('.profile-action-menu[open]'))
            .map(menu => menu.closest('[data-profile-card-id]')?.dataset.profileCardId));
        const active = document.activeElement;
        const activeMenu = container.contains(active) ? active.closest('.profile-action-menu') : null;
        const focusedProfileId = activeMenu?.closest('[data-profile-card-id]')?.dataset.profileCardId;
        const focusedAction = activeMenu ? active.dataset.profileAction : null;
        let focusTarget = null;
        const restoreFocus = () => {
            if (activeMenu) (focusTarget || document.getElementById('profileSearchInput'))?.focus({preventScroll: true});
        };
        // Hosts of other accounts stand below the user's own, on their own line.
        const appendShared = () => {
            const section = window.HostSharing?.section(this.profileSearchQuery);
            if (!section) return;
            const shared = document.createElement('div');
            shared.className = 'profile-management-list-groups';
            shared.append(section);
            container.append(shared);
        };
        container.replaceChildren();
        document.getElementById('profileManagementModal')?.classList.toggle('has-no-hosts', !this.profiles.length);
        if (!this.profiles.length) {
            window.HostDetails?.render(null);
            this.updateCollapseAllState([]);
            const empty = document.createElement('p');
            empty.className = 'no-items';
            empty.textContent = this.t('profiles.none', 'No saved connections.');
            const hint = document.createElement('span');
            hint.className = 'empty-state-hint';
            hint.textContent = this.t('empty.hostsHint', 'Create a saved connection or import hosts using the buttons above.');
            empty.appendChild(hint);
            container.appendChild(empty);
            appendShared();
            restoreFocus();
            return;
        }

        const sections = this.buildManagementSections();
        this.updateCollapseAllState(sections);
        const editing = document.getElementById('profileManagementModal')?.classList.contains('has-profile-editor');
        const listed = sections.flatMap(section => section.profiles);
        const shown = listed.find(profile => profile.id === this.shownProfileId) || null;
        this.shownProfileId = shown?.id || null;
        if (!shown) document.getElementById('profileManagementModal')?.classList.remove('has-host-details');
        window.HostDetails?.render(shown);
        const currentId = editing ? this.editingProfileId : this.shownProfileId;
        if (!sections.length) {
            const empty = document.createElement('p');
            empty.className = 'no-items';
            empty.textContent = this.t(
                'profiles.noMatches',
                'No saved connections match this search.',
            );
            container.appendChild(empty);
            appendShared();
            restoreFocus();
            return;
        }

        if (!this.isProfileSortingEnabled()) {
            const notice = document.createElement('p');
            notice.className = 'profile-sort-notice';
            const noticeIcon = document.createElement('span');
            noticeIcon.className = 'material-icons';
            noticeIcon.setAttribute('aria-hidden', 'true');
            noticeIcon.textContent = 'info';
            const noticeText = document.createElement('span');
            noticeText.textContent = this.t(
                'profiles.sortSearchDisabled',
                'Clear the search to reorder connections.',
            );
            notice.append(noticeIcon, noticeText);
            container.appendChild(notice);
        }

        const groups = document.createElement('div');
        groups.className = 'profile-management-list-groups';
        container.appendChild(groups);
        sections.forEach(section => {
            const sectionElement = document.createElement('section');
            sectionElement.className = 'profile-management-section';
            sectionElement.dataset.tone = window.ConnectionOverview?.groupTone(section.label || '') || '3';
            sectionElement.style?.setProperty('--hosts', String(Math.max(1, section.profiles.length)));
            const targetGroup = section.key === 'ungrouped' ? '' : section.label;
            const acceptsDrop = (
                section.key !== 'favorites'
                && this.isProfileSortingEnabled()
            );
            const collapsed = this.isGroupCollapsed(section.key);
            const heading = document.createElement('h3');
            heading.className = 'profile-management-section-title';
            if (acceptsDrop) {
                heading.dataset.profileDropGroup = targetGroup;
                heading.dataset.profileDropIndex = String(section.profiles.length);
            }
            const toggle = document.createElement('button');
            toggle.type = 'button';
            toggle.className = 'profile-management-section-toggle';
            toggle.dataset.profileGroupToggle = section.key;
            toggle.setAttribute('aria-expanded', String(!collapsed));
            const icon = document.createElement('span');
            icon.className = 'material-icons';
            icon.setAttribute('aria-hidden', 'true');
            icon.textContent = collapsed ? 'chevron_right' : 'expand_more';
            const label = document.createElement('span');
            label.textContent = section.label;
            const count = document.createElement('span');
            count.className = 'profile-management-section-count';
            count.textContent = String(section.profiles.length);
            toggle.append(icon, label, count);
            heading.appendChild(toggle);
            sectionElement.appendChild(heading);
            const items = document.createElement('div');
            items.className = 'profile-management-section-items';
            items.hidden = collapsed;
            sectionElement.appendChild(items);

            const appendDropSlot = (parent, index) => {
                if (!acceptsDrop) return;
                const slot = document.createElement('div');
                slot.className = 'profile-drop-slot';
                slot.dataset.profileDropGroup = targetGroup;
                slot.dataset.profileDropIndex = String(index);
                slot.setAttribute('aria-hidden', 'true');
                parent.append(slot);
            };

            section.profiles.forEach((profile, profileIndex) => {
                const card = document.createElement('article');
                card.className = 'profile-management-item';
                card.dataset.tone = window.ConnectionOverview?.groupTone(profile.group || '') || '3';
                if (this.organizationPending.has(profile.id)) {
                    card.classList.add('is-pending');
                }
                const canDrag = (
                    this.isProfileSortingEnabled()
                    && !this.organizationPending.has(profile.id)
                );
                card.dataset.profileCardId = profile.id;
                if (section.key !== 'favorites') {
                    card.dataset.profilePosition = String(profileIndex);
                }
                const dragHandle = document.createElement('button');
                dragHandle.type = 'button';
                dragHandle.className = 'profile-drag-handle';
                dragHandle.dataset.profileDragHandle = '';
                dragHandle.draggable = canDrag;
                dragHandle.disabled = !canDrag;
                const dragLabel = canDrag
                    ? profile.favorite === true
                        ? this.t('profiles.moveToGroup', 'Move {name} to group')
                        : this.t('profiles.reorder', 'Reorder {name}')
                    : this.organizationPending.has(profile.id)
                        ? this.t('profiles.updatePending', 'Update in progress')
                    : this.t(
                        'profiles.sortSearchDisabled',
                        'Clear the search to reorder connections.',
                    );
                dragHandle.setAttribute(
                    'aria-label',
                    dragLabel.replace('{name}', () => profile.name || ''),
                );
                dragHandle.title = dragHandle.getAttribute('aria-label');
                const dragIcon = document.createElement('span');
                dragIcon.className = 'material-icons';
                dragIcon.setAttribute('aria-hidden', 'true');
                dragIcon.textContent = 'drag_indicator';
                dragHandle.appendChild(dragIcon);
                const info = document.createElement('div');
                info.className = 'profile-management-info';
                const name = document.createElement('button');
                name.type = 'button';
                name.className = 'profile-inspect-button';
                name.dataset.profileAction = 'show';
                name.dataset.profileId = profile.id;
                name.setAttribute('aria-controls', 'profileDetailView');
                if (profile.id === currentId) name.setAttribute('aria-current', 'true');
                card.classList.toggle('is-selected', profile.id === currentId);
                name.textContent = profile.name;
                name.title = profile.name;
                const platform = window.HostPlatform?.render(profile);
                if (platform) platform.classList.add('profile-row-platform');
                if (profile.group && profile.favorite === true) {
                    const group = document.createElement('span');
                    group.className = 'profile-group-badge';
                    group.textContent = profile.group;
                    info.append(name, group);
                } else {
                    info.appendChild(name);
                }
                const target = document.createElement('span');
                target.className = 'profile-management-target';
                target.textContent = `${profile.username}@${profile.host}:${profile.port || 22}`;
                target.title = target.textContent;
                info.append(target);

                const actions = document.createElement('div');
                actions.className = 'profile-management-actions';
                const favorite = document.createElement('button');
                favorite.type = 'button';
                favorite.className = 'profile-favorite-button';
                favorite.dataset.profileAction = 'favorite';
                favorite.dataset.profileId = profile.id;
                favorite.disabled = this.organizationPending.has(profile.id);
                favorite.setAttribute('aria-pressed', String(profile.favorite === true));
                const favoriteLabel = this.t(
                    profile.favorite === true ? 'profiles.unfavorite' : 'profiles.favorite',
                    profile.favorite === true
                        ? 'Remove {name} from favorites'
                        : 'Add {name} to favorites',
                ).replace('{name}', () => profile.name || '');
                favorite.setAttribute('aria-label', favoriteLabel);
                favorite.title = favoriteLabel;
                const star = document.createElement('span');
                star.className = 'material-icons';
                star.setAttribute('aria-hidden', 'true');
                // While saving, show the requested state so the click is acknowledged at once.
                const pendingFavorite = this.favoritePending.has(profile.id);
                star.textContent = (profile.favorite === true) !== pendingFavorite ? 'star' : 'star_border';
                if (pendingFavorite) favorite.setAttribute('aria-busy', 'true');
                favorite.appendChild(star);
                const connect = document.createElement('button');
                connect.type = 'button';
                connect.className = 'btn btn-secondary profile-row-connect';
                connect.dataset.profileAction = 'connect';
                connect.dataset.profileId = profile.id;
                const connectLabel = `${this.t('connection.connect', 'Connect')} ${profile.name || profile.host}`;
                connect.setAttribute('aria-label', connectLabel);
                connect.title = connectLabel;
                const connectIcon = document.createElement('span');
                connectIcon.className = 'material-icons';
                connectIcon.setAttribute('aria-hidden', 'true');
                connectIcon.textContent = 'arrow_forward';
                const connectText = document.createElement('span');
                connectText.textContent = this.t('connection.connect', 'Connect');
                connect.append(connectText, connectIcon);
                actions.append(favorite);

                const actionMenu = document.createElement('details');
                actionMenu.className = 'profile-action-menu';
                actionMenu.open = !collapsed && openMenus.has(profile.id);
                const actionSummary = document.createElement('summary');
                actionSummary.className = 'btn btn-secondary btn-sm material-icons';
                actionSummary.setAttribute('aria-label',
                    `${this.t('common.actions', 'Actions')} ${profile.name || profile.host}`);
                actionSummary.textContent = 'more_horiz';
                const actionMenuItems = document.createElement('div');
                actionMenuItems.className = 'profile-action-menu-items';
                [
                    ...(window.ServiceMap?.offered(profile) ? [['service-map', this.t('serviceMap.title', 'X-ray view'), 'btn-secondary']] : []),
                    ['context', this.t('hostContext.title', 'Host context'), 'btn-secondary'],
                    ['edit', this.t('common.edit', 'Edit'), 'btn-secondary'],
                    ['duplicate', this.t('profiles.duplicate', 'Duplicate'), 'btn-secondary'],
                    ...(window.KeySetup?.offered(profile) ? [['key-setup', this.t('keySetup.action', 'Switch to an SSH key'), 'btn-secondary']] : []),
                    ...(window.HostSharing ? [['share', this.t('hostSharing.share', 'Share'), 'btn-secondary']] : []),
                    ['delete', this.t('common.delete', 'Delete'), 'btn-danger'],
                ].forEach(([action, label, style]) => {
                    const button = document.createElement('button');
                    button.type = 'button';
                    button.className = `btn btn-sm ${style}`;
                    button.dataset.profileAction = action;
                    button.dataset.profileId = profile.id;
                    button.textContent = label;
                    actionMenuItems.appendChild(button);
                });
                actionMenu.append(actionSummary, actionMenuItems);
                if (profile.id === focusedProfileId && !collapsed) {
                    focusTarget = focusedAction
                        ? Array.from(actionMenuItems.children).find(button => button.dataset.profileAction === focusedAction)
                        : actionSummary;
                }
                actions.appendChild(actionMenu);
                if (platform) card.append(platform);
                card.append(dragHandle, info);
                if (window.HostDetails?.summary) card.append(window.HostDetails.summary(profile), window.HostDetails.services(profile));
                card.append(connect, actions);
                appendDropSlot(card, profileIndex);
                if (profileIndex === section.profiles.length - 1) appendDropSlot(card, profileIndex + 1);
                items.appendChild(card);
            });
            groups.appendChild(sectionElement);
        });
        appendShared();
        restoreFocus();
    },

    _fillSelect(select, items, placeholder, labelBuilder) {
        if (!select) return;
        const current = select.value;
        select.replaceChildren();
        const none = document.createElement('option');
        none.value = '';
        none.textContent = placeholder;
        select.appendChild(none);
        items.forEach(item => {
            const option = document.createElement('option');
            option.value = item.id;
            option.textContent = labelBuilder(item);
            select.appendChild(option);
        });
        select.value = current;
    },

    renderEditorSelects() {
        const keySelect = document.getElementById('profileEditorKeySelect');
        const selectedKey = keySelect?.value;
        this._fillSelect(
            keySelect,
            this.keys,
            this.t('connection.selectSSHKey', 'Select SSH Key'),
            key => `${key.name} (${key.key_type})`,
        );
        this.selectEditorKey(selectedKey);
        const jumpSelect = document.getElementById('profileEditorJumpHostSelect');
        const selectedJump = jumpSelect?.value;
        this._fillSelect(
            jumpSelect,
            window.JumpHostManager?.jumpHosts || [],
            this.t('connection.noJumpHost', 'None (direct connection)'),
            jump => `${jump.name} (${jump.username}@${jump.host}:${jump.port})`,
        );
        this.selectEditorJumpHost(selectedJump);
        const socksSelect = document.getElementById('profileEditorSocksProxySelect');
        const selectedSocks = socksSelect?.value;
        this._fillSelect(socksSelect, window.SocksProxyManager?.socksProxies || [], this.t('connection.socksProxyNone', 'None'), proxy => `${proxy.name} (${proxy.host}:${proxy.port})`);
        window.SocksProxyManager?.selectReference(socksSelect, selectedSocks);
        window.SocksProxyManager?.updateRouteControls();
        this._fillSelect(
            document.getElementById('profileEditorCommandSelect'),
            window.CommandLibrary?.commands || [],
            this.t('commandModes.selectCommand', 'Select a Command'),
            command => command.name,
        );
        this._fillSelect(
            document.getElementById('profileEditorCommandSetSelect'),
            (window.CommandSetManager?.commandSets || []).filter(commandSet => !commandSet.parameters?.length),
            this.t('commandSets.none', 'Select a Command Set'),
            commandSet => commandSet.name,
        );
        this.renderEditorCommandPreview();
    },

    selectEditorKey(keyId) {
        const select = document.getElementById('profileEditorKeySelect');
        if (!select) return;
        if (keyId && !Array.from(select.options).some(option => option.value === keyId)) {
            // Keep the saved reference while its asynchronous inventory is loading.
            const option = document.createElement('option');
            option.value = keyId;
            option.textContent = this.keysLoaded
                ? this.t('connection.readinessKey', 'Key missing or unavailable')
                : this.keysLoadFailed
                    ? this.t('keys.loadFailed', 'SSH keys could not be loaded. WebSSH tries again shortly.')
                    : this.t('operations.loading', 'Loading…');
            select.appendChild(option);
        }
        select.value = keyId || '';
    },

    selectEditorJumpHost(jumpHostId) {
        const select = document.getElementById('profileEditorJumpHostSelect');
        if (!select) return;
        if (jumpHostId && !Array.from(select.options).some(option => option.value === jumpHostId)) {
            // A jump host that is not in the list (yet) must not turn into a direct route.
            const option = document.createElement('option');
            option.value = jumpHostId;
            option.textContent = window.JumpHostManager?.loaded
                ? this.t('connection.jumpHostMissing', 'Jump host missing')
                : this.t('operations.loading', 'Loading…');
            select.appendChild(option);
        }
        select.value = jumpHostId || '';
    },

    duplicateProfileName(name) {
        const suffix = this.t('profiles.copyNameSuffix', ' (copy)');
        const source = String(name || '').trim();
        const available = Math.max(0, 128 - suffix.length);
        return `${source.slice(0, available).trimEnd()}${suffix}`.slice(0, 128);
    },

    duplicateProfile(profileId) {
        this.openEditor(profileId, {duplicate: true});
    },

    openEditor(profileId = null, options = {}) {
        const modal = document.getElementById('profileManagementModal');
        // Where to go after a successful save: the caller that opened the editor, if it asked.
        if (!options.confirmed) {
            this.returnAfterSave = typeof options.returnAfterSave === 'function' ? options.returnAfterSave : null;
            // Leaving the editor without saving returns there as well.
            this.returnAfterClose = typeof options.returnAfterClose === 'function' ? options.returnAfterClose : null;
        }
        if (profileId && profileId === this.editingProfileId && !options.duplicate
            && modal?.classList.contains('has-profile-editor')) {
            document.getElementById('profileEditorName')?.focus();
            return;
        }
        if (!options.confirmed && modal?.classList.contains('has-profile-editor')
            && this.editorBaseline !== null && this.editorSnapshot() !== this.editorBaseline) {
            const snapshot = this.editorSnapshot();
            const manager = window.CommandSetManager;
            manager?.confirmDialog?.({
                title: this.t('commandSets.discardTitle', 'Discard changes?'),
                message: this.t('commandSets.discardHint', 'Your unsaved changes will be lost.'),
                confirmLabel: this.t('commandSets.discard', 'Discard'),
                cancelLabel: this.t('commandSets.keepEditing', 'Keep editing'),
            }).then(accepted => {
                if (accepted && snapshot === this.editorSnapshot()) this.openEditor(profileId, {...options, confirmed: true});
            });
            return;
        }
        const profile = profileId
            ? this.profiles.find(item => item.id === profileId)
            : null;
        if (profileId && !profile) return;
        const duplicating = options?.duplicate === true;
        this.editingProfileId = duplicating ? null : (profile?.id || null);
        if (this.editingProfileId) this.shownProfileId = this.editingProfileId;
        // The version the form shows; a save names it so that a change made
        // in another window meanwhile is reported instead of undone.
        this.editingProfileStamp = !duplicating && typeof profile?.updated_at === 'string' ? profile.updated_at : null;
        const inspectorTitle = document.getElementById('profileConnectionDetailsTitle');
        if (inspectorTitle) {
            inspectorTitle.textContent = profile?.name || this.t('profiles.create', 'New host');
            inspectorTitle.removeAttribute?.('data-i18n');
            const header = inspectorTitle.closest?.('.manager-card-header');
            if (header && !header.querySelector('.profile-inspector-close')) {
                const close = document.createElement('button');
                close.type = 'button';
                close.className = 'btn-icon profile-inspector-close inspector-return';
                close.setAttribute('aria-label', this.t('common.backToList', 'Back to list'));
                close.setAttribute('data-i18n-aria-label', 'common.backToList');
                const icon = document.createElement('span');
                icon.className = 'material-icons inspector-return-close';
                icon.setAttribute('aria-hidden', 'true');
                icon.textContent = 'close';
                const arrow = document.createElement('span');
                arrow.className = 'material-icons inspector-return-arrow';
                arrow.setAttribute('aria-hidden', 'true');
                arrow.textContent = 'arrow_back';
                const label = document.createElement('span');
                label.className = 'inspector-return-label';
                label.setAttribute('data-i18n', 'common.backToList');
                label.textContent = this.t('common.backToList', 'Back to list');
                close.append(icon, arrow, label);
                close.onclick = () => this.requestManagementList();
                header.append(close);
            }
        }
        // The placeholder of a missing jump host belongs to the previous host.
        this.selectEditorJumpHost(null);
        this.renderEditorSelects();

        document.getElementById('profileEditorForm')?.reset();
        this.setInlineKeyPanelExpanded(false);
        document.getElementById('profileEditorId').value = this.editingProfileId || '';
        const platformSelect = document.getElementById('profileEditorPlatformIcon');
        if (platformSelect) platformSelect.value = profile?.platform_icon || 'auto';
        const roleSelect = document.getElementById('profileEditorRole');
        if (roleSelect) {
            roleSelect.value = profile?.role_override || 'auto';
            // A stored value outside the catalog selects nothing; show the automatic choice.
            if (roleSelect.value !== (profile?.role_override || 'auto')) roleSelect.value = 'auto';
        }
        document.getElementById('profileEditorName').value = duplicating
            ? this.duplicateProfileName(profile?.name)
            : (profile?.name || '');
        document.getElementById('profileEditorGroup').value = profile?.group || '';
        document.getElementById('profileEditorHost').value = profile?.host || '';
        document.getElementById('profileEditorPort').value = profile?.port || 22;
        document.getElementById('profileEditorUsername').value = profile?.username || '';
        document.getElementById('profileEditorAuthType').value = profile?.auth_type || 'password';

        this.selectEditorKey(profile?.key_id);
        this.selectEditorJumpHost(profile?.jump_host_id);
        window.SocksProxyManager?.selectReference(document.getElementById('profileEditorSocksProxySelect'), profile?.socks_proxy_id);
        document.getElementById('profileEditorPostConnectMode').value = profile
            ? this.inferPostConnectMode(profile)
            : 'none';
        document.getElementById('profileEditorCommandSelect').value = profile?.command_id || '';
        document.getElementById('profileEditorCommandSetSelect').value = profile?.command_set_id || '';
        document.getElementById('profileEditorStartupCommands').value = profile?.startup_commands || '';
        const useTmux = document.getElementById('profileEditorUseTmux');
        if (useTmux) {
            useTmux.checked = profile
                ? profile.use_tmux === true
                : useTmux.dataset.default === 'true';
        }
        this.loadHerdrEditor(profile, useTmux?.dataset.default === 'true');
        const legacyAlgorithms = document.getElementById('profileEditorLegacyAlgorithms');
        if (legacyAlgorithms) legacyAlgorithms.checked = profile?.legacy_algorithms === true;
        const requirePostQuantum = document.getElementById('profileEditorRequirePostQuantum');
        if (requirePostQuantum) requirePostQuantum.checked = profile?.require_post_quantum === true;
        const runsWebSSH = document.getElementById('profileEditorRunsWebSSH');
        if (runsWebSSH) runsWebSSH.checked = profile?.runs_webssh === true;

        const hasOverride = Object.prototype.hasOwnProperty.call(
            profile || {}, 'parameters_override'
        );
        document.getElementById('profileEditorUseDefaultParameters').checked = !hasOverride;
        document.getElementById('profileEditorCommandParameters').value = hasOverride
            ? (profile.parameters_override || '')
            : '';

        const advanced = document.getElementById('profileAdvancedSettingsCard');
        if (advanced) advanced.open = false;
        this.updateEditorVisibility();
        document.getElementById('profileManagementModal')?.classList.add('has-profile-editor');
        document.getElementById('profileManagementView')?.classList.remove('hidden');
        document.getElementById('profileEditorView')?.classList.remove('hidden');
        this.renderManagementList();
        this.editorBaseline = this.editorSnapshot();
        if (typeof window.CustomEvent === 'function') window.dispatchEvent(new window.CustomEvent('webssh:profile-editor'));
        // A new host can start from what discovery found. The values are applied
        // after the baseline, so leaving the form asks before discarding them.
        const prefill = !profile && options.prefill && typeof options.prefill === 'object' ? options.prefill : null;
        this.greetingPlatform = null;
        if (prefill) {
            const text = (value, size) => (typeof value === 'string' ? value.slice(0, size) : '');
            document.getElementById('profileEditorName').value = text(prefill.name, 100);
            document.getElementById('profileEditorHost').value = text(prefill.host, 255);
            const port = Number(prefill.port);
            if (Number.isInteger(port) && port > 0 && port < 65536) document.getElementById('profileEditorPort').value = port;
            // What the SSH greeting named; kept only while the address stays the one that was scanned.
            if (typeof prefill.platform === 'string' && prefill.platform) {
                this.greetingPlatform = {platform: prefill.platform.slice(0, 32), host: text(prefill.host, 255), port: Number(prefill.port) || 22};
            }
            document.getElementById(prefill.host ? 'profileEditorUsername' : 'profileEditorHost')?.focus();
            return;
        }
        document.getElementById('profileEditorName')?.focus();
    },

    herdrEditorInput() {
        const mode = ['shell', 'tmux', 'herdr'].find(name => (
            document.getElementById(`profileEditorMode${name[0].toUpperCase()}${name.slice(1)}`)?.checked
        ));
        return {
            enabled: this.herdrEnabled === true,
            tmuxAvailable: Boolean(document.getElementById('profileEditorModeTmux')),
            saved: this.editorHerdrSaved,
            herdr: document.getElementById('profileEditorHerdr')?.checked === true,
            mode,
            startupMode: document.getElementById('profileEditorPostConnectMode')?.value || 'none',
        };
    },

    loadHerdrEditor(profile, tmuxDefault) {
        const option = document.getElementById('profileEditorHerdr');
        if (!option) return;
        this.editorHerdrSaved = profile || null;
        option.checked = profile?.herdr === true;
        this.setHerdrEditorMode(window.ProfileLauncherUtils.sessionModeOf(profile, tmuxDefault));
        this.syncHerdrEditor();
    },

    setHerdrEditorMode(mode) {
        for (const name of ['Shell', 'Tmux', 'Herdr']) {
            const choice = document.getElementById(`profileEditorMode${name}`);
            if (choice) choice.checked = name.toLowerCase() === mode;
        }
    },

    /** Apply the Herdr rules to the editor: what is shown, what is locked and why. */
    syncHerdrEditor() {
        const option = document.getElementById('profileEditorHerdr');
        if (!option) return;
        const state = window.ProfileLauncherUtils.herdrEditorState(this.herdrEditorInput());
        const setHidden = (id, hidden) => {
            document.getElementById(id)?.classList[hidden ? 'add' : 'remove']('hidden');
        };
        setHidden('profileEditorHerdrBlock', !state.visible);
        setHidden('profileEditorTmuxGroup', state.visible);
        setHidden('profileEditorHerdrDisabled', !state.optionLocked);
        option.disabled = state.optionLocked;
        const herdrMode = document.getElementById('profileEditorModeHerdr');
        if (herdrMode) herdrMode.disabled = state.herdrLocked;
        this.setHerdrEditorMode(state.mode);
        const reason = document.getElementById('profileEditorHerdrModeReason');
        if (reason) {
            reason.textContent = state.reason === 'needsOption'
                ? this.t('herdr.sessionModeNeedsOption', 'Turn on “Herdr on this host” to use the Herdr session mode.')
                : state.reason === 'noStartup'
                    ? this.t('herdr.sessionModeNoStartup', 'The Herdr session mode cannot be combined with “Run after connecting”. Set it to “Nothing” to use Herdr.')
                    : '';
        }
        setHidden('profileEditorHerdrModeReason', !state.reason);
    },

    herdrEditorPayload() {
        if (!document.getElementById('profileEditorHerdr')) return null;
        return window.ProfileLauncherUtils.herdrEditorPayload(this.herdrEditorInput());
    },

    editorSnapshot() {
        return JSON.stringify(Array.from(document.getElementById('profileEditorForm')?.elements || [])
            .filter(field => field.name || field.id)
            .map(field => [field.id || field.name, field.value, field.checked]));
    },

    updateEditorVisibility() {
        window.SocksProxyManager?.updateRouteControls();
        const authType = document.getElementById('profileEditorAuthType')?.value;
        document.getElementById('profileEditorKeyGroup')?.classList.toggle(
            'hidden', authType !== 'key'
        );
        const mode = document.getElementById('profileEditorPostConnectMode')?.value || 'none';
        document.getElementById('profileEditorCommandSetGroup')?.classList.toggle(
            'hidden', mode !== 'command_set'
        );
        document.getElementById('profileEditorCommandGroup')?.classList.toggle(
            'hidden', mode !== 'command'
        );
        document.getElementById('profileEditorFreeTextGroup')?.classList.toggle(
            'hidden', mode !== 'free_text'
        );
        const useDefault = document.getElementById('profileEditorUseDefaultParameters');
        const parameterInput = document.getElementById('profileEditorCommandParameters');
        if (parameterInput) parameterInput.disabled = useDefault?.checked !== false;
        this.renderEditorCommandPreview();
    },

    renderEditorCommandPreview() {
        const preview = document.getElementById('profileEditorCommandPreview');
        if (!preview) return;
        const mode = document.getElementById('profileEditorPostConnectMode')?.value || 'none';
        let text = '';
        let error = false;

        if (mode === 'none') {
            text = this.t('commandSets.noSelectionHint', 'No commands will run after connecting.');
        } else if (mode === 'free_text') {
            text = document.getElementById('profileEditorStartupCommands')?.value
                || this.t('commandModes.emptyFreeText', 'Enter at least one command.');
        } else if (mode === 'command') {
            const commandId = document.getElementById('profileEditorCommandSelect')?.value;
            const command = (window.CommandLibrary?.commands || []).find(
                item => item.id === commandId
            );
            if (!command) {
                text = this.t('commandModes.missingCommand', 'Select a command first.');
                error = Boolean(commandId);
            } else {
                const useDefault = document.getElementById(
                    'profileEditorUseDefaultParameters'
                )?.checked !== false;
                const parameters = useDefault
                    ? (command.parameters || '')
                    : (document.getElementById('profileEditorCommandParameters')?.value || '');
                text = command.command + (parameters ? ` ${parameters}` : '');
            }
        } else {
            const commandSetId = document.getElementById(
                'profileEditorCommandSetSelect'
            )?.value;
            const commandSet = (window.CommandSetManager?.commandSets || []).find(
                item => item.id === commandSetId
            );
            if (!commandSet) {
                text = this.t('commandSets.missingSetHint', 'Select a Command Set first.');
                error = Boolean(commandSetId);
            } else if (commandSet.resolution_error) {
                text = commandSet.resolution_error;
                error = true;
            } else {
                text = commandSet.resolved_command || commandSet.steps
                    .map(step => window.CommandSetManager?.stepSummary(step) || '')
                    .join(' && ');
            }
        }

        preview.textContent = text;
        preview.classList.toggle('empty', mode === 'none' || !text);
        preview.classList.toggle('error', error);
    },

    // Save and "Save & connect" stay locked while a save is on its way, so
    // repeated clicks cannot store the same host twice.
    setProfileSavePending(pending) {
        this.profileSavePending = pending;
        document.querySelectorAll?.('#profileEditorForm button[type="submit"]').forEach(button => {
            button.disabled = pending;
            if (pending) button.setAttribute('aria-busy', 'true');
            else button.removeAttribute('aria-busy');
        });
    },

    showProfileNameError(message) {
        window.ConnectionValidation?.fieldError(document.getElementById('profileEditorName'), message);
    },

    async saveFromEditor({connect = false} = {}) {
        if (!window.socket || this.profileSavePending) return;
        const mode = document.getElementById('profileEditorPostConnectMode').value;
        const authType = document.getElementById('profileEditorAuthType').value;
        const payload = {
            name: document.getElementById('profileEditorName').value.trim(),
            platform_icon: document.getElementById('profileEditorPlatformIcon')?.value || 'auto',
            role_override: document.getElementById('profileEditorRole')?.value || 'auto',
            group: document.getElementById('profileEditorGroup').value.trim(),
            host: document.getElementById('profileEditorHost').value.trim(),
            port: Number(document.getElementById('profileEditorPort').value) || 22,
            username: document.getElementById('profileEditorUsername').value.includes(':')
                ? document.getElementById('profileEditorUsername').value
                : document.getElementById('profileEditorUsername').value.trim(),
            auth_type: authType,
            // The hidden key field keeps its value; the server refuses a
            // password for a target that names a key.
            key_id: (authType === 'key' && document.getElementById('profileEditorKeySelect').value) || null,
            jump_host_id: document.getElementById('profileEditorJumpHostSelect').value || null,
            socks_proxy_id: document.getElementById('profileEditorSocksProxySelect')?.value || null,
            startup_mode: mode,
        };
        if ((payload.socks_proxy_id && payload.jump_host_id) || (payload.auth_type === 'tailscale' && (payload.socks_proxy_id || payload.jump_host_id))) {
            window.showNotification?.(this.t('connection.routeConflict', 'Choose one compatible route.'), 'error'); return;
        }
        if (payload.auth_type === 'key' && !payload.key_id) {
            window.ConnectionValidation?.fieldError(document.getElementById('profileEditorKeySelect'),
                this.t('profiles.keyRequired', 'Choose the SSH key for this host.'));
            return;
        }
        const sessionOptions = this.herdrEditorPayload();
        const useTmux = document.getElementById('profileEditorUseTmux');
        if (sessionOptions) Object.assign(payload, sessionOptions);
        else if (useTmux) payload.use_tmux = useTmux.checked;
        const legacyAlgorithms = document.getElementById('profileEditorLegacyAlgorithms');
        if (legacyAlgorithms) payload.legacy_algorithms = legacyAlgorithms.checked;
        const requirePostQuantum = document.getElementById('profileEditorRequirePostQuantum');
        if (requirePostQuantum) payload.require_post_quantum = requirePostQuantum.checked;
        const runsWebSSH = document.getElementById('profileEditorRunsWebSSH');
        if (runsWebSSH) payload.runs_webssh = runsWebSSH.checked;
        if (this.editingProfileId) payload.id = this.editingProfileId;
        if (payload.id && typeof this.editingProfileStamp === 'string') payload.expected_updated_at = this.editingProfileStamp;
        const greeting = this.greetingPlatform;
        if (!this.editingProfileId && greeting && greeting.host === payload.host && greeting.port === payload.port) {
            payload.greeting_platform = greeting.platform;
        }
        if (mode === 'command_set') {
            payload.command_set_id = document.getElementById(
                'profileEditorCommandSetSelect'
            ).value;
        }
        if (mode === 'command') {
            payload.command_id = document.getElementById('profileEditorCommandSelect').value;
            if (!document.getElementById('profileEditorUseDefaultParameters').checked) {
                payload.parameters_override = document.getElementById(
                    'profileEditorCommandParameters'
                ).value;
            }
        }
        if (mode === 'free_text') {
            payload.startup_commands = document.getElementById(
                'profileEditorStartupCommands'
            ).value;
        }

        if (payload.auth_type === 'password' && ['true', 'error'].includes(document.getElementById('profileEditorCredential')?.dataset.loading)) { window.showNotification?.(this.t('credentials.loadFailed', 'Passwords could not be loaded. Reload before saving this host.'), 'error'); return; }
        const credentialChoice = payload.auth_type === 'password' ? (document.getElementById('profileEditorCredential')?.value || '') : '';
        const credentialDraft = credentialChoice === '__new' ? {name:document.getElementById('profileEditorCredentialName').value.trim(),password:document.getElementById('profileEditorCredentialPassword').value} : null;
        const assigned = document.getElementById('profileEditorCredential')?.dataset.assigned || '';
        const original = this.profiles.find(item => item.id === payload.id);
        const targetChanged = original && ['host','port','username','auth_type','key_id','jump_host_id','socks_proxy_id'].some(key => String(original[key] || '') !== String(payload[key] || ''));
        const confirmationRequired = document.getElementById('profileEditorCredential')?.dataset.confirmRequired === 'true';
        const needsAssignment = credentialChoice === '__new' || confirmationRequired || credentialChoice !== assigned || (targetChanged && Boolean(credentialChoice));
        const editorId = this.editingProfileId;
        const snapshot = this.editorSnapshot();
        const generation = this.nativeCredentialSaveGeneration || 0;
        const current = () => this.editingProfileId === editorId && (this.nativeCredentialSaveGeneration || 0) === generation && this.editorSnapshot() === snapshot && !document.getElementById('profileEditorView')?.classList.contains('hidden') && !document.getElementById('profileManagementModal')?.hidden && document.getElementById('profileManagementModal')?.classList.contains('show');
        this.showProfileNameError('');
        // A host the server created while the editor moved on (another
        // render changed the form) still exists: a later save of the same
        // draft updates it instead of creating it again.
        const adoptCreated = acknowledgement => {
            if (!editorId && this.editingProfileId === editorId && acknowledgement?.success && acknowledgement.profile?.id
                && !document.getElementById('profileEditorView')?.classList.contains('hidden')) {
                this.editingProfileId = acknowledgement.profile.id;
                this.editingProfileStamp = acknowledgement.profile.updated_at ?? null;
            }
        };
        const completeSave = acknowledgement => {
            if (!acknowledgement?.success && acknowledgement?.code === 'duplicate_name') {
                this.showProfileNameError(this.t('profiles.duplicateName', 'A saved host with this name already exists. Choose another name.'));
                return;
            }
            if (!acknowledgement?.success && acknowledgement?.code === 'precondition_failed' && editorId) {
                this.resolveSaveConflict(editorId, connect, current);
                return;
            }
            if (!acknowledgement?.success) {
                window.showNotification?.(
                    this.failureText(acknowledgement, this.t('profiles.saveFailed', 'Failed to save connection')),
                    'error',
                );
                return;
            }
            const saved = acknowledgement.profile;
            this.profiles = [
                ...this.profiles.filter(profile => profile.id !== saved.id),
                saved,
            ];
            this.renderProfileSelect();
            this.shownProfileId = saved.id;
            this.showManagementList();
            const back = this.returnAfterSave;
            this.returnAfterSave = null;
            this.returnAfterClose = null;
            this.greetingPlatform = null;
            if (connect) this.connect(saved.id);
            else back?.(saved.id);
        };
        const failCreate = error => {
            if (error.name === 'AbortError') return;
            if (error.code === 'precondition_failed' && editorId) completeSave({success: false, code: error.code});
            else if (error.code !== 'duplicate_name') window.showNotification?.(error.message, 'error');
            else if (credentialChoice === '__new' && window.NativeCredentials?.passwordNameTaken?.(credentialDraft.name)) {
                window.ConnectionValidation?.fieldError(document.getElementById('profileEditorCredentialName'), this.t('common.nameTaken', 'This name is already in use. Choose another name.'));
            } else completeSave({success: false, code: error.code});
        };
        // Binding an existing saved password needs the account confirmation
        // (step-up). It comes before anything is saved, so cancelling it
        // leaves no host and keeps the form as it is.
        const bindsSaved = needsAssignment && Boolean(credentialChoice) && credentialChoice !== '__new';
        const createWith = credentialChoice === '__new'
            ? (() => {
                const {name, password} = credentialDraft;
                return {name, username: payload.username, password};
            })()
            : {credential_id: credentialChoice};
        if (!payload.id && (credentialChoice === '__new' || bindsSaved)) {
            if (credentialChoice === '__new' && (!createWith.name || !createWith.password)) { window.showNotification?.(this.t('credentials.required', 'Enter a password name and password.'), 'error'); return; }
            // Host and password are stored in one step; the confirmation,
            // when the server asks for it, comes first.
            this.setProfileSavePending(true);
            try {
                const result = await window.NativeCredentials.mutate('create_for_resource', {resource_kind: 'ssh', resource: payload, ...createWith, confirm_target: true}, null, current);
                if (!current()) return;
                completeSave({success: true, profile: result.resource});
            } catch (error) { failCreate(error); }
            finally { this.setProfileSavePending(false); }
            return;
        }
        // An edit that changes the password assignment: the host and its
        // assignment are stored in one request (a replacement and the
        // step-up are confirmed first).
        if (payload.id && needsAssignment && (credentialChoice || assigned)) {
            if (credentialChoice === '__new' && (!createWith.name || !createWith.password)) { window.showNotification?.(this.t('credentials.required', 'Enter a password name and password.'), 'error'); return; }
            const target = {host: payload.host, port: payload.port, username: payload.username, auth_type: payload.auth_type, jump_host_id: payload.jump_host_id, socks_proxy_id: payload.socks_proxy_id, key_id: payload.key_id};
            const change = credentialChoice === '__new' ? createWith : {credential_id: credentialChoice || null};
            this.setProfileSavePending(true);
            try {
                const result = await window.NativeCredentials.mutate(credentialChoice === '__new' ? 'create' : 'assign', {...change, resource_id: payload.id, resource: payload, confirm_target: true, target}, null, current);
                if (!current()) return;
                completeSave({success: true, profile: result.resource});
            } catch (error) { failCreate(error); }
            finally { this.setProfileSavePending(false); }
            return;
        }
        // Without a password to bind, the host is saved on its own.
        this.setProfileSavePending(true);
        window.socket.emit('save_profile', payload, async acknowledgement => {
            try {
                if (!current()) {
                    if (acknowledgement?.success === false) window.showNotification?.(this.failureText(acknowledgement), 'error');
                    else adoptCreated(acknowledgement);
                    return;
                }
                if (!acknowledgement?.success || !needsAssignment) { completeSave(acknowledgement); return; }
                try {
                    await window.NativeCredentials.mutate('assign', {resource_id: acknowledgement.profile.id, credential_id: credentialChoice || null, confirm_target: true, target: {host: payload.host, port: payload.port, username: payload.username, auth_type: payload.auth_type, jump_host_id: payload.jump_host_id, socks_proxy_id: payload.socks_proxy_id, key_id: payload.key_id}}, null, current);
                    if (!current()) return;
                    completeSave(acknowledgement);
                } catch (error) {
                    if (error.name === 'AbortError') return;
                    window.showNotification?.(this.t('credentials.assignmentFailed', 'Host saved, but password assignment failed. Your password draft is preserved. Review the saved target and try again.'), 'error');
                    this.editingProfileId = acknowledgement.profile.id;
                    this.editingProfileStamp = acknowledgement.profile.updated_at ?? null;
                }
            } finally {
                this.setProfileSavePending(false);
            }
        });
    },

    // The host changed in another window after the editor loaded it. The
    // stored version is fetched first; Reload shows it in the editor,
    // Overwrite saves this form over it, and closing the dialog keeps the
    // draft untouched.
    async resolveSaveConflict(profileId, connect, current) {
        const stored = await this.fetchStoredProfile(profileId);
        if (!current()) return;
        if (stored === undefined) {
            window.showNotification?.(this.t('profiles.saveFailed', 'Failed to save connection'), 'error');
            return;
        }
        if (stored === null) {
            window.showNotification?.(this.t('profiles.changedDeleted', 'This host was deleted in another window. Your draft is still in the form.'), 'error');
            return;
        }
        const choice = await this.askSaveConflict();
        if (!current()) return;
        if (choice === 'reload') {
            this.upsertProfile(stored);
            this.editingProfileId = null;
            this.openEditor(profileId, {confirmed: true});
        } else if (choice === 'overwrite') {
            this.editingProfileStamp = typeof stored.updated_at === 'string' ? stored.updated_at : null;
            await this.saveFromEditor({connect});
        }
    },

    // The stored host: null when it no longer exists, undefined when the
    // list could not be loaded.
    fetchStoredProfile(profileId) {
        return new Promise(resolve => {
            if (!window.socket) { resolve(undefined); return; }
            window.socket.emit('list_profiles', acknowledgement => {
                if (!acknowledgement?.success || !Array.isArray(acknowledgement.profiles)) { resolve(undefined); return; }
                resolve(acknowledgement.profiles.find(item => item?.id === profileId) || null);
            });
        });
    },

    // Resolves 'reload', 'overwrite' or null (Escape or Keep editing).
    async askSaveConflict() {
        const choice = await window.WebSSHConfirm.choose({
            title: this.t('profiles.changedTitle', 'Host changed in another window'),
            message: this.t('profiles.changedHint', 'This host was saved in another window or tab after you opened it. Reload it to see that version, or overwrite it with your changes.'),
            className: 'profile-save-conflict-dialog',
            choices: [
                {value: 'keep', label: this.t('commandSets.keepEditing', 'Keep editing')},
                {value: 'reload', label: this.t('profiles.changedReload', 'Reload')},
                {value: 'overwrite', label: this.t('profiles.changedOverwrite', 'Overwrite'), kind: 'danger'},
            ],
        });
        return choice === 'reload' || choice === 'overwrite' ? choice : null;
    },

    connect(profileId) {
        window.launchProfileForPane?.(profileId);
    },

    toggleFavorite(profileId, emit = null) {
        const profile = this.profiles.find(item => item.id === profileId);
        if (!profile || this.organizationPending.has(profileId)) return;
        this.organizationPending.add(profileId);
        this.favoritePending.add(profileId);
        this.renderManagementList();
        const send = emit || ((acknowledge) => window.socket?.emit(
            'update_profile_organization',
            {profile_id: profileId, favorite: profile.favorite !== true},
            acknowledge,
        ));
        send(acknowledgement => {
            this.organizationPending.delete(profileId);
            this.favoritePending.delete(profileId);
            if (!acknowledgement?.success || !acknowledgement.profile) {
                window.showNotification?.(
                    this.failureText(acknowledgement, this.t(
                        'profiles.saveFailed', 'Failed to save connection'
                    )),
                    'error',
                );
                this.renderManagementList();
                return;
            }
            const transientAuthorization = profile.tailscale_authorized;
            const acknowledgedAuthorization = (
                typeof acknowledgement.profile.tailscale_authorized === 'boolean'
                    ? acknowledgement.profile.tailscale_authorized
                    : transientAuthorization
            );
            this.profiles = this.profiles.map(item => item.id === profileId
                ? {
                    ...acknowledgement.profile,
                    ...(acknowledgedAuthorization === undefined
                        ? {}
                        : {tailscale_authorized: acknowledgedAuthorization}),
                }
                : item);
            this.renderProfileSelect();
            this.renderManagementList();
            this.refreshEmptyPanes();
        });
    },

    applyOrganizationPatch(organization) {
        if (!Array.isArray(organization)) return false;
        const changes = new Map(organization
            .filter(item => item && typeof item.id === 'string')
            .map(item => [item.id, item]));
        this.profiles = this.profiles.map(profile => {
            const patch = changes.get(profile.id);
            if (!patch) return profile;
            const updated = {...profile};
            if (typeof patch.group === 'string' && patch.group) {
                updated.group = patch.group;
            } else {
                delete updated.group;
            }
            if (Number.isInteger(patch.sort_order) && patch.sort_order >= 0) {
                updated.sort_order = patch.sort_order;
            }
            if (typeof patch.updated_at === 'string') {
                updated.updated_at = patch.updated_at;
            }
            return updated;
        });
        return true;
    },

    requestProfileMove(move, emit = null, confirmed = false) {
        const profile = this.profiles.find(item => item.id === move?.profileId);
        if (!profile || this.organizationPending.has(profile.id)) return false;
        if (!Number.isInteger(move.targetIndex) || move.targetIndex < 0) return false;
        if (!emit && !window.socket) return false;

        const payload = {
            profile_id: profile.id,
            expected_source_group: String(move.expectedSourceGroup || '').trim(),
            target_group: String(move.targetGroup || '').trim(),
            target_index: move.targetIndex,
            confirm_source_group_removal: confirmed === true,
        };
        const send = emit || ((data, acknowledge) => window.socket.emit(
            'move_profile',
            data,
            acknowledge,
        ));

        this.organizationPending.add(profile.id);
        this.renderManagementList();
        send(payload, acknowledgement => {
            this.organizationPending.delete(profile.id);
            if (Array.isArray(acknowledgement?.organization)) {
                this.applyOrganizationPatch(acknowledgement.organization);
                this.setProfiles(this.profiles);
            }
            if (acknowledgement?.requires_confirmation === true) {
                this.pendingProfileMove = {
                    move,
                    emit,
                    profileName: acknowledgement.profile_name || profile.name || '',
                    sourceGroup: acknowledgement.source_group
                        || move.expectedSourceGroup,
                };
                this.renderManagementList();
                this.openProfileMoveConfirmation();
                return;
            }
            if (!acknowledgement?.success
                    || !Array.isArray(acknowledgement.organization)) {
                window.showNotification?.(
                    this.failureText(acknowledgement, this.t(
                        'profiles.saveFailed', 'Failed to save connection'
                    )),
                    'error',
                );
                this.renderManagementList();
                return;
            }
        });
        return true;
    },

    openProfileMoveConfirmation() {
        if (!this.pendingProfileMove) return;
        const name = document.getElementById('profileMoveProfileName');
        const group = document.getElementById('profileMoveSourceGroup');
        if (name) name.textContent = this.pendingProfileMove.profileName;
        if (group) group.textContent = this.pendingProfileMove.sourceGroup;
        window.ModalManager?.open(
            document.getElementById('profileMoveConfirmationModal'),
        );
    },

    closeProfileMoveConfirmation() {
        window.ModalManager?.close(
            document.getElementById('profileMoveConfirmationModal'),
        );
        const managementModal = document.getElementById('profileManagementModal');
        if (managementModal?.classList.contains('show') && window.ModalManager) {
            window.ModalManager.activeModal = managementModal;
        }
    },

    cancelPendingProfileMove() {
        if (!this.pendingProfileMove) return false;
        this.pendingProfileMove = null;
        this.closeProfileMoveConfirmation();
        this.renderManagementList();
        return true;
    },

    confirmPendingProfileMove() {
        const pending = this.pendingProfileMove;
        if (!pending) return false;
        this.pendingProfileMove = null;
        this.closeProfileMoveConfirmation();
        return this.requestProfileMove(pending.move, pending.emit, true);
    },

    async deleteProfile(profileId) {
        if (await window.WebSSHConfirm.ask({
            title: window.i18n ? window.i18n.t('toast.confirmDeleteHost') : 'Are you sure you want to delete this saved connection?',
            confirmLabel: this.t('common.delete', 'Delete'),
        })) {
            if (window.socket) {
                window.socket.emit('delete_profile', { profile_id: profileId });
            }
        }
    },

    setInlineKeyPanelExpanded(expanded) {
        const panel = document.getElementById('profileEditorAddKeyPanel');
        const button = document.getElementById('profileEditorAddKeyBtn');
        panel?.classList.toggle('hidden', !expanded);
        button?.setAttribute('aria-expanded', String(expanded));
        if (!expanded) {
            const status = document.getElementById('profileEditorKeyUploadStatus');
            if (status) {
                status.textContent = '';
                status.classList.remove('error');
            }
        }
    },

    submitInlineKeyUpload() {
        if (this.inlineKeyUploadPending) return;
        const nameInput = document.getElementById('profileEditorNewKeyName');
        const contentInput = document.getElementById('profileEditorNewKeyContent');
        const submitButton = document.getElementById('profileEditorUploadKeyBtn');
        const status = document.getElementById('profileEditorKeyUploadStatus');
        const name = nameInput?.value.trim() || '';
        const keyContent = contentInput?.value || '';
        if (!name || !keyContent) {
            if (status) {
                status.textContent = this.t('toast.keyNameContentRequired', 'Key name and content are required');
                status.classList.add('error');
            }
            return;
        }

        this.inlineKeyUploadPending = true;
        if (submitButton) submitButton.disabled = true;
        if (status) {
            status.textContent = `${this.t('keys.uploadKey', 'Upload Key')}…`;
            status.classList.remove('error');
        }
        this.uploadKey(name, keyContent, acknowledgement => {
            this.inlineKeyUploadPending = false;
            if (submitButton) submitButton.disabled = false;
            if (acknowledgement?.code === 'duplicate_name') {
                if (status) status.textContent = '';
                window.ConnectionValidation?.fieldError(nameInput, this.t('common.nameTaken', 'This name is already in use. Choose another name.'));
                return;
            }
            if (!acknowledgement?.success || !acknowledgement.key) {
                if (status) {
                    status.textContent = this.failureText(acknowledgement, 'Failed to upload key');
                    status.classList.add('error');
                }
                return;
            }

            this.upsertKeySummary(acknowledgement.key);
            if (nameInput) nameInput.value = '';
            if (contentInput) contentInput.value = '';
            this.setInlineKeyPanelExpanded(false);
            const select = document.getElementById('profileEditorKeySelect');
            if (select) {
                select.value = acknowledgement.key.id;
                select.focus();
            }
        });
    },

    uploadKey(name, keyContent, callback = null) {
        if (!window.socket) {
            callback?.({success: false, error: 'Connection unavailable'});
            return;
        }
        this.sendKeyChange('upload_key', {
            name: name,
            key_content: keyContent
        }, {action: 'key.upload'}).then(acknowledgement => {
            if (callback) callback(acknowledgement);
            else this.reportKeyChangeFailure(acknowledgement);
        });
    },

    // Key changes that the server guards: it asks for a step-up
    // (step_up_required) and for the passphrase of a protected key
    // (passphrase_required in the acknowledgement). Each is answered once
    // and the request is sent again; any other acknowledgement is the
    // answer.
    async sendKeyChange(event, payload, {action, target} = {}) {
        const extra = {};
        let acknowledgement = null;
        for (let attempt = 0; attempt < KEY_CHANGE_MAX_ATTEMPTS; attempt += 1) {
            acknowledgement = await new Promise(resolve => {
                window.socket.emit(event, {...payload, ...extra}, resolve);
            });
            if (acknowledgement?.success !== false) return acknowledgement;
            if (acknowledgement.code === 'step_up_required' && action && !extra.step_up) {
                const grant = await this.authorizeKeyChange(action, target);
                if (!grant) return this.keyChangeCancelled();
                extra.step_up = grant;
                continue;
            }
            if (acknowledgement.passphrase_required === true && 'key_content' in payload) {
                const passphrase = await this.requestKeyPassphrase(this.failureText(acknowledgement));
                if (passphrase === null) return this.keyChangeCancelled();
                extra.passphrase = passphrase;
                continue;
            }
            return acknowledgement;
        }
        return acknowledgement;
    },

    keyChangeCancelled() {
        return {success: false, cancelled: true, error: this.t('keys.changeCancelled', 'The SSH key was not changed.')};
    },

    // The realtime client leaves the failures of key changes to this page;
    // without a caller that shows them, they are shown here.
    reportKeyChangeFailure(acknowledgement) {
        if (acknowledgement?.success !== false) return;
        window.showNotification?.(this.failureText(acknowledgement), 'error');
    },

    async authorizeKeyChange(action, target) {
        const security = window.WebSSHSecurityUI;
        if (!security?.createAccountStepUpClient) return null;
        const methodLabels = {
            password: ['security.methodPassword', 'WebSSH password'],
            ldap: ['security.methodLdap', 'Directory password'],
            totp: ['security.methodTotp', 'Authenticator app'],
            passkey: ['security.methodPasskey', 'Passkey'],
            bootstrap: ['security.methodBootstrap', 'Enrollment code'],
        };
        const heading = this.t('credentials.confirmIdentity', 'Confirm your identity');
        const client = security.createAccountStepUpClient({
            api: (path, options) => this.stepUpRequest(path, options),
            chooseMethod: methods => this.keyQuestion(heading, {
                choices: methods.map(method => ({value: method, label: this.t(...(methodLabels[method] || [method, method]))})),
            }),
            requestSecret: (method, message) => this.keyQuestion(heading, {
                error: message,
                label: method === 'totp' || method === 'bootstrap'
                    ? this.t('credentials.accountCode', 'Account verification code')
                    : this.t('credentials.accountPassword', 'WebSSH account password'),
                secret: true,
                autocomplete: method === 'totp' ? 'one-time-code' : 'current-password',
            }),
            getPasskeyAssertion: options => navigator.credentials.get({publicKey: security.decodeAssertionOptions(options)}),
        });
        try {
            return await client.authorize(action, target) || null;
        } catch (error) {
            if (error?.name !== 'AbortError') {
                window.showNotification?.(error?.message || this.t('credentials.identityFailed', 'Identity verification failed.'), 'error');
            }
            return null;
        }
    },

    async stepUpRequest(path, options = {}) {
        const response = await window.WebSSHHttp.send(path, {
            method: options.method || 'GET',
            cache: 'no-store',
            ...(options.body ? {body: options.body} : {}),
        });
        const data = await window.WebSSHHttp.json(response);
        if (!response.ok || !data || typeof data !== 'object') {
            const error = new Error(this.failureText(data) || this.t('credentials.identityFailed', 'Identity verification failed.'));
            error.code = data?.code;
            error.reason = data?.reason;
            throw error;
        }
        return data;
    },

    requestKeyPassphrase(message) {
        return this.keyQuestion(this.t('keys.passphraseTitle', 'Key passphrase'), {
            description: message || '',
            label: this.t('keys.passphrase', 'Passphrase of the private key'),
            secret: true,
            // Keeps password managers from offering the account login here.
            autocomplete: 'new-password',
            name: 'ssh-key-passphrase',
            maxLength: 1024,
        });
    },

    // A small modal question; resolves to the answer or null when cancelled.
    keyQuestion(heading, {label = heading, description = '', error = '', choices = null, secret = false, autocomplete = 'off', name = '', maxLength = 4096} = {}) {
        return new Promise(resolve => {
            const opener = document.activeElement;
            const dialog = document.createElement('dialog');
            dialog.className = 'credential-picker-dialog credential-question';
            const form = document.createElement('form');
            form.method = 'dialog';
            const title = document.createElement('h2');
            title.textContent = heading;
            title.id = `key-question-${Date.now()}`;
            dialog.setAttribute('aria-labelledby', title.id);
            form.append(title);
            if (description) {
                const detail = document.createElement('p');
                detail.className = 'credential-hint';
                detail.textContent = description;
                form.append(detail);
            }
            if (error) {
                const problem = document.createElement('p');
                problem.setAttribute('role', 'alert');
                problem.textContent = error;
                form.append(problem);
            }
            const field = document.createElement('label');
            field.textContent = label;
            const input = document.createElement(choices ? 'select' : 'input');
            input.className = 'form-control';
            if (choices) {
                for (const choice of choices) {
                    const option = document.createElement('option');
                    option.value = choice.value;
                    option.textContent = choice.label;
                    input.append(option);
                }
            } else {
                input.type = secret ? 'password' : 'text';
                input.autocomplete = autocomplete;
                input.maxLength = maxLength;
                if (name) input.name = name;
            }
            field.append(input);
            const controls = document.createElement('div');
            controls.className = 'credential-picker-controls';
            const cancel = document.createElement('button');
            cancel.type = 'button';
            cancel.className = 'btn btn-secondary';
            cancel.textContent = this.t('common.cancel', 'Cancel');
            const accept = document.createElement('button');
            accept.type = 'submit';
            accept.className = 'btn btn-primary';
            accept.textContent = this.t('common.confirm', 'Confirm');
            controls.append(cancel, accept);
            form.append(field, controls);
            dialog.append(form);
            let answer = null;
            cancel.addEventListener('click', () => dialog.close());
            // An empty answer counts as cancel; it would only spend an attempt.
            form.addEventListener('submit', () => { answer = input.value || null; });
            dialog.addEventListener('close', () => {
                input.value = '';
                dialog.remove();
                opener?.focus?.();
                resolve(answer);
            }, {once: true});
            document.body.prepend(dialog);
            dialog.showModal();
            input.focus();
        });
    },

    beginKeyRename(keyId) {
        if (
            this.keyRenamePending
            || this.replacingKeyId
            || !this.keys.some(key => key.id === keyId)
        ) return;
        this.editingKeyId = keyId;
        this.editingKeyName = this.keys.find(key => key.id === keyId).name;
        this.renderKeysList();
    },

    cancelKeyRename() {
        if (this.keyRenamePending) return;
        this.editingKeyId = null;
        this.editingKeyName = null;
        this.renderKeysList();
    },

    submitKeyRename(keyId, name) {
        if (this.keyRenamePending || keyId !== this.editingKeyId || !window.socket) return;
        this.editingKeyName = name;
        this.keyRenamePending = true;
        this.renderKeysList();
        window.socket.emit('rename_key', {
            key_id: keyId,
            name: name,
        }, acknowledgement => {
            this.keyRenamePending = false;
            if (acknowledgement?.code === 'duplicate_name') {
                this.renderKeysList();
                window.ConnectionValidation?.fieldError(document.getElementById('keyRenameInput'), this.t('common.nameTaken', 'This name is already in use. Choose another name.'));
                return;
            }
            if (!acknowledgement?.success || !acknowledgement.key) {
                window.showNotification?.(
                    this.failureText(acknowledgement, this.t(
                        'keys.renameFailed', 'Failed to rename key'
                    )),
                    'error',
                );
                this.renderKeysList();
                return;
            }
            this.editingKeyId = null;
            this.editingKeyName = null;
            this.upsertKeySummary(acknowledgement.key);
        });
    },

    beginKeyReplacement(keyId) {
        if (
            this.keyReplacePending
            || this.editingKeyId
            || !this.keys.some(key => key.id === keyId)
        ) return;
        this.replacingKeyId = keyId;
        this.replacementKeyContent = '';
        this.keyReplaceError = null;
        this.renderKeysList();
    },

    cancelKeyReplacement() {
        if (this.keyReplacePending) return;
        this.replacingKeyId = null;
        this.replacementKeyContent = '';
        this.keyReplaceError = null;
        this.renderKeysList();
    },

    submitKeyReplacement(keyId, keyContent) {
        if (
            this.keyReplacePending
            || keyId !== this.replacingKeyId
            || !window.socket
        ) return;
        this.replacementKeyContent = keyContent;
        if (!keyContent.trim()) {
            this.keyReplaceError = this.t(
                'keys.replacementRequired',
                'Enter the replacement private key.',
            );
            this.renderKeysList();
            return;
        }

        this.keyReplacePending = true;
        this.keyReplaceError = null;
        this.renderKeysList();
        this.sendKeyChange('replace_key', {
            key_id: keyId,
            key_content: keyContent,
        }, {action: 'key.replace', target: keyId}).then(acknowledgement => {
            this.keyReplacePending = false;
            if (!acknowledgement?.success || !acknowledgement.key) {
                this.keyReplaceError = this.failureText(acknowledgement, this.t(
                    'keys.replaceFailed', 'Failed to replace key'
                ));
                this.renderKeysList();
                return;
            }
            this.replacingKeyId = null;
            this.replacementKeyContent = '';
            this.keyReplaceError = null;
            this.upsertKeySummary(acknowledgement.key);
        });
    },

    async deleteKey(keyId) {
        const name = this.keys.find(key => key.id === keyId)?.name || '';
        const users = [...this.profiles, ...(window.JumpHostManager?.jumpHosts || [])]
            .filter(item => item.auth_type === 'key' && item.key_id === keyId).map(item => item.name);
        const names = users.slice(0, 20).join(', ') + (users.length > 20 ? ' …' : '');
        if (await window.WebSSHConfirm.ask({
            title: this.t('toast.confirmDeleteKey', 'Delete the SSH key "{name}"?').replace('{name}', () => name),
            message: users.length
                ? this.t('keys.deleteUsed', 'These saved hosts and jump hosts sign in with it: {names}. They and schedules that use them cannot connect until you choose another key.').replace('{names}', () => names)
                : this.t('keys.deleteUnused', 'No saved host or jump host uses it.'),
            confirmLabel: this.t('common.delete', 'Delete'),
        })) {
            if (window.socket) {
                this.sendKeyChange('delete_key', { key_id: keyId }, {action: 'key.delete', target: keyId})
                    .then(acknowledgement => this.reportKeyChangeFailure(acknowledgement));
            }
        }
    }
};

window.ProfileManager = ProfileManager;
window.addEventListener?.('beforeunload', event => {
    if (window.ProfileManager.hasUnsavedEditor()) {
        event.preventDefault();
        event.returnValue = '';
    }
});
