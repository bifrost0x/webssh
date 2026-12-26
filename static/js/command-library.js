const CommandLibrary = {
    commands: [],
    filteredCommands: [],
    // '' follows the active session, 'all' shows everything, else a system of CommandGuide.
    currentSystem: '',
    currentSource: 'all',
    currentImpact: 'recommended',
    currentTopic: 'all',
    searchQuery: '',
    editingCommandId: null,
    selectedCommandId: null,
    renderCursor: 0,
    chunkSize: 120,
    pendingSaveCallback: null,
    returnToModalId: null,
    formEpoch: 0,
    saving: false,
    saveTimer: null,
    saveAttempt: 0,
    formBaseline: null,
    saveOutcomeUnknown: false,
    retryConfirmation: false,
    sourceCommands: [],
    translations: {},

    init() {
        this.loadCommands();

        if (window.socket) {
            window.socket.on('commands_list', (data) => {
                this.setCommands(data.commands);
            });

            window.socket.on('command_added', () => {
                window.showNotification(window.i18n?.t('commands.added') || 'Command added successfully', 'success');
            });

            window.socket.on('command_updated', () => {
                window.showNotification(window.i18n?.t('commands.updated') || 'Command updated successfully', 'success');
            });

            window.socket.on('command_deleted', () => {
                window.showNotification(window.i18n?.t('commands.deleted') || 'Command deleted successfully', 'success');
            });

        }

        this.setupEventListeners();
        document.addEventListener?.('keydown', event => {
            const form = document.getElementById('commandFormModal');
            if (event.key !== 'Escape' || !form?.classList.contains('show')
                || document.querySelector?.('dialog[open]')) return;
            event.preventDefault();
            event.stopImmediatePropagation();
            this.requestCloseCommandForm();
        }, true);
        window.addEventListener?.('session-target-os-change', () => this.refreshSystem());
        window.addEventListener?.('languageChanged', () => this.refreshSystem());
        window.addEventListener?.('languageChanged', () => this.applyLanguage());
    },

    /** Built-in commands ship in English; their names and descriptions are translated from a per-language table. */
    async loadTranslations(language) {
        if (!language || language === 'en' || !/^[a-z]{2}$/.test(language)) return null;
        if (!(language in this.translations)) {
            const appRoot = (document.querySelector?.('meta[name="app-root"]')?.content || '').replace(/\/$/, '');
            this.translations[language] = fetch(`${appRoot}/static/i18n/commands/${language}.json`, {credentials: 'same-origin', cache: 'no-cache'})
                .then(response => (response.ok ? response.json() : null))
                .catch(() => null);
        }
        return this.translations[language];
    },

    localize(commands, table) {
        return commands.map(command => {
            const entry = command.isSystem && table ? table[command.id] : null;
            if (!entry || typeof entry.name !== 'string' || typeof entry.description !== 'string') return command;
            return {...command, name: entry.name, description: entry.description, sourceName: command.name, sourceDescription: command.description};
        });
    },

    async applyLanguage() {
        const source = this.sourceCommands;
        const language = window.i18n?.getLanguage?.() || 'en';
        const table = await this.loadTranslations(language);
        // A newer list or language may have arrived while the table loaded.
        if (source !== this.sourceCommands || language !== (window.i18n?.getLanguage?.() || 'en')) return;
        this.publish(this.localize(source, table));
    },

    setupEventListeners() {
        this.setupLibraryLayout();
        const commandLibraryBtn = document.getElementById('commandLibraryBtn');
        if (commandLibraryBtn) {
            commandLibraryBtn.addEventListener('click', () => {
                if (['library', 'favorites'].includes(window.CommandWorkspace?.activeSection)) {
                    this.returnToModalId = null;
                    window.CommandWorkspace.open();
                    const searchId = window.CommandWorkspace.activeSection === 'favorites' ? 'commandFavoritesSearch' : 'commandSearchInput';
                    setTimeout(() => document.getElementById(searchId)?.focus({preventScroll: true}), 0);
                } else {
                    window.CommandSetManager?.openManagement();
                }
            });
        }

        const commandSearchInput = document.getElementById('commandSearchInput');
        if (commandSearchInput) {
            commandSearchInput.addEventListener('input', (e) => this.searchCommands(e.target.value));
        }

        const addCommandBtn = document.getElementById('addCommandBtn');
        if (addCommandBtn) {
            addCommandBtn.addEventListener('click', () => this.showAddCommandForm());
        }

        const closeCommandFormModal = document.getElementById('closeCommandFormModal');
        if (closeCommandFormModal) {
            closeCommandFormModal.addEventListener('click', () => this.requestCloseCommandForm());
        }

        const cancelCommandFormBtn = document.getElementById('cancelCommandFormBtn');
        if (cancelCommandFormBtn) {
            cancelCommandFormBtn.addEventListener('click', () => this.requestCloseCommandForm());
        }

        const commandForm = document.getElementById('commandForm');
        if (commandForm) {
            commandForm.addEventListener('submit', (e) => {
                e.preventDefault();
                this.saveCommand();
            });
            commandForm.addEventListener('input', () => this.updateFormPreview());
        }

        window.addEventListener('click', (e) => {
            const commandFormModal = document.getElementById('commandFormModal');

            if (e.target === commandFormModal) {
                this.requestCloseCommandForm();
            }
        });

        document.getElementById('commandSystemFilter')?.addEventListener('change', event => {
            this.currentSystem = event.target.value;
            this.searchCommands(this.searchQuery);
        });
    },

    // The order of the topics in the list; own commands without a topic come first.
    topics: [['custom', 'bookmark_border'], ['updates', 'system_update_alt'], ['packages', 'inventory_2'],
        ['services', 'settings_suggest'], ['logs', 'receipt_long'], ['disk', 'save'], ['processes', 'speed'],
        ['system', 'memory'], ['users', 'group'], ['network', 'lan'], ['files', 'folder_open'],
        ['docker', 'view_in_ar'], ['database', 'storage'], ['git', 'account_tree']],
    topicOf(command) {
        const name = command.isSystem && command.topic ? command.topic : command.category;
        return this.topics.some(([topic]) => topic === name) ? name : 'custom';
    },
    topicLabel(topic) {
        const category = `commands.category${topic.charAt(0).toUpperCase()}${topic.slice(1)}`;
        const label = window.i18n?.t(category);
        return (label && label !== category ? label : window.i18n?.t(`commandTopic.${topic}`)) || topic;
    },
    renderTopics(commands) {
        const mount = document.getElementById('commandTopics');
        if (!mount) return;
        const focused = mount.contains(document.activeElement) ? document.activeElement.dataset.topic : null;
        const entry = (topic, glyph, label, count) => {
            const button = window.DetailView.button(glyph, label, 'command-topic', () => {
                this.currentTopic = topic;
                this.searchCommands(this.searchQuery);
            });
            button.dataset.topic = topic;
            button.setAttribute('aria-pressed', String(this.currentTopic === topic));
            button.append(window.DetailView.node('span', 'command-topic-count', String(count)));
            return button;
        };
        mount.replaceChildren(entry('all', 'apps', window.i18n?.t('commands.osAll') || 'All', commands.length), ...this.topics
            .map(([topic, glyph]) => [topic, glyph, commands.filter(command => this.topicOf(command) === topic).length])
            .filter(([, , count]) => count)
            .map(([topic, glyph, count]) => entry(topic, glyph, this.topicLabel(topic), count)));
        if (focused) mount.querySelector(`[data-topic="${focused}"]`)?.focus({preventScroll: true});
    },

    setupLibraryLayout() {
        const toolbar = document.querySelector?.('#commandLibraryPanel .command-toolbar');
        if (!toolbar?.insertBefore) return;
        if (!document.getElementById('commandSourceFilter')) {
            const label = document.createElement('label');
            label.className = 'command-source-filter';
            const text = document.createElement('span');
            text.textContent = window.i18n?.t('commands.source') || 'Source';
            text.setAttribute('data-i18n', 'commands.source');
            const select = document.createElement('select');
            select.id = 'commandSourceFilter';
            select.className = 'form-control';
            [['all', 'commands.sourceAll', 'All sources'], ['system', 'commands.sourceSystem', 'System'], ['personal', 'commands.sourcePersonal', 'Personal']]
                .forEach(([value, key, fallback]) => {
                    const option = document.createElement('option');
                    option.value = value;
                    option.textContent = window.i18n?.t(key) || fallback;
                    option.setAttribute('data-i18n', key);
                    select.append(option);
                });
            select.value = this.currentSource;
            select.addEventListener('change', () => {
                this.currentSource = select.value;
                this.searchCommands(this.searchQuery);
            });
            label.append(text, select);
            toolbar.append(label);
        }
        if (!document.getElementById('commandImpactFilter')) {
            const label = document.createElement('label');
            label.className = 'command-source-filter';
            const text = document.createElement('span');
            text.textContent = window.i18n?.t('commandSafety.browse') || 'Browse';
            text.setAttribute('data-i18n', 'commandSafety.browse');
            const select = document.createElement('select');
            select.id = 'commandImpactFilter';
            select.className = 'form-control';
            for (const value of ['recommended', 'all']) {
                const option = document.createElement('option');
                option.value = value;
                option.textContent = window.i18n?.t(`commandSafety.${value}`) || value;
                option.setAttribute('data-i18n', `commandSafety.${value}`);
                select.append(option);
            }
            select.value = this.currentImpact;
            select.addEventListener('change', () => {
                this.currentImpact = select.value;
                this.searchCommands(this.searchQuery);
            });
            label.append(text, select);
            toolbar.append(label);
        }
    },

    loadCommands() {
        if (window.socket) {
            window.socket.emit('list_commands', {
                os_filter: null
            });
        }
    },

    setCommands(commands) {
        this.sourceCommands = Array.isArray(commands) ? commands : [];
        this.publish(this.localize(this.sourceCommands, null));
        const language = window.i18n?.getLanguage?.() || 'en';
        if (language !== 'en') this.applyLanguage();
    },

    publish(commands) {
        this.commands = commands;
        this.searchCommands(this.searchQuery);
        window.CommandSetManager?.onCommandsChanged();
        window.ConnectionCommandManager?.onDataChanged();
        window.CommandWorkspace?.renderFavorites?.();
    },

    openLibrary() {
        this.returnToModalId = null;
        this.loadCommands();

        window.CommandWorkspace.open('library', {primary: true});

        setTimeout(() => {
            document.getElementById('commandSearchInput').focus({preventScroll: true});
        }, 100);
    },

    /** Open the library with one command and its details. */
    openCommand(commandId) {
        const command = this.commands.find(item => item.id === commandId);
        if (!command) return;
        this.returnToModalId = null;
        this.currentSource = 'all';
        const source = document.getElementById('commandSourceFilter');
        if (source) source.value = 'all';
        if (!window.CommandGuide.fits(command, this.activeSystem())) this.currentSystem = 'all';
        this.currentTopic = 'all';
        document.getElementById('commandSearchInput').value = command.name;
        this.searchQuery = command.name;
        window.CommandWorkspace.open('library', {primary: true});
        this.refreshSystem();
        this.selectCommand(commandId);
    },

    openEditor(commandId, returnToModalId = null) {
        const command = this.commands.find(item => item.id === commandId);
        if (!command) return;
        this.returnToModalId = returnToModalId;
        window.CommandWorkspace.open('library', {primary: !returnToModalId});
        if (command.isSystem) this.copyCommand(commandId);
        else this.editCommand(commandId);
    },

    closeLibrary() {
        const returnModalId = this.returnToModalId;
        window.CommandWorkspace.close();
        document.getElementById('commandSearchInput').value = '';
        this.searchCommands('');
        if (returnModalId && window.ModalManager) {
            const returnModal = document.getElementById(returnModalId);
            if (returnModal?.classList.contains('show')) {
                window.ModalManager.activeModal = returnModal;
                document.getElementById('editSelectedCommandBtn')?.focus();
            }
        }
        this.returnToModalId = null;
    },

    // The system of the active session: the choice made for its host in the
    // session panel, else what was detected.
    sessionSystem() {
        // SessionManager is a script-level constant, not a member of window.
        const manager = typeof SessionManager !== 'undefined' ? SessionManager : window.SessionManager;
        const sessionId = manager?.getActiveSession?.();
        const session = manager?.getSession?.(sessionId);
        if (!session) return null;
        const launcher = window.SessionCommandLauncher;
        launcher?.ensurePreferences?.();
        const choice = launcher?.systemChoice?.(session);
        if (choice?.chosen) return choice.chosen === 'all' ? null : choice.chosen;
        return choice?.detected || window.CommandGuide.systemOfName(window.WEBSSH_TARGET_OS_BY_SESSION?.[sessionId]);
    },

    // The system a list is narrowed to for a selector value; null narrows nothing.
    activeSystem(chosen = this.currentSystem) {
        return chosen === 'all' ? null : chosen || this.sessionSystem();
    },

    fillSystemFilter(select, chosen) {
        if (!select) return;
        window.CommandGuide.fillSelect(select, [this.sessionSystem()], chosen, (key, fallback) => {
            const text = window.i18n?.t(key);
            return text && text !== key ? text : fallback;
        });
    },

    refreshSystem() {
        this.fillSystemFilter(document.getElementById('commandSystemFilter'), this.currentSystem);
        this.searchCommands(this.searchQuery);
        window.CommandSetManager?.refreshSystem?.();
    },

    searchCommands(query) {
        this.searchQuery = query || '';
        const system = this.activeSystem();
        const commands = this.commands.filter(command => window.CommandGuide.fits(command, system)
            && (this.currentSource === 'all' || (command.isSystem ? 'system' : 'personal') === this.currentSource));
        if (!query) {
            this.filteredCommands = commands.filter(command => this.currentImpact === 'all'
                || !command.isSystem || this.commandSafety(command)?.impact === 'read-only');
        } else {
            const lowerQuery = query.toLowerCase();
            this.filteredCommands = commands.filter(cmd => {
                const matchesEnglish = (
                    cmd.name.toLowerCase().includes(lowerQuery) ||
                    `${cmd.command} ${cmd.parameters || ''}`.toLowerCase().includes(lowerQuery) ||
                    cmd.parameters.toLowerCase().includes(lowerQuery) ||
                    cmd.description.toLowerCase().includes(lowerQuery) ||
                    String(cmd.sourceName || '').toLowerCase().includes(lowerQuery) ||
                    String(cmd.sourceDescription || '').toLowerCase().includes(lowerQuery)
                );

                if (matchesEnglish) {
                    return true;
                }

                if (window.i18n) {
                    const categoryKey = 'commands.category' + cmd.category.charAt(0).toUpperCase() + cmd.category.slice(1);
                    const translatedCategory = window.i18n.t(categoryKey);
                    if (translatedCategory !== categoryKey
                        && translatedCategory.toLowerCase().includes(lowerQuery)) {
                        return true;
                    }
                }

                return false;
            });
        }
        const matches = this.filteredCommands;
        if (!matches.some(command => this.topicOf(command) === this.currentTopic)) this.currentTopic = 'all';
        this.renderTopics(matches);
        const order = new Map(this.topics.map(([topic], index) => [topic, index]));
        this.filteredCommands = matches.filter(command => this.currentTopic === 'all' || this.topicOf(command) === this.currentTopic)
            .sort((a, b) => order.get(this.topicOf(a)) - order.get(this.topicOf(b)));
        this.renderCommandsList();
    },

    renderCommandsList() {
        const container = document.getElementById('commandsList');
        const panel = document.getElementById('commandLibraryPanel');
        const shown = this.filteredCommands.find(command => command.id === this.selectedCommandId) || null;
        this.selectedCommandId = shown?.id || null;
        window.CommandDetails?.show(panel, 'command', shown, () => this.closeDetails());

        if (this.filteredCommands.length === 0) {
            container.replaceChildren();
            const empty = document.createElement('p');
            empty.className = 'no-items';
            empty.textContent = window.i18n?.t('commands.noCommands') || 'No commands found';
            container.appendChild(empty);
            return;
        }

        container.replaceChildren();
        this.renderCursor = 0;
        container.scrollTop = 0;
        this.attachCommandListeners(container);
        this.renderNextChunk();

        container.onscroll = () => {
            if (container.scrollTop + container.clientHeight >= container.scrollHeight - 40) {
                this.renderNextChunk();
            }
        };
        const wrapper = container.closest('.commands-table-wrapper');
        if (wrapper) wrapper.onscroll = () => {
            if (wrapper.scrollTop + wrapper.clientHeight >= wrapper.scrollHeight - 40) this.renderNextChunk();
        };
        const body = container.closest('.command-workspace-body');
        if (body) body.onscroll = () => {
            if (!document.getElementById('commandLibraryPanel').classList.contains('hidden')
                && container.getBoundingClientRect().bottom <= body.getBoundingClientRect().bottom + 40) {
                this.renderNextChunk();
            }
        };
    },

    renderNextChunk() {
        const container = document.getElementById('commandsList');
        if (!container) {
            return;
        }
        const start = this.renderCursor;
        const end = Math.min(start + this.chunkSize, this.filteredCommands.length);
        if (start >= end) {
            return;
        }
        this.renderCursor = end;
        // Commands that share a name say which system they are for.
        const names = new Map();
        this.filteredCommands.forEach(({name}) => names.set(name, (names.get(name) || 0) + 1));

        this.filteredCommands.slice(start, end).forEach((cmd, index) => {
            const topic = this.topicOf(cmd);
            const previous = this.filteredCommands[start + index - 1];
            if (window.DetailView && (!previous || this.topicOf(previous) !== topic)) {
                const heading = window.DetailView.node('h3', 'library-section');
                heading.dataset.topic = topic;
                heading.append(window.DetailView.icon(this.topics.find(([name]) => name === topic)[1]), window.DetailView.node('span', '', this.topicLabel(topic)));
                container.appendChild(heading);
            }
            const row = document.createElement('div');
            row.className = 'command-row library-entry';
            row.dataset.commandId = cmd.id;
            row.dataset.topic = topic;
            const selected = cmd.id === this.selectedCommandId;
            row.classList.toggle('is-selected', selected);
            if (cmd.isSystem) {
                row.classList.add('system-command');
            }
            const action = cmd.isSystem
                ? ['cmd-copy', 'library_add', window.SessionCommandLauncher.t('commands.copyToMine', 'Add to my commands')]
                : ['cmd-edit', 'edit', window.SessionCommandLauncher.t('commands.edit', 'Edit')];

            const system = cmd.isSystem && names.get(cmd.name) > 1 ? window.CommandGuide.labelOf(cmd) : '';
            const clipboard = window.SessionCommandLauncher.t('preview.copy', 'Copy to clipboard');
            row.innerHTML = trustedHTML(`
                <div class="library-entry-copy">
                    <button type="button" class="command-inspect-button library-entry-name" data-cmd-id="${this.escapeHtml(cmd.id)}" aria-controls="commandLibraryDetails"${selected ? ' aria-current="true"' : ''}>${this.escapeHtml(cmd.name)}${system ? ` <small class="library-entry-system">${this.escapeHtml(system)}</small>` : ''}</button>
                    <code>${this.escapeHtml(cmd.command + (cmd.parameters ? ` ${cmd.parameters}` : ''))}</code>
                </div>
                <div class="library-entry-actions">
                    <button type="button" class="btn-icon cmd-clipboard" data-cmd-id="${this.escapeHtml(cmd.id)}" title="${this.escapeHtml(clipboard)}" aria-label="${this.escapeHtml(clipboard)}"><span class="material-icons" aria-hidden="true">content_copy</span></button>
                    <button type="button" class="btn-icon ${action[0]}" data-cmd-id="${this.escapeHtml(cmd.id)}" title="${this.escapeHtml(action[2])}" aria-label="${this.escapeHtml(action[2])}"><span class="material-icons" aria-hidden="true">${action[1]}</span></button>
                    ${cmd.isSystem ? '' : `<details class="command-row-menu"><summary class="btn-icon" aria-label="${this.escapeHtml(window.i18n?.t('common.actions') || 'Actions')}"><span class="material-icons" aria-hidden="true">more_horiz</span></summary><div class="command-row-menu-items" popover="auto">
                        <button type="button" class="btn btn-secondary cmd-delete" data-cmd-id="${this.escapeHtml(cmd.id)}">${this.escapeHtml(window.i18n?.t('commands.delete') || 'Delete')}</button>
                    </div></details>`}
                </div>
            `);
            if (window.CommandDetails) row.prepend(window.CommandDetails.impactIcon(cmd));
            const favorite = window.CommandWorkspace?.favoriteButton?.('command', cmd.id);
            if (favorite) row.querySelector('.library-entry-actions button')?.after(favorite);
            const menu = row.querySelector('.command-row-menu');
            const menuItems = row.querySelector('.command-row-menu-items');
            if (menu && menuItems?.showPopover) {
                menu.addEventListener('toggle', () => {
                    if (!menu.open) { menuItems.hidePopover(); return; }
                    menuItems.showPopover();
                    const anchor = menu.getBoundingClientRect();
                    menuItems.style.left = `${Math.max(8, anchor.right - menuItems.offsetWidth)}px`;
                    menuItems.style.top = `${Math.max(8, Math.min(anchor.bottom + 4, window.innerHeight - menuItems.offsetHeight - 8))}px`;
                });
                menuItems.addEventListener('toggle', event => {
                    if (event.newState === 'closed') menu.open = false;
                });
            }
            container.appendChild(row);
        });
    },

    attachCommandListeners(container) {
        // Single delegated listener bound once per render. Attaching per-chunk
        // over the whole container (as before) stacked duplicate listeners on
        // already-rendered rows during infinite scroll, firing actions 2x/3x.
        container.onclick = (event) => {
            const btn = event.target.closest('button[data-cmd-id]');
            if (!btn || !container.contains(btn)) {
                const row = event.target.closest('.command-row[data-command-id]');
                if (!row || !container.contains(row)
                    || event.target.closest('button, a, input, select, textarea, summary, details')) return;
                const selection = window.getSelection?.();
                if (selection?.type === 'Range' && selection.containsNode(row, true)) return;
                this.selectCommand(row.dataset.commandId);
                return;
            }
            const cmdId = btn.dataset.cmdId;
            const menu = btn.closest('.command-row-menu');
            if (menu) menu.open = false;
            if (btn.classList.contains('cmd-clipboard')) {
                const command = this.commands.find(item => item.id === cmdId);
                if (command) window.DetailView.copy([command.command, command.parameters].filter(Boolean).join(' '));
            } else if (btn.classList.contains('cmd-copy')) {
                this.copyCommand(cmdId);
            } else if (btn.classList.contains('cmd-edit')) {
                this.editCommand(cmdId);
            } else if (btn.classList.contains('cmd-delete')) {
                this.deleteCommand(cmdId);
            } else if (btn.classList.contains('command-inspect-button')) {
                this.selectCommand(cmdId);
            }
        };
    },

    commandSafety(command) {
        const safety = command.safety;
        return command.isSystem && safety && safety.command === command.command
            && safety.parameters === (command.parameters || '')
            && ['read-only', 'changes-system', 'deletes-data', 'network-load'].includes(safety.impact)
            ? safety : null;
    },

    impactLabel(command) {
        const impact = this.commandSafety(command)?.impact || 'unknown';
        return window.i18n?.t(`commandSafety.${impact}`) || impact;
    },

    osLabel(os) {
        if (os === 'all') return window.i18n?.t('commands.osAll') || 'All';
        return {linux: 'Linux', macos: 'macOS', bsd: 'BSD', windows: 'Windows'}[os] || os;
    },

    commandSourceLabel(command) {
        const key = command.isSystem ? 'commands.systemSource' : 'commands.personalSource';
        return window.i18n?.t(key) || (command.isSystem ? 'System · fixed template' : 'Personal');
    },

    selectCommand(commandId) {
        const command = this.commands.find(item => item.id === commandId);
        if (!command) return;
        this.selectedCommandId = commandId;
        const panel = document.getElementById('commandLibraryPanel');
        document.getElementById('commandsList')?.querySelectorAll('[data-command-id]').forEach(row => {
            const selected = row.dataset.commandId === commandId;
            row.classList.toggle('is-selected', selected);
            const name = row.querySelector('.command-inspect-button');
            if (selected) name?.setAttribute('aria-current', 'true'); else name?.removeAttribute('aria-current');
        });
        window.CommandDetails.show(panel, 'command', command, () => this.closeDetails());
        window.CommandDetails.open(panel);
    },

    closeDetails() {
        this.selectedCommandId = null;
        document.querySelectorAll('#commandsList .is-selected').forEach(row => {
            row.classList.remove('is-selected');
            row.querySelector('.command-inspect-button')?.removeAttribute('aria-current');
        });
    },

    showAddCommandForm(options = {}) {
        this.beginForm();
        this.editingCommandId = null;
        this.pendingSaveCallback = typeof options.onSaved === 'function' ? options.onSaved : null;
        document.getElementById('commandFormTitle').textContent = window.i18n?.t('commands.addCommand') || 'Add Command';
        document.getElementById('commandFormName').value = options.name || '';
        document.getElementById('commandFormCommand').value = options.command || '';
        document.getElementById('commandFormParams').value = '';
        document.getElementById('commandFormDescription').value = options.description || '';
        document.getElementById('commandFormCategory').value = 'custom';

        document.querySelectorAll('input[name="commandOs"]').forEach(cb => cb.checked = false);
        document.getElementById('osAll').checked = true;

        if (window.ModalManager) {
            window.ModalManager.open(document.getElementById('commandFormModal'));
        } else {
            document.getElementById('commandFormModal').classList.add('show');
        }
        this.formBaseline = this.formSnapshot();
        this.updateFormPreview();
    },

    copyCommand(commandId) {
        const cmd = this.commands.find(c => c.id === commandId);
        if (!cmd) return;

        this.beginForm();
        this.editingCommandId = null;
        document.getElementById('commandFormTitle').textContent = window.i18n?.t('commands.copyToMine') || 'Copy to My Commands';
        document.getElementById('commandFormName').value = cmd.name;
        document.getElementById('commandFormCommand').value = cmd.command;
        document.getElementById('commandFormParams').value = cmd.parameters;
        document.getElementById('commandFormDescription').value = cmd.description;
        document.getElementById('commandFormCategory').value = cmd.category || 'custom';

        document.querySelectorAll('input[name="commandOs"]').forEach(cb => {
            cb.checked = cmd.os.includes(cb.value);
        });

        if (window.ModalManager) {
            window.ModalManager.open(document.getElementById('commandFormModal'));
        } else {
            document.getElementById('commandFormModal').classList.add('show');
        }
        this.formBaseline = this.formSnapshot();
        this.updateFormPreview();
    },

    editCommand(commandId) {
        const cmd = this.commands.find(c => c.id === commandId);
        if (!cmd || cmd.isSystem) return;

        this.beginForm();
        this.editingCommandId = commandId;
        document.getElementById('commandFormTitle').textContent = window.i18n?.t('commands.editCommand') || 'Edit Command';
        document.getElementById('commandFormName').value = cmd.name;
        document.getElementById('commandFormCommand').value = cmd.command;
        document.getElementById('commandFormParams').value = cmd.parameters;
        document.getElementById('commandFormDescription').value = cmd.description;
        document.getElementById('commandFormCategory').value = cmd.category || 'custom';

        document.querySelectorAll('input[name="commandOs"]').forEach(cb => {
            cb.checked = cmd.os.includes(cb.value);
        });

        if (window.ModalManager) {
            window.ModalManager.open(document.getElementById('commandFormModal'));
        } else {
            document.getElementById('commandFormModal').classList.add('show');
        }
        this.formBaseline = this.formSnapshot();
        this.updateFormPreview();
    },

    formSnapshot() {
        return JSON.stringify({fields: ['commandFormName', 'commandFormCommand', 'commandFormParams',
            'commandFormDescription', 'commandFormCategory'].map(id => document.getElementById(id)?.value || ''),
        os: Array.from(document.querySelectorAll('input[name="commandOs"]:checked')).map(input => input.value)});
    },

    hasUnsavedChanges() {
        return document.getElementById('commandFormModal')?.classList.contains('show')
            && this.formBaseline !== null && this.formSnapshot() !== this.formBaseline;
    },

    updateFormPreview() {
        const preview = document.getElementById('commandFormPreview');
        if (preview) {
            const command = document.getElementById('commandFormCommand')?.value || '';
            const parameters = document.getElementById('commandFormParams')?.value || '';
            preview.textContent = command + (parameters ? ` ${parameters}` : '');
        }
    },

    async requestCloseCommandForm() {
        const epoch = this.formEpoch;
        const snapshot = this.formSnapshot();
        if (this.formBaseline !== null && snapshot !== this.formBaseline) {
            const manager = window.CommandSetManager;
            if (!manager?.confirmDialog || !await manager.confirmDialog({
                title: manager.t('commandSets.discardTitle', 'Discard changes?'),
                message: manager.t('commandSets.discardHint', 'Your unsaved changes will be lost.'),
                confirmLabel: manager.t('commandSets.discard', 'Discard'),
                cancelLabel: manager.t('commandSets.keepEditing', 'Keep editing'),
            })) return false;
            if (epoch !== this.formEpoch || snapshot !== this.formSnapshot()) return false;
        }
        this.closeCommandForm();
        return true;
    },

    beginForm() {
        this.formEpoch += 1;
        this.saveOutcomeUnknown = false;
        this.retryConfirmation = false;
        this.saving = false;
        if (this.saveTimer) clearTimeout(this.saveTimer);
        this.saveTimer = null;
        const button = document.querySelector?.('#commandForm [type="submit"]');
        if (button) button.disabled = false;
    },

    saveCommand(options = {}) {
        if (this.saving || this.retryConfirmation) return;
        if (this.saveOutcomeUnknown && !options.confirmed) {
            const manager = window.CommandSetManager;
            if (!manager?.confirmDialog) return;
            const epoch = this.formEpoch, snapshot = this.formSnapshot();
            this.retryConfirmation = true;
            manager.confirmDialog({
                title: manager.t('common.saveUnknownTitle', 'Save outcome unknown'),
                message: manager.t('common.saveUnknownHint', 'The previous save may have succeeded. Check the saved list before trying again. Saving again may create a duplicate.'),
                confirmLabel: manager.t('common.saveAgain', 'Save again'),
                cancelLabel: manager.t('commandSets.keepEditing', 'Keep editing'),
            }).then(accepted => {
                this.retryConfirmation = false;
                if (accepted && epoch === this.formEpoch && snapshot === this.formSnapshot()) this.saveCommand({confirmed: true});
            });
            return;
        }
        const name = document.getElementById('commandFormName').value.trim();
        const command = document.getElementById('commandFormCommand').value.trim();
        const parameters = document.getElementById('commandFormParams').value.trim();
        const description = document.getElementById('commandFormDescription').value.trim();
        const category = document.getElementById('commandFormCategory').value;

        const osList = [];
        document.querySelectorAll('input[name="commandOs"]:checked').forEach(cb => {
            osList.push(cb.value);
        });

        if (!name || !command || !description) {
            window.showNotification(window.i18n?.t('commands.requiredFields') || 'Name, command, and description are required', 'error');
            return;
        }

        if (osList.length === 0) {
            window.showNotification(window.i18n?.t('commands.osRequired') || 'Select at least one OS', 'error');
            return;
        }

        const data = {
            name,
            command,
            parameters,
            description,
            os: osList,
            category
        };

        const submittedSnapshot = this.formSnapshot();
        const epoch = this.formEpoch;
        const attempt = ++this.saveAttempt;
        const callback = this.pendingSaveCallback;
        const event = this.editingCommandId ? 'update_command' : 'add_command';
        if (this.editingCommandId) data.command_id = this.editingCommandId;
        this.saving = true;
        this.saveOutcomeUnknown = false;
        const button = document.querySelector?.('#commandForm [type="submit"]');
        if (button) button.disabled = true;
        const named = acknowledgement => (['validation_error', 'quota_exceeded'].includes(acknowledgement?.code)
            ? window.WebSSHServerText?.message(acknowledgement) || acknowledgement.error : '');
        const showFailure = acknowledgement => window.showNotification(
            named(acknowledgement) || window.i18n?.t('commands.saveFailed') || 'Could not save the command. Check the fields and try again.', 'error'
        );
        const finish = (acknowledgement, unknown = false) => {
            if (this.formEpoch !== epoch || this.saveAttempt !== attempt || !this.saving) {
                if (acknowledgement?.success === false) showFailure(acknowledgement);
                return;
            }
            this.saving = false;
            if (this.saveTimer) clearTimeout(this.saveTimer);
            this.saveTimer = null;
            if (button) button.disabled = false;
            if (unknown) {
                this.saveOutcomeUnknown = true;
                this.loadCommands();
                window.showNotification(window.i18n?.t('common.saveUnknownHint') || 'The save may have succeeded. Check the saved list before retrying.', 'warning');
                return;
            }
            if (!acknowledgement?.success) {
                showFailure(acknowledgement);
                return;
            }
            if (submittedSnapshot !== this.formSnapshot()) {
                this.editingCommandId = acknowledgement.command?.id || data.command_id || null;
                this.formBaseline = submittedSnapshot;
                return;
            }
            this.closeCommandForm();
            callback?.(acknowledgement.command);
        };
        // Bound waiting preserves the draft if the connection drops without an ack.
        if (typeof setTimeout === 'function') this.saveTimer = setTimeout(() => finish(null, true), 10000);
        window.socket.emit(event, data, finish);
    },

    async deleteCommand(commandId) {
        const cmd = this.commands.find(c => c.id === commandId);
        if (!cmd || cmd.isSystem) return;

        const prompt = window.i18n?.t('commands.deleteConfirm') || 'Delete command "{name}"?';
        const message = prompt.replace('{name}', () => cmd.name);
        const accepted = await window.WebSSHConfirm.ask({title: window.i18n?.t('commands.delete') || 'Delete', message,
            confirmLabel: window.i18n?.t('common.delete') || 'Delete'});
        if (accepted && this.commands.some(item => item.id === commandId && !item.isSystem)) {
            window.socket.emit('delete_command', { command_id: commandId });
        }
    },

    closeCommandForm() {
        this.beginForm();
        if (window.ModalManager) {
            window.ModalManager.close(document.getElementById('commandFormModal'));
        } else {
            document.getElementById('commandFormModal').classList.remove('show');
        }
        this.editingCommandId = null;
        this.pendingSaveCallback = null;
        const workspace = document.getElementById('commandWorkspaceModal');
        if (
            workspace?.classList.contains('show')
            && window.ModalManager
            && !window.primaryWorkspaceController?.isElementActive(workspace)
        ) {
            window.ModalManager.activeModal = workspace;
        }
    },

    escapeHtml(text) {
        return window.escapeHtml(text);
    }
};

window.CommandLibrary = CommandLibrary;
