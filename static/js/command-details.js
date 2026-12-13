/* The command or command set chosen in the Commands lists: what it runs, what
   it changes, where it is used, and the way into the open session. */
(function (root) {
    'use strict';
    const t = (key, fallback, values) => root.i18n?.t(key, fallback, values) ?? fallback;
    const {node, button, iconButton, block, facts, chips, copy} = root.DetailView;
    const commandSets = () => root.CommandSetManager?.commandSets || [];
    const hostsUsing = (field, id) => (root.ProfileManager?.profiles || []).filter(profile => profile[field] === id).map(profile => profile.name);

    const IMPACT = {
        'read-only': ['visibility', 'ok'], 'network-load': ['lan', 'warn'],
        'changes-system': ['build', 'warn'], 'deletes-data': ['delete_forever', 'danger'],
    };
    /** The symbol of what a library command does; own commands are not classified. */
    function impactIcon(command) {
        const impact = root.CommandLibrary.commandSafety(command)?.impact;
        const [glyph, tone] = IMPACT[impact] || ['terminal', 'none'];
        const mark = root.DetailView.icon(glyph, 'library-entry-icon');
        mark.dataset.tone = tone;
        return mark;
    }

    // Declared with const in its file, so it is not a property of window.
    const sessionManager = () => (typeof SessionManager !== 'undefined' ? SessionManager : root.SessionManager);
    function session() {
        const launcher = root.SessionCommandLauncher;
        const id = launcher?.activeSessionId;
        const current = id ? sessionManager()?.getSession(id) : null;
        return current?.connected ? {id, label: launcher.sessionLabel(current, id)} : null;
    }
    /** Puts the text at the prompt of the open session; the user presses Enter there. */
    async function insert(type, id, options) {
        const launcher = root.SessionCommandLauncher;
        const target = session();
        if (!target) return;
        root.primaryWorkspaceController?.showWorkspaces?.();
        if (type === 'set' && commandSets().find(set => set.id === id)?.parameters?.length) {
            // The values are entered and reviewed in the command panel of the session.
            root.workspaceLayoutController?.openContext('commands', 'user');
            launcher.activeSection = 'sets';
            launcher.open(target.id);
            launcher.searchQuery = commandSets().find(set => set.id === id).name;
            launcher.render();
            return;
        }
        launcher.finishInsert(await launcher.controller.insert(target.id, type, id, options()), {type, id});
    }
    // What depends on the open session is filled again when that changes.
    const slots = new Set();
    function sessionSlot(className, content) {
        const slot = node('div', className);
        const fill = () => slot.replaceChildren(...[content(session())].filter(Boolean));
        slots.add({slot, fill});
        fill();
        return slot;
    }
    const insertSlot = (type, id, options, available) => sessionSlot('detail-insert', target => {
        if (!target) return null;
        const action = button('keyboard_return', t('commandDetails.insertInto', 'Insert into {session}', {session: target.label}), 'btn btn-primary', () => insert(type, id, options));
        action.disabled = !available;
        return action;
    });
    const noSession = () => node('p', 'detail-hint', t('sessionCommands.noActiveSession', 'Connect an SSH session to enable insertion.'));
    const refreshSlots = () => root.setTimeout(() => slots.forEach(entry => {
        if (entry.slot.isConnected) entry.fill(); else slots.delete(entry);
    }), 0);
    ['session-workspace-change', 'session-removed'].forEach(name => root.addEventListener?.(name, refreshSlots));

    function heading(title, description, ...actions) {
        const element = node('div', 'detail-heading');
        const text = node('div', 'detail-heading-copy');
        text.append(node('h2', '', title));
        if (description) text.append(node('p', 'detail-description', description));
        const list = node('div', 'detail-actions');
        list.append(...actions.filter(Boolean));
        element.append(text, list);
        return element;
    }
    function usage(sets, hosts) {
        const parts = [];
        if (sets.length) parts.push(node('h4', '', t('commandSets.manage', 'Command Sets')), chips(t('commandSets.manage', 'Command Sets'), sets));
        if (hosts.length) parts.push(node('h4', '', t('commandDetails.onConnect', 'Runs after connecting to')), chips(t('commandDetails.onConnect', 'Runs after connecting to'), hosts));
        return parts.length ? block('usage', 'link', t('commandDetails.usedIn', 'Used in'), ...parts) : null;
    }

    function command(item) {
        const library = root.CommandLibrary;
        const safety = library.commandSafety(item);
        const preview = node('pre', 'detail-code');
        const draft = {parameters: item.parameters || '', useSudo: false};
        const text = () => [item.command, draft.parameters].filter(Boolean).join(' ');
        const show = () => { preview.textContent = text(); };
        show();

        const code = block('command', 'terminal', t('commands.command', 'Command'), preview);
        code.classList.add('is-wide');
        code.querySelector('h3').append(button('content_copy', t('preview.copy', 'Copy to clipboard'), 'detail-link', () => copy(text())));
        if (item.parameters) {
            const label = node('label', 'detail-field');
            const input = node('input', 'form-control');
            input.type = 'text';
            input.maxLength = 4096;
            input.value = draft.parameters;
            input.spellcheck = false;
            input.addEventListener('input', () => { draft.parameters = input.value; show(); });
            label.append(node('span', '', t('commands.parameters', 'Parameters')), input);
            code.append(label);
            if (item.isSystem) code.append(node('p', 'detail-hint command-template-hint', t('commands.templateHint', 'Library defaults, not values detected on this host. Review arguments before insertion.')));
        }
        const sudo = node('label', 'detail-check');
        const box = node('input');
        box.type = 'checkbox';
        box.addEventListener('change', () => { draft.useSudo = box.checked; });
        sudo.append(box, node('span', '', t('sessionCommands.useSudo', 'Insert with sudo')));
        code.append(sessionSlot('detail-session', target => (target ? sudo : noSession())));

        const impact = safety?.impact;
        const effect = block('effect', 'info', t('commandDetails.effect', 'Good to know'), facts([
            [t('commandDetails.impact', 'Effect'), library.impactLabel(item), ['changes-system', 'deletes-data', 'network-load'].includes(impact)],
            [t('commandSafety.requires', 'Required on target'), safety?.tool],
            [t('commands.operatingSystems', 'Operating systems'), (item.os || ['all']).map(os => library.osLabel(os)).join(', ')],
            [t('commands.source', 'Source'), library.commandSourceLabel(item)],
        ]));
        if (safety) effect.append(node('p', 'detail-hint', t('commandSafety.scope', 'Impact describes this exact template, not a safety guarantee. Changed arguments, interactive actions and sudo can change the effect.')));

        const used = usage(commandSets().filter(set => set.steps.some(step => step.command_id === item.id)).map(set => set.name), hostsUsing('command_id', item.id));
        const blocks = node('div', 'detail-blocks');
        blocks.append(code, effect, ...(used ? [used] : []));
        if (!used) effect.classList.add('is-wide');
        const multiline = /[\r\n]/.test(text());
        return [heading(item.name, item.description,
            insertSlot('command', item.id, () => ({...draft}), !multiline),
            item.isSystem ? button('library_add', t('commands.copyToMine', 'Add to my commands'), 'btn btn-secondary', () => library.copyCommand(item.id))
                : button('edit', t('commands.edit', 'Edit'), 'btn btn-secondary', () => library.editCommand(item.id)),
            root.CommandWorkspace.favoriteButton('command', item.id),
            !item.isSystem && iconButton('delete_outline', t('commands.delete', 'Delete'), () => library.deleteCommand(item.id))), blocks];
    }

    function set(item) {
        const manager = root.CommandSetManager;
        const flow = node('ol', 'automation-flow');
        item.steps.forEach(step => {
            const entry = node('li');
            const text = node('div');
            const source = step.type === 'inline' || step.type === 'argv' ? null : manager.commandById(step.command_id);
            const title = source?.name || t(step.type === 'argv' ? 'commandSets.stepTypeArgv' : step.type === 'inline' ? 'commandSets.stepTypeInline' : 'commandSets.missingCommand', 'Step');
            text.append(node('strong', '', title), node('code', '', manager.stepSummary(step)));
            entry.append(text);
            flow.append(entry);
        });
        const steps = block('steps', 'account_tree', t('commandSets.steps', 'Steps'), flow);
        steps.append(sessionSlot('detail-session', target => (target ? null : noSession())));
        const manual = Boolean(item.parameters?.length);
        const parameters = (item.parameters || []).map(parameter => parameter.name).join(', ');
        const effect = block('effect', 'info', t('commandDetails.effect', 'Good to know'), facts([
            [t('commandSets.usage', 'Usage'), t(manual ? 'commandSets.interactiveOnly' : 'commandSets.usageStartup', manual ? 'Requires manual launch' : 'Available on connect')],
            [t('commands.parameters', 'Parameters'), parameters],
            [t('commandSets.sudoBadge', 'sudo'), item.use_sudo === true && t('commandSets.useSudo', 'Run commands with sudo')],
        ]));
        if (item.resolution_error) effect.append(node('p', 'detail-hint is-warning', t('commandSets.missingCommand', 'Missing library command')));
        const side = node('div', 'detail-side');
        side.append(effect);
        const used = usage([], hostsUsing('command_set_id', item.id));
        if (used) side.append(used);
        const blocks = node('div', 'detail-blocks');
        blocks.append(steps, side);
        const edit = async () => { if (await root.CommandWorkspace.select('sets')) await manager.openBuilder(item.id); };
        const ready = manual || (!item.resolution_error && Boolean(item.resolved_command?.trim()) && !/[\r\n]/.test(item.resolved_command));
        return [heading(item.name, item.description,
            insertSlot('set', item.id, () => ({}), ready),
            button('edit', t('common.edit', 'Edit'), 'btn btn-secondary', edit),
            root.CommandWorkspace.favoriteButton('set', item.id),
            iconButton('library_add', t('commandSets.duplicate', 'Duplicate'), () => manager.duplicate(item.id)),
            iconButton('delete_outline', t('common.delete', 'Delete'), () => manager.delete(item.id))), blocks];
    }

    /**
     * Shows an entry in the details of a panel, or nothing without one. The
     * same entry is kept as it is while its content did not change, so typed
     * parameters survive a refresh of the lists. onClose clears the choice.
     */
    function show(panel, type, item, onClose) {
        const view = panel?.querySelector?.('.detail-view');
        if (!view) return;
        if (!item) {
            view.replaceChildren();
            delete view.dataset.entry;
            panel.classList.remove('has-details');
            return;
        }
        const entry = `${type}:${item.id}`;
        const snapshot = JSON.stringify([root.i18n?.getLanguage?.(), item, commandSets(), hostsUsing(type === 'set' ? 'command_set_id' : 'command_id', item.id)]);
        if (view.dataset.entry === entry && view.snapshot === snapshot) return;
        const changed = view.dataset.entry !== entry;
        view.dataset.entry = entry;
        view.snapshot = snapshot;
        const close = () => {
            const name = panel.querySelector('.library-entry.is-selected .library-entry-name');
            const entryKey = element => JSON.stringify({...element?.dataset});
            const chosen = entryKey(name);
            panel.classList.remove('has-details');
            onClose?.();
            // The list may have been drawn again without the choice.
            [...panel.querySelectorAll('.library-entry-name')].find(candidate => entryKey(candidate) === chosen)?.focus();
        };
        const back = root.DetailView.closeButton(close);
        view.onkeydown = event => {
            if (event.key !== 'Escape' || event.defaultPrevented) return;
            event.preventDefault();
            event.stopPropagation();
            close();
        };
        view.setAttribute('aria-label', item.name);
        view.replaceChildren(back, ...(type === 'set' ? set(item) : command(item)));
        view.classList.toggle('is-entering', changed);
        if (changed) view.scrollTop = 0;
    }
    /** After the user chose an entry: on a narrow screen the details replace the list. */
    function open(panel) {
        panel.classList.add('has-details');
        const name = panel.querySelector('.library-entry.is-selected .library-entry-name');
        if (!name?.getClientRects().length) panel.querySelector('.detail-view').focus({preventScroll: true});
    }

    root.CommandDetails = {show, open, impactIcon, hostsUsing};
}(window));
