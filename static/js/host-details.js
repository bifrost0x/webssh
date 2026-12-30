/* The host chosen in the host list: how it is reached, what runs on it and the
   private notes, with the actions for it. The list itself is profile-manager.js. */
(function (root) {
    'use strict';
    const t = (key, fallback, values) => root.i18n?.t(key, fallback, values) ?? fallback;
    // Notes are read once per host and again after they were saved.
    const notes = new Map();
    let shown = null;

    const {node, block, facts, chips} = root.DetailView;
    const forHost = (element, name, profile) => {
        element.dataset.profileAction = name;
        element.dataset.profileId = profile.id;
        return element;
    };
    const action = (profile, name, glyph, label, className = 'btn btn-secondary') => forHost(root.DetailView.button(glyph, label, className), name, profile);
    const iconAction = (profile, name, glyph, label) => forHost(root.DetailView.iconButton(glyph, label), name, profile);

    function signIn(profile) {
        const method = t(...({key: ['fm.qc.sshKey', 'SSH Key'], tailscale: ['connection.tailscaleSSH', 'Tailscale SSH']}[profile.auth_type]
            || ['auth.password', 'Password']));
        const manager = root.ProfileManager;
        if (profile.auth_type !== 'key') return [t('connection.authMethod', 'Authentication Method'), method];
        const key = manager.keys.find(item => item.id === profile.key_id);
        const missing = manager.keysLoaded && key?.usable !== true;
        return [t('connection.authMethod', 'Authentication Method'), missing
            ? t('connection.savedKeyUnavailable', 'This saved connection has no available SSH key. Select a key before connecting.')
            : [method, key?.name].filter(Boolean).join(' · '), missing && t('connection.keyMissing', 'SSH key missing')];
    }
    // A host that could use a key instead of its password says so here.
    function marked(profile) {
        const [label, method, warning] = signIn(profile);
        return [label, root.KeySetup?.offered(profile) ? root.KeySetup.mark(profile, method) : method, warning];
    }
    function route(profile) {
        const label = t('connection.route', 'Route');
        if (profile.jump_host_id) {
            const manager = root.JumpHostManager;
            const jump = manager?.jumpHosts.find(item => item.id === profile.jump_host_id);
            if (jump || !manager?.loaded) return [label, [t('connection.jumpHost', 'Jump Host'), jump?.name].filter(Boolean).join(' · ')];
            return [label, t('connection.jumpHostUnavailable', 'The saved jump host is unavailable.'), t('connection.jumpHostMissing', 'Jump host missing')];
        }
        if (profile.socks_proxy_id) {
            const manager = root.SocksProxyManager;
            const proxy = manager?.socksProxies.find(item => item.id === profile.socks_proxy_id);
            if (proxy || !manager?.loaded) return [label, [t('connection.socksProxy', 'SOCKS5 Proxy'), proxy?.name].filter(Boolean).join(' · ')];
            return [label, t('connection.socksProxyMissing', 'SOCKS5 proxy missing'), true];
        }
        return [label, t('overviewWorkspace.routeDirect', 'Direct')];
    }
    function afterConnecting(profile) {
        const label = t('connection.runAfterConnect', 'Run after connecting');
        const mode = root.ProfileManager.inferPostConnectMode(profile);
        if (mode === 'command') return [label, root.CommandLibrary?.commands.find(item => item.id === profile.command_id)?.name || t('commandModes.command', 'Command')];
        if (mode === 'command_set') return [label, root.CommandSetManager?.commandSets.find(item => item.id === profile.command_set_id)?.name || t('commandModes.commandSet', 'Command Set')];
        return [label, mode === 'free_text' ? profile.startup_commands : t('commandModes.none', 'Nothing')];
    }
    function connection(profile) {
        const mode = root.ProfileLauncherUtils?.sessionModeOf(profile) || 'shell';
        const section = block('connection', 'lan', t('profiles.connectionLabel', 'Connection'), facts([
            marked(profile), route(profile), afterConnecting(profile),
            [t('hostDetails.session', 'Session'), {shell: t('session.modeShell', 'Standard shell'), tmux: 'tmux', herdr: 'Herdr'}[mode]],
            [t('session.postQuantum', 'Post-quantum key exchange'), profile.require_post_quantum === true && t('hostDetails.required', 'Required')],
            [t('connection.legacyAlgorithms', 'Allow legacy SSH algorithms'), profile.legacy_algorithms === true && t('common.yes', 'Yes'), true],
        ]));
        if (root.KeySetup?.offered(profile)) {
            section.append(root.KeySetup.offer(profile));
        }
        return section;
    }

    function machine(profile) {
        const identity = root.HostIdentity.describe(profile);
        const content = [facts([
            [t('overviewWorkspace.profileSystem', 'System'), identity.system],
            [t('overviewWorkspace.profileMachine', 'Machine'), identity.virt],
            [t('overviewWorkspace.profileRole', 'Role'), t(`role.${identity.role.id}`, identity.role.id)],
        ])];
        if (identity.facts.services.length) {
            content.push(chips(t('overviewWorkspace.profileServices', 'Services'), identity.facts.services.map(id => {
                const parts = [node('span', '', root.HostPlatform.serviceLabels[id])];
                if (root.HostPlatform.serviceAsset(id)) {
                    const mark = root.HostPlatform.renderService(id);
                    // The chip names the service; its logo is decoration.
                    ['title', 'role', 'aria-label'].forEach(name => mark.removeAttribute(name));
                    mark.setAttribute('aria-hidden', 'true');
                    parts.unshift(mark);
                }
                return parts;
            })));
        } else if (identity.facts.state === 'pending') {
            content.push(node('p', 'detail-hint', t('overviewWorkspace.servicesPending', 'Services are read on the next connection.')));
        }
        return block('machine', 'memory', t('overviewWorkspace.profileTitle', 'Host profile'), ...content);
    }

    function fillNotes(section, profile) {
        const context = notes.get(profile.id);
        const body = section.querySelector('.detail-notes');
        body.replaceChildren();
        if (!context || context === 'loading') {
            body.append(node('p', 'detail-hint', t('hostContext.loading', 'Loading...')));
            return;
        }
        if (context === 'failed') {
            body.append(node('p', 'detail-hint', t('hostDetails.notesFailed', 'The notes could not be loaded.')));
            return;
        }
        if (context.notes) body.append(node('p', 'detail-notes-text', context.notes));
        const sets = context.command_sets.map(id => root.CommandSetManager?.commandSets.find(set => set.id === id)?.name).filter(Boolean);
        for (const [title, values, className] of [
            [t('hostDetails.directories', 'Favorite directories'), context.directories, 'is-code'],
            [t('commandSets.manage', 'Command Sets'), sets, ''],
        ]) {
            if (!values.length) continue;
            body.append(node('h4', '', title), chips(title, values, className));
        }
        if (!body.childNodes.length) body.append(node('p', 'detail-hint', t('hostDetails.notesEmpty', 'Keep private notes, favorite directories and command sets for this host here.')));
    }
    async function loadNotes(section, profile) {
        if (!notes.has(profile.id)) {
            notes.set(profile.id, 'loading');
            try {
                const response = await root.WebSSHHttp.send(`/api/profiles/${encodeURIComponent(profile.id)}/context`, {});
                if (!response.ok) throw new Error();
                notes.set(profile.id, await response.json());
            } catch {
                notes.set(profile.id, 'failed');
            }
        }
        const current = root.document.querySelector('#profileDetailView [data-block="notes"]');
        if (shown === profile.id && current) fillNotes(current, profile);
    }

    function mapAction(profile) {
        const element = action(profile, 'service-map', 'layers', t('serviceMap.title', 'X-ray view'));
        element.title = root.ServiceMap.hostHint();
        return element;
    }

    /** Shows a host, or nothing without one. The notes are only read while the view is visible. */
    function render(profile) {
        const view = root.document.getElementById('profileDetailView');
        if (!view) return;
        if (!profile) {
            shown = null;
            view.replaceChildren();
            return;
        }
        const focused = view.contains(root.document.activeElement) ? root.document.activeElement.dataset.profileAction : null;
        const changed = shown !== profile.id;
        shown = profile.id;
        const address = `${profile.username}@${profile.host}:${profile.port || 22}`;

        const back = forHost(root.DetailView.closeButton(), 'back', profile);
        const heading = node('div', 'detail-heading');
        const platform = root.HostPlatform.render(profile);
        platform.classList.add('detail-platform');
        const title = node('h2', '', profile.name);
        title.id = 'profileDetailTitle';
        const line = node('p', 'detail-address');
        line.append(node('code', '', address), iconAction(profile, 'copy-address', 'content_copy', t('hostDetails.copyAddress', 'Copy address')));
        if (profile.group) line.append(node('span', 'detail-tag', profile.group));
        const copy = node('div', 'detail-heading-copy');
        copy.append(title, line);
        const actions = node('div', 'detail-actions');
        actions.append(action(profile, 'connect', 'terminal', t('connection.connect', 'Connect'), 'btn btn-primary'),
            action(profile, 'files', 'folder_open', t('workFirst.openFiles', 'Open Files')),
            ...(root.ServiceMap?.offered(profile) ? [mapAction(profile)] : []),
            action(profile, 'edit', 'edit', t('common.edit', 'Edit')),
            iconAction(profile, 'duplicate', 'library_add', t('profiles.duplicate', 'Duplicate')),
            ...(root.HostSharing ? [iconAction(profile, 'share', 'group_add', t('hostSharing.share', 'Share'))] : []),
            iconAction(profile, 'delete', 'delete_outline', t('common.delete', 'Delete')));
        heading.append(platform, copy, actions);

        const notesBlock = block('notes', 'sticky_note_2', t('workspaceContext.notes', 'Notes'), node('div', 'detail-notes'));
        notesBlock.querySelector('h3').append(action(profile, 'context', 'edit', t('hostDetails.editNotes', 'Edit notes'), 'detail-link'));
        const blocks = node('div', 'detail-blocks');
        blocks.append(...[connection(profile), machine(profile), root.HostSharing?.sharedWith(profile), notesBlock].filter(Boolean));
        view.replaceChildren(back, heading, blocks);
        view.classList.toggle('is-entering', changed);
        if (changed) view.scrollTop = 0;
        if (changed && notes.get(profile.id) === 'failed') notes.delete(profile.id);
        if (focused) view.querySelector(`[data-profile-action="${focused}"]`)?.focus({preventScroll: true});
        fillNotes(notesBlock, profile);
        if (view.getClientRects().length) loadNotes(notesBlock, profile);
    }

    /** How a host is reached, in the few words of its card. */
    function summary(profile) {
        const line = (glyph, [label, value, warning]) => {
            if (typeof value !== 'string') return value;
            const element = node('span', warning ? 'is-warning' : '');
            element.title = `${label}: ${value}`;
            element.append(root.DetailView.icon(warning ? 'warning' : glyph), node('span', '', typeof warning === 'string' ? warning : value));
            return element;
        };
        const element = node('div', 'profile-card-facts');
        element.append(line(profile.auth_type === 'key' ? 'key' : 'password', marked(profile)), line('alt_route', route(profile)));
        return element;
    }
    function services(profile) {
        const element = node('div', 'profile-card-services');
        root.HostIdentity.describe(profile).facts.services.filter(id => root.HostPlatform.serviceAsset(id)).slice(0, 8)
            .forEach(id => element.append(root.HostPlatform.renderService(id)));
        return element;
    }

    const copyAddress = profile => root.DetailView.copy(`${profile.username}@${profile.host}`);

    root.addEventListener?.('webssh:host-context-saved', event => {
        notes.set(event.detail.profileId, event.detail.content);
        const section = root.document.querySelector('#profileDetailView [data-block="notes"]');
        const profile = root.ProfileManager?.profiles.find(item => item.id === event.detail.profileId);
        if (section && profile && shown === profile.id) fillNotes(section, profile);
    });

    root.HostDetails = {render, copyAddress, summary, services, signIn: profile => signIn(profile)[1], forgetNotes: () => notes.clear()};
}(window));
