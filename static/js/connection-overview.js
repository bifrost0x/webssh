/* Account-scoped host rail and navigation labels, plus presentation helpers shared with the dashboard. */
(function(root, factory) {
    const model = typeof module !== 'undefined' && module.exports ? require('./connection-overview-model.js') : root.ConnectionOverviewModel;
    const api = factory(model);
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    if (root) root.ConnectionOverview = api;
})(typeof window !== 'undefined' ? window : globalThis, function(model) {
    'use strict';
    const {groupTone, orderedGroups, readGroupOrder} = model;

    // Deliberately whitelist display fields. Addresses, users, credentials and
    // arbitrary graph relationships never enter this presentation model.
    function buildAccessModel(profiles = [], jumpHosts = [], jumpsLoaded = false, socksProxies = [], socksLoaded = false) {
        return model.hostRows(profiles, jumpHosts, jumpsLoaded, socksProxies, socksLoaded, (profile, {jump, proxy, route}) => {
            const identity = globalThis.HostIdentity;
            const role = identity?.role(profile);
            const guests = (globalThis.OverviewModel?.guests(profile)?.items || []).filter(guest => guest.openable);
            return {
                id: profile.id,
                name: String(profile.name || ''),
                group: String(profile.group || ''),
                favorite: profile.favorite === true,
                platform: globalThis.HostPlatform?.resolve(profile) || {id: 'server', source: 'pending'},
                role: role ? {id: role.id, source: role.source} : {id: 'server', source: 'pending'},
                services: identity ? identity.facts(profile).services : [],
                order: Number(profile.sort_order) || 0,
                routeRef: typeof profile.socks_proxy_id === 'string' ? profile.socks_proxy_id : typeof profile.jump_host_id === 'string' ? profile.jump_host_id : '',
                ...(profile.socks_proxy_id ? {routeKind: 'socks', socks: proxy} : {}),
                route,
                jump,
                ...(guests.length ? {guests} : {}),
            };
        });
    }

    const GROUPING_KEY = 'webssh.hostRailGrouping';

    /** The saved rail grouping: 'role', or 'group' for anything else. */
    function readGrouping(storage) {
        try {
            return storage?.getItem(GROUPING_KEY) === 'role' ? 'role' : 'group';
        } catch { return 'group'; }
    }

    /** Hosts per role in catalog order; empty roles and ids outside the catalog are left out. */
    function groupByRole(hosts, roles) {
        const byRole = new Map(roles.map(id => [id, []]));
        hosts.forEach(host => byRole.get(host.role?.id)?.push(host));
        return [...byRole].filter(([, items]) => items.length);
    }

    // The dashboard in overview-workspace.js owns the Overview page. This
    // controller only maintains the workspace host rail and navigation labels;
    // an overviewPage option from older callers is ignored.
    function createController({window: win, document: doc, sessionManager}) {
        const view = doc.getElementById('connectionOverview');
        const byId = id => doc.getElementById(id);
        const collapsed = {group: new Set(), role: new Set(), place: new Set()};
        // Long container lists start closed; what the user chose stays for this page.
        const GUESTS_OPEN = 8;
        const guestsOpen = new Map();
        let grouping = 'group';
        let storage = null;
        const scope = doc.querySelector('meta[name="background-scope"]')?.content;
        const orderKey = /^[a-f0-9]{64}$/.test(scope || '') ? `webssh:overview-group-order:${scope}` : null;
        try { storage = win.localStorage; } catch { /* Optional browser preference. */ }
        grouping = readGrouping(storage);
        const groupOrder = readGroupOrder(storage, orderKey);
        const t = (key, fallback = key) => win.i18n?.t(key, fallback) ?? fallback;
        const node = (tag, className, text) => {
            const element = doc.createElement(tag);
            if (className) element.className = className;
            if (text !== undefined) element.textContent = text;
            return element;
        };
        const icon = name => {
            const element = node('span', 'material-icons', name);
            element.setAttribute('aria-hidden', 'true');
            return element;
        };
        function button(label, action, className) {
            const element = node('button', className);
            element.type = 'button';
            element.setAttribute('aria-label', label);
            element.addEventListener('click', event => {
                // WebKit does not focus clicked buttons. Establish the keyed
                // return target before the action switches views.
                if (element.dataset.overviewKey) element.focus({preventScroll: true});
                action(event);
            });
            return element;
        }
        function workspaces() {
            win.primaryWorkspaceController.showWorkspaces();
            const navigation = byId('workspaceNavBtn');
            const target = navigation.getClientRects().length
                ? navigation : byId('mobileSessionSummary');
            target?.focus({preventScroll: true});
        }
        function launch(id) {
            // The existing launcher re-resolves the profile and checks readiness.
            workspaces();
            win.launchProfileForPane?.(id);
        }
        function retainFocus(container, render) {
            const active = doc.activeElement;
            const key = container.contains(active) ? active.dataset.overviewKey : null;
            render();
            if (key) {
                const next = Array.from(container.querySelectorAll('[data-overview-key]'))
                    .find(item => item.dataset.overviewKey === key);
                (next || byId('overviewNavBtn')).focus({preventScroll: true});
            }
        }
        function orderedModel(profiles) {
            const order = orderedGroups(profiles.map(profile => String(profile.group || '')), groupOrder);
            const ranks = new Map(order.map((group, index) => [group, index]));
            return buildAccessModel(profiles).sort((a, b) => ranks.get(a.group) - ranks.get(b.group));
        }
        /** A Proxmox host with its running containers below it, each a button that opens it. */
        function guestBranch(host, item) {
            const branch = node('div', 'shell-host-branch');
            const open = guestsOpen.get(host.id) ?? host.guests.length <= GUESTS_OPEN;
            const list = node('ul', 'shell-guests');
            list.hidden = !open;
            list.setAttribute('aria-label', t('overviewWorkspace.guestsDirect', 'Open a container directly'));
            host.guests.forEach(guest => {
                const name = guest.name || `CT ${guest.vmid}`;
                const live = Boolean(sessionManager.guestSession?.(host.id, guest.vmid));
                const label = (live ? t('overviewWorkspace.guestShow', 'Show the open session in {name}')
                    : t('overviewWorkspace.guestOpen', 'Open container {name}')).replace('{name}', () => name);
                const action = button(label, () => sessionManager.openGuest(host.id, guest), 'shell-guest');
                action.title = `${label} (CT ${guest.vmid})`;
                action.dataset.overviewKey = `guest:${host.id}:${guest.vmid}`;
                action.toggleAttribute('data-live', live);
                action.append(icon('terminal'), node('span', 'shell-host-name', name));
                const entry = node('li');
                entry.append(action);
                list.append(entry);
            });
            const toggle = button(t('overviewWorkspace.guestsOn', 'Machines on {name}').replace('{name}', () => host.name), () => {
                guestsOpen.set(host.id, list.hidden);
                list.hidden = !list.hidden;
                toggle.setAttribute('aria-expanded', String(!list.hidden));
            }, 'shell-guests-toggle');
            toggle.dataset.overviewKey = `guests:${host.id}`;
            toggle.setAttribute('aria-expanded', String(open));
            toggle.append(node('span', '', String(host.guests.length)), icon('expand_more'));
            const line = node('div', 'shell-host-line');
            line.append(item, toggle);
            branch.append(line, list);
            return branch;
        }
        // A place of Files that is no saved host: an open connection, a share or a local directory.
        function placeRow(place, files) {
            const item = button(place.label, () => win.sftpFileManager.openWorkspaceSource(win.sftpFileManager.workspace.activePane, place), 'shell-host');
            item.dataset.overviewKey = `place:${place.key}`;
            item.title = [place.endpoint, place.status, place.accessLabel].filter(Boolean).join(' · ');
            item.toggleAttribute('data-live', place.readiness === 'connected' || Boolean(place.sourceId));
            if (place.key === files.current) item.setAttribute('aria-current', 'true');
            item.append(icon(place.localSourceId ? 'folder' : place.protocol === 'SMB' ? 'folder_shared' : 'dns'), node('span', 'shell-host-name', place.label));
            return item;
        }
        function renderSidebar() {
            const view = win.primaryWorkspaceController?.getActiveView();
            const files = view === 'files' ? win.sftpFileManager?.railModel() : null;
            const filter = byId('shellHostFilter');
            if (filter) filter.parentElement.hidden = !files;
            const query = files ? (filter?.value || '').trim().toLocaleLowerCase() : '';
            const matches = (...texts) => !query || texts.some(text => String(text || '').toLocaleLowerCase().includes(query));
            const hosts = orderedModel(win.ProfileManager?.profiles || [])
                .filter(host => matches(host.name, host.group, files?.hosts.get(host.id)?.endpoint));
            const groups = new Map();
            hosts.forEach(host => {
                if (!groups.has(host.group)) groups.set(host.group, []);
                groups.get(host.group).push(host);
            });
            const container = byId('shellGroups');
            const showTree = Boolean(files) || view === 'workspaces'
                && (sessionManager.getAllSessions().length > 0 || doc.body.dataset.hostRailRequested === 'true');
            container.parentElement.hidden = !showTree;
            if (byId('shellNewPlace')) byId('shellNewPlace').hidden = !files;
            retainFocus(container, () => {
                container.replaceChildren();
                if (!showTree) return;
                const favoritesOnly = doc.body.dataset.hostAccessFilter === 'favorites';
                let shown = 0;
                let rows = 0;
                const row = host => {
                    const item = button(host.name, () => (files ? win.sftpFileManager.openHost(host.id) : launch(host.id)), 'shell-host');
                    item.dataset.overviewKey = `host:${host.id}`;
                    item.dataset.role = host.role.id;
                    const name = node('span', 'shell-host-name', host.name);
                    item.append(win.HostPlatform?.render(host.platform, doc) || icon('dns'), name);
                    // The colour edge carries the role visually; screen readers get it as the description.
                    const role = node('span', 'sr-only', t(`role.${host.role.id}`, host.role.id));
                    role.id = `shell-host-role-${rows += 1}`;
                    role.dataset.i18n = `role.${host.role.id}`;
                    item.setAttribute('aria-describedby', role.id);
                    item.append(role);
                    if (files) {
                        const place = files.hosts.get(host.id);
                        item.title = [place?.endpoint, place?.status].filter(Boolean).join(' · ');
                        item.toggleAttribute('data-live', place?.readiness === 'connected');
                        item.toggleAttribute('data-blocked', place?.readiness === 'blocked');
                        if (files.current === `profile:${host.id}`) item.setAttribute('aria-current', 'true');
                        // A container has no files of its own.
                        return item;
                    }
                    // Rail rows name no services: the host name keeps the whole width.
                    return host.guests ? guestBranch(host, item) : item;
                };
                const section = (key, set, items, heading, attributes, rowOf = row) => {
                    shown += items.length;
                    const details = node('details', 'shell-host-group');
                    Object.assign(details.dataset, attributes);
                    details.open = !set.has(key);
                    const summary = node('summary', 'shell-group');
                    summary.dataset.overviewKey = `${grouping}:${key}`;
                    summary.append(icon('expand_more'), ...heading);
                    details.append(summary, ...items.map(item => rowOf(item)));
                    details.addEventListener('toggle', () => {
                        if (details.open) set.delete(key);
                        else set.add(key);
                    });
                    container.append(details);
                };
                const places = (files && !favoritesOnly ? files.sections : [])
                    .map(place => ({...place, items: place.items.filter(item => matches(item.label, item.endpoint, place.label))}))
                    .filter(place => place.items.length);
                const placeSection = place => section(place.id, collapsed.place, place.items,
                    [icon(place.id === 'local' ? 'folder_open' : place.id.includes('smb') ? 'folder_shared' : 'link'), node('span', '', place.label)],
                    {place: place.id}, item => placeRow(item, files));
                // What is open without a saved host stands first, the other places below the hosts.
                const opened = place => ['active', 'quick'].includes(place.id);
                places.filter(opened).forEach(placeSection);
                if (grouping === 'role' && win.HostIdentity) {
                    const Identity = win.HostIdentity;
                    groupByRole(hosts.filter(host => !favoritesOnly || host.favorite), Identity.ROLES).forEach(([id, items]) => {
                        const label = t(`role.${id}`, id);
                        section(id, collapsed.role, items, [icon(Identity.ROLE_GLYPHS[id] || 'dns'), node('span', '', label)], {role: id});
                    });
                } else {
                    groups.forEach((allItems, group) => {
                        const items = favoritesOnly ? allItems.filter(host => host.favorite) : allItems;
                        if (!items.length) return;
                        section(group, collapsed.group, items,
                            [icon('folder_open'), node('span', '', group || t('profiles.ungrouped'))], {tone: groupTone(group)});
                    });
                }
                places.filter(place => !opened(place)).forEach(placeSection);
                if (!shown) container.append(node('p', 'shell-host-empty', favoritesOnly
                    ? t('profiles.noFavorites', 'No favorite hosts yet.')
                    : query ? t('fm.workspace.noSources', 'No matching sources') : t('profiles.none')));
            });
        }
        function setGrouping(next, focus) {
            grouping = next === 'role' ? 'role' : 'group';
            try { storage?.setItem(GROUPING_KEY, grouping); } catch { /* Optional browser preference. */ }
            syncGrouping();
            if (focus) doc.querySelector(`.shell-grouping [data-grouping="${grouping}"]`)?.focus({preventScroll: true});
            renderSidebar();
        }
        function syncGrouping() {
            doc.querySelectorAll('.shell-grouping [data-grouping]').forEach(option => {
                const checked = option.dataset.grouping === grouping;
                option.setAttribute('aria-checked', String(checked));
                option.tabIndex = checked ? 0 : -1;
            });
        }
        function initGrouping() {
            const options = [...doc.querySelectorAll('.shell-grouping [data-grouping]')];
            options.forEach(option => {
                option.addEventListener('click', () => setGrouping(option.dataset.grouping));
                option.addEventListener('keydown', event => {
                    const step = {ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1}[event.key];
                    if (step === undefined && event.key !== 'Home' && event.key !== 'End') return;
                    event.preventDefault();
                    const next = event.key === 'Home' ? options[0] : event.key === 'End' ? options[options.length - 1]
                        : options[(options.indexOf(option) + step + options.length) % options.length];
                    setGrouping(next.dataset.grouping, true);
                });
            });
            syncGrouping();
        }
        function updateNavigation() {
            const key = {overview: 'overview.title', workspaces: 'navigation.workspaces',
                hosts: 'connectionAssets.hosts', files: 'workspaceContext.files', commands: 'commands.workspace', automation: 'automation.title'}[
                win.primaryWorkspaceController?.getActiveView()] || 'navigation.workspaces';
            byId('shellLocation').dataset.i18n = key;
            byId('shellLocation').textContent = t(key);
        }
        function init() {
            if (!view) return;
            ['profile-list-change', 'languageChanged', 'primary-workspace-change', 'session-workspace-change', 'host-access-change']
                .forEach(event => win.addEventListener(event, renderSidebar));
            win.addEventListener('file-workspace-change', () => {
                if (win.primaryWorkspaceController?.getActiveView() === 'files') renderSidebar();
            });
            byId('shellHostFilter')?.addEventListener('input', renderSidebar);
            byId('shellNewSftp')?.addEventListener('click', () => win.sftpFileManager?.openQuickConnect());
            byId('shellNewSmb')?.addEventListener('click', () => win.sftpFileManager?.openSMBSourceDialog());
            win.addEventListener('primary-workspace-change', updateNavigation);
            win.addEventListener('languageChanged', updateNavigation);
            initGrouping();
            renderSidebar();
            updateNavigation();
        }
        return {init};
    }
    return {buildAccessModel, groupTone, orderedGroups, readGroupOrder, readGrouping, groupByRole, createController};
});
