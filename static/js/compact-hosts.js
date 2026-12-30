/* The host list and the host page of phones and tablets. */
(function(root, factory) {
    const api = factory();
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    if (root) root.CompactHosts = api;
}(typeof window !== 'undefined' ? window : null, function() {
    'use strict';

    // Favorites first, then every group in the order the account gave them.
    function sections(hosts, orderedGroups) {
        const favorites = hosts.filter(host => host.favorite);
        const others = hosts.filter(host => !host.favorite);
        const groups = orderedGroups(others.map(host => host.group));
        return [
            {key: 'favorites', favorites: true, hosts: favorites},
            ...groups.filter(Boolean).map(group => ({key: `group:${group}`, group, hosts: others.filter(host => host.group === group)})),
            {key: 'ungrouped', group: '', hosts: others.filter(host => !host.group)},
        ].filter(section => section.hosts.length);
    }

    // options: window, sessionManager, list and page (containers), showHost(id),
    // showList(), openOverview(), showWorkspaces().
    function create({window: win, sessionManager, list, page, showHost, showList, openOverview, showWorkspaces}) {
        const doc = win.document;
        const t = (key, fallback, values) => win.i18n?.t?.(key, fallback, values) ?? fallback;
        const tw = (key, fallback, values) => t(`overviewWorkspace.${key}`, fallback, values);
        let attention = [];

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
        function button(className, key, action, label) {
            const element = node('button', className);
            element.type = 'button';
            element.dataset.compactKey = key;
            if (label) element.setAttribute('aria-label', label);
            element.addEventListener('click', action);
            return element;
        }

        const hostModel = () => win.OverviewModel.hosts({
            profiles: win.ProfileManager?.profiles || [],
            jumps: win.JumpHostManager?.jumpHosts || [], jumpsLoaded: win.JumpHostManager?.loaded === true,
            socks: win.SocksProxyManager?.socksProxies || [], socksLoaded: win.SocksProxyManager?.loaded === true,
            sessions: sessionManager.getAllSessions(),
        });

        function groupOrder(names) {
            const model = win.ConnectionOverviewModel;
            const scope = doc.querySelector('meta[name="background-scope"]')?.content;
            let saved = [];
            try {
                saved = model.readGroupOrder(win.localStorage, /^[a-f0-9]{64}$/.test(scope || '') ? `webssh:overview-group-order:${scope}` : null);
            } catch { /* Without browser storage the groups are sorted by name. */ }
            return model.orderedGroups(names, saved);
        }

        function connect(host) {
            showWorkspaces();
            if (host.sessionId && sessionManager.getSession(host.sessionId)) sessionManager.switchSession(host.sessionId);
            else win.launchProfileForPane?.(host.id);
        }

        function logo(host) {
            const element = node('span', 'compact-logo');
            element.setAttribute('aria-hidden', 'true');
            element.append(win.HostPlatform?.render(host.profile, doc) || icon('dns'));
            return element;
        }

        function copy(name, detail) {
            const element = node('span', 'compact-copy');
            element.append(node('strong', '', name), node('small', '', detail));
            return element;
        }

        function routeText(route) {
            if (route.kind === 'direct') return tw('routeDirect', 'Direct');
            if (route.name) return tw('routeVia', 'via {name}', {name: route.name});
            return route.kind === 'missing' ? t('overview.missingJump', 'Saved jump host unavailable') : '';
        }

        function hostRow(host) {
            const row = node('li', 'compact-row');
            row.dataset.hostId = host.id;
            row.toggleAttribute('data-active', Boolean(host.sessionId) && host.sessionId === sessionManager.getWorkspaceSession());
            // Beside the files of a tablet a host opens its files.
            const inFiles = win.FormFactor?.current() === 'tablet' && win.primaryWorkspaceController?.getActiveView() === 'files';
            const action = inFiles ? t('workspaceContext.files', 'Files')
                : host.sessionId ? tw('open', 'Open') : t('connection.actionConnect', 'Connect');
            const open = button('compact-row-main', `host:${host.id}`, () => (inFiles ? openFiles(host) : connect(host)), `${action} ${host.name}, ${host.destination}`);
            const route = host.route.kind === 'direct' ? '' : routeText(host.route);
            open.append(logo(host), copy(host.name, [host.destination, route].filter(Boolean).join(', ')));
            const guests = win.OverviewModel.guests(host.profile)?.items.length;
            if (host.sessionId) open.append(node('span', 'compact-live', tw('openNow', 'open')));
            else if (guests) {
                open.append(node('span', 'compact-count', guests === 1 ? tw('chipGuestsOne', '1 guest') : tw('chipGuests', '{count} guests', {count: guests})));
            }
            const details = button('compact-row-action', `details:${host.id}`, () => showHost(host.id), t('compact.details', 'Details of {name}', {name: host.name}));
            details.append(icon('info_outline'));
            row.append(open, details);
            return row;
        }

        // A host another account shares: a tap opens a terminal on it.
        function sharedRow(share) {
            const sharing = win.HostSharing;
            const row = node('li', 'compact-row');
            const active = share.state === 'active';
            const about = sharing.facts(share).map(([, text]) => text);
            const line = active ? button('compact-row-main', `shared:${share.id}`, () => {
                showWorkspaces();
                sharing.connect(share);
            }, `${t('connection.actionConnect', 'Connect')} ${share.name}, ${sharing.target(share)}`) : node('div', 'compact-row-main');
            const mark = node('span', 'compact-logo');
            mark.append(icon('folder_shared'));
            line.append(mark, copy(share.name, active ? [about[0], sharing.target(share), ...about.slice(1)].join(', ') : about.at(-1)));
            const remove = button('compact-row-action', `unshare:${share.id}`, () => sharing.remove(share), t('hostSharing.remove', 'Remove {name}', {name: share.name}));
            remove.append(icon('close'));
            row.append(line, remove);
            return row;
        }

        function notice() {
            if (!attention.length) return null;
            const single = attention.length === 1 ? attention[0] : null;
            const element = button('compact-notice', 'notice', () => {
                openOverview();
                single?.open();
            });
            element.append(icon(single?.icon || 'error_outline'),
                node('span', '', single?.label || tw('statusIssues', '{count} items need attention', {count: attention.length})), icon('chevron_right'));
            return element;
        }

        function emptyState() {
            const element = node('div', 'compact-empty');
            const add = button('btn btn-primary', 'new-host', newHost);
            add.append(icon('add'), node('span', '', t('profiles.newHost', 'New host')));
            element.append(node('h2', '', tw('emptyTitle', 'Add your first host')),
                node('p', '', tw('emptyBody', 'Saved hosts appear here with their address, route and state, ready to connect.')), add);
            return element;
        }

        function newHost() {
            if (!win.primaryWorkspaceController?.open('hosts', doc.getElementById('profileManagementModal'))) return;
            win.ProfileManager.openEditor(null, {returnAfterSave: showList, returnAfterClose: showList});
        }

        function edit(id) {
            const manager = win.ProfileManager;
            if (!win.primaryWorkspaceController?.open('hosts', doc.getElementById('profileManagementModal'))) return;
            manager.loadKeys?.();
            win.JumpHostManager?.load?.();
            win.SocksProxyManager?.load?.();
            const back = () => showHost(id);
            manager.openEditor(id, {returnAfterSave: back, returnAfterClose: back});
        }

        // A rebuilt list keeps the focus and the place the reader was at.
        function replace(container, children) {
            const key = container.contains(doc.activeElement) ? doc.activeElement.dataset.compactKey : null;
            const top = container.scrollTop;
            container.replaceChildren(...children.filter(Boolean));
            container.scrollTop = top;
            if (key) [...container.querySelectorAll('[data-compact-key]')].find(item => item.dataset.compactKey === key)?.focus({preventScroll: true});
        }

        function section(title, rows) {
            const element = node('section', 'compact-section');
            const body = node('ul', 'compact-list');
            body.append(...rows);
            element.append(node('h2', '', title), body);
            return element;
        }

        function renderList() {
            if (win.ProfileManager?.profilesLoaded !== true) {
                list.replaceChildren(node('p', 'compact-muted', tw('loading', 'Loading…')));
                return;
            }
            const hosts = hostModel();
            const shared = win.HostSharing?.received() || [];
            replace(list, [...(hosts.length ? [notice(), ...sections(hosts, groupOrder).map(item => section(
                item.favorites ? t('profiles.favorites', 'Favorites') : item.group || t('profiles.ungrouped', 'Ungrouped'),
                item.hosts.map(hostRow),
            ))] : [emptyState()]), shared.length ? section(t('hostSharing.received', 'Shared with you'), shared.map(sharedRow)) : null]);
        }

        function guestRows(host) {
            const read = win.OverviewModel.guests(host.profile);
            return (read?.items || []).map(guest => {
                const row = node('li', 'compact-row compact-guest');
                const name = guest.name || `${guest.type === 'lxc' ? 'CT' : 'VM'} ${guest.vmid}`;
                const status = guest.status === 'running' ? tw('guestRunning', 'running')
                    : guest.status === 'stopped' ? tw('guestStopped', 'stopped') : tw('guestUnknown', 'status unknown');
                const line = node('div', 'compact-row-main');
                line.append(icon(guest.type === 'lxc' ? 'view_in_ar' : 'desktop_windows'), copy(name, `${guest.type === 'lxc' ? 'CT' : 'VM'} ${guest.vmid} · ${status}`));
                row.append(line);
                if (guest.openable) {
                    const live = sessionManager.guestSession(host.id, guest.vmid);
                    const label = live ? tw('open', 'Open') : t('connection.actionConnect', 'Connect');
                    const open = button('compact-pill', `guest:${host.id}:${guest.vmid}`, () => sessionManager.openGuest(host.id, guest), `${label} ${name}`);
                    open.textContent = label;
                    row.append(open);
                }
                return row;
            });
        }

        function fact(label, value) {
            if (!value) return null;
            const row = node('div');
            row.append(node('dt', '', label), node('dd', '', value));
            return row;
        }

        function openFiles(host) {
            win.openHostFiles?.(host.id);
        }

        function renderHost(id) {
            const host = hostModel().find(item => item.id === id);
            if (!host) return false;
            const profile = host.profile;
            const favorite = button('compact-icon', `favorite:${id}`, () => win.ProfileManager.toggleFavorite(id), host.favorite
                ? tw('favoriteRemove', 'Remove {name} from favorites', {name: host.name}) : tw('favoriteAdd', 'Add {name} to favorites', {name: host.name}));
            favorite.setAttribute('aria-pressed', String(host.favorite));
            favorite.append(icon(host.favorite ? 'star' : 'star_border'));
            const change = button('compact-text-button', `edit:${id}`, () => edit(id), `${t('common.edit', 'Edit')} ${host.name}`);
            change.textContent = t('common.edit', 'Edit');
            const tools = node('div', 'compact-host-tools');
            tools.append(favorite);
            if (win.HostSharing) {
                const share = button('compact-text-button', `share:${id}`, () => win.HostSharing.open(profile), `${t('hostSharing.share', 'Share')} ${host.name}`);
                share.textContent = t('hostSharing.share', 'Share');
                tools.append(share);
            }
            tools.append(change);
            const head = node('div', 'compact-host-head');
            head.append(logo(host), node('h2', '', host.name), node('p', '', host.destination));

            const guests = guestRows(host);
            const facts = node('dl', 'compact-list compact-facts');
            const services = (win.HostIdentity?.facts(profile).services || []).map(item => win.HostPlatform.serviceLabels[item]);
            const platform = win.HostPlatform?.resolve(profile)?.id;
            facts.append(...[
                fact(t('compact.signIn', 'Sign-in'), win.HostDetails?.signIn(profile)),
                fact(t('connection.route', 'Route'), routeText(host.route)),
                fact(tw('profileSystem', 'System'), [win.HostPlatform?.labels[platform], profile.detected_version].filter(Boolean).join(' ')),
                fact(tw('profileServices', 'Services'), services.join(', ')),
                fact(t('profiles.group', 'Group'), host.group),
            ].filter(Boolean));
            const connection = node('section', 'compact-section');
            connection.append(node('h2', '', t('profiles.connectionLabel', 'Connection')), facts);
            if (win.KeySetup?.offered(profile)) connection.append(win.KeySetup.offer(profile));

            const files = button('compact-cta-side', `files:${id}`, () => openFiles(host), `${t('workspaceContext.files', 'Files')} ${host.name}`);
            files.append(icon('folder_open'));
            const start = button('compact-cta-main', `connect:${id}`, () => connect(host));
            start.append(icon('terminal'), node('span', '', host.sessionId ? tw('open', 'Open') : t('connection.actionConnect', 'Connect')));
            if (win.ServiceMap?.offered(profile)) {
                const map = button('compact-map-link', `map:${id}`, () => win.ServiceMap.openHost(id, map));
                const text = node('span', 'compact-copy');
                text.append(node('strong', '', t('serviceMap.title', 'X-ray view')), node('small', '', win.ServiceMap.hostHint()));
                map.append(icon('layers'), text, icon('chevron_right'));
                head.append(map);
            }
            const actions = node('div', 'compact-cta');
            actions.append(files, start);
            const body = node('div', 'compact-host-body');
            body.append(...[tools, head, guests.length ? section(tw('guestsTitle', 'Machines'), guests) : null, connection].filter(Boolean));
            const top = page.querySelector('.compact-host-body')?.scrollTop || 0;
            replace(page, [body, actions]);
            body.scrollTop = top;
            return true;
        }

        return {
            renderList, renderHost, newHost,
            setAttention(items) { attention = items; },
        };
    }

    return {sections, create};
}));
