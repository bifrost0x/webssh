/* Service map of a connected server: the dialog with the map, the same
   content as a list and the details beside it. A scan runs when the dialog
   opens for a session the first time and on request; its result stays in
   this tab and is gone with it. */
(function (root) {
    'use strict';

    const doc = root.document;
    const Model = root.ServiceMapModel;
    const Text = root.ServiceMapText;
    const View = root.ServiceMapView;
    const Machines = root.ServiceMapMachines;
    // What the server accepts as the name of a container.
    const CONTAINER_NAME = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;
    const {node, icon, button, iconButton, facts} = root.DetailView;
    const {t} = Text;
    const SCAN_MOTION = 900;
    const OPENING = 1500; // while the ray passes down the closed machine
    const PASSING = 700;
    const NARROW = 760;
    // One result per session, for as long as the session is open.
    const results = new Map();
    // A scan goes on when its dialog is closed; opening it again waits for the same answer.
    const running = new Map();
    let current = null;
    // The maps left for a look into one of their machines, outermost first, and the host looked into.
    let trail = [];
    let diving = null;
    // The view chosen in this tab; before that the one of the account.
    let chosen = '';
    const VIEWS = [['zones', 'shield', 'Zones'], ['flow', 'account_tree', 'Flow'], ['rings', 'track_changes', 'Rings'], ['list', 'view_list', 'List']];
    const drawnView = name => Object.hasOwn(View.views, name);
    /** On a narrow page only the zones and the list fit without scrolling sideways. */
    const firstView = () => {
        const own = chosen || doc.body.dataset.xrayView;
        return root.innerWidth <= NARROW && own !== 'list' ? 'zones' : drawnView(own) || own === 'list' ? own : 'zones';
    };

    const manager = () => (typeof SessionManager === 'undefined' ? null : SessionManager);
    // A reading this young is shown again; opening the map later reads anew.
    const FRESH = 60_000;
    // From this age on the open map says that the server may have changed.
    const OLD = 5 * 60_000;
    const AGE_CHECK = 15_000;
    const still = () => root.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const wait = ms => new Promise(resolve => root.setTimeout(resolve, ms));
    const sessionOf = id => manager()?.getSession(id);
    const ask = id => new Promise(resolve => {
        const at = Date.now();
        const tick = root.performance.now();
        const guard = root.setTimeout(() => resolve({success: false, reason: 'timeout'}), 35000);
        root.socket.emit('request_service_map', {session_id: id}, answer => {
            root.clearTimeout(guard);
            resolve({...(answer && typeof answer === 'object' ? answer : {success: false}), at, tick});
        });
    });
    function request(id) {
        if (!running.has(id)) running.set(id, ask(id).then(answer => keep(id, answer)).finally(() => running.delete(id)));
        return running.get(id);
    }
    /** A finished reading, for every place that shows one while the session is open. */
    function keep(id, answer) {
        if (!answer.success || !answer.map) return {reason: answer.reason || 'unavailable'};
        const kept = {model: Model.read(answer.map), at: answer.at, tick: answer.tick};
        if (sessionOf(id)) results.set(id, kept);
        root.setTimeout(() => root.dispatchEvent(new CustomEvent('service-map-read', {detail: {sessionId: id}})), 0);
        return {kept};
    }
    /** How old a reading is. After the clock was set back only the running time is left; it stands still in sleep. */
    function ageOf({at, tick}) {
        const [clock, run] = [Date.now() - at, root.performance.now() - tick];
        return clock < -1000 ? {ms: Math.max(OLD, run), known: false} : {ms: Math.max(clock, run), known: true};
    }
    const heading = text => node('h3', '', text);
    const dot = severity => node('span', `sm-dot is-${severity || 'ok'}`);

    /** Where the focus goes after the dialog. Lists rebuild their buttons meanwhile and keep their keys. */
    function wayBack(opener) {
        // The buttons of a closed menu still have a box, but cannot take the focus.
        const seen = element => element?.isConnected && element.getClientRects().length > 0 && element.checkVisibility?.() !== false;
        if (!opener || seen(opener)) return opener;
        const menu = opener.closest('details')?.querySelector('summary');
        if (seen(menu)) return menu;
        const name = ['key', 'compactKey', 'overviewKey', 'ref'].find(key => opener.dataset[key]);
        return name ? [...doc.querySelectorAll(`[data-${name.replace(/[A-Z]/g, letter => `-${letter.toLowerCase()}`)}]`)]
            .find(element => element.dataset[name] === opener.dataset[name] && seen(element)) : null;
    }

    /** Opens the view of a session, on request with a block chosen: {ref, view, whatIf}. */
    function open(sessionId, opener = doc.activeElement, aim = {}) {
        const session = sessionOf(sessionId);
        if (!session?.connected || current) {
            if (!session?.connected) root.showNotification?.(t('noSession', 'The X-ray view reads the server live and needs an open SSH session. Connect to a host first.'), 'info');
            return;
        }
        const owner = root.SavedHostRoute.ownerId(session, root.ProfileManager?.profiles || []);
        // Any other map starts a way of its own.
        if (!diving || diving.profileId !== owner) trail = [];
        diving = null;
        current = createDialog(sessionId, session, opener, aim);
    }

    function createDialog(sessionId, session, opener, aim) {
        const state = {view: aim.view || firstView(), selected: null, whatIf: false, only: false, busy: false, reason: '', aim};
        // The host to connect again, should this session end.
        const hosts = root.ProfileManager?.profiles || [];
        const owner = root.SavedHostRoute.ownerId(session, hosts);
        const profileId = hosts.some(item => item.id === owner) ? owner : null;
        let kept = results.get(sessionId);
        const dialog = node('dialog', 'service-map-dialog');
        dialog.setAttribute('aria-labelledby', 'serviceMapTitle');
        const title = node('h2', '', t('title', 'X-ray view'));
        title.id = 'serviceMapTitle';
        const host = node('span', 'sm-host', session.displayName || manager().profileNameFor(session) || session.host);
        const read = node('span', 'sm-read');
        const names = node('div', 'sm-names');
        names.append(title, ...crumbs(), host, read);
        const views = node('div', 'sm-views');
        views.setAttribute('role', 'group');
        views.setAttribute('aria-label', t('viewLabel', 'View'));
        const viewButtons = VIEWS.map(([name, glyph, fallback]) => {
            const element = button(glyph, t(drawnView(name) ? `view.${name}` : name, fallback), 'btn btn-secondary', () => { chosen = name; state.view = name; render(); });
            element.dataset.view = name;
            views.append(element);
            return element;
        });
        const only = button('filter_list', t('onlyFindings', 'Only findings'), 'btn btn-secondary sm-only', () => { state.only = !state.only; render(); });
        const rescan = button('refresh', t('rescan', 'Scan again'), 'btn btn-secondary sm-rescan', () => scan());
        const close = iconButton('close', t('close', 'Close X-ray view'), () => dialog.close(), 'btn-icon sm-close');
        const header = node('header', 'sm-header');
        header.append(names, views, only, rescan, close);
        const main = node('section', 'sm-main');
        const side = node('aside', 'sm-side');
        const body = node('div', 'sm-body');
        body.append(main, side);
        const status = node('p', 'sr-only');
        status.setAttribute('role', 'status');
        const stale = node('div', 'sm-stale');
        stale.hidden = true;
        dialog.append(header, stale, body, status);
        let drawing = null;
        let drawn = '';
        let going = false; // closed for something else, not to be left
        let listed = 0; // the width the list was drawn for

        let joined = {};
        /** The reading with the machines WebSSH knows; they change without a new reading. */
        function model() {
            if (!kept) return undefined;
            const [profiles, jumps, socks] = [root.ProfileManager?.profiles || [], root.JumpHostManager?.jumpHosts || [], root.SocksProxyManager?.socksProxies || []];
            const same = joined.from === kept.model && joined.profiles === profiles && joined.jumps === jumps && joined.socks === socks;
            if (!same) joined = {from: kept.model, profiles, jumps, socks, model: Machines.join(kept.model, Machines.around({profiles, jumps, socks}, owner))};
            for (const item of joined.model.nodes.values()) if (item.machine) item.live = Boolean(liveOf(item.machine));
            return joined.model;
        }
        /** What the map shows of the machines, to tell whether it has to be drawn again. */
        const machineKey = m => JSON.stringify([m?.machinesAt, [...(m?.nodes.values() || [])].filter(item => item.machine)]);
        /** The open terminal of a machine: in it through its Proxmox host, or over SSH. */
        const guestOf = machine => (machine.vmid && machine.type === 'lxc' && manager()?.guestSession?.(machine.nodeId, machine.vmid)?.id) || null;
        const liveOf = machine => guestOf(machine) || (machine.hostId && sessionFor(machine.hostId)) || null;

        /** The maps this one was reached through; a press leads back to them. */
        function crumbs() {
            if (!trail.length) return [];
            const way = node('nav', 'sm-crumbs');
            way.setAttribute('aria-label', t('trail', 'Way through the machines'));
            trail.forEach((step, index) => {
                const back = button('arrow_back', step.name, 'btn btn-secondary', () => {
                    const before = trail.slice(0, index);
                    leave(() => travel(step, before));
                });
                back.title = step.name;
                way.append(back);
            });
            return [way];
        }
        /** Goes to the map of another host and keeps the way there. */
        function travel(step, before) {
            [trail, diving] = [before, {profileId: step.profileId}];
            if (step.sessionId && sessionOf(step.sessionId)?.connected) open(step.sessionId, opener);
            else if (step.profileId) root.ServiceMap.openHost(step.profileId, opener);
            else forget();
        }
        const lookInside = hostId => {
            const here = {sessionId, profileId, name: host.textContent};
            const before = [...trail, here];
            leave(() => travel({profileId: hostId}, before));
        };
        const pick = ref => {
            state.selected = state.selected === ref ? null : ref;
            state.whatIf = false;
            render();
            reveal();
            if (root.innerWidth <= NARROW) (state.selected ? side.querySelector('.sm-back') : main).focus?.();
        };

        async function scan() {
            if (state.busy) return;
            // The pressed button is disabled or replaced meanwhile; keys must not reach the page behind.
            const pressed = doc.activeElement;
            main.focus({preventScroll: true});
            Object.assign(state, {busy: true, reason: '', selected: null, whatIf: false});
            render();
            status.textContent = t('scanning', 'Reading the server…');
            const [answer] = await Promise.all([request(sessionId), still() ? null : wait(SCAN_MOTION)]);
            state.busy = false;
            if (answer.kept) kept = answer.kept; else state.reason = answer.reason;
            if (!dialog.isConnected) return;
            takeAim();
            render(true);
            if (doc.activeElement === main && pressed !== main && dialog.contains(pressed) && !pressed.disabled) pressed.focus({preventScroll: true});
            reveal();
            if (!state.reason) status.textContent = overview();
            else if (!kept) status.textContent = failure();
        }

        const failure = () => t(`fail.${state.reason}`, t('fail.unavailable', 'The server could not be read through this session. Check whether it is still connected.'));
        function overview() {
            const count = Text.findingList(model()).length;
            return count ? t('count', 'Findings: {count}', {count}) : t('clear', 'Nothing found in the areas that were checked');
        }

        function render(fresh = false) {
            const ready = Boolean(model()) && !state.busy;
            viewButtons.forEach(item => {
                item.setAttribute('aria-pressed', String(item.dataset.view === state.view));
                item.disabled = !ready;
            });
            only.setAttribute('aria-pressed', String(state.only));
            only.disabled = !ready;
            renderAge();
            dialog.classList.toggle('has-choice', Boolean(state.selected) && ready);
            main.classList.toggle('is-film', !ready || drawnView(state.view));
            dialog.dataset.state = state.busy ? 'busy' : ready ? 'ready' : 'failed';
            if (!ready) {
                drawn = '';
                renderWaiting();
                return;
            }
            const focused = side.contains(doc.activeElement) ? doc.activeElement.textContent : null;
            if (drawnView(state.view)) renderMap(fresh); else { drawn = ''; renderList(); }
            renderSide();
            // Drawn again in the background, keys must not land on a button that opens something.
            if (focused !== null && !side.contains(doc.activeElement)) {
                const buttons = [...side.querySelectorAll('button')];
                (buttons.find(item => item.textContent === focused) || side.querySelector('.sm-back') || (state.selected ? null : buttons[0]) || main).focus({preventScroll: true});
            }
        }

        const alive = () => Boolean(sessionOf(sessionId)?.connected) && root.socket?.connected !== false;

        /** Closes the map, then does what needs the page behind it. */
        function leave(then) {
            going = true;
            dialog.addEventListener('close', then, {once: true});
            dialog.close();
        }

        /** What brings the connection back. Nothing without WebSSH itself: its sessions return with it. */
        function wayToSession() {
            if (root.socket?.connected === false) return [];
            if (profileId) {
                return [button('link', t('reconnect', 'Connect again'), 'btn btn-primary', () => leave(() => root.ServiceMap.openHost(profileId, null)))];
            }
            return sessionOf(sessionId) ? [button('terminal', t('toSession', 'Go to the session'), 'btn btn-primary', () => leave(() => {
                root.primaryWorkspaceController?.showWorkspaces();
                manager().switchSession(sessionId);
            }))] : [];
        }

        /** How old the map is, and whether it can still be read anew. */
        function renderAge() {
            const lost = !alive();
            rescan.disabled = state.busy || lost;
            const shown = kept && !state.busy;
            const {ms: age, known} = shown ? ageOf(kept) : {ms: 0, known: true};
            const time = shown ? Text.moment(kept.at) : '';
            read.textContent = shown ? `${t('readAt', 'Read: {time}', {time})}${known && age >= FRESH ? ` (${Text.ago(age)})` : ''}` : '';
            const kind = !shown ? '' : lost ? 'lost' : state.reason ? 'failed' : age >= OLD ? 'old' : '';
            const key = kind && [kind, state.reason, root.socket?.connected, time, Boolean(sessionOf(sessionId))].join();
            if (stale.dataset.key === key) return;
            const focused = stale.contains(doc.activeElement);
            stale.dataset.key = key;
            stale.dataset.kind = kind;
            stale.hidden = !kind;
            const from = t('stateOf', 'You see the state of {time}.', {time});
            const text = {lost: `${t('lost', 'No connection to the server.')} ${from}`, failed: `${failure()} ${from}`,
                old: t('old', 'The server may have changed since this reading.')}[kind];
            stale.replaceChildren(...(kind ? [icon(kind === 'lost' ? 'link_off' : kind === 'old' ? 'schedule' : 'error_outline'), node('span', '', text),
                ...(kind === 'lost' ? wayToSession() : [button('refresh', kind === 'old' ? t('rescan', 'Scan again') : t('retry', 'Try again'), 'btn btn-secondary', () => scan())])] : []));
            status.textContent = kind ? text : '';
            if (focused) (stale.querySelector('button') || main).focus({preventScroll: true});
        }

        /** The connection or the age changed. */
        function refresh() {
            if (kept || state.busy) renderAge(); else render();
        }

        function renderWaiting() {
            const key = [state.busy, state.reason, alive(), root.socket?.connected, Boolean(sessionOf(sessionId))].join();
            if (side.dataset.waiting === key) return;
            const focused = side.contains(doc.activeElement);
            side.dataset.waiting = key;
            const note = node('div', 'sm-message');
            if (state.busy) {
                note.append(node('strong', '', t('scanning', 'Reading the server…')),
                    node('p', '', t('scanningHint', 'This only reads, with the rights of the SSH user {user}.', {user: session.username})));
                const closed = View.casing();
                if (!still()) closed.append(View.strip(), View.beam());
                main.replaceChildren(closed);
            } else if (!alive()) {
                note.append(icon('link_off', 'sm-failed'), node('strong', '', t('lostEmpty', 'No connection to the server. The X-ray view reads live and needs an open SSH session.')), ...wayToSession());
                main.replaceChildren();
            } else {
                note.append(icon('error_outline', 'sm-failed'), node('strong', '', failure()),
                    button('refresh', t('retry', 'Try again'), 'btn btn-primary', () => scan()));
                main.replaceChildren();
            }
            side.replaceChildren(note);
            if (focused) (note.querySelector('button') || main).focus({preventScroll: true});
        }

        // Map

        function lights() {
            const {selected} = state;
            if (!selected) {
                if (!state.only) return {};
                const lit = new Set();
                for (const finding of model().findings) {
                    if (finding.node) lit.add(`node:${finding.node}`);
                    if (finding.node && Model.findingsOf(model(), `ports:${finding.node}`).length) lit.add(`ports:${finding.node}`);
                    const route = model().routes.find(item => item.id === finding.route);
                    if (route) lit.add(`route:${route.id}`).add(Model.domainRef(route));
                }
                return {lit};
            }
            if (state.whatIf) {
                const id = Model.split(selected)[1];
                const affected = Model.affected(model(), id);
                return {selected, lit: Model.fallen(model(), id, affected), failed: Model.fallen(model(), id, {...affected, likely: {nodes: [], routes: []}})};
            }
            return {selected, lit: Model.trail(model(), selected)};
        }

        function renderMap(fresh) {
            const [space, room] = [main.clientWidth, main.clientHeight];
            // The zones wrap by themselves; the others are drawn for the room there is.
            const about = `${kept.at}/${state.view}`;
            // On a phone the details hide the drawing; it stays as it is until they close.
            const key = !space && drawn.startsWith(about) ? drawn : [about, ...(state.view === 'zones' ? [] : [space, Math.round(room / 40)])].join('/');
            if (drawn === key) {
                drawing.fit?.();
            } else {
                const before = drawn;
                const focused = main.contains(doc.activeElement) ? doc.activeElement.dataset.ref : null;
                drawing = View.views[state.view](model(), {pick, space: space - 12, room: Math.max(320, room - 60)});
                if (!drawing.element.querySelector('.sm-card')) {
                    const note = node('div', 'sm-message');
                    note.append(node('strong', '', t('empty', 'No web server and no container was found that the map can show.')));
                    main.replaceChildren(note);
                    drawn = '';
                    return;
                }
                const scroll = node('div', 'sm-scroll');
                scroll.append(drawing.element);
                main.replaceChildren(scroll, node('div', 'sm-foot'));
                // What does not fit begins in its middle, not in an empty corner.
                if (state.view === 'rings') scroll.scrollLeft = (scroll.scrollWidth - scroll.clientWidth) / 2;
                drawn = key;
                if (focused) [...main.querySelectorAll('[data-ref]')].find(item => item.dataset.ref === focused)?.focus({preventScroll: true});
                if (!still() && (fresh || (before && before.split('/')[1] !== state.view))) shine(fresh);
            }
            drawing.update(lights());
            const foot = main.querySelector('.sm-foot');
            const legend = View.legend(drawing, state.whatIf);
            foot.replaceChildren(legend);
            foot.hidden = !legend.childNodes.length;
        }

        /** The ray passes over the picture; after a reading it opens the closed machine on its way. */
        function shine(opening) {
            const ray = node('div', `sm-shine${opening ? ' is-opening' : ''}`);
            ray.append(...(opening ? [View.casing(), View.strip()] : []), View.beam());
            main.append(ray);
            root.setTimeout(() => ray.remove(), opening ? OPENING : PASSING);
        }

        /** Brings the chosen block into view. */
        function reveal() {
            // An entry has no card of its own in every view; what it leads to is lit then.
            if (state.selected && main.checkVisibility?.() !== false) (main.querySelector('.sm-card[aria-pressed="true"]') || main.querySelector('.sm-card.is-trail:not(.is-gate)'))?.scrollIntoView({block: 'nearest', inline: 'nearest'});
        }

        /** The block the view was opened for, once it is known. */
        function takeAim() {
            const {ref, whatIf} = state.aim;
            const id = ref && Model.split(ref)[1];
            if (!kept || !ref || !(model().nodes.has(id) || model().routes.some(route => route.id === id))) return;
            Object.assign(state, {selected: ref, whatIf: Boolean(whatIf), aim: {}});
        }

        // List

        function row(ref, severity, name, detail, tag) {
            const element = node('button', 'sm-row');
            element.type = 'button';
            element.dataset.ref = ref;
            element.setAttribute('aria-pressed', String(state.selected === ref));
            const copy = node('span', 'sm-row-copy');
            copy.append(node('strong', '', name), ...(detail ? [node('small', '', detail)] : []));
            element.append(dot(severity), copy, ...(tag ? [node('span', 'sm-tag', tag)] : []));
            element.addEventListener('click', () => pick(ref));
            return element;
        }
        function section(title, items) {
            if (!items.length) return null;
            const element = node('section', 'sm-section');
            const rows = node('div', 'sm-rows');
            rows.append(...items);
            element.append(heading(title), rows);
            return element;
        }

        function renderList() {
            const m = model();
            const keep = ref => !state.only || Boolean(Model.severity(m, ref));
            const entries = Model.columns(m).flatMap(group => group.items).filter(({route}) => route)
                .map(({route}) => ({route, ref: `route:${route.id}`, severity: Model.severity(m, `route:${route.id}`) || (route.to && Model.severity(m, `node:${route.to}`))}))
                .filter(({severity}) => !state.only || severity)
                .map(({route, ref, severity}) => row(ref, severity, Text.entryName(route),
                    `${Text.webName(m.nodes.get(route.proxy))} → ${Text.targetName(m, route)}`, Text.level(m, route)));
            const containers = [...m.nodes.values()].filter(item => item.kind === 'container' && keep(`node:${item.id}`))
                .sort((a, b) => a.name.localeCompare(b.name))
                .map(item => row(`node:${item.id}`, Model.severity(m, `node:${item.id}`), Text.nodeName(item), item.image, Text.stateName(item)));
            const machines = [...m.nodes.values()].filter(item => item.kind === 'machine' && keep(`node:${item.id}`))
                .map(item => row(`node:${item.id}`, Model.severity(m, `node:${item.id}`), Text.nodeName(item), `${Text.kindName(item)} · ${Text.machineId(item.machine)}`, item.live ? t('machineOpen', 'Terminal open') : Text.stateName(item) || t('state.unknown', 'State unknown')));
            // A web server whose entries could not be read has no other line here.
            const servers = [...m.nodes.values()].filter(item => Model.isBare(m, item.id) && keep(`node:${item.id}`))
                .map(item => row(`node:${item.id}`, Model.severity(m, `node:${item.id}`), Text.webName(item), item.names?.join(', ') || Text.entriesNote(m, item.id), ''));
            const focused = doc.activeElement?.dataset?.ref;
            const top = main.querySelector('.sm-list')?.scrollTop || 0;
            const list = node('div', 'sm-list');
            list.append(...[section(t('sectionEntries', 'Domains and their targets'), entries),
                section(t('sectionContainers', 'Containers'), containers),
                section(t('zone.machines', 'Machines on this host'), machines),
                section(t('layerWeb', 'Web server'), servers),
                state.only ? null : portSection(m)].filter(Boolean));
            if (!list.childNodes.length) list.append(node('p', 'sm-hint', overview()));
            main.replaceChildren(list);
            const film = list.querySelector('.sm-ports-film');
            film?.append(View.ports(m, {pick, space: film.clientWidth}).element);
            listed = main.clientWidth;
            list.scrollTop = top;
            if (focused) [...list.querySelectorAll('[data-ref]')].find(item => item.dataset.ref === focused)?.focus({preventScroll: true});
        }

        /** The way from every open port to its program, and all listeners below. */
        function portSection(m) {
            const element = section(t('sectionPorts', 'Open ports of the server'), ports(m));
            element?.querySelector('h3').after(node('div', 'sm-ports-film'));
            return element;
        }

        /** The listeners; the same port over IPv4 and IPv6 is one row. */
        function ports(m, id) {
            const seen = new Map();
            for (const port of m.ports) {
                if (id && port.node !== id) continue;
                const holder = m.nodes.get(port.node);
                const name = holder?.kind === 'unknown' ? '' : holder ? Text.nodeName(holder) : port.program || '';
                const doubt = port.assumed ? t('legend.assumed', 'Assumed') : holder?.account ? Text.kindName(holder) : '';
                const owner = [name, doubt].filter(Boolean).join(' · ');
                const key = `${port.protocol}/${port.port}/${port.scope}/${owner}/${port.scope === 'one' ? port.address : ''}`;
                if (!seen.has(key)) seen.set(key, {...port, owner});
            }
            return [...seen.values()].sort((a, b) => a.port - b.port).map(port => {
                const element = node('div', 'sm-row');
                const copy = node('span', 'sm-row-copy');
                copy.append(node('strong', '', `${port.port}/${port.protocol}`), ...(port.owner ? [node('small', '', port.owner)] : []));
                element.append(copy, node('span', 'sm-tag', port.scope === 'one' ? port.address : t(`scope.${port.scope}`, port.scope)));
                return element;
            });
        }

        // Details

        function renderSide() {
            delete side.dataset.waiting;
            side.replaceChildren(...(state.selected ? details() : summary()));
            side.scrollTop = 0;
        }

        function summary() {
            const m = model();
            const found = Text.findingList(m);
            const parts = [node('h3', `sm-lead ${found.length ? `is-${found[0].finding.severity}` : 'is-ok'}`, overview())];
            if (m.map.unstable) parts.push(node('p', 'sm-notice', t('unstable', 'Containers changed while the server was read. Scan again once it has settled.')));
            if (Model.gaps(m).length) parts.push(node('p', 'sm-notice', t('incomplete', 'Not everything could be read. What is missing is listed under “Sources read”.')));
            if (m.nodes.size && !Model.hasWeb(m) && ![...m.nodes.values()].some(item => item.names?.length)) parts.push(node('p', 'sm-hint', t('noWeb', 'No web server the map knows was found on this server, so the map starts at the open ports. Domains stand in the X-ray view of the machine whose web server handles them.')));
            if (drawnView(state.view)) parts.push(node('p', 'sm-hint', t('pick', 'Choose a finding or a block of the map.')));
            const rows = node('div', 'sm-rows');
            rows.append(...found.map(({finding, title: name}) => row(Model.subject(finding), finding.severity, name)));
            if (found.length) parts.push(rows);
            parts.push(sources(m));
            return parts;
        }

        function sources(m) {
            const element = node('section', 'sm-section sm-sources');
            element.append(heading(t('sectionSources', 'Sources read')));
            const items = node('ul');
            for (const source of m.sources) {
                const item = node('li');
                const line = node('div', 'sm-source');
                line.append(node('strong', '', Text.sourceName(m, source)),
                    node('span', `sm-tag${['ok', 'absent'].includes(source.status) ? '' : ' is-gap'}`, t(`status.${source.status}`, source.status)));
                item.append(line);
                for (const note of source.notes || []) {
                    item.append(node('small', '', [t(`note.${note.code}`, note.code), note.at].filter(Boolean).join(': ')));
                }
                items.append(item);
            }
            element.append(items);
            return element;
        }

        function chips(title, refs) {
            if (!refs.length) return null;
            const element = node('section', 'sm-section');
            const list = node('div', 'sm-chips');
            list.append(...refs.map(ref => {
                const chip = node('button', 'sm-chip', Text.refName(model(), ref));
                chip.type = 'button';
                chip.addEventListener('click', () => pick(ref));
                return chip;
            }));
            element.append(heading(title), list);
            return element;
        }

        function details() {
            const m = model();
            const ref = state.selected;
            const [kind, id] = Model.split(ref);
            const back = button('arrow_back', t('back', 'Back to the overview'), 'btn btn-secondary sm-back', () => pick(ref));
            if (state.whatIf) return [...failurePreview(m, id), back];
            const kindText = kind === 'node' ? Text.kindName(m.nodes.get(id)) : kind === 'route' ? t('kindEntry', 'Web server entry')
                : kind === 'data' ? t('kindVolume', 'Storage') : kind === 'ports' ? t('source.ports', 'Open ports') : t('kindDomain', 'Domain');
            const head = node('div', 'sm-title');
            head.append(node('span', 'sm-kind', kindText), heading(Text.refName(m, ref)));
            const parts = [head];
            for (const finding of Model.findingsOf(m, ref)) {
                const {title: name, hint} = Text.findingText(m, finding);
                const box = node('div', `sm-finding is-${finding.severity}`);
                box.append(node('strong', '', name), ...(hint ? [node('p', '', hint)] : []));
                if (![...parts].some(item => item.textContent === box.textContent)) parts.push(box);
            }
            parts.push(...{node: nodeDetails, route: routeDetails, domain: domainDetails, data: dataDetails, ports: portDetails}[kind](m, id, ref));
            // An account can hold the ports of programs that have nothing in common.
            if (kind === 'node' && m.nodes.get(id).kind !== 'unknown' && !m.nodes.get(id).account) {
                const leading = parts.some(part => part?.querySelector?.('.btn-primary'));
                const start = button('bolt', t('whatIf', 'What fails without this?'), `btn ${leading ? 'btn-secondary' : 'btn-primary'} sm-what-if`, () => { state.whatIf = true; render(); });
                parts.push(start);
            }
            return [...parts, back].filter(Boolean);
        }

        /** What can be done with a container or machine from here. Nothing happens before a press. */
        function actions(item) {
            const list = [];
            const add = (glyph, words, then, primary = false) => list.push(button(glyph, words, `btn ${primary ? 'btn-primary' : 'btn-secondary'}`, () => leave(then)));
            const machine = item.machine;
            const lively = alive();
            if (machine) {
                const lxc = machine.vmid && machine.type === 'lxc';
                const inside = guestOf(machine);
                const connected = machine.hostId && sessionFor(machine.hostId);
                // A saved host is opened itself: that another host claims its address proves nothing.
                const direct = !lxc || (item.kind === 'remote' && Boolean(machine.hostId));
                if (inside) add('terminal', t('toTerminal', 'Go to the open terminal'), () => show(inside), true);
                else if (!direct && machine.openable) add('terminal', t('openTerminal', 'Open a terminal'), () => manager().openGuest(machine.nodeId, machine), true);
                if (connected) add('terminal', inside ? t('toSession', 'Go to the session') : t('toTerminal', 'Go to the open terminal'), () => show(connected), direct && !inside);
                else if (machine.hostId) add('login', t('connectHost', 'Connect over SSH'), () => { root.primaryWorkspaceController?.showWorkspaces(); root.launchProfileForPane?.(machine.hostId); }, direct && !inside);
                const saved = root.ProfileManager?.profiles?.find(profile => profile.id === machine.hostId);
                if (saved && root.ServiceMap.offered(saved)) {
                    const dive = button('center_focus_strong', t('lookInside', 'Look inside'), 'btn btn-secondary', () => lookInside(saved.id));
                    dive.title = root.ServiceMap.hostHint();
                    list.push(dive);
                }
                if (!machine.hostId) add('add', t('saveHost', 'Save as a host'), () => root.ServiceMap.saveHost({name: machine.name || Text.machineId(machine), host: machine.ips?.[0] || ''}));
            } else if (item.kind === 'container' && lively) {
                if (item.state === 'running' && CONTAINER_NAME.test(item.name) && manager()?.opensContainers?.(sessionId)) {
                    const open = manager().containerSession(sessionId, item.name);
                    add('terminal', open ? t('toTerminal', 'Go to the open terminal') : t('openTerminal', 'Open a terminal'), () => manager().openContainer(sessionId, item.name), true);
                }
                if (root.ServerOperations && item.name) add('tune', t('manage', 'Logs and control'), () => { show(sessionId); root.ServerOperations.open(sessionId, 'container', {name: item.name}); });
            }
            if (!list.length) return null;
            const element = node('div', 'sm-actions');
            element.append(...list);
            return element;
        }
        function show(id) {
            root.primaryWorkspaceController?.showWorkspaces();
            manager().switchSession(id);
        }
        /** What a machine is, and why some of it cannot be opened from here. */
        function machineNotes(item) {
            const {machine} = item;
            if (!machine) return [];
            const closed = machine.vmid && !machine.hostId && (machine.type !== 'lxc' && machine.status === 'stopped' ? t('vmOffHint', 'The virtual machine is switched off. It opens over SSH once it runs and is saved as a host.')
                : machine.type !== 'lxc' ? t('vmHint', 'A virtual machine opens over SSH. Save it as a host first.')
                : !machine.openable ? t('offHint', 'The container does not run, so no terminal can be opened in it.') : t('lxcHint', 'The terminal opens through the Proxmox host. To look inside the container, save it as a host of its own.'));
            return [
                item.kind === 'remote' ? node('p', 'sm-hint', t('recognised', 'Recognised by its address. The web server only names the address.')) : null,
                facts([[t('address', 'Address'), item.address || machine.ips?.join(', ')], [t('number', 'Number'), machine.vmid && Text.machineId(machine)],
                    [t('runsOn', 'Runs on'), item.kind === 'remote' && machine.nodeName], [t('savedHost', 'Saved host'), machine.hostName]]),
                closed ? node('p', 'sm-hint', closed) : null,
            ];
        }

        /** The state of a machine; that of another host's machine with the time it was read. */
        function machineState({kind, machine}) {
            const state = machine.status === 'unknown' ? t('stateUnread', 'Unknown') : Text.stateName({state: machine.status});
            return kind === 'remote' && machine.checkedAt ? `${state} · ${t('readAt', 'Read: {time}', {time: Text.moment(machine.checkedAt)})}` : state;
        }

        function nodeDetails(m, id) {
            const item = m.nodes.get(id);
            const linked = (from, to, link) => m.links.filter(entry => entry.kind === link && entry[from] === id).map(entry => `node:${entry[to]}`);
            const unique = refs => [...new Set(refs)];
            const published = unique((item.publish || []).map(bind => `${bind.everyone ? '' : `${bind.address.includes(':') ? `[${bind.address}]` : bind.address}:`}${bind.host_port} → ${bind.port}/${bind.protocol}`));
            const running = item.state === 'running';
            const open = item.kind === 'container' ? [] : ports(m, id);
            return [
                actions(item),
                ...machineNotes(item),
                item.kind === 'unknown' ? node('p', 'sm-notice', t('unknownHint', 'The server does not tell this SSH user which program holds these ports.')) : null,
                ...presented(item),
                section(t('source.ports', 'Open ports'), open),
                assumedNote(m, id),
                facts([
                    [t('stateLabel', 'State'), Text.stateName(item) || (item.machine?.vmid && machineState(item)), item.health === 'unhealthy' || ['restarting', 'dead'].includes(item.state)],
                    [t('since', 'Running since'), running && item.started && Text.when(item.started)],
                    [t('ended', 'Stopped at'), item.state === 'exited' && item.finished && Text.when(item.finished)],
                    [t('image', 'Image'), item.image], [t('project', 'Project'), item.project],
                    [t('published', 'Published ports'), item.kind === 'container' && published.join(', ')],
                    [t('network', 'Network'), (item.networks || []).join(', ')],
                ]),
                chips(t('reachedBy', 'Reached through'), m.routes.filter(route => route.to === id).map(route => `route:${route.id}`)),
                chips(t('leadsTo', 'Leads to'), unique(m.routes.filter(route => route.proxy === id && route.to).map(route => `node:${route.to}`))),
                chips(t('storage', 'Stores in'), unique(linked('from', 'to', 'mount'))),
                chips(t('usedBy', 'Used by'), unique(linked('to', 'from', 'mount'))),
                chips(t('needs', 'Configured start dependency'), unique(linked('from', 'to', 'depends'))),
                chips(t('neededBy', 'Start dependency of'), unique(linked('to', 'from', 'depends'))),
                chips(t('shares', 'Shares its network with'), (item.shares || []).filter(other => m.nodes.has(other)).map(other => `node:${other}`)),
            ];
        }

        function certificate(route) {
            if (!route.cert) return '';
            if (route.cert.status !== 'ok') return t('certUnchecked', 'Not checked');
            return t('certUntil', 'Valid until {date}, issued by {issuer}', {date: Text.when(route.cert.not_after, {dateStyle: 'medium'}), issuer: route.cert.issuer || '?'});
        }

        function routeDetails(m, id) {
            const route = m.routes.find(item => item.id === id);
            return [
                Text.reason(route) && !Model.findingsOf(m, `route:${id}`).length && node('p', 'sm-notice', Text.reason(route)),
                facts([
                    [t('layerWeb', 'Web server'), Text.webName(m.nodes.get(route.proxy))],
                    [t('target', 'Configured target'), route.target || (route.kind !== 'forward' && Text.targetName(m, route))],
                    [t('certainty', 'Certainty'), Text.level(m, route)],
                    [t('certificate', 'Certificate'), certificate(route)],
                    [t('readFrom', 'Read from'), Text.evidence(m, route.source)],
                ]),
                route.conditional && node('p', 'sm-hint', t('conditional', 'The web server sets further conditions the map does not show.')),
                chips(t('leadsTo', 'Leads to'), route.to ? [`node:${route.to}`] : []),
                chips(t('layerWeb', 'Web server'), [`node:${route.proxy}`]),
            ];
        }

        function domainDetails(m, id, ref) {
            const own = m.routes.filter(route => Model.domainRef(route) === ref);
            const certified = own.find(route => route.cert);
            const rows = node('div', 'sm-rows');
            rows.append(...own.map(route => row(`route:${route.id}`, Model.severity(m, `route:${route.id}`), route.path || '/', Text.targetName(m, route), Text.level(m, route))));
            return [facts([[t('certificate', 'Certificate'), certified && certificate(certified)]]), rows];
        }

        /** The domains of a program whose configuration was not read. */
        function presented(item) {
            if (!item?.names?.length) return [];
            const names = node('section', 'sm-section');
            const list = node('ul', 'sm-affected');
            list.append(...item.names.map(name => node('li', '', name)));
            names.append(heading(t('certNames', 'Domains in the certificate')), list,
                node('p', 'sm-hint', t('certNamesHint', 'The configuration was not read. These names stand in the certificate this program shows; which of them it serves cannot be seen.')));
            return [names, facts([[t('certificate', 'Certificate'), certificate(item)]])];
        }
        const assumedNote = (m, id) => (m.ports.some(port => port.node === id && port.assumed)
            ? node('p', 'sm-notice', t('assumedHint', 'The server does not tell this SSH user which program holds these ports. The map assumes the only web server it found.')) : null);

        function portDetails(m, id) {
            const rows = node('div', 'sm-rows');
            rows.append(...ports(m, id));
            return [...presented(m.nodes.get(id)), rows, assumedNote(m, id), chips(t('leadsTo', 'Leads to'), [`node:${id}`])];
        }

        const dataDetails = (m, id) => [
            chips(t('usedBy', 'Used by'), [`node:${id}`]),
            chips(t('kindVolume', 'Storage'), (m.mounts.get(id) || []).map(volume => `node:${volume}`)),
        ];

        function failurePreview(m, id) {
            const {nodes, routes, likely, spared, unresolved} = Model.affected(m, id);
            const names = from => [...new Set(from.map(route => Text.domainName(route)))];
            const domains = names(routes);
            const maybe = names(likely.routes).filter(name => !domains.includes(name));
            const listed = values => {
                const list = node('ul', 'sm-affected');
                list.append(...values.map(name => node('li', '', name)));
                return values.length ? list : null;
            };
            const held = set => [...set].filter(other => m.nodes.get(other).kind === 'container').map(other => `node:${other}`);
            const head = node('div', 'sm-title');
            head.append(node('span', 'sm-kind', Text.kindName(m.nodes.get(id))), heading(t('without', 'Without {name}', {name: Text.nodeName(m.nodes.get(id))})));
            return [
                head,
                domains.length + nodes.size > 0 && heading(t('atLeast', 'At least affected')),
                listed(domains),
                chips(t('sectionContainers', 'Containers'), held(nodes)),
                likely.nodes.size + maybe.length > 0 && heading(t('likely', 'Probably affected')),
                likely.nodes.size > 0 && node('p', 'sm-hint', t('likelyWhy', 'Compose starts these only after {name}.', {name: Text.nodeName(m.nodes.get(id))})),
                listed(maybe),
                chips(t('sectionContainers', 'Containers'), held(likely.nodes)),
                domains.length + maybe.length === 0 && node('p', '', t('atLeastNone', 'Nothing that was read shows an affected domain.')),
                unresolved > 0 && node('p', 'sm-notice', t('unresolved', 'Not counted because their target is unclear: {count}', {count: unresolved})),
                spared > 0 && node('p', 'sm-hint', t('spared', 'Also have another target: {count}', {count: spared})),
                node('p', 'sm-hint', t('atLeastBasis', 'Worked out from recognised targets, mounted data and configured start dependencies. Connections inside the programs are not visible.')),
                button('undo', t('whatIfEnd', 'End the preview'), 'btn btn-primary sm-what-if', () => { state.whatIf = false; render(); }),
            ].filter(Boolean);
        }

        // The terminal behind the dialog must not get its keys.
        dialog.addEventListener('keydown', event => event.stopPropagation());
        main.tabIndex = -1;
        main.setAttribute('aria-labelledby', 'serviceMapTitle');
        const resized = new root.ResizeObserver(() => {
            // Only the drawing depends on the room; the details keep their place and the focus.
            if (!main.clientWidth || state.busy) return;
            if (drawn) renderMap(); else if (main.querySelector('.sm-list') && listed !== main.clientWidth) renderList();
        });
        resized.observe(main);
        const aging = root.setInterval(refresh, AGE_CHECK);
        dialog.addEventListener('close', () => {
            resized.disconnect();
            root.clearInterval(aging);
            dialog.remove();
            current = null;
            if (!going) forget();
            root.dispatchEvent(new CustomEvent('service-map-closed'));
            const back = wayBack(opener);
            if (back) back.focus({preventScroll: true});
            else if (doc.body.dataset.primaryWorkspace === 'workspaces') manager()?.focusActivePane?.();
        });
        doc.body.prepend(dialog);
        dialog.showModal();
        main.focus({preventScroll: true});
        if (kept && ageOf(kept).ms < FRESH) { takeAim(); render(); reveal(); } else scan();
        /** The saved hosts, their machines or the open terminals changed. */
        function changed() {
            if (!kept || state.busy) return;
            const before = machineKey(joined.model);
            joined = {};
            const m = model();
            if (before === machineKey(m)) return;
            const [kind, id] = Model.split(state.selected || '');
            if (['node', 'data', 'ports'].includes(kind) && !m.nodes.has(id)) Object.assign(state, {selected: null, whatIf: false});
            drawn = '';
            const top = side.scrollTop;
            render();
            side.scrollTop = top;
        }
        return {refresh, changed};
    }
    /** Ends the way through the machines. */
    function forget() {
        trail = [];
        diving = null;
    }

    root.addEventListener('session-removed', event => {
        results.delete(event.detail?.sessionId);
        current?.refresh();
    });
    root.addEventListener('session-workspace-change', () => { current?.refresh(); current?.changed(); });
    root.addEventListener('profile-list-change', () => current?.changed());
    // The page creates its socket after this file; its own handlers run first.
    root.addEventListener('load', () => ['connect', 'disconnect']
        .forEach(name => root.socket?.on(name, () => root.setTimeout(() => current?.refresh(), 0))));

    /** Whether the saved host was given another address since the session began. */
    function moved(session, profile) {
        // The server writes names with other characters its own way; they cannot be compared here.
        if (!profile || /[^\x00-\x7f]/.test(profile.host)) return false;
        const [then, now] = [session, profile].map(root.SavedHostRoute.endpointKey);
        return Boolean(then && now) && then !== now;
    }

    /** The connected session of a saved host: the one in use, else the newest. */
    function sessionFor(profileId) {
        const hosts = root.ProfileManager?.profiles || [];
        const profile = hosts.find(item => item.id === profileId);
        const own = ([, session]) => session.connected && root.SavedHostRoute.ownerId(session, hosts) === profileId && !moved(session, profile);
        const sessions = Object.entries(manager()?.sessions || {}).filter(own).map(([id]) => id);
        const active = manager()?.getWorkspaceSession?.();
        return sessions.includes(active) ? active : sessions.at(-1) || null;
    }

    /** What is known of the host of a session, for its platform. */
    function hostOf(id) {
        const session = sessionOf(id);
        const saved = root.ProfileManager?.profiles?.find(item => item.id === session?.profileId);
        return {...saved, ...(session?.detectedPlatform ? {detected_platform: session.detectedPlatform} : {})};
    }
    /** Windows has nothing the map can read. */
    const readable = host => root.HostPlatform?.resolve(host)?.id !== 'windows';
    /** Whether the session is one the map can read at all, connected or not. */
    const fits = id => Boolean(sessionOf(id)) && !sessionOf(id).guest && readable(hostOf(id));
    const available = id => Boolean(sessionOf(id)?.connected) && !sessionOf(id).guest && root.socket?.connected !== false && readable(hostOf(id));

    /** What a reading that is still young says about stopping a container; nothing without one. */
    function impact(id, container) {
        const kept = results.get(id);
        const ref = [...(kept?.model.nodes.values() || [])].find(item => item.kind === 'container' && container && String(container).startsWith(item.id.replace(/^c:/, '')));
        if (!ref || ageOf(kept).ms >= OLD) return null;
        const {nodes, routes, likely, unresolved} = Model.affected(kept.model, ref.id);
        const names = (from, set) => [...new Set([...from.map(route => Text.domainName(route)), ...[...set].map(other => Text.nodeName(kept.model.nodes.get(other)))])];
        const sure = names(routes, nodes);
        return {sure, maybe: names(likely.routes, likely.nodes).filter(name => !sure.includes(name)), unresolved};
    }
    /** The last reading of a session with its age, and a new one on request. */
    const last = id => (results.has(id) ? {...results.get(id), ...ageOf(results.get(id))} : null);

    // The ways to the map come from service-map-entry.js. Without it there are none,
    // and the lists of hosts that ask for one still have to appear.
    root.ServiceMap = {offered: () => false, forget, impact, last, read: request, open, isOpen: () => Boolean(current), sessionFor, hostOf, readable, fits, available};
}(window));
