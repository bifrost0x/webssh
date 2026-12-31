/* Draws a server three ways: zones by who can reach what, the flow from the
   entries to the data, and rings around what stands inside. Every view shows
   the same blocks as buttons; lines and the film behind them are decoration.
   Order and places come from service-map-model.js and service-map-layout.js. */
(function (root) {
    'use strict';

    const NS = 'http://www.w3.org/2000/svg';
    const Model = root.ServiceMapModel;
    const Layout = root.ServiceMapLayout;
    const Text = root.ServiceMapText;
    const {node, icon} = root.DetailView;
    const {t} = Text;
    const LOGOS = {npm: 'nginxproxymanager', npmplus: 'nginxproxymanager', nginx: 'nginx', caddy: 'caddy', traefik: 'traefik'};
    const GLYPHS = {remote: 'dns', program: 'terminal', webserver: 'alt_route', unknown: 'help_outline', volume: 'storage', machine: 'desktop_windows'};
    // Moving light on more lines than this costs more than it shows.
    const PULSES = 60;

    const shape = (tag, attributes, className) => {
        const element = root.document.createElementNS(NS, tag);
        for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
        if (className) element.setAttribute('class', className);
        return element;
    };
    const place = (element, box) => {
        for (const name of ['left', 'top', 'width', 'height']) if (box[name] !== undefined) element.style[name] = `${box[name]}px`;
        return element;
    };
    /** The numbers of some ports, each once; a long row ends in dots. */
    const numbers = (ports, most = 3) => {
        const all = [...new Set(ports.map(port => port.port))];
        return all.length > most ? `${all.slice(0, most).join(', ')} …` : all.join(', ');
    };
    const portLabel = (ports, most) => t('port', 'Port {port}', {port: numbers(ports, most)});
    const localLabel = ports => `${portLabel(ports)} · ${t('scope.local', 'This server only')}`;

    function logo(item) {
        const id = item.app || LOGOS[item.proxy];
        const known = id && root.HostPlatform?.serviceAsset(id) ? root.HostPlatform.renderService(id) : null;
        if (!known) return icon(item.machine?.type === 'lxc' ? 'view_in_ar' : item.machine?.vmid ? GLYPHS.machine : GLYPHS[item.kind] || 'inventory_2', 'sm-logo');
        known.classList.add('sm-logo');
        known.removeAttribute('role');
        known.removeAttribute('aria-label');
        known.setAttribute('aria-hidden', 'true');
        return known;
    }

    /** The parts of one drawing and what they show; the same for every view. */
    function canvas(model, pick, className) {
        const element = node('div', `sm-stage ${className}`);
        const parts = [];
        const shown = new Set();
        const pasts = new Set(); // how grave the ways past the web server are
        const lines = shape('svg', {'aria-hidden': 'true'}, 'sm-lines');
        let found = 0;

        /** One connection; `kind` is what the legend explains. */
        function line(kind, d, refs, more = '', beside = false) {
            const group = shape('g', {}, `sm-line is-${kind === 'assumed' ? 'declared' : kind} ${more}`.trim());
            group.append(shape('path', {d}, 'sm-glow'), shape('path', {d}, 'sm-way'));
            if (['found', 'direct'].includes(kind) && (found += 1) <= PULSES) group.append(shape('path', {d}, 'sm-pulse'));
            lines.append(group);
            parts.push({element: group, refs, beside});
            shown.add(kind);
        }

        /** One block. Its words come from the server and stay text. */
        function card(ref, box, {name, subs = [], badge = '', mark = null, full = '', hover = '', level = '', more = ''}) {
            const severity = Model.severity(model, ref);
            if (['critical', 'warning'].includes(severity)) shown.add(severity);
            const button = node('button', ['sm-card', severity && `is-${severity}`, more].filter(Boolean).join(' '));
            if (box) place(button, box);
            button.type = 'button';
            button.dataset.ref = ref;
            const copy = node('span', 'sm-label');
            const title = node('strong');
            // Long names break where their parts meet.
            name.split(/(?<=[-_.])/).forEach((part, index) => title.append(...(index ? [root.document.createElement('wbr')] : []), part));
            const small = subs.filter(Boolean).map(sub => (typeof sub === 'string' ? node('small', '', sub) : node('small', sub.kind, sub.text)));
            copy.append(title, ...(badge ? [node('em', '', badge)] : []), ...small);
            button.append(...(mark ? [mark] : []), copy);
            const words = full || Text.refName(model, ref);
            button.setAttribute('aria-label', [...new Set([level, words, ...small.map(item => item.textContent), badge])].filter(Boolean).join(', '));
            button.title = hover || words;
            button.addEventListener('click', () => pick(ref));
            parts.push({element: button, refs: [ref], card: true});
            return button;
        }

        /** Lights up what belongs to the choice; `failed` holds the blocks a played-through failure certainly takes along. */
        function update({selected = null, lit = null, failed = null}) {
            element.classList.toggle('has-choice', Boolean(lit));
            for (const {element: part, refs, card: block, beside} of parts) {
                // A failure takes nothing along on the way past the web server.
                const on = !lit || (refs.every(ref => lit.has(ref)) && !(failed && beside));
                const certain = Boolean(failed) && refs.every(ref => failed.has(ref));
                part.classList.toggle('is-dim', !on);
                part.classList.toggle('is-failed', on && certain);
                part.classList.toggle('is-likely', Boolean(failed) && on && !certain);
                part.classList.toggle('is-trail', Boolean(selected) && on && !failed);
                if (block) part.setAttribute('aria-pressed', String(refs[0] === selected));
            }
        }
        return {element, parts, shown, pasts, lines, line, card, update};
    }

    /** What the entry of a web server leads to: how sure it is, and whether it runs. */
    const wayOf = (model, route) => (!route.to ? (route.kind === 'forward' ? 'open' : 'found')
        : Text.isDown(model.nodes.get(route.to)) ? 'broken' : Model.certainty(model, route) === 'observed' ? 'found' : 'declared');

    /** The way from an open port to its block: straight, past a web server, or only assumed. */
    function portWay(model, block, drawing) {
        const [finding] = Model.findingsOf(model, `ports:${block.node.id}`);
        // Without a web server on the machine there is nothing to get past.
        const past = Boolean(finding) && Model.hasWeb(model);
        if (past) drawing.pasts.add(finding.severity);
        const kind = past ? 'past' : block.node.kind === 'unknown' ? 'open' : block.outside.some(port => port.assumed) ? 'assumed' : 'direct';
        return {kind, more: finding ? `is-${finding.severity}` : '', past};
    }

    /** What a card says about its block in every view. */
    function wordsOf(model, block) {
        const {node: item, ref} = block;
        if (!item) {
            const [route] = block.routes;
            const file = route.target?.startsWith('/') ? route.target.split('/').at(-1) : '';
            return {name: file || Text.targetName(model, route), full: route.target || Text.refName(model, ref), badge: Text.badge(model, ref),
                note: route.target && route.kind === 'forward' ? Text.level(model, route) : '', mark: null, more: route.kind === 'forward' ? 'is-open' : 'is-fixed'};
        }
        if (item.machine) {
            // The number tells machines of one name apart; an address stands where it was recognised.
            const place = item.kind === 'machine' ? [Text.machineId(item.machine), item.address].filter(Boolean).join(' · ') : `${item.address} · ${Text.machinePlace(item.machine)}`;
            const badge = Text.badge(model, ref);
            const state = item.live ? t('machineOpen', 'Terminal open') : badge ? '' : Text.machineState(item.machine);
            return {name: Text.nodeName(item), full: Text.nodeName(item), hover: `${Text.nodeName(item)}, ${place}`, badge, state, mark: logo(item), note: [state, place].filter(Boolean).join(' · '),
                more: [!item.live && Text.machineState(item.machine) ? 'is-off' : '', item.live ? 'is-live' : ''].filter(Boolean).join(' ')};
        }
        const gate = block.zone === 'gate';
        return {name: gate ? Text.webName(item) : Text.nodeName(item), full: Text.nodeName(item), badge: Text.badge(model, ref), mark: logo(item),
            note: block.via ? `${t('shares', 'Shares its network with')} ${Text.nodeName(model.nodes.get(block.via))}` : gate && Model.isBare(model, item.id) ? Text.entriesNote(model, item.id) : item.kind === 'container' ? item.project || '' : item.kind === 'program' && !item.account ? '' : Text.kindName(item),
            more: Text.isDown(item) ? 'is-down' : item.kind === 'unknown' ? 'is-open' : ''};
    }
    const stored = (model, block) => block.stored.map(id => Text.nodeName(model.nodes.get(id)));
    const baseName = path => path.split('/').filter(Boolean).at(-1) || path;

    /** What stands inside. There may be ways in that nobody saw or that could not be assigned. */
    const insideTitle = model => (Model.complete(model) ? t('zone.inside', 'Inside the server') : t('zone.unsure', 'No way in found'));

    // Zones

    function zones(model, {pick}) {
        const drawing = canvas(model, pick, 'sm-zones');
        const blocks = Model.blocks(model);
        const {element, card, lines, line} = drawing;
        const of = zone => blocks.filter(block => block.zone === zone);
        const gates = of('gate');

        function tile(block, level) {
            const {note, ...words} = wordsOf(model, block);
            const names = [...new Set(block.routes.map(route => Text.entryName(route)))];
            const named = block.node?.names || [];
            const domains = names.length ? names : named;
            const past = block.node && block.outside.length && Model.findingsOf(model, `ports:${block.node.id}`).length;
            return card(block.ref, null, {...words, level, subs: [
                block.node?.machine ? note : '',
                block.node?.machine && !domains.length ? '' : domains.length || block.outside.length ? domains.length > 0 && {kind: 'is-domain', text: domains.slice(0, 2).join(', ') + (domains.length > 2 ? ` ${t('more', '+{count} more', {count: domains.length - 2})}` : '')} : note,
                block.outside.length && !(block.outside.length === 1 && words.badge.includes(String(block.outside[0].port))) ? {kind: past ? 'is-past' : 'is-port', text: portLabel(block.outside, 4)} : '',
                !block.outside.length && block.local.length ? localLabel(block.local) : '',
            ]});
        }
        function zone(kind, title, hint, cards) {
            if (!cards.length) return;
            const section = node('section', `sm-zone is-${kind}`);
            const head = node('h3');
            head.append(node('span', '', title), node('small', '', hint));
            const grid = node('div', 'sm-tiles');
            grid.append(...cards);
            section.append(head, grid);
            element.append(section);
        }
        function wall(kind, text, cards = []) {
            const bar = node('div', `sm-wall is-${kind}`);
            bar.append(...cards, node('span', '', text));
            element.append(bar);
        }
        const open = of('open');
        const behind = of('behind');
        const inside = of('inside');
        const machines = of('machine');
        const titles = {machine: t('zone.machines', 'Machines on this host'), open: t('zone.open', 'Directly open'), behind: t('zone.behind', 'Behind the web server'), inside: insideTitle(model)};
        wall('network', t('network', 'Network'));
        zone('open', titles.open, t('zone.openHint', 'The server offers these ports itself. A firewall in front cannot be seen here.'), open.map(block => tile(block, titles.open)));
        if (gates.length) wall('gate', behind.length ? t('zone.gate', 'Domains come in here') : t('layerWeb', 'Web server'), gates.map(block => tile(block, t('layerWeb', 'Web server'))));
        zone('behind', titles.behind, t('zone.behindHint', 'Reached through a domain'), behind.map(block => tile(block, titles.behind)));
        zone('machine', titles.machine, `${t('zone.machinesHint', 'Containers and virtual machines with a system of their own')}${model.machinesAt ? ` · ${t('readAt', 'Read: {time}', {time: Text.moment(model.machinesAt)})}` : ''}`, machines.map(block => tile(block, titles.machine)));
        if (inside.length && (open.length || gates.length || behind.length)) wall('inner', Model.complete(model) ? t('zone.wall', 'Below this line, no domain and no open port was found') : t('zone.wallUnsure', 'Below this line, no domain and no open port could be assigned'));
        zone('inside', titles.inside, Model.complete(model) ? t('zone.insideHint', 'Databases, helpers and everything else no way in was found for') : t('zone.unsureHint', 'Not everything could be read or assigned, so there may be ways in that are missing here.'), inside.map(block => tile(block, titles.inside)));
        const volumes = [...new Set(blocks.flatMap(block => block.stored))];
        const users = id => blocks.filter(block => block.stored.includes(id)).map(block => Text.nodeName(block.node));
        zone('data', t('layerData', 'Data'), t('zone.dataHint', 'What the containers store'), volumes.map(id => {
            const item = model.nodes.get(id);
            const name = Text.nodeName(item);
            return card(`node:${id}`, null, {name: baseName(name), full: name, mark: icon('storage', 'sm-logo'), level: t('layerData', 'Data'), subs: [users(id).join(', ')]});
        }));
        element.append(lines);

        // The ways are drawn for a choice only: between the zones they would hide the cards.
        const cardOf = ref => [...element.querySelectorAll('.sm-card')].find(item => item.dataset.ref === ref);
        const ways = [
            ...model.routes.filter(route => route.to || cardOf(`route:${route.id}`)).map(route => ({kind: wayOf(model, route), from: `node:${route.proxy}`, to: route.to ? `node:${route.to}` : `route:${route.id}`})),
            ...model.links.map(link => ({kind: link.kind === 'depends' ? 'wait' : 'found', from: `node:${link.from}`, to: `node:${link.to}`})),
        ];
        const cards = new Map(ways.flatMap(({from, to}) => [from, to]).map(ref => [ref, cardOf(ref)]));
        const {update: light, parts} = drawing;
        const fixed = parts.length;
        const meaning = new Set(drawing.shown);
        let last = {};
        function connect() {
            parts.splice(fixed);
            lines.replaceChildren();
            drawing.shown.clear();
            meaning.forEach(kind => drawing.shown.add(kind));
            const {selected, lit} = last;
            if (selected) {
                const box = element.getBoundingClientRect();
                const scale = box.width / element.offsetWidth || 1;
                const spot = ref => {
                    const rect = cards.get(ref).getBoundingClientRect();
                    return {x: (rect.left + rect.width / 2 - box.left) / scale, top: (rect.top - box.top) / scale, bottom: (rect.bottom - box.top) / scale};
                };
                const drawn = new Set();
                for (const {kind, from, to} of ways) {
                    if (!lit.has(from) || !lit.has(to) || !cards.get(from) || !cards.get(to) || from === to || drawn.has(`${from} ${to}`)) continue;
                    drawn.add(`${from} ${to}`);
                    const [a, b] = [spot(from), spot(to)];
                    const down = b.top >= a.bottom;
                    const [y, toY] = down ? [a.bottom, b.top] : a.top >= b.bottom ? [a.top, b.bottom] : [a.bottom, b.bottom];
                    const bend = down || a.top >= b.bottom ? (toY - y) / 2 : 26;
                    line(kind, `M${a.x} ${y}C${a.x} ${y + bend} ${b.x} ${toY - (y === toY || !(down || a.top >= b.bottom) ? -bend : bend)} ${b.x} ${toY}`, [from, to]);
                }
                lines.setAttribute('width', element.offsetWidth);
                lines.setAttribute('height', element.offsetHeight);
            }
            light(last);
        }
        drawing.update = state => { last = state; connect(); };
        // The cards wrap with the width; the lines follow.
        drawing.fit = connect;
        return drawing;
    }

    // Flow

    /** The rows of the flow: what belongs to a block stands below it. The short flow only has open ports. */
    function rowsOf(model, blocks, short) {
        const below = short ? new Map() : Model.owned(model, blocks);
        const rows = [];
        const add = (block, depth) => {
            const routes = short ? [] : block.routes.map(route => ({route, gate: route.proxy}));
            rows.push({block, depth, routes, entries: [...routes.map(({gate}) => gate), ...(block.outside.length ? [''] : [])], gap: false});
            if (block.node) for (const other of blocks) if (other.node && below.get(other.node.id) === block.node.id) add(other, depth + 1);
        };
        const order = short ? blocks.filter(block => block.outside.length) : blocks;
        for (const block of order) {
            if (block.node && below.has(block.node.id)) continue;
            if (rows.length) rows.at(-1).gap = !short;
            add(block, 0);
        }
        return rows;
    }

    function flow(model, {pick, space, short = false}) {
        const drawing = canvas(model, pick, 'sm-flow');
        const {element, card, line, lines} = drawing;
        const blocks = Model.blocks(model);
        const rows = rowsOf(model, blocks, short);
        const gated = blocks.some(block => block.routes.length);
        const plan = Layout.flow(rows, space, {gate: gated && !short, data: !short && blocks.some(block => block.stored.length), narrow: short});
        place(element, plan);
        lines.setAttribute('width', plan.width);
        lines.setAttribute('height', plan.height);
        element.append(lines);
        for (const [column, words] of [['entry', short ? t('source.ports', 'Open ports') : t('flow.entry', 'Domains and ports')], ['card', short ? t('kindProgram', 'Program') : t('flow.program', 'Program, with what it needs below')], ['data', t('layerData', 'Data')]]) {
            if (!plan.columns[column]) continue;
            const {left, width} = plan.columns[column];
            // A name is one line and may use the room up to the next column.
            const next = Object.values(plan.columns).filter(other => other?.left > left && other !== plan.columns.gate).map(other => other.left - 12);
            const free = Math.max(width, Math.min(...next, plan.width - 8) - left);
            const name = column === 'card' && free < words.length * 6.6 ? t('kindProgram', 'Program') : words;
            element.append(place(node('span', 'sm-column', name), {left, width: free, top: 8}));
        }
        const at = new Map(rows.map(({block}, index) => [block.ref, plan.rows[index]]));
        const right = box => box.left + box.width;
        rows.forEach(({block, routes, depth}, index) => {
            const {card: box, entries, data, middle} = plan.rows[index];
            routes.forEach(({route}, own) => {
                const ref = `route:${route.id}`;
                const entry = entries[own];
                const way = wayOf(model, route);
                line(way, Layout.curve([right(entry), entry.middle], [box.left, middle]), [ref, block.ref]);
                element.append(card(ref, entry, {name: Text.entryName(route), level: t('kindEntry', 'Web server entry'), badge: block.node ? '' : Text.badge(model, ref), more: 'is-entry'}));
            });
            if (block.outside.length) {
                const entry = entries.at(-1);
                const ref = `ports:${block.node.id}`;
                const {kind, more, past} = portWay(model, block, drawing);
                line(kind, Layout.curve([right(entry), entry.middle], [box.left, middle]), [ref, block.ref], more, past);
                const names = block.node.names || [];
                const single = block.outside.every(port => port.scope === 'one') && block.outside[0].address;
                element.append(card(ref, entry, {name: names.length ? `${names[0]}${names.length > 1 ? ` +${names.length - 1}` : ''}` : short ? numbers(block.outside) : portLabel(block.outside),
                    subs: [names.length ? portLabel(block.outside) : single], full: [`${Text.refName(model, ref)}: ${portLabel(block.outside, 99)}`, ...names].join(', '), level: t('source.ports', 'Open ports'), more: 'is-entry is-port'}));
            }
            const {note: own, ...words} = wordsOf(model, block);
            const behind = short && block.zone === 'gate' ? [...new Set(model.routes.filter(route => route.proxy === block.node.id).map(route => Text.domainName(route)))] : [];
            const note = behind.length ? `${behind[0]}${behind.length > 1 ? ` ${t('more', '+{count} more', {count: behind.length - 1})}` : ''}` : own;
            element.append(card(block.ref, box, {...words, level: t('layerWork', 'Containers and programs'),
                subs: words.badge ? [] : [!block.outside.length && block.local.length ? localLabel(block.local) : note]}));
            if (data && block.stored.length) {
                const names = stored(model, block);
                const ref = block.stored.length === 1 ? `node:${block.stored[0]}` : `data:${block.node.id}`;
                line('found', Layout.curve([right(box), middle], [data.left, middle]), [block.ref, ref], 'is-data');
                element.append(card(ref, data, {name: baseName(names[0]), full: names.join(', '), level: t('layerData', 'Data'), more: 'is-entry is-store',
                    subs: names.length > 1 ? [t('more', '+{count} more', {count: names.length - 1})] : []}));
            }
            if (depth) {
                const parent = model.links.find(link => link.kind === 'depends' && link.to === block.node.id && at.has(`node:${link.from}`) && link.from !== block.node.id);
                line('wait', Layout.branch(at.get(`node:${parent.from}`).card, box), [`node:${parent.from}`, block.ref]);
            }
        });
        // What several blocks wait for stands alone; its lines appear with a choice.
        if (!short) {
            const deep = new Map(rows.map(row => [row.block.ref, row.depth]));
            const loose = model.links.filter(link => link.kind === 'depends' && at.has(`node:${link.from}`) && at.has(`node:${link.to}`) && !deep.get(`node:${link.to}`));
            loose.forEach(({from, to}, index) => {
                const [a, b] = [at.get(`node:${from}`), at.get(`node:${to}`)];
                const x = Math.max(right(a.card), right(b.card));
                const out = x + 14 + (index % 4) * 6;
                line('wait', `M${right(a.card)} ${a.middle}H${out}V${b.middle}H${right(b.card)}`, [`node:${from}`, `node:${to}`], 'is-quiet');
            });
        }
        for (const gate of plan.gates) {
            const ref = `node:${gate.id}`;
            const item = model.nodes.get(gate.id);
            const name = item ? Text.webName(item) : gate.id;
            const bar = card(ref, gate, {name: gate.height > 20 + name.length * 8 ? name : '', full: name, level: t('layerWeb', 'Web server'), mark: item && (gate.height > 60 + name.length * 8 || gate.height <= 20 + name.length * 8) ? logo(item) : null, more: 'is-gate'});
            element.append(bar);
        }
        if (!rows.length) element.append(place(node('p', 'sm-blank', Model.loose(model).length ? '' : Model.portsRead(model) ? t('portsNone', 'No port was found that other devices could reach.') : t('reason.ports', 'The open ports of the server are not readable.')), {left: 20, top: 50}));
        return drawing;
    }

    // Rings

    function rings(model, {pick, space, room}) {
        const drawing = canvas(model, pick, 'sm-rings');
        const {element, card, line, lines} = drawing;
        const blocks = Model.blocks(model);
        const outer = blocks.filter(block => block.routes.length || block.outside.length || block.via);
        const inner = blocks.filter(block => !outer.includes(block));
        const entriesOf = block => block.routes.length + (block.outside.length ? 1 : 0);
        const plan = Layout.rings(outer.map(entriesOf), inner.length, space, room);
        place(element, plan);
        lines.setAttribute('width', plan.width);
        lines.setAttribute('height', plan.height);
        for (const [name, {rx, ry}] of [['shell', plan.shell], ['core', plan.core]]) {
            const points = Array.from({length: 97}, (_, index) => {
                const y = Math.cos(index / 48 * Math.PI);
                return [plan.cx + (index > 48 ? -1 : 1) * rx * Layout.bow(y), plan.cy + ry * y];
            });
            lines.append(shape('path', {d: `M${points.map(point => point.map(value => value.toFixed(1)).join(' ')).join('L')}Z`}, `sm-ring is-${name}`));
        }
        element.append(lines);
        const at = new Map();
        const title = insideTitle(model);
        const half = Layout.DOT / 2;
        /** A dot with its words beside it, away from or towards the middle. */
        /** The words of a block where only its name has room. */
        const brief = block => {
            const {name, full, hover, state, badge, more} = wordsOf(model, block);
            return {name: state && !block.node.live ? `${name} (${state})` : name, full: [hover || full, state].filter(Boolean).join(', '), badge, more};
        };
        const dot = (ref, {x, y}, words, side, width, more) => {
            const box = card(ref, {left: side > 0 ? x - half - 4 : x - width, top: y - 14, width: width + half + 4, height: 28}, {...words, mark: node('i', 'sm-point'), more: `is-dot ${side > 0 ? 'is-right' : 'is-left'} ${more}`});
            element.append(box);
        };
        outer.forEach((block, index) => {
            const spot = plan.outer[index];
            at.set(block.ref, spot);
            block.routes.forEach((route, own) => {
                const entry = spot.entries[own];
                line(wayOf(model, route), `M${entry.x} ${entry.y}L${spot.x} ${spot.y}`, [`route:${route.id}`, block.ref]);
                dot(`route:${route.id}`, entry, {name: Text.entryName(route), level: t('kindEntry', 'Web server entry')}, spot.side, plan.label, 'is-outside');
            });
            if (block.outside.length) {
                const entry = spot.entries.at(-1);
                const {kind, more, past} = portWay(model, block, drawing);
                line(kind, `M${entry.x} ${entry.y}L${spot.x} ${spot.y}`, [`ports:${block.node.id}`, block.ref], more, past);
                dot(`ports:${block.node.id}`, entry, {name: portLabel(block.outside), full: `${Text.refName(model, `ports:${block.node.id}`)}: ${portLabel(block.outside, 99)}`, level: t('source.ports', 'Open ports')}, spot.side, plan.label, 'is-outside is-port');
            }
            const {name, full, badge, more} = brief(block);
            dot(block.ref, spot, {name, full, badge: '', level: badge || t('layerWork', 'Containers and programs')}, -spot.side, spot.room, `${more} ${block.zone === 'gate' ? 'is-gate' : ''} ${block.stored.length ? 'has-data' : ''}`);
        });
        inner.forEach((block, index) => {
            const {x, y} = plan.inner[index];
            at.set(block.ref, {x, y});
            const {name, full, badge, more} = brief(block);
            element.append(card(block.ref, {left: x - Layout.INNER.width / 2 + 4, top: y - 14, width: Layout.INNER.width - 8, height: Layout.INNER.height - 6},
                {name, full, level: badge || title, mark: node('i', 'sm-point'), more: `is-dot is-core ${more} ${block.stored.length ? 'has-data' : ''}`}));
        });
        for (const {from, to} of model.links.filter(link => link.kind === 'depends' && link.from !== link.to)) {
            const [a, b] = [at.get(`node:${from}`), at.get(`node:${to}`)];
            if (a && b) line('wait', `M${a.x} ${a.y}L${b.x} ${b.y}`, [`node:${from}`, `node:${to}`]);
        }
        if (inner.length) element.append(place(node('span', 'sm-column is-core', title), {left: plan.cx - 120, width: 240, top: plan.cy - plan.core.ry + 8}));
        return drawing;
    }

    // Film

    /** The inside of a machine seen through its lid. Denser parts are brighter; what overlaps adds up. */
    function bones() {
        const element = shape('svg', {viewBox: '0 0 1200 760', preserveAspectRatio: 'xMidYMid slice', 'aria-hidden': 'true'}, 'sm-bones');
        const row = (count, make) => Array.from({length: count}, (_, index) => make(index)).flat();
        const rect = (x, y, width, height, className = '', rx = 2) => shape('rect', {x, y, width, height, rx}, className);
        const circle = (cx, cy, r, className = '') => shape('circle', {cx, cy, r}, className);
        const path = (d, className = '') => shape('path', {d}, className);
        const disk = index => {
            const x = 44 + index * 140;
            return [rect(x, 590, 126, 146, '', 6), circle(x + 58, 655, 50), circle(x + 58, 655, 17, 'is-dense'), circle(x + 58, 655, 5, 'is-metal'),
                path(`M${x + 112} 722L${x + 72} 640`, 'is-rod'), circle(x + 112, 722, 9, 'is-dense'), rect(x + 8, 714, 72, 14, 'is-dense')];
        };
        const fan = index => {
            const x = 128 + index * 189;
            const blade = () => path(`M${x} 520Q${x + 34} 488 ${x + 14} 464Q${x - 14} 470 ${x} 520`, 'is-blade');
            return [rect(x - 68, 452, 136, 136, '', 10), circle(x, 520, 60),
                ...row(7, turn => { const part = blade(); part.setAttribute('transform', `rotate(${turn * 360 / 7} ${x} 520)`); return part; }), circle(x, 520, 16, 'is-dense')];
        };
        const cooler = index => {
            const x = 262 + index * 330;
            return [rect(x, 214, 176, 176), rect(x + 48, 262, 80, 80, 'is-dense'), ...row(20, fin => rect(x + 6 + fin * 8.4, 220, 3, 164, 'is-dense', 0)),
                ...row(3, pipe => path(`M${x + 12} ${276 + pipe * 26}H${x + 164}`, 'is-rod')), ...row(4, screw => circle(x + 10 + (screw % 2) * 156, 224 + (screw >> 1) * 156, 6, 'is-metal'))];
        };
        const memory = index => {
            const x = [196, 446, 526, 776][index >> 2] + (index % 4) * 15;
            return [rect(x, 196, 9, 214), ...row(8, chip => rect(x + 1.5, 204 + chip * 25, 6, 17, 'is-dense', 1))];
        };
        const supply = index => {
            const x = 880 + index * 146;
            return [rect(x, 36, 134, 300, '', 5), ...row(3, ring => circle(x + 40, 92 + ring * 62, 24 - ring * 3, 'is-coil')), rect(x + 78, 70, 42, 62, 'is-dense'),
                ...row(4, can => circle(x + 98, 162 + can * 34, 13, 'is-dense')), ...row(9, slit => rect(x + 12 + slit * 12.5, 306, 6, 20, '', 1))];
        };
        const slot = index => {
            const y = 44 + index * 42;
            return [rect(196, y, 470 - index * 70, 30), rect(226, y + 6, 54, 18, 'is-dense'), ...row(18, pin => rect(300 + pin * 9, y + 23, 4, 7, 'is-metal', 0)), circle(208, y + 15, 5, 'is-metal')];
        };
        element.append(rect(14, 14, 1172, 734, 'is-shell', 12), rect(24, 24, 1152, 714, 'is-shell', 6), rect(180, 30, 676, 404), ...row(8, disk), ...row(6, fan), ...row(2, cooler), ...row(16, memory), ...row(2, supply), ...row(3, slot),
            ...row(9, lane => path(`M${700 + lane * 9} 44V${150 + lane * 7}L${840 - lane * 4} ${210 + lane * 8}V430`, 'is-trace')),
            ...row(8, lane => path(`M${108 + lane * 140} 590C${108 + lane * 140} 500 ${70 + lane * 11} 480 ${70 + lane * 11} 300V${60 + lane * 6}`, 'is-cable')),
            ...row(12, screw => circle(34 + (screw % 6) * 226, screw < 6 ? 34 : 440, 5, 'is-metal')));
        return element;
    }

    /** The closed machine a reading looks through: rack units with their fronts. */
    function casing() {
        const element = node('div', 'sm-casing');
        element.setAttribute('aria-hidden', 'true');
        const rack = node('div', 'sm-rack');
        for (let unit = 0; unit < 6; unit += 1) {
            const front = node('div', `sm-unit${unit % 3 === 1 ? ' is-vent' : ''}`);
            const lamps = node('span', 'sm-lamps');
            lamps.append(node('i'), node('i'));
            front.append(lamps, ...Array.from({length: unit % 3 === 1 ? 1 : 8}, () => node('span', 'sm-bay')));
            rack.append(front);
        }
        element.append(rack);
        return element;
    }
    /** Behind the ray a strip of the inside shows. */
    function strip() {
        const element = node('div', 'sm-strip');
        element.append(bones());
        return element;
    }
    const beam = () => {
        const element = node('div', 'sm-beam');
        element.setAttribute('aria-hidden', 'true');
        return element;
    };

    /** What lines and colours mean, only for what the drawing shows. */
    function legend({shown, pasts}, preview) {
        const list = node('ul', 'sm-legend');
        list.setAttribute('aria-label', t('legend', 'What lines and colours mean'));
        const add = (kind, text) => {
            const item = node('li');
            if (['critical', 'warning'].includes(kind)) item.append(node('i', `sm-swatch is-${kind}`));
            else {
                const sample = shape('svg', {width: 30, height: 10, 'aria-hidden': 'true'});
                const group = shape('g', {}, `sm-line is-${kind === 'assumed' ? 'declared' : kind}${kind === 'past' && pasts.size === 1 ? ` is-${[...pasts][0]}` : ''}`);
                group.append(shape('path', {d: 'M1 5H29'}, 'sm-way'));
                sample.append(group);
                item.append(sample);
            }
            item.append(node('span', '', text));
            list.append(item);
        };
        if (preview) {
            add('critical', t('atLeast', 'At least affected'));
            add('warning', t('likely', 'Probably affected'));
            return list;
        }
        for (const [kind, key, fallback] of [['found', 'legend.found', 'Target found'], ['direct', 'zone.open', 'Directly open'], ['declared', 'level.declared', 'Configured'], ['assumed', 'legend.assumed', 'Assumed'],
            ['broken', 'legend.broken', 'Target is not running'], ['open', 'legend.open', 'Target not assigned'], ['past', 'legend.past', 'Past the web server'], ['wait', 'needs', 'Configured start dependency'],
            ['critical', 'legend.critical', 'Urgent'], ['warning', 'legend.warning', 'Worth a look']]) {
            if (shown.has(kind)) add(kind, t(key, fallback));
        }
        return list;
    }

    /** Only the open ports and what answers there, for narrow places. */
    const ports = (model, options) => flow(model, {...options, short: true});

    root.ServiceMapView = {views: {zones, flow, rings}, ports, casing, strip, beam, legend};
}(window));
