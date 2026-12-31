/* Draws one page of the service map: four plates with a card per block and the
   lines between them. The cards are buttons; plates and lines are decoration.
   Geometry comes from service-map-layout.js. */
(function (root) {
    'use strict';

    const NS = 'http://www.w3.org/2000/svg';
    const Model = root.ServiceMapModel;
    const Layout = root.ServiceMapLayout;
    const Text = root.ServiceMapText;
    const {node, icon} = root.DetailView;
    const {t} = Text;
    /** The numbers of some ports, each once; a long row ends in dots. */
    const numbers = ports => {
        const all = [...new Set(ports.map(port => port.port))];
        return all.length > 3 ? `${all.slice(0, 3).join(', ')} …` : all.join(', ');
    };
    const LAYERS = [['layerDomains', 'Domains and ports', 'language'], ['layerWeb', 'Web server', 'alt_route'],
        ['layerWork', 'Containers and programs', 'widgets'], ['layerData', 'Data', 'storage']];
    const LOGOS = {npm: 'nginxproxymanager', npmplus: 'nginxproxymanager', nginx: 'nginx', caddy: 'caddy', traefik: 'traefik'};
    const GLYPHS = {remote: 'dns', program: 'terminal', webserver: 'alt_route', unknown: 'help_outline'};
    // A full name up to this length fits a card in one line.
    const SHORT = 17;

    const shape = (tag, attributes, className) => {
        const element = root.document.createElementNS(NS, tag);
        for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
        if (className) element.setAttribute('class', className);
        return element;
    };
    const place = (element, box) => {
        for (const [name, value] of Object.entries(box)) element.style[name] = `${value}px`;
        return element;
    };

    function stage(count, className, {web, data, named} = {web: true, data: true}) {
        const plan = web ? Layout : Layout.direct;
        const size = plan.size(count, data);
        const element = place(node('div', `sm-stage ${className}`.trim()), size);
        element.dataset.columns = count;
        const layers = LAYERS.map((words, index) => {
            if ((index === 1 && !web) || (index === 3 && !data)) return null;
            const [key, fallback, glyph] = index || web ? words : [named ? 'layerDomains' : 'source.ports', named ? words[1] : 'Open ports', words[2]];
            const layer = node('div', 'sm-layer');
            layer.style.setProperty('--sm-open', `${plan.LEVELS[index]}px`);
            layer.style.setProperty('--sm-closed', `${Layout.CLOSED + index * 30}px`);
            layer.style.zIndex = String(LAYERS.length - index);
            const sign = place(node('div', 'sm-sign'), {width: Layout.GUTTER - 20, height: Layout.CARD - 16});
            sign.append(icon(glyph), node('span', '', t(key, fallback)));
            layer.append(place(node('div', 'sm-plate'), {top: Layout.CARD}), sign);
            element.append(layer);
            return layer;
        });
        return {element, layers, size, plan};
    }

    /** The closed stack while the server is read. */
    function waiting(count) {
        const {element} = stage(count, 'is-closed is-scanning');
        element.append(node('div', 'sm-scan'));
        return element;
    }

    function logo(item) {
        const id = item.app || LOGOS[item.proxy];
        const known = id && root.HostPlatform?.serviceAsset(id) ? root.HostPlatform.renderService(id) : null;
        if (!known) return icon(GLYPHS[item.kind] || 'inventory_2', 'sm-logo');
        known.classList.add('sm-logo');
        known.removeAttribute('role');
        known.removeAttribute('aria-label');
        known.setAttribute('aria-hidden', 'true');
        return known;
    }

    /** Consecutive columns with the same value, columns without one in between included. */
    function spans(page, key) {
        const found = [];
        page.forEach((item, column) => {
            const value = key(item);
            if (!value) return;
            if (found.at(-1)?.value === value) found.at(-1).span = column - found.at(-1).column + 1;
            else found.push({value, column, span: 1, item});
        });
        return found;
    }

    function draw(model, page, {pick, closed}) {
        const {web, data, named} = Model.levels(model, page);
        const beyond = Model.hasWeb(model); // whether there is a web server to get past
        const entries = page.some(({route}) => route);
        const {element, layers, size, plan} = stage(Math.max(page.length, 2), closed ? 'is-closed' : '', {web, data, named});
        const parts = [];
        const shown = new Set();
        const pasts = new Set(); // how grave the ways past the web server are
        const lines = shape('svg', {width: size.width, height: size.height, 'aria-hidden': 'true'}, 'sm-lines');
        lines.append(shape('path', {d: `M0 ${Layout.NETWORK}H${size.width}`}, 'sm-network-line'));

        /** One connection; `kind` is what the legend explains. */
        function line(kind, d, refs, className = '', beside = false) {
            const group = shape('g', {}, `sm-line is-${kind === 'assumed' ? 'declared' : kind} ${className}`.trim());
            group.append(shape('path', {d}, 'sm-way'));
            const [x, y] = d.slice(d.lastIndexOf('L') + 1).split(' ').map(Number);
            const tip = kind === 'wait' ? 6 : -6;
            group.append(shape('path', {d: `M${x - 5} ${y + tip}L${x} ${y}L${x + 5} ${y + tip}`}, 'sm-tip'));
            if (kind === 'found') group.append(shape('path', {d}, 'sm-pulse'));
            lines.append(group);
            parts.push({element: group, refs, beside});
            shown.add(kind === 'found' && !entries ? 'joined' : kind);
        }

        /** One block. Its words come from the server and stay text. */
        function card(level, ref, box, {name, sub = '', badge = '', mark = null, full = '', className = ''}) {
            const severity = Model.severity(model, ref);
            if (['critical', 'warning'].includes(severity)) shown.add(severity);
            const button = place(node('button', ['sm-card', severity && `is-${severity}`, className].filter(Boolean).join(' ')), box);
            button.type = 'button';
            button.dataset.ref = ref;
            const copy = node('span', 'sm-label');
            const title = node('strong');
            // Long names break where their parts meet.
            name.split(/(?<=[-_.])/).forEach((part, index) => title.append(...(index ? [root.document.createElement('wbr')] : []), part));
            copy.append(title, ...(sub ? [node('small', '', sub)] : []), ...(badge ? [node('em', '', badge)] : []));
            button.append(...(mark ? [mark] : []), copy);
            const words = full || Text.refName(model, ref);
            button.setAttribute('aria-label', [level || web || named ? t(...LAYERS[level]) : t('source.ports', 'Open ports'), words, sub !== words && sub, badge].filter(Boolean).join(', '));
            button.title = words;
            button.addEventListener('click', () => pick(ref));
            layers[level].append(button);
            parts.push({element: button, refs: [ref], card: true});
            return button;
        }
        const badge = ref => Text.badge(model, ref);

        for (const {value: ref, column, span, item: {route}} of spans(page, ({route: own}) => own && Model.domainRef(own))) {
            const [first, ...rest] = (route.domain || '').split('.');
            const whole = !rest.length || route.domain.length <= SHORT + (span - 1) * 20;
            line('found', plan.inlet(column, span), [ref]);
            card(0, ref, Layout.card(column, span), {name: whole ? route.domain || t('otherDomains', 'All others') : first,
                sub: whole ? '' : `.${rest.join('.')}`, badge: badge(ref)});
        }

        const covered = new Set(); // the columns under the block of a web server
        for (const {value: id, column, span} of spans(page, ({route}) => route?.proxy)) {
            for (let under = column; under < column + span; under++) covered.add(under);
            const box = Layout.card(column, span);
            layers[1].append(place(node('div', 'sm-server'), {...box, height: Layout.CARD}));
            const item = model.nodes.get(id);
            const name = item ? Text.webName(item) : id;
            // Over a single column a long name needs the room of the logo.
            const sign = card(1, `node:${id}`, {...box, height: Layout.SIGN}, {name, mark: item && (span > 1 || name.length <= 12) ? logo(item) : null, className: 'is-sign'});
            // Lines past the web server run between the columns: the name stands over one of them.
            if (span % 2 === 0) sign.style.paddingRight = `${Layout.COLUMN - 6}px`;
        }

        const placed = new Map();
        page.forEach(({node: id}, column) => { if (id && !placed.has(id)) placed.set(id, column); });
        const crossing = Layout.lanes(page.flatMap(({route, node: id}, column) => (route && id && placed.get(id) !== column ? [{from: column, to: placed.get(id), key: id}] : [])));
        page.forEach(({route, node: id}, column) => {
            if (!route) return;
            const ref = `route:${route.id}`;
            const box = Layout.card(column);
            const path = route.path && route.path !== '/' ? `${route.path} ` : '';
            const file = route.target?.startsWith('/') ? route.target.split('/').at(-1) : '';
            const port = file || /:(\d+)(?:\/|$)/.exec(route.target || '')?.[1];
            const open = route.kind === 'forward' && !route.to;
            card(1, ref, {left: box.left + 5, width: box.width - 10, top: Layout.SIGN, height: Layout.CARD - Layout.SIGN - 5},
                {name: route.kind === 'forward' ? `${path}→ ${port || '…'}` : `${path}${Text.targetName(model, route)}`, className: 'is-entry'});
            line('found', plan.drop(column, column, 0), [Model.domainRef(route), ref]);
            if (id) {
                // Another machine or a shared network: configured, but not seen answering here.
                const way = Text.isDown(model.nodes.get(id)) ? 'broken' : Model.certainty(model, route) === 'observed' ? 'found' : 'declared';
                line(way, plan.drop(column, placed.get(id), 1, crossing.of(id), crossing.count), [ref, `node:${id}`]);
            } else if (open) {
                line('open', plan.drop(column, column, 1), [ref]);
                card(2, ref, Layout.card(column), {name: file || route.target || Text.level(model, route), full: route.target || '', sub: badge(ref) || !route.target ? '' : Text.level(model, route), badge: badge(ref), className: 'is-open'});
            }
        });

        for (const [id, column] of placed) {
            const item = model.nodes.get(id);
            const ref = `node:${id}`;
            const down = Text.isDown(item);
            const note = badge(ref);
            // Beside a domain its other open ports would be seen nowhere.
            const open = page[column].route && item.kind !== 'webserver' ? Model.entrances(model, id).filter(port => port.scope !== 'local') : [];
            const also = open.length ? t('port', 'Port {port}', {port: numbers(open)}) : '';
            const bare = !page[column].route && Model.isBare(model, id);
            if (bare) {
                card(1, ref, Layout.card(column), {name: Text.webName(item), mark: logo(item), sub: Text.entriesNote(model, id)});
                if (item.kind === 'container') line('found', plan.drop(column, column, 1), [ref]);
            }
            if (!bare || item.kind === 'container') card(2, ref, Layout.card(column), {name: Text.nodeName(item), mark: logo(item), badge: note, className: down ? 'is-down' : item.kind === 'unknown' ? 'is-open' : '',
                sub: note ? '' : item.kind === 'container' ? (item.proxy ? t('layerWeb', 'Web server') : also || item.project || '') : also || Text.kindName(item)});
            const stored = model.mounts.get(id) || [];
            if (stored.length) {
                const names = stored.map(volume => Text.nodeName(model.nodes.get(volume)));
                const own = stored.length === 1 ? `node:${stored[0]}` : `data:${id}`;
                line('found', plan.drop(column, column, 2), [ref, own]);
                card(3, own, Layout.card(column), {name: names[0].split('/').at(-1) || names[0], full: names.join(', '),
                    sub: stored.length > 1 ? t('more', '+{count} more', {count: stored.length - 1}) : ''});
            }
            const [finding] = Model.findingsOf(model, `ports:${id}`);
            const ports = page[column].route ? [] : Model.entrances(model, id);
            if (finding && beyond) pasts.add(finding.severity);
            if (ports.length) {
                const [{port, scope, address}] = ports;
                const assumed = ports.some(item => item.assumed);
                const past = finding && beyond;
                const own = `ports:${id}`;
                const grave = finding ? `is-${finding.severity}` : '';
                // Two ports of the same reach, as a web server has them, fit the card;
                // one number over TCP and UDP is one port to the reader.
                const count = new Set(ports.map(item => item.port)).size;
                const whole = count <= 2 && (ports.length === 1 || (scope !== 'one' && ports.every(item => item.scope === scope)));
                const more = whole ? '' : t('more', '+{count} more', {count: Math.max(1, count - 1)});
                const reach = scope === 'all' ? '' : scope === 'one' ? address : t('scope.local', 'This server only');
                // A port only the server itself can use has no line from the network.
                if (scope !== 'local') line(past ? 'past' : 'found', plan.inlet(column, 1), [own], grave);
                line(past ? 'past' : item.kind === 'unknown' ? 'open' : assumed ? 'assumed' : 'found', bare ? plan.drop(column, column, 0) : plan.port(column, covered.has(column)), [own, ref], grave);
                const label = t('port', 'Port {port}', {port: whole ? numbers(ports) : port});
                const words = `${Text.refName(model, own)}: ${label}`;
                // The domains in its certificate say more than the number of the port.
                const [domain, ...others] = item.names || [];
                if (domain) card(0, own, Layout.card(column), {name: others.length ? `${domain} +${others.length}` : domain, full: item.names.join(', '),
                    sub: more ? `${label} ${more}` : reach ? `${label} · ${reach}` : label});
                else card(0, own, Layout.card(column), {name: label, full: words, sub: more || reach});
            } else if (finding) line('past', plan.past(column), [ref], `is-${finding.severity}`, true);
        }
        if (!web && !layers[0].querySelector('.sm-card')) {
            layers[0].append(place(node('p', 'sm-blank', t('noPorts', 'No open port was assigned to these containers.')), {left: Layout.GUTTER + 24, height: Layout.CARD}));
        }
        const held = model.links.filter(link => link.kind === 'depends' && (placed.has(link.from) || placed.has(link.to)));
        const inside = held.filter(link => placed.has(link.from) && placed.has(link.to));
        const elsewhere = held.length - inside.length; // start dependencies that lead to another page
        const waits = Layout.lanes(inside.map((link, key) => ({from: placed.get(link.from), to: placed.get(link.to), key})));
        for (const [key, link] of inside.entries()) {
            line('wait', plan.wait(placed.get(link.from), placed.get(link.to), waits.of(key), waits.count), [`node:${link.from}`, `node:${link.to}`]);
        }
        const network = node('div', 'sm-network');
        network.append(icon('public'), node('span', '', t('network', 'Network')));
        element.append(lines, network);

        /** Lights up what belongs to the choice; `failed` holds the blocks a played-through failure certainly takes along. */
        function update({selected = null, lit = null, failed = null}) {
            for (const {element: part, refs, card: block, beside} of parts) {
                // A failure takes nothing along on the way past the web server.
                const on = !lit || (refs.every(ref => lit.has(ref)) && !(failed && beside));
                part.classList.toggle('is-dim', !on);
                const certain = Boolean(failed) && refs.every(ref => failed.has(ref));
                part.classList.toggle('is-failed', on && certain);
                part.classList.toggle('is-likely', Boolean(failed) && on && !certain);
                part.classList.toggle('is-trail', Boolean(selected) && on && !failed);
                if (block) part.setAttribute('aria-pressed', String(refs[0] === selected));
            }
        }
        return {element, shown, pasts, elsewhere, update, open: () => element.classList.remove('is-closed')};
    }

    /** What lines and colours mean, only for what the page shows. */
    function legend({shown, pasts, elsewhere}, preview) {
        const list = node('ul', 'sm-legend');
        list.setAttribute('aria-label', t('legend', 'What lines and colours mean'));
        const add = (kind, text) => {
            const item = node('li');
            if (['critical', 'warning'].includes(kind)) item.append(node('i', `sm-swatch is-${kind}`));
            else {
                const sample = shape('svg', {width: 30, height: 10, 'aria-hidden': 'true'});
                const group = shape('g', {}, `sm-line is-${{joined: 'found', assumed: 'declared'}[kind] || kind}${kind === 'past' && pasts.size === 1 ? ` is-${[...pasts][0]}` : ''}`);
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
        for (const [kind, key, fallback] of [['found', 'legend.found', 'Target found'], ['joined', 'legend.joined', 'Belongs together'], ['declared', 'level.declared', 'Configured'], ['assumed', 'legend.assumed', 'Assumed'], ['broken', 'legend.broken', 'Target is not running'],
            ['open', 'legend.open', 'Target not assigned'], ['past', 'legend.past', 'Past the web server'], ['wait', 'needs', 'Configured start dependency'],
            ['critical', 'legend.critical', 'Urgent'], ['warning', 'legend.warning', 'Worth a look']]) {
            if (shown.has(kind)) add(kind, t(key, fallback));
        }
        if (elsewhere) add('wait', t('elsewhere', 'Start dependencies to other parts: {count}', {count: elsewhere}));
        return list;
    }

    root.ServiceMapView = {waiting, draw, legend};
}(window));
