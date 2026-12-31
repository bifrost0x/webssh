/* Service map of one server: what the scan found, ordered for the page.
   Pure functions, no DOM. Exported for tests.

   A block of the map is named by a reference: "node:<id>", "route:<id>",
   "domain:<web server> <name>" or "data:<id of the container>". */
(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root?.document) root.ServiceMapModel = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    const SEVERITY = {critical: 3, warning: 2, info: 1};
    const list = value => (Array.isArray(value) ? value : []);
    const byText = (a, b) => a.localeCompare(b, undefined, {numeric: true});
    const domainRef = route => `domain:${route.proxy} ${route.domain}`;
    const worst = findings => findings.reduce((most, item) => (SEVERITY[item.severity] > (SEVERITY[most] || 0) ? item.severity : most), '');

    /** The answer of the server with lookups. Unknown references are left out. */
    function read(map) {
        const nodes = new Map(list(map?.nodes).map(node => [node.id, node]));
        const routes = list(map?.routes).map(route => ({...route, to: nodes.has(route.to) ? route.to : ''}));
        const links = list(map?.links).filter(link => nodes.has(link.from) && nodes.has(link.to));
        const findings = list(map?.findings).slice()
            .sort((a, b) => (SEVERITY[b.severity] || 0) - (SEVERITY[a.severity] || 0));
        const mounts = new Map();
        for (const link of links.filter(item => item.kind === 'mount')) {
            const held = mounts.get(link.from) || [];
            if (!held.includes(link.to)) held.push(link.to);
            mounts.set(link.from, held);
        }
        return {map, nodes, routes, links, findings, mounts, ports: list(map?.ports), sources: list(map?.sources)};
    }

    const WIDTH = {all: 0, one: 1, local: 2};
    const doors = new WeakMap();
    /** The open ports of a container or program, the widest open first and each once. */
    function entrances(model, id) {
        // Asked for many times while the map is laid out.
        if (!doors.has(model.ports)) doors.set(model.ports, new Map());
        const known = doors.get(model.ports);
        if (!known.has(id)) {
            const seen = new Set();
            known.set(id, model.ports.filter(port => port.node === id)
                .sort((a, b) => WIDTH[a.scope] - WIDTH[b.scope] || byText(a.protocol, b.protocol) || a.port - b.port)
                .filter(port => !seen.has(`${port.port}/${port.protocol}`) && seen.add(`${port.port}/${port.protocol}`)));
        }
        return known.get(id);
    }

    /** Whether a web server was found on the server itself. */
    const hasWeb = model => model.routes.length > 0 || [...model.nodes.values()].some(node => node.kind === 'webserver' || node.proxy);

    /** A web server whose entries are not known: it stands in the level of the web servers itself. */
    const isBare = (model, id) => {
        const node = model.nodes.get(id);
        return Boolean(node) && (node.kind === 'webserver' || Boolean(node.proxy)) && !model.routes.some(route => route.proxy === id);
    };
    // Findings about a port that is open to others.
    const OPEN = ['data_port_open', 'engine_open', 'around_webserver'];

    /** The findings about one block. An entry shares those of its target, which is where a request ends. */
    function findingsOf(model, ref) {
        const [kind, id] = split(ref);
        if (kind === 'node') return model.findings.filter(item => item.node === id);
        if (kind === 'ports') return model.findings.filter(item => item.node === id && OPEN.includes(item.code));
        if (kind === 'route') {
            // One certificate serves every path of a domain; its finding names one of them.
            const own = model.routes.find(route => route.id === id);
            const same = other => own?.cert && other?.cert && domainRef(own) === domainRef(other) && JSON.stringify(own.cert) === JSON.stringify(other.cert);
            return model.findings.filter(item => item.route === id
                || (String(item.code).startsWith('cert_') && same(model.routes.find(route => route.id === item.route))));
        }
        if (kind === 'domain') {
            const own = new Set(model.routes.filter(route => domainRef(route) === ref).map(route => route.id));
            return model.findings.filter(item => own.has(item.route));
        }
        return [];
    }

    function split(ref) {
        const cut = String(ref).indexOf(':');
        return [ref.slice(0, cut), ref.slice(cut + 1)];
    }

    const severity = (model, ref) => worst(findingsOf(model, ref));

    /** What a finding is about: the block to show for it. */
    const subject = finding => (finding.node ? `node:${finding.node}` : `route:${finding.route}`);

    /** Joins what `links` connect; returns the groups in the order of `ids`. */
    function joined(ids, links) {
        const of = new Map(ids.map(id => [id, [id]]));
        for (const [a, b] of links) {
            const [one, other] = [of.get(a), of.get(b)];
            if (!one || !other || one === other) continue;
            one.push(...other);
            other.forEach(id => of.set(id, one));
        }
        return [...new Set(of.values())];
    }

    /**
     * The blocks no entry leads to. Projects stay together, and in them what
     * needs each other; in front stands what is open, followed by what it
     * needs. Web servers come first, programs of the server after containers.
     */
    function remaining(model, reached, rank) {
        const order = ['webserver', 'container', 'program', 'unknown'];
        const nodes = [...model.nodes.values()].filter(({id, kind}) => !reached.has(id)
            && (kind === 'container' || (kind === 'webserver' ? isBare(model, id) : order.includes(kind) && entrances(model, id).length)));
        const ids = nodes.map(node => node.id);
        const needs = [...model.links.filter(link => link.kind === 'depends').map(link => [link.from, link.to]),
            ...nodes.flatMap(node => list(node.shares).map(other => [node.id, other]))];
        const projects = new Map();
        for (const {id, project} of nodes) if (project) projects.set(project, [...(projects.get(project) || []), id]);
        const same = [...projects.values()].flatMap(([first, ...others]) => others.map(other => [first, other]));

        const known = id => model.nodes.get(id);
        const isClosed = id => (known(id).kind === 'container' ? !entrances(model, id).length : !entrances(model, id).some(port => port.scope !== 'local'));
        const byPlace = (a, b) => b.rank - a.rank || a.kind - b.kind || Number(a.closed) - Number(b.closed) || byText(a.name, b.name);
        const describe = items => ({items, rank: rank(items.map(id => `node:${id}`)), kind: Math.min(...items.map(id => order.indexOf(known(id).kind))),
            closed: items.every(isClosed), name: known(items[0]).project || known(items[0]).name || ''});
        const single = id => ({id, ...describe([id]), name: known(id).name || ''});
        /** Every block is followed by what it needs. */
        const chain = part => {
            const placed = new Set();
            const follow = id => {
                if (!part.includes(id) || placed.has(id)) return;
                placed.add(id);
                needs.filter(([from]) => from === id).forEach(([, to]) => follow(to));
            };
            const asked = new Set(needs.map(([, to]) => to));
            part.map(single).sort((a, b) => Number(a.closed) - Number(b.closed) || Number(asked.has(a.id)) - Number(asked.has(b.id)) || byText(a.name, b.name)).forEach(({id}) => follow(id));
            return [...placed];
        };
        return joined(ids, [...needs, ...same]).map(group => {
            const parts = joined(group, needs).map(chain).map(describe).sort(byPlace)
                .map(({items}) => items.map(node => ({route: null, node})));
            const all = parts.flat();
            return {...describe(all.map(({node}) => node)), key: `node:${all[0].node}`, items: all, parts};
        }).sort(byPlace);
    }

    /**
     * The columns of the map: one per entry of a web server, then one per
     * block no entry leads to. Columns with something to act on come first,
     * the entries of one domain stay side by side and what their targets need
     * stands next to them.
     */
    function columns(model) {
        // A mere remark tears nothing out of its place.
        const rank = refs => Math.max(0, ...refs.map(ref => SEVERITY[severity(model, ref)] || 0).map(value => (value > SEVERITY.info ? value : 0)));
        const groups = new Map();
        for (const route of model.routes) {
            const key = domainRef(route);
            groups.set(key, [...(groups.get(key) || []), {route, node: route.to}]);
        }
        const reached = new Set(model.routes.map(route => route.to));
        const beside = node => {
            const near = model.links.filter(link => link.kind === 'depends' && link.from === node).map(link => link.to);
            return [...near, ...list(model.nodes.get(node)?.shares)].filter(id => {
                const other = model.nodes.get(id);
                return other?.kind === 'container' && !other.proxy && !reached.has(id) && reached.add(id);
            }).flatMap(id => [id, ...beside(id)]);
        };
        const sorted = [...groups].map(([key, own]) => {
            const items = own.sort((a, b) => byText(a.node, b.node) || byText(a.route.path, b.route.path));
            return {key, items: [...items, ...items.flatMap(item => beside(item.node)).map(node => ({route: null, node}))]};
        }).map(({key, items}) => ({
            key, items,
            rank: rank(items.flatMap(item => [...(item.route ? [`route:${item.route.id}`] : []), ...(item.node ? [`node:${item.node}`] : [])])),
            name: items[0].route.domain,
        })).sort((a, b) => b.rank - a.rank || Number(!a.name) - Number(!b.name) || byText(a.name, b.name));
        return [...sorted, ...remaining(model, reached, rank)];
    }

    /** A web server stands between the network and what it serves. */
    const isGate = node => node.kind === 'webserver' || Boolean(node.proxy);

    /** A container with a web server inside that nothing outside can reach is a helper, not a way in. */
    const isHidden = (model, node, outside) => node.kind === 'container' && isBare(model, node.id) && !outside.length && portsRead(model)
        && !node.net_of && !list(node.shares).length && !list(node.networks).includes('host');

    /**
     * Every block with its place, in the order of the columns:
     *   gate    a web server
     *   behind  an entry of a web server leads here
     *   open    others reach it at a port of its own
     *   inside  nothing that was read leads here from outside
     *   machine a container or virtual machine of a Proxmox host
     * A container in the network of another one is reached where that one is; `via` names it.
     * An entry without a known target is a block of its own and stands behind.
     */
    function blocks(model) {
        const found = [];
        const seen = new Set();
        const add = (node, routes) => {
            if (!node || seen.has(node.id)) return;
            seen.add(node.id);
            const ports = entrances(model, node.id);
            const outside = ports.filter(port => port.scope !== 'local');
            found.push({ref: `node:${node.id}`, node, routes, outside, local: ports.filter(port => port.scope === 'local'), stored: model.mounts.get(node.id) || [],
                zone: node.kind === 'machine' ? 'machine' : isGate(node) && !isHidden(model, node, outside) ? 'gate' : routes.length ? 'behind' : outside.length ? 'open' : 'inside'});
        };
        const items = columns(model).flatMap(group => group.items);
        const known = id => model.nodes.get(id);
        const leading = id => items.filter(({route}) => route?.to === id).map(({route}) => route);
        for (const {route, node} of items) {
            if (route && !route.to) found.push({ref: `route:${route.id}`, node: null, routes: [route], outside: [], local: [], stored: [], zone: 'behind'});
            else add(known(node), leading(node));
        }
        // A web server of the system with entries has no column of its own.
        for (const node of model.nodes.values()) if (isGate(node)) add(node, leading(node.id));
        for (const node of model.nodes.values()) if (node.kind === 'machine') add(node, leading(node.id));
        const of = new Map(found.filter(({node}) => node).map(block => [block.node.id, block]));
        const reached = ({routes, outside}) => routes.length > 0 || outside.length > 0;
        for (const block of found.filter(({node, zone}) => node && zone === 'inside')) {
            const others = [block.node.net_of, ...list(block.node.shares)].map(id => of.get(id)).filter(other => other && reached(other));
            if (others.length) Object.assign(block, {via: others[0].node.id, zone: others.some(({routes}) => routes.length) ? 'behind' : 'open'});
        }
        // What everything comes through stands first, the machines with systems of their own last.
        const last = {gate: 0, machine: 2};
        return found.sort((a, b) => (last[a.zone] ?? 1) - (last[b.zone] ?? 1));
    }

    /** What a block waits for at its start and that nothing else needs, to stand below it. */
    function owned(model, all) {
        const of = new Map(all.filter(({node}) => node).map(block => [block.node.id, block]));
        const waits = model.links.filter(link => link.kind === 'depends' && link.from !== link.to && of.has(link.from) && of.has(link.to));
        const users = new Map();
        for (const {from, to} of waits) users.set(to, new Set([...(users.get(to) || []), from]));
        const below = new Map();
        for (const [to, from] of users) if (from.size === 1 && of.get(to).zone === 'inside') below.set(to, [...from][0]);
        // Blocks that wait for each other have no top.
        for (const id of [...below.keys()]) {
            const way = new Set([id]);
            for (let at = below.get(id); at; at = below.get(at)) {
                if (way.has(at)) { below.delete(id); break; }
                way.add(at);
            }
        }
        return below;
    }

    /**
     * What fails without a node. Certain: the containers that mount it or use
     * its network, and the entries that lead there. Likely: what names it as
     * a start dependency, which says nothing about later, and entries whose
     * target is only inferred. A web server is
     * left out there, since it goes on serving the rest, and so is a job that
     * has done its work. Entries that cannot be assigned are counted apart,
     * and so are those a second running target serves for the same requests.
     */
    function affected(model, id) {
        const nodes = new Set([id]);
        const spread = set => {
            for (const link of model.links) if (link.kind === 'mount' && set.has(link.to)) set.add(link.from);
            for (const node of model.nodes.values()) if (set.has(node.net_of)) set.add(node.id);
            return set;
        };
        spread(nodes);
        const all = new Set(nodes);
        for (let size = 0; size !== all.size;) {
            size = all.size;
            for (const link of model.links) {
                const on = model.nodes.get(link.to);
                const done = link.once && on.state === 'exited' && !on.exit_code;
                if (link.kind === 'depends' && all.has(link.to) && !done && !model.nodes.get(link.from).proxy) all.add(link.from);
            }
            spread(all);
        }
        const serves = (route, set) => set.has(route.to) || set.has(route.proxy);
        const entry = route => [route.proxy, route.domain, route.path, Boolean(route.tls)].join('\n');
        // The state of a machine is only known when its Proxmox host could tell.
        const runs = node => (node.kind === 'machine' ? node.state !== 'stopped' : node.kind !== 'container' || node.state === 'running');
        const outside = set => new Set(model.routes
            .filter(route => route.to && !route.conditional && !serves(route, set) && runs(model.nodes.get(route.to))).map(entry));
        const [beyondCertain, beyondAll] = [outside(nodes), outside(all)];
        const spared = (route, elsewhere) => !route.conditional && elsewhere.has(entry(route));
        const hit = model.routes.filter(route => serves(route, all));
        const kept = hit.filter(route => !spared(route, beyondAll));
        // An entry ends in a network several containers share: which of them answers was not read.
        const inside = new Set([...all].map(node => model.nodes.get(node)?.net_of).filter(Boolean));
        const open = route => route.kind === 'forward' && !serves(route, all) && (!route.to || inside.has(route.to));
        // The owner of a socket's directory is a good guess at who listens there, no more.
        const sure = route => nodes.has(route.proxy) || (nodes.has(route.to) && !route.inferred);
        const certain = kept.filter(route => sure(route) && !spared(route, beyondCertain));
        const likely = {nodes: new Set([...all].filter(node => !nodes.has(node))), routes: kept.filter(route => !certain.includes(route))};
        nodes.delete(id);
        return {nodes, routes: certain, likely, spared: hit.length - kept.length, unresolved: model.routes.filter(open).length};
    }

    /** A container and what it stores stand and fall together on the map. */
    function withStorage(model, refs) {
        for (const [holder, held] of model.mounts) {
            if (refs.has(`node:${holder}`)) held.forEach(id => refs.add(`data:${holder}`).add(`node:${id}`));
        }
        return refs;
    }

    /** The blocks a failure takes with it. */
    function fallen(model, id, {nodes, routes, likely}) {
        const refs = new Set([id, ...nodes, ...likely.nodes].map(other => `node:${other}`));
        for (const other of [id, ...nodes, ...likely.nodes]) refs.add(`ports:${other}`);
        for (const route of [...routes, ...likely.routes]) refs.add(`route:${route.id}`).add(domainRef(route));
        return refs;
    }

    /** The blocks on the way of a reference, itself included. */
    function trail(model, ref) {
        const [kind, id] = split(ref);
        const refs = new Set([ref]);
        const addRoute = route => {
            refs.add(`route:${route.id}`).add(domainRef(route));
            if (route.to) refs.add(`node:${route.to}`).add(`data:${route.to}`);
        };
        for (const route of model.routes) {
            if (kind === 'route' ? route.id === id : kind === 'domain' ? domainRef(route) === ref
                : route.to === id || (kind === 'node' && route.proxy === id)) addRoute(route);
        }
        if (kind === 'node') {
            refs.add(`data:${id}`);
            for (const [holder, held] of model.mounts) if (held.includes(id)) refs.add(`node:${holder}`).add(`data:${holder}`);
        }
        if (kind === 'node') refs.add(`ports:${id}`);
        if (kind === 'data' || kind === 'ports') refs.add(`node:${id}`);
        // What a block waits for at the start belongs to it, and what waits for the chosen one.
        const waits = model.links.filter(link => link.kind === 'depends');
        const first = waits.filter(link => kind === 'node' && link.to === id).map(link => `node:${link.from}`);
        for (let size = 0; size !== refs.size;) {
            size = refs.size;
            for (const link of waits) if (refs.has(`node:${link.from}`)) refs.add(`node:${link.to}`);
        }
        first.forEach(other => refs.add(other));
        withStorage(model, refs);
        // The web server is on the way; what it stores and needs itself is not.
        for (const route of model.routes) if (refs.has(`route:${route.id}`)) refs.add(`node:${route.proxy}`);
        return refs;
    }

    /** Sources that were not read to the end, with what is missing. */
    const gaps = model => model.sources.filter(source => !['ok', 'absent'].includes(source.status) || list(source.notes).length);

    const portsRead = model => model.sources.some(source => source.kind === 'ports' && source.status === 'ok');
    /**
     * Whether every way in is known: all was read, every entry has its target,
     * and no container uses the network of the host without a port to show for it.
     */
    const complete = model => portsRead(model) && !gaps(model).length && !model.routes.some(route => route.kind === 'forward' && !route.to)
        && ![...model.nodes.values()].some(node => node.state === 'running' && list(node.networks).includes('host') && !entrances(model, node.id).length);
    /** Ports others can use that belong to no block, such as those of programs that only use UDP; each once. */
    const loose = model => [...new Map(model.ports.filter(port => !port.node && port.scope !== 'local')
        .sort((a, b) => a.port - b.port || byText(a.protocol, b.protocol)).map(port => [`${port.port}/${port.protocol}`, port])).values()];

    /** How sure the way of an entry is: observed, declared, ambiguous or unreadable. */
    function certainty(model, route) {
        if (route.kind !== 'forward') return 'declared';
        const to = model.nodes.get(route.to);
        // Behind a shared network it was not read which container answers.
        if (to) return route.inferred || ['remote', 'machine'].includes(to.kind) || list(to.shares).length ? 'declared' : 'observed';
        if (['several', 'competing', 'shared_network'].includes(route.reason)) return 'ambiguous';
        return route.target ? 'declared' : 'unreadable';
    }

    return {read, split, domainRef, entrances, hasWeb, isBare, findingsOf, severity, subject, columns, isGate, blocks, owned, affected, fallen, trail, gaps, portsRead, complete, loose, certainty};
}));
