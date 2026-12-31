const assert = require('node:assert/strict');
const test = require('node:test');
const Model = require('../../static/js/service-map-model.js');

// Answers recorded from the servers in tests/lab/servicemap.
const load = name => Model.read(structuredClone(require(`./fixtures/service-map/${name}.json`)));
const byName = (model, name) => [...model.nodes.values()].find(node => node.name === name).id;
// No block may be missing or stand twice, whatever view draws it.
function complete(model, name) {
    const blocks = Model.blocks(model);
    const refs = blocks.map(block => block.ref);
    assert.equal(new Set(refs).size, refs.length, `${name}: a block stands twice`);
    assert.deepEqual(blocks.flatMap(block => block.routes.map(item => item.id)).sort(), model.routes.map(item => item.id).sort(), `${name}: entries`);
    for (const node of model.nodes.values()) {
        if (node.kind === 'container') assert.ok(refs.includes(`node:${node.id}`), `${name}: ${node.name}`);
    }
    const placed = new Set(blocks.flatMap(block => [...block.outside, ...block.local].map(port => `${block.node.id} ${port.port}`)));
    for (const port of model.ports) if (port.node) assert.ok(placed.has(`${port.node} ${port.port}`), `${name}: port ${port.port} of ${port.node}`);
    // What stands below another block leads to a top.
    const below = Model.owned(model, blocks);
    for (const id of below.keys()) {
        let steps = 0;
        for (let at = id; at; at = below.get(at)) assert.ok((steps += 1) <= blocks.length, `${name}: ${id} has no top`);
    }
    return blocks;
}
const route = (model, domain, path = '/') => model.routes.find(item => item.domain === domain && item.path === path);

test('an entry is only as certain as what was found', () => {
    const model = load('web-01');
    assert.equal(Model.certainty(model, route(model, 'blog.lab.test')), 'observed');
    assert.equal(Model.certainty(model, route(model, 'twice.lab.test')), 'ambiguous');
    assert.equal(Model.certainty(model, route(model, 'stage.lab.test')), 'unreadable');
    // The target was read; nothing listens there.
    assert.equal(Model.certainty(model, route(model, 'wiki.lab.test')), 'declared');
    assert.equal(Model.certainty(model, route(model, 'status.lab.test')), 'declared');
    const edge = load('edge-01');
    assert.equal(Model.certainty(edge, route(edge, 'nas.lab.test')), 'declared', 'another machine is not observed');
});

test('findings come worst first and belong to their blocks', () => {
    const model = load('docker-01');
    assert.deepEqual(model.findings.map(item => item.severity), ['critical', 'critical', 'warning']);
    const db = `node:${byName(model, 'nextcloud-db')}`;
    assert.equal(Model.severity(model, db), 'critical');
    assert.equal(Model.severity(model, Model.domainRef(route(model, 'docs.lab.test'))), 'critical');
    assert.equal(Model.severity(model, Model.domainRef(route(model, 'cloud.lab.test'))), '');
    assert.equal(Model.subject(model.findings.find(item => item.code === 'data_port_open')), db);
});

test('every entry, every container and every open port has exactly one place', () => {
    for (const name of ['docker-01', 'web-01', 'web-01-guest', 'edge-01', 'host-apache', 'host-caddy']) complete(load(name), name);
});

test('a web server on the host has a place when none of its entries could be read', () => {
    const model = load('web-01');
    const [web] = [...model.nodes.values()].filter(node => node.kind === 'webserver');
    const listed = () => Model.columns(model).flatMap(group => group.items).filter(item => !item.route && item.node === web.id).length;
    assert.equal(listed(), 0, 'it stands in its own level with its entries');
    model.routes = [];
    assert.equal(listed(), 1);
});

test('the zones follow what others can reach', () => {
    const model = load('docker-01');
    const zone = name => Model.blocks(model).find(block => block.node?.name === name).zone;
    assert.equal(zone('npm'), 'gate');
    assert.equal(zone('nextcloud'), 'behind');
    assert.equal(zone('nextcloud-db'), 'open', 'published on all addresses');
    assert.equal(zone('nextcloud-redis'), 'inside');
    // Reachable through a domain and past the web server as well: the port is kept.
    const grafana = Model.blocks(model).find(block => block.node?.name === 'grafana');
    assert.deepEqual([grafana.zone, grafana.outside.map(port => port.port)], ['behind', [3000]]);
    assert.equal(Model.blocks(model)[0].zone, 'gate', 'what everything comes through stands first');
    const local = Model.read({nodes: [{id: 'a', kind: 'program', name: 'a'}], ports: [{protocol: 'tcp', address: '127.0.0.1', port: 9, scope: 'local', node: 'a'}]});
    assert.equal(Model.blocks(local)[0].zone, 'inside', 'a local port lets nobody in');
});

test('what only one block needs stands below it', () => {
    const model = load('docker-01');
    const below = Model.owned(model, Model.blocks(model));
    assert.equal(below.get(byName(model, 'nextcloud-redis')), byName(model, 'nextcloud'));
    assert.equal(below.has(byName(model, 'nextcloud-db')), false, 'others reach it, so it keeps a row with its port');
    const shared = Model.read({nodes: ['a', 'b', 'db'].map(id => ({id, kind: 'container', name: id})), links: ['a', 'b'].map(from => ({from, to: 'db', kind: 'depends'}))});
    assert.equal(Model.owned(shared, Model.blocks(shared)).size, 0, 'two need it');
});

test('a failure takes along what is known to need the block and nothing else', () => {
    const model = load('docker-01');
    const db = Model.affected(model, byName(model, 'nextcloud-db'));
    assert.deepEqual([db.nodes.size, db.routes.length], [0, 0], 'a start dependency is no certainty');
    assert.deepEqual([...db.likely.nodes].map(id => model.nodes.get(id).name), ['nextcloud']);
    assert.deepEqual(db.likely.routes.map(item => item.domain), ['cloud.lab.test']);
    const files = Model.affected(model, byName(model, 'nextcloud_files'));
    assert.deepEqual(files.routes.map(item => item.domain), ['cloud.lab.test'], 'mounted data is');
    const proxy = Model.affected(model, byName(model, 'npm'));
    assert.equal(proxy.routes.length, model.routes.length);
    const lit = Model.fallen(model, byName(model, 'nextcloud-db'), db);
    assert.ok(lit.has(Model.domainRef(route(model, 'cloud.lab.test'))));
    assert.ok(!lit.has(Model.domainRef(route(model, 'media.lab.test'))));
});

test('unclear entries are counted, not hidden, and a second target spares an entry', () => {
    const web = load('web-01');
    assert.equal(Model.affected(web, [...web.nodes.values()].find(node => node.kind === 'container').id).unresolved, 4);
    const map = {
        nodes: [{id: 'w', kind: 'webserver', proxy: 'nginx'}, {id: 'a', kind: 'container', name: 'a', state: 'running'}, {id: 'b', kind: 'container', name: 'b', state: 'running'}],
        routes: ['a', 'b'].map(to => ({id: to, proxy: 'w', kind: 'forward', domain: 'x.test', path: '/', to})),
    };
    const {routes, spared} = Model.affected(Model.read(map), 'a');
    assert.equal(routes.length, 0);
    assert.equal(spared, 1);
});

test('a start dependency does not take a web server or a finished job along', () => {
    const box = (id, more = {}) => ({id, kind: 'container', name: id, state: 'running', ...more});
    const to = (domain, node) => ({id: domain, proxy: 'w', kind: 'forward', domain, path: '/', to: node});
    const model = Model.read({
        nodes: [box('w', {proxy: 'nginx'}), box('a'), box('b'), box('job', {state: 'exited'}), box('db', {state: 'exited', exit_code: 0})],
        links: [['w', 'a'], ['b', 'job', true], ['b', 'db']].map(([from, end, once]) => ({from, to: end, kind: 'depends', once})),
        routes: [to('a.test', 'a'), to('b.test', 'b')],
    });
    assert.deepEqual(Model.affected(model, 'a').routes.map(item => item.domain), ['a.test']);
    assert.equal(Model.affected(model, 'a').likely.routes.length, 0);
    assert.equal(Model.affected(model, 'job').likely.nodes.size, 0);
    assert.deepEqual(Model.affected(model, 'db').likely.routes.map(item => item.domain), ['b.test']);
});

test('only a running target for the same requests spares an entry', () => {
    const affected = (change, links = []) => {
        const map = {
            nodes: [{id: 'w', kind: 'webserver', proxy: 'nginx'}, ...['a', 'b'].map(id => ({id, kind: 'container', name: id, state: 'running'}))],
            routes: ['a', 'b'].map(to => ({id: to, proxy: 'w', kind: 'forward', domain: 'x.test', path: '/', to})), links,
        };
        change(map);
        const {routes, likely, spared} = Model.affected(Model.read(map), 'a');
        return [routes.length, likely.routes.length, spared];
    };
    assert.deepEqual(affected(() => {}), [0, 0, 1]);
    assert.deepEqual(affected(map => { map.nodes[2].state = 'exited'; }), [1, 0, 0]);
    assert.deepEqual(affected(map => { map.routes[0].conditional = true; }), [1, 0, 0]);
    assert.deepEqual(affected(map => { map.routes[1].conditional = true; }), [1, 0, 0]);
    assert.deepEqual(affected(map => { map.routes[0].tls = true; }), [1, 0, 0]);
    // The other target only waits for this one at the start.
    assert.deepEqual(affected(() => {}, [{from: 'b', to: 'a', kind: 'depends'}]), [0, 2, 0]);
});

test('every path of a domain shows what is wrong with its certificate', () => {
    const cert = {status: 'ok', not_after: 1, issuer: 'Lab CA'};
    const route = (id, path, more = {}) => ({id, proxy: 'w', kind: 'static', domain: 'x.test', path, tls: true, cert: {...cert}, ...more});
    const model = Model.read({
        nodes: [{id: 'w', kind: 'webserver', proxy: 'nginx'}],
        routes: [route('one', '/'), route('two', '/api'), route('three', '/new', {cert: {...cert, not_after: 2}}), route('four', '/', {domain: 'y.test'})],
        findings: [{code: 'cert_expired', severity: 'critical', route: 'one'}, {code: 'competing', severity: 'warning', route: 'one'}],
    });
    const codes = id => Model.findingsOf(model, `route:${id}`).map(item => item.code);
    assert.deepEqual(['one', 'two', 'three', 'four'].map(codes), [['cert_expired', 'competing'], ['cert_expired'], [], []]);
    assert.equal(Model.findingsOf(model, 'domain:w x.test').length, 2);
});

test('a shared network falls with its owner, not with a guest', () => {
    const box = (id, more = {}) => ({id, kind: 'container', name: id, state: 'running', ...more});
    const model = Model.read({
        nodes: [box('w', {proxy: 'nginx'}), box('vpn', {shares: ['one', 'two']}), box('one', {net_of: 'vpn', shares: ['vpn', 'two']}), box('two', {net_of: 'vpn', shares: ['vpn', 'one']})],
        routes: ['one', 'two'].map(name => ({id: name, proxy: 'w', kind: 'forward', domain: `${name}.test`, path: '/', to: 'vpn'})),
    });
    const owner = Model.affected(model, 'vpn');
    assert.deepEqual([[...owner.nodes], owner.routes.length, owner.unresolved], [['one', 'two'], 2, 0]);
    const guest = Model.affected(model, 'one');
    assert.deepEqual([guest.nodes.size, guest.routes.length, guest.likely.routes.length, guest.unresolved], [0, 0, 0, 2]);
    assert.equal(Model.certainty(model, model.routes[0]), 'declared');
});

test('circular dependencies and missing parts do not stop the page', () => {
    const map = {
        nodes: [{id: 'a', kind: 'container', name: 'a'}, {id: 'b', kind: 'container', name: 'b'}],
        links: [{from: 'a', to: 'b', kind: 'depends'}, {from: 'b', to: 'a', kind: 'depends'}, {from: 'a', to: 'gone', kind: 'mount'}],
        routes: [{id: 'r', proxy: 'a', kind: 'forward', domain: '', path: '/', to: 'gone'}],
    };
    const model = Model.read(map);
    assert.equal(model.routes[0].to, '');
    assert.equal(model.links.length, 2);
    assert.deepEqual([...Model.affected(model, 'a').likely.nodes], ['b']);
    assert.equal(complete(model, 'circle').length, 3, 'both containers and the entry whose target is gone');
    assert.deepEqual(Model.blocks(Model.read({})), []);
    assert.deepEqual(Model.blocks(Model.read(null)), []);
});

test('a container in the network of another one stands where that one is reached', () => {
    const box = (id, more = {}) => ({id, kind: 'container', name: id, state: 'running', ...more});
    const port = {port: 8080, protocol: 'tcp', scope: 'all', address: '0.0.0.0', node: 'vpn'};
    const nodes = [box('vpn', {shares: ['app']}), box('app', {net_of: 'vpn', shares: ['vpn']}), box('db')];
    const zones = map => Object.fromEntries(Model.blocks(Model.read(map)).map(block => [block.node.id, [block.zone, block.via || '']]));
    assert.deepEqual(zones({nodes, ports: [port]}), {vpn: ['open', ''], app: ['open', 'vpn'], db: ['inside', '']});
    const routes = [{id: 'r', proxy: 'w', kind: 'forward', domain: 'x.test', path: '/', to: 'vpn'}];
    assert.deepEqual(zones({nodes: [...nodes, {id: 'w', kind: 'webserver', proxy: 'nginx'}], routes}).app, ['behind', 'vpn']);
    assert.deepEqual(zones({nodes}).app, ['inside', '']);
});

test('a web server in a container nobody can reach is no way in', () => {
    const nodes = [{id: 'n', kind: 'container', name: 'n', proxy: 'nginx', state: 'running'}];
    const zone = map => Model.blocks(Model.read({nodes, ...map})).find(block => block.node.id === 'n').zone;
    const sources = [{kind: 'ports', status: 'ok'}];
    assert.equal(zone({sources}), 'inside');
    assert.equal(zone({}), 'gate', 'without the ports nobody knows');
    assert.equal(zone({sources, ports: [{port: 80, protocol: 'tcp', scope: 'all', node: 'n'}]}), 'gate');
    assert.equal(zone({sources, routes: [{id: 'r', proxy: 'n', kind: 'forward', domain: 'x.test', path: '/'}]}), 'gate');
    const outer = {id: 'o', kind: 'webserver', proxy: 'caddy'};
    assert.equal(zone({sources, nodes: [...nodes, outer], routes: [{id: 'r', proxy: 'o', kind: 'forward', domain: 'x.test', path: '/', to: 'n'}]}), 'behind');
});

test('ports without a block are named once', () => {
    const port = (number, protocol, scope, node) => ({port: number, protocol, scope, node, address: 'x'});
    const model = Model.read({nodes: [{id: 'a', kind: 'program'}], ports: [port(51820, 'udp', 'all'), port(51820, 'udp', 'one'), port(22, 'tcp', 'all', 'a'), port(323, 'udp', 'local'), port(53, 'udp', 'all')]});
    assert.deepEqual(Model.loose(model).map(item => `${item.port}/${item.protocol}`), ['53/udp', '51820/udp']);
});

test('only a full reading may say that nobody gets in', () => {
    assert.equal(Model.complete(load('docker-01')), true);
    assert.equal(Model.complete(load('web-01')), false, 'entries without a known target may lead to any container');
    const host = structuredClone(load('docker-01').map);
    host.nodes.push({id: 'c:host', kind: 'container', name: 'agent', state: 'running', networks: ['host']});
    assert.equal(Model.complete(Model.read(host)), false, 'its ports were not told');
    assert.equal(Model.complete(load('web-01-guest')), false, 'the containers were refused');
    const model = load('docker-01');
    model.sources = model.sources.filter(source => source.kind !== 'ports');
    assert.deepEqual([Model.portsRead(model), Model.complete(model)], [false, false], 'the ports were not read');
});

test('a source that was refused is a gap', () => {
    assert.ok(Model.gaps(load('web-01-guest')).some(source => source.kind === 'docker' && source.status === 'denied'));
    assert.deepEqual(Model.gaps(load('docker-01')), []);
});

test('the way of a domain includes what its container waits for', () => {
    const model = Model.read({
        nodes: ['web', 'app', 'db', 'other'].map(id => ({id, kind: 'container', name: id, state: 'running', ...(id === 'web' ? {proxy: 'caddy'} : {})})),
        routes: [{id: 'r1', proxy: 'web', domain: 'app.test', path: '/', kind: 'forward', to: 'app'}],
        links: [{from: 'app', to: 'db', kind: 'depends'}, {from: 'other', to: 'db', kind: 'depends'}],
    });
    const nodes = ref => [...Model.trail(model, ref)].filter(item => item.startsWith('node:')).sort();
    assert.deepEqual(nodes('domain:web app.test'), ['node:app', 'node:db', 'node:web'], 'and the web server it comes through');
    assert.deepEqual(nodes('node:db'), ['node:app', 'node:db', 'node:other']);
});

test('open ports lead to their containers, the widest open first', () => {
    const model = load('docker-01');
    const npm = byName(model, 'npm');
    assert.deepEqual(Model.entrances(model, npm).map(item => item.port), [80, 81, 443], 'IPv4 and IPv6 are one port');
    assert.deepEqual(Model.entrances(model, byName(model, 'nextcloud')), []);
    model.ports = [{port: 1, protocol: 'tcp', scope: 'local', node: npm}, {port: 3, protocol: 'tcp', scope: 'all', node: npm}, {port: 2, protocol: 'tcp', scope: 'one', node: npm}];
    assert.deepEqual(Model.entrances(model, npm).map(item => item.port), [3, 2, 1]);
});

test('a port shows only what is wrong with the port', () => {
    const model = load('docker-01');
    const db = byName(model, 'nextcloud-db');
    assert.equal(Model.severity(model, `ports:${db}`), 'critical');
    model.findings = [{code: 'unhealthy', severity: 'critical', node: db}];
    assert.equal(Model.severity(model, `ports:${db}`), '');
    assert.ok(Model.trail(model, `ports:${db}`).has(`node:${db}`));
    assert.ok(Model.trail(model, `node:${db}`).has(`ports:${db}`));
    assert.ok(Model.fallen(model, db, Model.affected(model, db)).has(`ports:${db}`));
});

test('a server without a web server is told apart, and its open containers come first', () => {
    for (const name of ['docker-01', 'web-01', 'web-01-guest', 'edge-01']) assert.equal(Model.hasWeb(load(name)), true, name);
    const model = load('docker-01');
    model.routes = [];
    model.findings = [];
    model.nodes.delete(byName(model, 'npm'));
    assert.equal(Model.hasWeb(model), false);
    assert.deepEqual(Model.columns(model).slice(0, 3).map(group => model.nodes.get(group.items[0].node).name), ['nextcloud-db', 'grafana', 'immich_server']);
});

// Eighteen containers without a web server, as an engine with a few
// projects has them; three of them hold the socket of the engine.
function engine() {
    const nodes = [];
    const links = [];
    const box = (project, name, {port, needs = [], stores} = {}) => {
        nodes.push({id: name, kind: 'container', name, project, state: 'running', port});
        links.push(...needs.map(to => ({from: name, to, kind: 'depends'})));
        if (stores) {
            nodes.push({id: `v:${stores}`, kind: 'volume', name: stores});
            links.push({from: name, to: `v:${stores}`, kind: 'mount'});
        }
    };
    box('manager', 'manager', {port: 3001, stores: 'manager_data'});
    box('dash', 'dash-socket-proxy');
    box('dash', 'dash', {port: 80, needs: ['dash-socket-proxy'], stores: 'dash_data'});
    box('papers', 'papers-broker', {stores: 'papers_redis'});
    box('papers', 'papers-db', {stores: 'papers_db'});
    box('papers', 'papers-tika');
    box('papers', 'papers-web', {port: 8000, needs: ['papers-broker', 'papers-db', 'papers-tika'], stores: 'consume'});
    box('watch', 'watch-socket-proxy');
    box('watch', 'watch-api', {needs: ['watch-db', 'watch-socket-proxy']});
    box('watch', 'watch-db', {stores: 'watch_db'});
    box('watch', 'watch-web', {port: 8090, needs: ['watch-api']});
    ['91', '7575', '90', '8443', '8444', '8445', '8446'].forEach((port, index) => box(`tool${index}`, `tool${index}`, {port: Number(port)}));
    const findings = ['manager', 'dash-socket-proxy', 'watch-socket-proxy'].map(node => ({code: 'engine_access', severity: 'info', node}));
    const ports = nodes.filter(node => node.port).map(node => ({protocol: 'tcp', address: '0.0.0.0', port: node.port, scope: 'all', node: node.id}));
    return {nodes, links, findings, ports, sources: [{kind: 'docker', status: 'ok'}]};
}

test('projects stay together, and what a container needs follows it', () => {
    const model = Model.read(engine());
    const order = complete(model, 'engine').map(block => block.node.id);
    const projects = order.map(id => model.nodes.get(id).project);
    const runs = projects.filter((name, index) => name !== projects[index - 1]);
    assert.equal(runs.length, new Set(runs).size, 'a project is torn apart');
    assert.equal(order.length, 18);
    assert.equal(order.indexOf('dash-socket-proxy'), order.indexOf('dash') + 1);
    assert.notEqual(order[0], 'dash-socket-proxy', 'a remark pulls nothing to the front');
    assert.deepEqual([...Model.owned(model, Model.blocks(model))].filter(([, to]) => to === 'papers-web').map(([id]) => id).sort(), ['papers-broker', 'papers-db', 'papers-tika']);
});

test('a web server that is not read keeps its place, its ports and its neighbours', () => {
    const model = load('host-apache');
    assert.equal(Model.hasWeb(model), true);
    const blocks = complete(model, 'host-apache');
    assert.deepEqual(blocks.map(block => block.node.name || 'unknown'), ['apache2', 'metrics-agent', 'mariadb', 'redis-server', 'systemd-resolved', 'unknown']);
    assert.equal(blocks[0].zone, 'gate');
    assert.equal(Model.isBare(model, blocks[0].node.id), true);
    assert.deepEqual(blocks[0].outside.map(item => item.port), [80, 443]);
});

test('a socket leads to its service', () => {
    const model = load('host-caddy');
    assert.equal(model.nodes.get(route(model, 'site.test').to).name, 'board');
    assert.equal(Model.certainty(model, route(model, 'site.test')), 'declared', 'the owner of the directory, not the listener itself');
    assert.equal(Model.certainty(model, route(model, 'old.test')), 'declared');
    const {routes, likely} = Model.affected(model, route(model, 'site.test').to);
    assert.deepEqual([routes.length, likely.routes.map(item => item.domain)], [0, ['site.test']], 'an inferred target is no certain failure');
    assert.equal(Model.blocks(model).filter(block => block.zone === 'gate').length, 1);
});

test('any server keeps every block and every port, whatever runs on it', () => {
    let seed = 7;
    const random = limit => { seed = (seed * 48271) % 2147483647; return seed % limit; };
    for (let round = 0; round < 300; round += 1) {
        const nodes = [{id: 'w', kind: 'webserver', name: 'w', proxy: 'w'}, {id: 'unknown', kind: 'unknown', name: ''}];
        const count = random(25);
        for (let at = 0; at < count; at += 1) {
            const kind = ['container', 'container', 'program', 'webserver'][random(4)];
            nodes.push({id: `n${at}`, kind, name: `n${random(9)}`, state: 'running', ...(kind === 'container' && random(2) ? {project: `p${random(4)}`} : {})});
        }
        const any = () => nodes[random(nodes.length)].id;
        const links = Array.from({length: random(12)}, () => ({from: any(), to: any(), kind: 'depends'}));
        const ports = Array.from({length: random(20)}, (_, at) => ({protocol: 'tcp', address: '*', port: at + 1, scope: ['all', 'local'][random(2)], node: any()}));
        const routes = Array.from({length: random(6)}, (_, at) => ({id: `d${at}`, proxy: 'w', kind: 'forward', domain: `d${random(3)}.test`, path: `/${at}`, to: random(3) ? any() : ''}));
        const findings = nodes.filter(() => !random(6)).map(node => ({code: 'x', severity: ['critical', 'warning', 'info'][random(3)], node: node.id}));
        const model = Model.read({nodes, links, ports, routes, findings});
        complete(model, `round ${round}`);
    }
});
