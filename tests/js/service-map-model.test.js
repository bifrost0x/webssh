const assert = require('node:assert/strict');
const test = require('node:test');
const Model = require('../../static/js/service-map-model.js');

// Answers recorded from the servers in tests/lab/servicemap.
const load = name => Model.read(structuredClone(require(`./fixtures/service-map/${name}.json`)));
const byName = (model, name) => [...model.nodes.values()].find(node => node.name === name).id;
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

test('every entry and every container has a place on exactly one page', () => {
    for (const name of ['docker-01', 'web-01', 'web-01-guest', 'edge-01']) {
        const model = load(name);
        for (const [size, most] of [[1, 2], [2, 3], [3, 3], [4, 5], [5, 6], [6, 7], [7, 9], [8, 9]]) {
            const pages = Model.pages(model, size, most);
            assert.ok(pages.every(page => page.length > 0 && page.length <= most), `${name} ${size}`);
            const shown = pages.flat();
            assert.deepEqual(shown.filter(item => item.route).map(item => item.route.id).sort(), model.routes.map(item => item.id).sort(), name);
            for (const node of model.nodes.values()) {
                if (node.kind === 'container') assert.ok(shown.some(item => item.node === node.id), `${name} ${node.name}`);
            }
            const alone = shown.filter(item => !item.route).map(item => item.node);
            assert.equal(new Set(alone).size, alone.length, name);
        }
    }
});

test('a web server on the host has a place when none of its entries could be read', () => {
    const model = load('web-01');
    const [web] = [...model.nodes.values()].filter(node => node.kind === 'webserver');
    const listed = () => Model.columns(model).flatMap(group => group.items).filter(item => !item.route && item.node === web.id).length;
    assert.equal(listed(), 0, 'it stands in its own level with its entries');
    model.routes = [];
    assert.equal(listed(), 1);
});

test('what a target needs stands on the same page', () => {
    const model = load('docker-01');
    const page = Model.pages(model, 6).find(items => items.some(item => item.route?.domain === 'cloud.lab.test'));
    assert.ok(Model.shows(model, page, `node:${byName(model, 'nextcloud-db')}`));
    assert.ok(Model.shows(model, page, `node:${byName(model, 'nextcloud_db')}`), 'a volume is found with its container');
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
    assert.deepEqual(Model.pages(Model.read({}), 6), [[]]);
    assert.deepEqual(Model.pages(Model.read(null), 6), [[]]);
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
    assert.deepEqual(nodes('domain:web app.test'), ['node:app', 'node:db']);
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

test('projects stay together, and no start dependency leads to another page', () => {
    const model = Model.read(engine());
    for (const size of [4, 5, 6, 8]) {
        const pages = Model.pages(model, size, size + 1);
        for (const {from, to} of model.links.filter(link => link.kind === 'depends')) {
            const at = id => pages.findIndex(page => page.some(item => item.node === id));
            assert.equal(at(from), at(to), `${from} and ${to} at ${size}`);
        }
        const projects = pages.flat().map(item => model.nodes.get(item.node).project);
        const runs = projects.filter((name, index) => name !== projects[index - 1]);
        assert.equal(runs.length, new Set(runs).size, `a project is torn apart at ${size}`);
    }
    const order = Model.columns(model).flatMap(group => group.items.map(item => item.node));
    assert.equal(order.length, 18);
    assert.equal(order.indexOf('dash-socket-proxy'), order.indexOf('dash') + 1, 'what a container needs follows it');
    assert.notEqual(order[0], 'dash-socket-proxy', 'a remark pulls nothing to the front');
});

test('a project larger than a page is split where nothing is needed', () => {
    const map = engine();
    map.nodes.forEach(node => { if (node.kind === 'container') node.project = 'all'; });
    const model = Model.read(map);
    const pages = Model.pages(model, 5, 6);
    assert.equal(pages.flat().length, 18);
    for (const {from, to} of model.links.filter(link => link.kind === 'depends')) {
        assert.ok(pages.some(page => [from, to].every(id => page.some(item => item.node === id))), `${from} ${to}`);
    }
});

test('a web server that is not read keeps its level, its ports and its neighbours', () => {
    const model = load('host-apache');
    assert.equal(Model.hasWeb(model), true);
    const page = Model.pages(model, 8).flat();
    assert.deepEqual(Model.levels(model, page), {web: true, data: false, named: false});
    const names = page.map(item => model.nodes.get(item.node).name || 'unknown');
    assert.deepEqual(names, ['apache2', 'metrics-agent', 'mariadb', 'redis-server', 'systemd-resolved', 'unknown']);
    assert.equal(Model.isBare(model, page[0].node), true);
    assert.deepEqual(Model.entrances(model, page[0].node).map(item => item.port), [80, 443]);
    // Every open port has a place on the map.
    const placed = new Set(page.flatMap(item => Model.entrances(model, item.node).map(port => port.port)));
    assert.deepEqual([...new Set(model.ports.map(port => port.port))].filter(port => !placed.has(port)), []);
});

test('a socket leads to its service, and its web server is no block of its own', () => {
    const model = load('host-caddy');
    const page = Model.pages(model, 8).flat();
    assert.equal(model.nodes.get(route(model, 'site.test').to).name, 'board');
    assert.equal(Model.certainty(model, route(model, 'site.test')), 'declared', 'the owner of the directory, not the listener itself');
    assert.equal(Model.certainty(model, route(model, 'old.test')), 'declared');
    const {routes, likely} = Model.affected(model, route(model, 'site.test').to);
    assert.deepEqual([routes.length, likely.routes.map(item => item.domain)], [0, ['site.test']], 'an inferred target is no certain failure');
    assert.ok(!page.some(item => !item.route && model.nodes.get(item.node).kind === 'webserver'));
    assert.deepEqual(Model.levels(model, page), {web: true, data: false, named: false});
});

test('a page without entries has no level for them', () => {
    const model = load('docker-01');
    const pages = Model.pages(model, 1, 2);
    for (const page of pages) assert.equal(Model.levels(model, page).web, page.some(item => item.route));
    assert.ok(pages.some(page => !Model.levels(model, page).web));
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
        const size = 1 + random(8);
        const pages = Model.pages(model, size, size + 1);
        const shown = pages.flat();
        const alone = shown.filter(item => !item.route).map(item => item.node);
        assert.equal(new Set(alone).size, alone.length, `round ${round}: a block stands twice`);
        assert.equal(shown.filter(item => item.route).length, routes.length);
        const placed = new Set(shown.flatMap(item => [item.node, item.route?.proxy]));
        for (const node of nodes.filter(item => item.kind === 'container')) assert.ok(placed.has(node.id), `round ${round}: ${node.id}`);
        for (const port of ports) assert.ok(placed.has(port.node), `round ${round}: port ${port.port} of ${port.node}`);
        assert.ok(pages.every(page => page.length <= size + 1));
    }
});
