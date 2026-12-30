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
        nodes: [{id: 'w', kind: 'webserver', proxy: 'nginx'}, {id: 'a', kind: 'container', name: 'a'}, {id: 'b', kind: 'container', name: 'b'}],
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
        nodes: [box('w', {proxy: 'nginx'}), box('a'), box('b'), box('job', {state: 'exited'}), box('db', {state: 'exited', exit_code: 1})],
        links: [['w', 'a'], ['b', 'job'], ['b', 'db']].map(([from, end]) => ({from, to: end, kind: 'depends'})),
        routes: [to('a.test', 'a'), to('b.test', 'b')],
    });
    assert.deepEqual(Model.affected(model, 'a').routes.map(item => item.domain), ['a.test']);
    assert.equal(Model.affected(model, 'a').likely.routes.length, 0);
    assert.equal(Model.affected(model, 'job').likely.nodes.size, 0);
    assert.deepEqual(Model.affected(model, 'db').likely.routes.map(item => item.domain), ['b.test']);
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
