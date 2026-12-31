const assert = require('node:assert/strict');
const test = require('node:test');
const Machines = require('../../static/js/service-map-machines.js');
const Model = require('../../static/js/service-map-model.js');
const Plan = require('../../static/js/session-reconnect-plan.js');
const Route = require('../../static/js/saved-host-route.js');
const {openTarget, sessionEvent} = require('../../static/js/realtime-terminal.js');

const guest = (vmid, name, ip, more = {}) => ({vmid, type: 'lxc', name, status: 'running', ips: ip ? [ip] : [], ...more});
const host = (id, address, more = {}) => ({id, name: id, host: address, port: 22, username: 'ops', ...more});
const pve = (items, more = {}) => host('pve01', '192.168.1.10', {username: 'root', detected_platform: 'proxmox', guests: {checked_at: 1700000000, items}, ...more});
const known = (profiles, id, address, more = {}) => Machines.around({profiles, ...more}, id).find(address);

test('an address gets the name of the only machine that has it', () => {
    const profiles = [host('edge', '192.168.1.2'), pve([guest(101, 'cloud', '192.168.1.40'), guest(200, 'win', '192.168.1.41', {type: 'qemu'})]), host('nas', '192.168.1.50'), host('box', '192.168.1.41')];
    assert.deepEqual([101, 'cloud', 'pve01', null], [known(profiles, 'edge', '192.168.1.40')].flatMap(item => [item.vmid, item.name, item.nodeId, item.hostId]));
    assert.equal(known(profiles, 'edge', '192.168.1.50').hostId, 'nas');
    // A machine that is saved as well is one machine.
    const box = known(profiles, 'edge', '192.168.1.41');
    assert.deepEqual([box.vmid, box.hostId], [200, 'box']);
    assert.equal(known(profiles, 'edge', '192.168.1.99'), null);
    assert.equal(known(profiles, 'edge', '192.168.1.2'), null, 'the server itself is no other machine');
    assert.equal(known(profiles, 'edge', '127.0.0.1'), null);
});

test('an address that could be another machine stays without a name', () => {
    const cloud = guest(101, 'cloud', '192.168.1.40');
    assert.equal(known([host('edge', '192.168.1.2'), pve([cloud, guest(102, 'copy', '192.168.1.40', {status: 'stopped'})])], 'edge', '192.168.1.40'), null, 'two machines');
    assert.equal(known([host('edge', '192.168.1.2'), host('a', '192.168.1.40'), host('b', '192.168.1.40', {port: 2222})], 'edge', '192.168.1.40'), null, 'two ports');
    assert.equal(known([host('a', '192.168.1.40'), host('b', '192.168.1.40', {username: 'root'}), host('edge', '192.168.1.2')], 'edge', '192.168.1.40').hostId, 'a', 'one machine with two users');
    // The private addresses of a server on the internet, behind Tailscale or on another route are others.
    for (const at of ['203.0.113.5', 'vps.example.com', '100.70.1.1']) assert.equal(known([host('vps', at), pve([cloud])], 'vps', '192.168.1.40'), null, at);
    assert.equal(known([host('edge', '192.168.1.2', {jump_host_id: 'j'}), pve([cloud])], 'edge', '192.168.1.40', {jumps: [{id: 'j', name: 'j', host: '198.51.100.1', port: 22}]}), null);
    assert.equal(known([host('vps', '203.0.113.5'), host('other', '203.0.113.9')], 'vps', '203.0.113.9').hostId, 'other');
    assert.equal(known([host('vps', '203.0.113.5'), host('nas', 'nas')], 'vps', 'nas'), null, 'a short name means something else elsewhere');
});

test('what stands behind a jump host is known to the jump host', () => {
    const jumps = [{id: 'j', name: 'gate', host: '203.0.113.5', port: 22}];
    const profiles = [host('gate', '203.0.113.5'), host('inner', '10.0.0.7', {jump_host_id: 'j'}), host('sister', '10.0.0.8', {jump_host_id: 'j'})];
    assert.equal(known(profiles, 'gate', '10.0.0.7', {jumps}).hostId, 'inner');
    assert.equal(known(profiles, 'sister', '10.0.0.7', {jumps}).hostId, 'inner');
});

const answer = {nodes: [{id: 'w', kind: 'webserver', name: 'nginx'}, {id: 'r:192.168.1.40', kind: 'remote', name: '192.168.1.40'}, {id: 'r:192.168.1.50', kind: 'remote', name: '192.168.1.50'}],
    routes: [{id: '1', proxy: 'w', domain: 'a.lab.test', path: '/', kind: 'forward', to: 'r:192.168.1.40'}, {id: '2', proxy: 'w', domain: 'b.lab.test', path: '/', kind: 'forward', to: 'r:192.168.1.50'}],
    findings: [], links: [], ports: [], sources: [{kind: 'ports', status: 'ok'}]};

test('machines stand on the map of their host, each once, and entries lead to them', () => {
    const profiles = [pve([guest(101, 'cloud', '192.168.1.40'), guest(102, 'off', '', {status: 'stopped'}), guest(200, 'win', '', {type: 'qemu', status: 'unknown'})]), host('nas', '192.168.1.50')];
    const base = Model.read(structuredClone(answer));
    const model = Machines.join(base, Machines.around({profiles}, 'pve01'));
    const blocks = Model.blocks(model);
    assert.deepEqual(blocks.map(block => [block.ref, block.zone, block.routes.length]),
        [['node:w', 'gate', 0], ['node:r:192.168.1.50', 'behind', 1], ['node:m:101', 'machine', 1], ['node:m:102', 'machine', 0], ['node:m:200', 'machine', 0]]);
    assert.equal(model.machinesAt, 1700000000000);
    assert.equal(model.nodes.get('r:192.168.1.50').machine.hostId, 'nas');
    assert.equal(model.nodes.get('m:101').address, '192.168.1.40');
    assert.equal(model.nodes.get('m:200').state, '');
    assert.equal(Model.certainty(model, model.routes[0]), 'declared');
    assert.deepEqual(Model.affected(model, 'm:101').routes.map(route => route.domain), ['a.lab.test']);
    // The reading itself stays as it was.
    assert.equal(base.nodes.size, 3);
    assert.equal(base.routes[0].to, 'r:192.168.1.40');
});

test('a host without machines and a session without a saved host keep their map', () => {
    for (const id of ['nas', 'nobody', null]) {
        const model = Machines.join(Model.read(structuredClone(answer)), Machines.around({profiles: [host('nas', '192.168.1.5')]}, id));
        assert.deepEqual([...model.nodes.keys()], answer.nodes.map(node => node.id));
        assert.equal(model.machinesAt, null);
    }
});

test('a Docker container is another machine than its host on every way through the page', () => {
    const session = {host: 'h', port: 22, username: 'ops', profileId: 'p', authType: 'key', keyId: 'k1', guest: 'web-1', guestName: 'web-1', useHerdr: true};
    const payload = Plan.reconnectPayload(session, Plan.reconnectPlan(session, {keys: [{id: 'k1', usable: true}], keysLoaded: true}));
    const target = openTarget({...payload, use_tmux: true, startup_mode: 'free_text', startup_commands: 'reboot'});
    assert.equal(target.container, 'web-1');
    for (const name of ['guest', 'startup', 'use_tmux', 'use_herdr']) assert.equal(name in target, false, name);
    const event = sessionEvent({session_id: 's', guest: 1, guest_name: 'web-1', container: 'web-1'});
    assert.deepEqual([event.guest, event.guest_name, 'container' in event], ['web-1', 'web-1', false]);
    assert.equal(Route.ownerId(session, [{id: 'p', host: 'h', port: 22, username: 'ops'}]), null);
    assert.equal(Route.guestLabel({guest: 'web-1'}), 'web-1');
    assert.deepEqual([Route.guestId('web-1'), Route.guestId(101)], ['Docker web-1', 'CT 101']);
});

test('a name alone makes no saved host the machine', () => {
    const profiles = [pve([guest(101, 'web', '')]), host('web', '203.0.113.5')];
    const around = Machines.around({profiles}, 'pve01');
    assert.deepEqual(around.own.map(item => [item.vmid, item.hostId]), [[101, null]]);
    const found = around.find('203.0.113.5');
    assert.deepEqual([found.hostId, found.vmid], ['web', undefined]);
});

test('a machine saved for two users is one machine', () => {
    const profiles = [pve([guest(101, 'cloud', '192.168.1.40')]), host('a', '192.168.1.40'), host('b', '192.168.1.40', {username: 'root'})];
    const around = Machines.around({profiles}, 'pve01');
    assert.deepEqual(around.own.map(item => [item.vmid, item.hostIds]), [[101, ['a', 'b']]]);
    assert.equal(around.find('192.168.1.40').vmid, 101);
});

test('an entry with a second machine of unknown state may go on working', () => {
    const reading = structuredClone(answer);
    reading.nodes.push({id: 'c:1', kind: 'container', name: 'app', state: 'running'});
    reading.routes = [{id: '1', proxy: 'w', domain: 'a.lab.test', path: '/', kind: 'forward', to: 'c:1'}, {id: '2', proxy: 'w', domain: 'a.lab.test', path: '/', kind: 'forward', to: 'r:192.168.1.40'}];
    for (const [status, certain] of [['running', 0], ['unknown', 0], ['stopped', 1]]) {
        const model = Machines.join(Model.read(structuredClone(reading)), Machines.around({profiles: [pve([guest(101, 'cloud', '192.168.1.40', {status})])]}, 'pve01'));
        assert.equal(Model.affected(model, 'c:1').routes.length, certain, status);
    }
});

test('a saved host keeps its name when a Proxmox host claims its address', () => {
    const profiles = [host('edge', '192.168.1.2'), pve([guest(101, 'vault', '192.168.1.50')]), host('nas', '192.168.1.50')];
    const found = known(profiles, 'edge', '192.168.1.50');
    assert.deepEqual([found.name, found.hostId], ['nas', 'nas']);
});

test('many machines and entries are joined quickly', () => {
    const many = Array.from({length: 200}, (_, i) => guest(100 + i, `m${i}`, '', {ips: Array.from({length: 16}, (__, j) => `10.${j}.${i}.1`)}));
    const profiles = Array.from({length: 5}, (_, i) => pve(many, {id: `pve${i}`, name: `pve${i}`, host: `192.168.1.${i + 10}`}));
    const {find} = Machines.around({profiles}, 'pve0');
    const start = performance.now();
    for (let i = 0; i < 1000; i += 1) find(`10.200.${i % 250}.${i % 200}`);
    assert.ok(performance.now() - start < 250);
});

test('a domain that leads to a stopped machine is a finding, a machine that is only off is none', () => {
    const items = [guest(101, 'cloud', '192.168.1.40', {status: 'stopped'}), guest(102, 'spare', '', {status: 'stopped'})];
    const model = Machines.join(Model.read(structuredClone(answer)), Machines.around({profiles: [pve(items)]}, 'pve01'));
    assert.deepEqual(model.findings, [{code: 'target_stopped', severity: 'critical', node: 'm:101', route: '1'}]);
    assert.equal(Model.findingsOf(model, 'node:m:101').length, 1);
    assert.equal(Model.findingsOf(model, 'node:m:102').length, 0);
});

test('a machine of another host tells when its state was read', () => {
    const profiles = [host('edge', '192.168.1.2'), pve([guest(101, 'cloud', '192.168.1.40', {status: 'stopped'})])];
    const found = known(profiles, 'edge', '192.168.1.40');
    assert.deepEqual([found.status, found.checkedAt > 0], ['stopped', true]);
});
