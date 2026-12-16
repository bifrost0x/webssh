const test = require('node:test');
const assert = require('node:assert/strict');
const Model = require('../../static/js/overview-model.js');
const City = require('../../static/js/city-map-model.js');

const host = (id, address, extra = {}) => ({id, name: id, host: address, port: 22, username: 'ops', ...extra});
const machine = (vmid, name, extra = {}) => ({vmid, type: 'lxc', name, status: 'running', ...extra});
const pve = (id, items, extra = {}) => host(id, `${id}.lan`, {username: 'root', detected_platform: 'proxmox', detected_virt: 'bare-metal', guests: {checked_at: 1, items}, ...extra});
const cards = (...macs) => ({network_cards: {checked_at: 1, macs}});
const BASTION = {id: 'j', name: 'bastion', host: '198.51.100.7', port: 22, username: 'ops'};
const plan = (profiles, {jumps = [BASTION], socks = []} = {}) => City.plan(
    Model.hosts({profiles, jumps, jumpsLoaded: true, socks, socksLoaded: true}), {jumps, socks});
const label = block => `${block.isGate ? 'gate ' : ''}${block.host?.id || block.guest?.name || block.isGate?.name}${block.gate ? ` via ${block.gate.name}` : ''}`;
const show = drawing => Object.fromEntries(drawing.platforms.map(item => [item.key, item.blocks.map(label)]));

/** Every saved host, machine and gate has exactly one place. */
function assertOnce(drawing, profiles) {
    const places = [];
    drawing.platforms.forEach(item => {
        if (item.node) places.push(`host ${item.node.id}`);
        item.blocks.forEach(block => {
            if (block.isGate) places.push(`gate ${block.isGate.key}`, ...block.isGate.hosts.map(entry => `host ${entry.id}`));
            else if (block.host) places.push(`host ${block.host.id}`);
            if (block.guest) places.push(`machine ${block.node.id}:${block.guest.vmid}`);
        });
    });
    drawing.gates.filter(gate => !gate.machine).forEach(gate => places.push(`gate ${gate.key}`, ...gate.hosts.map(entry => `host ${entry.id}`)));
    assert.equal(new Set(places).size, places.length, `something stands twice: ${places.sort().join(', ')}`);
    profiles.forEach(profile => assert.ok(places.includes(`host ${profile.id}`), `${profile.id} is missing`));
    profiles.forEach(profile => profile.guests?.items.forEach(item => assert.ok(places.includes(`machine ${profile.id}:${item.vmid}`), `${item.name} is missing`)));
}
function check(profiles, expected, options) {
    const drawing = plan(profiles, options);
    assertOnce(drawing, profiles);
    assert.deepEqual(show(drawing), expected);
    return drawing;
}

test('a server stands where it runs, whatever name, address or route it was saved with', () => {
    const node = pve('pve', [machine(101, 'web', {macs: ['bc:24:11:00:00:01']}), machine(102, 'db', {type: 'qemu', macs: ['bc:24:11:00:00:02']}),
        machine(103, 'cache'), machine(104, 'old', {status: 'stopped'})]);
    check([node, host('Shop', 'shop.example.org', cards('bc:24:11:00:00:01')), host('Storage', '10.9.9.9', {...cards('bc:24:11:00:00:02'), jump_host_id: 'j'}), host('nas', '192.0.2.9')],
        {'node:pve': ['Shop', 'Storage via bastion', 'cache', 'old'], own: ['nas']});
});

test('the network card overrules the same name', () => {
    const node = pve('pve', [machine(101, 'web', {macs: ['bc:24:11:00:00:01']})]);
    check([node, host('web', '192.0.2.9', cards('bc:24:11:00:00:99'))], {'node:pve': ['web'], own: ['web']});
});

test('without a network card the fixed address and then the name count', () => {
    const node = pve('pve', [machine(101, 'web', {ips: ['192.0.2.11']}), machine(102, 'db'), machine(103, 'mail', {type: 'qemu'})]);
    check([node, host('Shop', '192.0.2.11'), host('x', 'db.example.org'), host('Mail', '192.0.2.13', {detected_virt: 'vm'})],
        {'node:pve': ['Mail', 'Shop', 'x']});
    // Another address, another kind of system or a physical host is another server.
    check([node, host('web', '192.0.2.99'), host('db', '192.0.2.12', {detected_virt: 'vm'}), host('mail', '192.0.2.13', {detected_virt: 'bare-metal'})],
        {'node:pve': ['web', 'db', 'mail'], own: ['db', 'mail', 'web']});
});

test('a private address behind a jump host needs a second sign', () => {
    const node = pve('pve', [machine(101, 'web', {ips: ['10.0.0.5']})]);
    check([node, host('Shop', '10.0.0.5', {jump_host_id: 'j'})], {'node:pve': ['web'], 'jump:j': ['Shop via bastion']});
    check([node, host('web', '10.0.0.5', {jump_host_id: 'j'})], {'node:pve': ['web via bastion']});
    check([node, host('Shop', '10.0.0.5', {jump_host_id: 'j', detected_virt: 'lxc'})], {'node:pve': ['Shop via bastion']});
});

test('equal names are told apart by the route or stay apart', () => {
    const items = [machine(101, 'web')];
    check([pve('pve', items), pve('far', items, {jump_host_id: 'j'}), host('web', '10.0.0.5', {jump_host_id: 'j'})],
        {'node:pve': ['web'], 'node:far': ['web via bastion']});
    check([pve('pve', items), pve('pve2', items), host('web', '192.0.2.5')], {'node:pve': ['web'], 'node:pve2': ['web'], own: ['web']});
    check([pve('pve', items), host('web', '192.0.2.5'), host('Web', '192.0.2.6')], {'node:pve': ['web'], own: ['web', 'Web']});
});

test('one server saved twice keeps both entries in the right place', () => {
    const node = pve('pve', [machine(101, 'web', {macs: ['bc:24:11:00:00:01']})]);
    const drawing = plan([node, host('web-root', '192.0.2.5', cards('bc:24:11:00:00:01')), host('web-ops', '192.0.2.5', {...cards('bc:24:11:00:00:01'), jump_host_id: 'j'})]);
    assert.deepEqual(show(drawing), {'node:pve': ['web-ops via bastion', 'web-root']});
});

test('a jump host stands once, also when it is saved as a host or runs on a Proxmox host', () => {
    const behind = host('app', '10.0.0.8', {jump_host_id: 'j'});
    let drawing = check([host('Bastion', '198.51.100.7'), behind, host('nas', '192.0.2.9')], {'jump:j': ['app via bastion'], own: ['nas']});
    assert.deepEqual(drawing.gates[0].hosts.map(item => item.id), ['Bastion']);

    const node = pve('pve', [machine(101, 'bastion', {ips: ['198.51.100.7']}), machine(102, 'web')]);
    drawing = check([node, behind], {'node:pve': ['gate bastion', 'web'], 'jump:j': ['app via bastion']});
    assert.equal(drawing.gates[0].machine.guest.vmid, 101);
    check([node, host('Bastion', '198.51.100.7'), behind], {'node:pve': ['gate Bastion', 'web'], 'jump:j': ['app via bastion']});

    // The Proxmox host itself is the jump host of its machines.
    const own = pve('pve', [machine(101, 'web'), machine(102, 'db')], {host: '198.51.100.7'});
    drawing = check([own, host('web', '10.0.0.5', {jump_host_id: 'j'}), behind], {'node:pve': ['web via bastion', 'db'], 'jump:j': ['app via bastion']});
    assert.equal(drawing.gates[0].node.id, 'pve');

    // Two entries for one jump host are one gate, an unused one is not drawn.
    drawing = plan([behind, host('app2', '10.0.0.9', {jump_host_id: 'k'})], {jumps: [BASTION, {...BASTION, id: 'k', username: 'root'}, {id: 'u', name: 'unused', host: '192.0.2.1'}]});
    assert.equal(drawing.gates.length, 1);
    assert.deepEqual(show(drawing), {'jump:j': ['app via bastion', 'app2 via bastion']});
});

test('a server that is a jump host and a proxy stands once', () => {
    const socks = [{id: 's', name: 'bastion proxy', host: '198.51.100.7', port: 1080}];
    const hosts = [host('app', '10.0.0.8', {jump_host_id: 'j'}), host('shop', '10.0.0.9', {socks_proxy_id: 's'})];
    const node = pve('pve', [machine(101, 'bastion', {ips: ['198.51.100.7']}), machine(102, 'web')]);
    const behind = {'jump:j': ['app via bastion', 'shop via bastion']};
    check([node, host('Bastion', '198.51.100.7'), ...hosts], {'node:pve': ['gate Bastion', 'web'], ...behind}, {socks});
    check([node, ...hosts], {'node:pve': ['gate bastion', 'web'], ...behind}, {socks});
    check([host('Bastion', '198.51.100.7'), ...hosts], behind, {socks});
    // A proxy on another address stays a gate of its own.
    check([host('Bastion', '198.51.100.7'), ...hosts], {'jump:j': ['app via bastion'], 'socks:s': ['shop via tor']},
        {socks: [{id: 's', name: 'tor', host: '127.0.0.1', port: 9050}]});
});

test('proxies, missing routes and nested Proxmox hosts have their own place', () => {
    check([host('a', '10.0.0.5', {socks_proxy_id: 's'}), host('b', '10.0.0.6', {jump_host_id: 'gone'})],
        {'socks:s': ['a via tor'], missing: ['b']}, {socks: [{id: 's', name: 'tor', host: '127.0.0.1', port: 9050}]});
    const outer = pve('outer', [machine(101, 'inner', {type: 'qemu', macs: ['bc:24:11:00:00:01']})]);
    const inner = pve('inner', [machine(201, 'web')], {...cards('bc:24:11:00:00:01'), detected_virt: 'vm'});
    const drawing = plan([outer, inner]);
    assert.deepEqual(show(drawing), {'node:inner': ['web'], 'node:outer': []});
});
