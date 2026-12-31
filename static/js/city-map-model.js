/* City map of the infrastructure: where every server stands and how it is
   reached. Pure functions, no DOM. Exported for tests.

   The place of a server says where it runs, the line says how it is reached.
   Every saved host, machine and jump host has exactly one place. */
(function (root, factory) {
    const api = factory(root);
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root?.document) root.CityMapModel = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function (root) {
    'use strict';

    const guestsOf = profile => (root?.OverviewModel || require('./overview-model.js')).guests(profile);
    const plain = value => String(value || '').toLocaleLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');
    const address = value => String(value || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    const isIp = value => value.includes(':') || /^\d+(\.\d+){3}$/.test(value);
    const endpoint = item => `${address(item.host)}:${Number(item.port || 22)}`;
    const routeOf = host => (['jump', 'socks'].includes(host.route.kind) ? `${host.route.kind}:${host.route.id}`
        : host.route.kind === 'direct' ? 'direct' : 'missing');

    /**
     * The one machine of a Proxmox host that `entry` is, or null. The network
     * card decides wherever both sides know it. Without it the fixed address
     * and then the name count, as long as nothing contradicts them.
     */
    function findMachine(entry, machines) {
        const kind = {lxc: 'lxc', vm: 'qemu'}[entry.virt];
        if (entry.virt && !kind) return null;
        const only = list => {
            if (list.length < 2) return list[0] || null;
            const near = list.filter(machine => machine.route === entry.route);
            return near.length === 1 ? near[0] : null;
        };
        if (entry.macs.length) {
            const same = machines.filter(({guest}) => guest.macs.some(mac => entry.macs.includes(mac)));
            if (same.length) {
                const machine = only(same);
                return machine && {machine, by: 'card'};
            }
        }
        const open = machines.filter(({guest}) => (!kind || guest.type === kind) && !(entry.macs.length && guest.macs.length));
        const names = [plain(entry.name), isIp(entry.host) ? '' : plain(entry.host.split('.')[0])].filter(Boolean);
        const named = ({guest}) => Boolean(plain(guest.name)) && names.includes(plain(guest.name));
        // Private addresses repeat behind jump hosts, so on another route the address needs a second sign.
        const placed = open.filter(machine => machine.guest.ips.includes(entry.host)
            && (machine.route === entry.route || kind || named(machine)));
        if (placed.length) {
            const machine = only(placed);
            return machine && {machine, by: 'address'};
        }
        const machine = only(open.filter(item => named(item) && !(isIp(entry.host) && item.guest.ips.length)));
        return machine && {machine, by: 'name'};
    }

    /** Platforms with their blocks and the gates (jump hosts, SOCKS proxies) the routes run through. */
    function plan(hosts, {jumps = [], socks = []} = {}) {
        const nodes = hosts.filter(host => guestsOf(host.profile));
        const stored = host => new Map((host.profile.guests?.items || []).map(item => [item.vmid, item]));
        const machines = nodes.flatMap(node => {
            const raw = stored(node);
            const list = value => (Array.isArray(value) ? value.filter(item => typeof item === 'string').map(item => item.toLowerCase()) : []);
            return guestsOf(node.profile).items.map(guest => ({key: `${node.id}:${guest.vmid}`, node, route: routeOf(node),
                guest: {...guest, macs: list(raw.get(guest.vmid)?.macs), ips: list(raw.get(guest.vmid)?.ips)}}));
        });
        const cards = profile => (Array.isArray(profile?.network_cards?.macs) ? profile.network_cards.macs : []);
        const entryOf = host => ({host: address(host.profile.host), name: host.name, virt: host.profile.detected_virt || '',
            macs: cards(host.profile), route: routeOf(host)});

        // The gates in use. One server saved as several jump hosts is one gate.
        const gates = new Map();
        const gateOf = new Map();
        for (const [kind, list] of [['jump', jumps], ['socks', socks]]) {
            for (const item of list) {
                const key = `${kind}:${item.id}`;
                if (!hosts.some(host => routeOf(host) === key)) continue;
                const same = [...gates.values()].find(gate => gate.kind === kind && endpoint(gate.item) === endpoint(item));
                const gate = same || {key, kind, item, name: String(item.name || item.host || ''), hosts: [], node: null, machine: null};
                gates.set(gate.key, gate);
                gateOf.set(key, gate);
            }
        }
        const gated = host => gateOf.get(routeOf(host)) || null;

        // A saved host with the address of a gate is the gate.
        for (const gate of gates.values()) {
            const match = host => routeOf(host) === 'direct' && (gate.kind === 'jump'
                ? endpoint(host.profile) === endpoint(gate.item) : address(host.profile.host) === address(gate.item.host));
            const own = hosts.filter(match);
            gate.node = own.find(host => nodes.includes(host)) || null;
            gate.hosts = own.filter(host => !nodes.includes(host));
        }
        const gateHosts = new Set([...gates.values()].flatMap(gate => gate.hosts));

        // Where everything runs. A name alone counts only for one server.
        const claims = new Map();
        const claim = (owner, entry, others = machines) => {
            const found = findMachine(entry, others);
            if (!found) return;
            if (!claims.has(found.machine.key)) claims.set(found.machine.key, []);
            claims.get(found.machine.key).push({owner, host: entry.host, by: found.by, machine: found.machine});
        };
        hosts.filter(host => !gateHosts.has(host)).forEach(host => claim(host, entryOf(host), machines.filter(item => item.node !== host)));
        for (const gate of gates.values()) {
            if (gate.node) continue;
            const known = gate.hosts.find(host => cards(host.profile).length) || gate.hosts[0];
            claim(gate, known ? {...entryOf(known), name: gate.name} : {host: address(gate.item.host), name: gate.name, virt: '', macs: [], route: 'direct'});
        }
        const home = new Map();
        const byName = new Set();
        for (const list of claims.values()) {
            const sure = list.filter(item => item.by !== 'name');
            const named = sure.length || new Set(list.map(item => item.host)).size > 1 ? [] : list;
            [...sure, ...named].forEach(item => home.set(item.owner, item.machine));
            named.filter(item => item.by === 'name').forEach(item => byName.add(item.owner));
        }

        // A server that is a jump host and a proxy as well is one gate.
        const sameServer = (a, b) => (home.has(a) && home.get(a) === home.get(b)) || a.hosts.some(host => b.hosts.includes(host));
        for (const gate of [...gates.values()]) {
            const [first, ...others] = [...gates.values()].filter(item => item === gate || sameServer(item, gate));
            others.forEach(other => {
                first.hosts = [...new Set([...first.hosts, ...other.hosts])];
                first.node = first.node || other.node;
                if (home.has(other) && !home.has(first)) home.set(first, home.get(other));
                home.delete(other);
                gates.delete(other.key);
                gateOf.forEach((value, key) => { if (value === other) gateOf.set(key, first); });
            });
        }

        const platforms = [];
        const platform = (key, values) => {
            let found = platforms.find(item => item.key === key);
            if (!found) platforms.push(found = {key, node: null, gate: null, blocks: [], ...values});
            return found;
        };
        nodes.forEach(node => platform(`node:${node.id}`, {kind: 'proxmox', node, gate: gated(node), missing: routeOf(node) === 'missing'}));
        const taken = new Set([...home.values()].map(machine => machine.key));
        const block = (host, machine) => ({host, node: machine?.node || null, guest: machine?.guest || null, gate: null, isGate: null, byName: false});
        hosts.forEach(host => {
            if (nodes.includes(host) || gateHosts.has(host)) return;
            const machine = home.get(host);
            const gate = gated(host);
            const missing = routeOf(host) === 'missing';
            const target = machine ? platform(`node:${machine.node.id}`)
                : gate ? platform(gate.key, {kind: 'gate', gate}) : missing ? platform('missing', {kind: 'missing', missing}) : platform('own', {kind: 'own'});
            target.blocks.push({...block(host, machine), gate, missing, byName: byName.has(host)});
        });
        for (const gate of gates.values()) {
            const machine = home.get(gate);
            if (!machine) continue;
            gate.machine = machine;
            platform(`node:${machine.node.id}`).blocks.push({...block(gate.hosts[0] || null, machine), gate: gated(machine.node), isGate: gate, byName: byName.has(gate)});
        }
        machines.filter(machine => !taken.has(machine.key)).forEach(machine => {
            platform(`node:${machine.node.id}`).blocks.push({...block(null, machine), gate: gated(machine.node)});
        });
        const rank = item => (item.isGate ? 0 : item.host ? 1 : item.guest.status === 'running' ? 2 : 3);
        platforms.forEach(item => item.blocks.sort((a, b) => rank(a) - rank(b)));
        return {platforms, gates: [...gates.values()]};
    }

    return {plan};
}));
