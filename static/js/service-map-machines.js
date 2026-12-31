/* Machines on the service map: the containers and virtual machines of a
   Proxmox host, and the names of other machines the map only has an address
   for. Both come from what WebSSH knows already. Pure functions, no DOM.

   An address is only read as a known machine when it can be no other: a wrong
   name is worse than none. */
(function (root, factory) {
    const api = factory(root);
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root?.document) root.ServiceMapMachines = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function (root) {
    'use strict';

    const City = () => root?.CityMapModel || require('./city-map-model.js');
    const Overview = () => root?.OverviewModel || require('./overview-model.js');
    const canonical = value => (root?.SavedHostRoute || require('./saved-host-route.js')).canonicalHost(value).toLowerCase();
    const LOCAL_NAME = /\.(lan|local|home|internal|localdomain|home\.arpa|fritz\.box)$/;

    /** In which networks an address means the same machine: "lan", "tail" (Tailscale), "public" or "" for none. */
    function reach(address) {
        const parts = address.split('.').map(Number);
        if (/^\d+(\.\d+){3}$/.test(address)) {
            const [a, b] = parts;
            if (parts.some(part => part > 255) || a === 0 || a === 127 || a >= 224 || (a === 169 && b === 254)) return '';
            if (a === 10 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168)) return 'lan';
            return a === 100 && b >= 64 && b < 128 ? 'tail' : 'public';
        }
        if (address.includes(':')) return /^(::|fe[89ab])/.test(address) ? '' : /^f[cd]/.test(address) ? 'lan' : 'public';
        if (!address || address === 'localhost') return '';
        return !address.includes('.') || LOCAL_NAME.test(address) ? 'lan' : 'public';
    }

    const routeOf = host => (['jump', 'socks'].includes(host.route.kind) ? `${host.route.kind}:${host.route.id}` : host.route.kind);

    /**
     * What is known of the machines around the saved host `id`: its own ones,
     * and a function that names the machine behind an address.
     */
    function around({profiles = [], jumps = [], socks = []}, id) {
        const hosts = Overview().hosts({profiles, jumps, jumpsLoaded: true, socks, socksLoaded: true});
        const self = hosts.find(host => host.id === id);
        if (!self) return {own: [], checkedAt: null, find: () => null};
        const blocks = City().plan(hosts, {jumps, socks}).platforms.flatMap(platform => platform.blocks).filter(block => block.guest);
        // A machine may be saved more than once, for several users. The same
        // name alone does not make a saved host the machine.
        const byKey = new Map();
        for (const {guest, node, host, isGate, byName} of blocks) {
            const key = `${node.id}:${guest.vmid}`;
            if (!byKey.has(key)) byKey.set(key, {vmid: guest.vmid, type: guest.type, name: guest.name, status: guest.status, openable: guest.openable,
                ips: guest.ips, nodeId: node.id, nodeName: node.name, hostId: null, hostName: '', hostIds: []});
            const machine = byKey.get(key);
            for (const saved of byName ? [] : [host, ...(isGate?.hosts || [])].filter(Boolean)) {
                if (!machine.hostId) Object.assign(machine, {hostId: saved.id, hostName: saved.name});
                machine.hostIds.push(saved.id);
            }
        }
        const machines = [...byKey.values()];
        const own = machines.filter(machine => machine.nodeId === id).sort((a, b) => a.vmid - b.vmid);

        // Private addresses repeat: only the network this host stands in counts,
        // and what is reached through it when it is a jump host.
        const at = canonical(self.profile.host);
        const isSelf = jump => canonical(jump.host) === at && Number(jump.port || 22) === Number(self.profile.port || 22);
        const behind = new Set(routeOf(self) === 'direct' ? jumps.filter(isSelf).map(jump => `jump:${jump.id}`) : []);
        const near = (host, address) => behind.has(routeOf(host))
            || (routeOf(host) === routeOf(self) && (reach(address) !== 'lan' || reach(at) === 'lan'));

        const byAddress = pairs => pairs.reduce((map, [address, item]) => map.set(address, (map.get(address) || new Set()).add(item)), new Map());
        const hostsAt = byAddress(hosts.filter(host => host !== self).map(host => [canonical(host.profile.host), host]));
        const machinesAt = byAddress(machines.flatMap(machine => machine.ips.map(ip => [canonical(ip), machine])));

        function find(value) {
            const address = canonical(value);
            if (!reach(address)) return null;
            const saved = [...hostsAt.get(address) || []].filter(host => near(host, address));
            const guests = [...machinesAt.get(address) || []].filter(machine => (machine.nodeId === id || near(hosts.find(host => host.id === machine.nodeId), address)));
            // One machine may be saved more than once, for several users. Another port may be another machine.
            const [host] = saved;
            if (new Set(saved.map(item => Number(item.profile.port || 22))).size > 1 || guests.length > 1) return null;
            const [guest] = guests;
            const placed = host && machines.find(machine => saved.some(item => machine.hostIds.includes(item.id)));
            if (guest && placed && placed !== guest) return null;
            if (guest && host && !placed && guest.hostId) return null;
            const machine = guest || placed || null;
            if (!machine) return host ? {hostId: host.id, name: host.name, nodeId: null} : null;
            const hostId = machine.hostId || host?.id || null;
            // What the user saved counts more than the name a Proxmox host reports.
            return {...machine, hostId, name: host?.name || machine.name, checkedAt: Overview().guests(hosts.find(item => item.id === machine.nodeId).profile)?.checkedAt || null};
        }
        return {own, checkedAt: Overview().guests(self.profile)?.checkedAt || null, find};
    }

    /** The map with the machines of its host as blocks and with names for the others. */
    function join(model, {own, checkedAt, find}) {
        const nodes = new Map(model.nodes);
        const becomes = new Map();
        for (const machine of own) {
            const id = `m:${machine.vmid}`;
            nodes.set(id, {id, kind: 'machine', name: machine.name, machine, state: machine.status === 'unknown' ? '' : machine.status});
        }
        for (const node of model.nodes.values()) {
            if (node.kind !== 'remote') continue;
            const known = find(node.name);
            if (!known) continue;
            const mine = known.vmid && own.find(machine => machine.vmid === known.vmid && machine.nodeId === known.nodeId);
            if (mine) {
                nodes.delete(node.id);
                becomes.set(node.id, `m:${mine.vmid}`);
                nodes.set(`m:${mine.vmid}`, {...nodes.get(`m:${mine.vmid}`), machine: {...mine, hostId: known.hostId}, address: node.name});
            } else nodes.set(node.id, {...node, machine: known, address: node.name});
        }
        const moved = id => becomes.get(id) || id;
        const routes = model.routes.map(route => (becomes.has(route.to) ? {...route, to: moved(route.to)} : route));
        // The server cannot tell this: it only sees the address of the machine.
        const stopped = routes.filter(route => nodes.get(route.to)?.kind === 'machine' && nodes.get(route.to).state === 'stopped')
            .map(route => ({code: 'target_stopped', severity: 'critical', node: route.to, route: route.id}));
        return {...model, nodes, machinesAt: own.length ? checkedAt : null,
            routes, findings: [...stopped, ...model.findings.map(item => (becomes.has(item.node) ? {...item, node: moved(item.node)} : item))]};
    }

    return {around, join, reach};
}));
