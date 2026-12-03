/* Presentation model of the saved hosts, shared by both Overview layouts. */
(function(root, factory) {
    const api = factory();
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    if (root) root.ConnectionOverviewModel = api;
})(typeof window !== 'undefined' ? window : globalThis, function() {
    'use strict';

    // One row per saved host, in group, saved order and name order. Jump hosts
    // and SOCKS5 proxies are reduced to id and name before a row sees them;
    // toRow picks the display fields of its layout and never gets addresses,
    // users or credentials beyond the profile it is handed.
    function hostRows(profiles = [], jumpHosts = [], jumpsLoaded = false, socksProxies = [], socksLoaded = false, toRow) {
        const jumps = new Map(jumpHosts.filter(jump => jump && typeof jump.id === 'string')
            .map(jump => [jump.id, {id: jump.id, name: String(jump.name || '')}]));
        const socks = new Map(socksProxies.filter(proxy => proxy && typeof proxy.id === 'string').map(proxy => [proxy.id, {id: proxy.id, name: String(proxy.name || '')}]));
        const seen = new Set();
        const hosts = profiles.filter(profile => {
            if (!profile || typeof profile.id !== 'string' || seen.has(profile.id)) return false;
            seen.add(profile.id);
            return true;
        }).map(profile => {
            const jump = jumpsLoaded && profile.jump_host_id
                ? jumps.get(profile.jump_host_id) : null;
            const proxy = socksLoaded && profile.socks_proxy_id ? socks.get(profile.socks_proxy_id) : null;
            const route = profile.socks_proxy_id ? (proxy ? 'configured' : (socksLoaded ? 'unavailable' : 'loading'))
                : profile.jump_host_id ? (jump ? 'configured' : (jumpsLoaded ? 'unavailable' : 'loading')) : 'none';
            return toRow(profile, {jump: jump || null, proxy: proxy || null, route});
        });
        hosts.sort((a, b) => a.group.localeCompare(b.group) || a.order - b.order || a.name.localeCompare(b.name));
        return hosts;
    }

    // Group color denotes a saved label only, never health or reachability.
    function groupTone(group) {
        let hash = 0;
        for (const character of String(group)) hash = (hash * 31 + character.codePointAt(0)) >>> 0;
        return String(hash % 5);
    }

    // Saved presentation order never changes group membership or SSH routes.
    function orderedGroups(groups, saved = []) {
        const available = new Set(groups);
        const result = [];
        for (const group of saved) {
            if (available.delete(group)) result.push(group);
        }
        return result.concat([...available].sort((a, b) => a.localeCompare(b)));
    }

    function readGroupOrder(storage, key) {
        try {
            if (!key) return [];
            const raw = storage?.getItem(key);
            if (!raw || raw.length > 1024 * 1024) return [];
            const values = JSON.parse(raw);
            if (!Array.isArray(values) || values.length > 5000
                || values.some(value => typeof value !== 'string' || value.length > 512)) return [];
            return [...new Set(values)];
        } catch { return []; }
    }

    return Object.freeze({hostRows, groupTone, orderedGroups, readGroupOrder});
});
