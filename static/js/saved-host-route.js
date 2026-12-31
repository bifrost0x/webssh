/* Which saved host a session, history entry or connection form describes: pure functions, no DOM. */
(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root?.document) root.SavedHostRoute = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    /**
     * The host as the server compares it (internal/pystr CanonicalHost), or a
     * stricter form: two hosts may only compare equal when the server treats them
     * as one destination, since a kept saved-host binding makes the server connect
     * to the saved host instead of the typed one. Trimmed, without brackets or
     * trailing dots; IPv6 literals canonical; ASCII names and IPv4 lower-cased as
     * they are (the URL parser would read IPv4 shorthand such as "010.0.0.1" as an
     * address, the server keeps it as a name). Names with other characters are
     * compared exactly: the browser's IDNA rules differ from the server's IDNA
     * 2003 ("straße.de" is "xn--strae-oqa.de" here and "strasse.de" there).
     */
    function canonicalHost(host) {
        let value = String(host || '').trim().replace(/\.+$/, '');
        if (value.startsWith('[') && value.endsWith(']')) value = value.slice(1, -1);
        if (/[^\x00-\x7f]/.test(value)) return value;
        if (!value.includes(':')) return value.toLowerCase();
        try { return new URL(`http://[${value}]/`).hostname.slice(1, -1); }
        catch { return value.toLowerCase(); }
    }

    /**
     * A comparable key for the endpoint and route of a session (camelCase), a
     * history entry or saved host (snake_case) or a connect form payload
     * (proxy_jump / socks_proxy), or null when it can never match a saved host.
     */
    function endpointKey(target) {
        if (!target || typeof target !== 'object') return null;
        // A container opened through its host is another machine than the host.
        if (target.guest) return null;
        const jumpHostId = target.jumpHostId || target.jump_host_id || target.proxy_jump?.jump_host_id || null;
        const socksProxyId = target.socksProxyId || target.socks_proxy_id || target.socks_proxy?.socks_proxy_id || null;
        // A route that was used but is not a saved one (sessions migrated from the
        // Python release) leads somewhere no saved host describes.
        if (((target.viaJump || target.via_jump) && !jumpHostId)
            || ((target.viaSocks || target.via_socks) && !socksProxyId)) return null;
        return JSON.stringify([canonicalHost(target.host), Number(target.port || 22),
            String(target.username || ''), jumpHostId, socksProxyId]);
    }

    function sameEndpoint(a, b) {
        const key = endpointKey(a);
        return key !== null && key === endpointKey(b);
    }

    /**
     * The id of the saved host a session belongs to. With a profileId the server
     * resolved the target from that saved host and ignored the typed endpoint, so
     * it is the owner even when another saved host has the same endpoint. Without
     * one, the saved host with the same endpoint; with several, the latest edited.
     */
    function ownerId(session, savedHosts = []) {
        if (!session || session.guest) return null;
        if (session.profileId) return session.profileId;
        const matches = savedHosts.filter(profile => profile?.id && sameEndpoint(session, profile));
        matches.sort((a, b) => String(b.updated_at || '').localeCompare(String(a.updated_at || '')));
        return matches[0]?.id || null;
    }

    // `guest` of a session is the VMID of a Proxmox container or the name of a
    // Docker container; both are other machines than the host.
    /** What tells a container apart on its host: "CT 101" or "Docker web-1". */
    const guestId = guest => (typeof guest === 'string' ? `Docker ${guest}` : `CT ${guest}`);

    /** The name of the container a session runs in ("nextcloud", "CT 101" without a name); empty for a host. */
    function guestLabel(session) {
        if (!session?.guest) return '';
        return String(session.guestName || '').trim() || (typeof session.guest === 'string' ? session.guest : guestId(session.guest));
    }

    return {canonicalHost, endpointKey, sameEndpoint, ownerId, guestLabel, guestId};
}));
