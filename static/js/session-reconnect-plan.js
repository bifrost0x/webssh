/* Whether a session reconnects directly or through the connection form, and its payload: pure functions, no DOM. */
(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root?.document) root.SessionReconnectPlan = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    function authTypeOf(session) {
        return session.authType || (session.keyId ? 'key' : 'password');
    }

    const isShared = session => String(session.profileId || '').startsWith('share:');

    /**
     * The saved route a reconnect may send. A route that is not loaded, deleted,
     * unknown, legacy (no saved id) or conflicting is unresolved; only the saved
     * reference is ever sent, so a password route needs the form for its password.
     */
    function routeOf(session, {jumpHosts, socksProxies}) {
        if (session.socksProxyId || session.viaSocks) {
            const proxy = socksProxies?.loaded === true ? socksProxies.getById(session.socksProxyId) : null;
            const unresolved = !proxy || Boolean(session.jumpHostId || session.viaJump) || session.reconnectRouteKnown === false;
            return {unresolved, requiresForm: unresolved || proxy?.auth_type === 'password',
                proxyJump: null, socksProxy: proxy && !unresolved ? {socks_proxy_id: proxy.id} : null};
        }
        const requiredId = session.jumpHostId || '';
        const jump = jumpHosts?.loaded === true && requiredId ? jumpHosts.getById(requiredId) : null;
        const unresolved = Boolean((requiredId && !jump) || (session.viaJump && !requiredId)
            || session.reconnectRouteKnown === false);
        return {unresolved, requiresForm: unresolved || jump?.auth_type === 'password',
            proxyJump: jump ? {jump_host_id: requiredId} : null, socksProxy: null};
    }

    function formReason(session, route, {keys = [], keysLoaded = false, savedPassword}) {
        if (route.requiresForm) return route.unresolved ? 'route-unresolved' : 'route-password';
        const authType = authTypeOf(session);
        if (authType === 'tailscale') return null;
        if (authType === 'password' && savedPassword?.(session)) return null;
        if (authType !== 'key' || !session.keyId) return 'password';
        // Until the key list is loaded nobody knows whether the key still works,
        // and a reconnect with a deleted key fails after the session is gone.
        if (!keysLoaded) return 'keys-not-loaded';
        const key = keys.find(item => item?.id === session.keyId);
        if (!key) return 'key-missing';
        if (key.usable !== true) return 'key-unusable';
        return null;
    }

    /**
     * How a session reconnects: `direct` only for Tailscale, a usable saved key or
     * the password assigned to its saved host, over a route that needs no form,
     * and for a persistent candidate only in tmux. Everything else reopens the
     * pre-filled connection form, also a sign-in the host refused last time.
     * state: {keys, keysLoaded, savedPassword(session), refused(session), jumpHosts: {loaded, getById}, socksProxies: {loaded, getById}}
     */
    function reconnectPlan(session, state = {}) {
        // The server knows the sign-in and the route of a host another account shares.
        if (isShared(session)) return {mode: 'direct', reason: 'shared', route: {unresolved: false, requiresForm: false, proxyJump: null, socksProxy: null}};
        const route = routeOf(session, state);
        let reason = formReason(session, route, state);
        if (!reason && state.refused?.(session)) reason = 'refused';
        if (!reason && session.isPersistentCandidate && !session.useTmux) reason = 'not-tmux';
        return reason ? {mode: 'form', reason, route} : {mode: 'direct', reason: authTypeOf(session), route};
    }

    /** The ssh_connect payload of a direct reconnect, without its client_request_id. */
    function reconnectPayload(session, plan) {
        if (plan?.mode !== 'direct') throw new Error('A reconnect payload needs a direct plan.');
        const authType = isShared(session) ? 'password' : authTypeOf(session);
        const payload = {
            host: session.host,
            port: parseInt(session.port),
            username: session.username,
            profile_id: session.profileId || null,
            profile_context_optional: true,
            auth_type: authType,
            display_name: session.displayName,
        };
        if (authType === 'key') payload.key_id = session.keyId;
        // The saved host stands for the password assigned to it.
        if (authType === 'password' && !isShared(session)) payload.credential_id = session.profileId;
        if (session.guest) {
            payload.guest = session.guest;
            payload.guest_name = session.guestName;
        } else if (session.useTmux) {
            payload.use_tmux = true;
            payload.reconnect_tmux_name = session.tmuxSessionName;
        } else if (session.useHerdr === true) {
            payload.use_herdr = true;
        }
        if (plan.route.proxyJump) payload.proxy_jump = plan.route.proxyJump;
        if (plan.route.socksProxy) payload.socks_proxy = plan.route.socksProxy;
        return payload;
    }

    return {reconnectPlan, reconnectPayload};
}));
