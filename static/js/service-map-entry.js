/* The ways into the X-ray view from outside the diagnostics: the button beside
   the terminal, and saved hosts, which are connected first when they have no
   open session. Only a press of a button connects. */
(function (root) {
    'use strict';

    const doc = root.document;
    const {t} = root.ServiceMapText;
    // The id of the host whose map opens as soon as its session is there.
    let wanted = null;
    let from = null; // what was pressed for it
    // The sessions there were before; the one the attempt brings is another.
    let before = new Set();

    const manager = () => (typeof SessionManager === 'undefined' ? null : SessionManager);
    const connecting = () => Object.keys(manager()?.pendingConnections || {}).length > 0
        || Boolean(doc.getElementById('connectionModal')?.classList.contains('show'));

    /** Opens the map once the session is there; an attempt that ended without one ends the wish. */
    function settle() {
        // Another map is being read: this one opens after it.
        if (!wanted || root.ServiceMap.isOpen()) return;
        const hosts = root.ProfileManager?.profiles || [];
        const session = Object.entries(manager()?.sessions || {}).filter(([id, item]) => item.connected && !before.has(id)
            && root.SavedHostRoute.ownerId(item, hosts) === wanted).map(([id]) => id).at(-1);
        if (!session && connecting()) return;
        wanted = null;
        if (session) root.ServiceMap.open(session, from); else root.ServiceMap.forget();
    }
    // The page finishes with the connection, its dialog and the new session first.
    const settleSoon = () => { if (wanted) root.setTimeout(settle, 0); };

    /** Opens the map of a saved host, after connecting it when it has no session. */
    function openHost(profileId, opener) {
        const session = root.ServiceMap.sessionFor(profileId);
        if (session) {
            wanted = null;
            root.ServiceMap.open(session, opener);
            return;
        }
        // Pressed again while its connection is under way: the wish stands.
        if (wanted !== profileId || !connecting()) {
            const known = Object.entries(manager()?.sessions || {}).filter(([, item]) => item.connected).map(([id]) => id);
            const started = root.launchProfileForPane?.(profileId);
            if (!started || started === 'rejected') {
                root.ServiceMap.forget();
                return;
            }
            [wanted, from] = [profileId, opener];
            before = new Set(known);
            const name = root.ProfileManager?.profiles?.find(item => item.id === profileId)?.name || '';
            root.showNotification?.(t('connecting', 'The X-ray view reads live. WebSSH connects to {host} first and opens the map after that.', {host: name}), 'info');
        }
        root.primaryWorkspaceController?.showWorkspaces();
    }

    /** The form for a new host, filled with what is known of a machine. */
    function saveHost(prefill) {
        const hosts = root.ProfileManager;
        if (!hosts?.openEditor || !root.primaryWorkspaceController?.open('hosts', doc.getElementById('profileManagementModal'))) return;
        hosts.loadKeys?.();
        root.JumpHostManager?.load?.();
        root.SocksProxyManager?.load?.();
        hosts.openEditor(null, {prefill});
    }

    const offered = profile => Boolean(profile) && root.ServiceMap.readable(profile);
    const activeSession = () => manager()?.getWorkspaceSession?.() || null;

    /** The saved host of an ended session in view; a press connects it again. */
    function endedHost() {
        const session = manager()?.getSession(activeSession());
        const hosts = root.ProfileManager?.profiles || [];
        if (!session || session.connected || root.socket?.connected === false) return null;
        const id = root.SavedHostRoute.ownerId(session, hosts);
        return hosts.some(host => host.id === id) && root.ServiceMap.readable(root.ServiceMap.hostOf(activeSession())) ? id : null;
    }

    /** Why there is no map for the session in view. */
    function reason() {
        const session = manager()?.getSession(activeSession());
        if (session?.connected && root.socket?.connected !== false) {
            return session.guest ? t('needsHost', 'The map is read from the server itself, not from a container opened through it.') : t('needsLinux', 'The map needs a Linux server.');
        }
        return t('noSession', 'The X-ray view reads the server live and needs an open SSH session. Connect to a host first.');
    }

    /** The map of the session in view; without a connection it says what is missing. */
    function openActive(opener = null) {
        const ended = endedHost();
        if (root.ServiceMap.available(activeSession())) root.ServiceMap.open(activeSession(), opener);
        else if (ended) openHost(ended, opener);
        else root.showNotification?.(reason(), 'info');
    }

    function sync() {
        const button = doc.getElementById('contextMapBtn');
        if (!button) return;
        // It stays reachable without a connection, to say what is missing.
        const usable = root.ServiceMap.available(activeSession());
        const ended = !usable && endedHost();
        button.disabled = false;
        button.setAttribute('aria-disabled', String(!usable && !ended));
        button.title = usable ? t('openHint', 'Shows what runs on this server and how it hangs together')
            : ended ? root.ServiceMap.hostHint() : reason();
        if (usable) button.removeAttribute('aria-description');
        else button.setAttribute('aria-description', button.title);
    }

    doc.getElementById('contextMapBtn')?.addEventListener('click', event => openActive(event.currentTarget));
    root.addEventListener('session-workspace-change', () => { sync(); settleSoon(); });
    ['connection-pending-change', 'service-map-closed'].forEach(name => root.addEventListener(name, settleSoon));
    const form = doc.getElementById('connectionModal');
    if (form) new root.MutationObserver(settleSoon).observe(form, {attributes: true, attributeFilter: ['class']});
    ['session-removed', 'languageChanged'].forEach(name => root.addEventListener(name, sync));
    // The page creates its socket after this file. The platform of a session arrives after its start.
    root.addEventListener('load', () => ['connect', 'disconnect', 'host_platform']
        .forEach(name => root.socket?.on(name, () => root.setTimeout(sync, 0))));
    Object.assign(root.ServiceMap, {openHost, openActive, offered, saveHost,
        hostHint: () => t('hostHint', 'Reads live what runs on this host. That needs an SSH session; without one it connects first.')});
    sync();
}(window));
