/* Which built-in commands fit a host: systems, topics and the fit rule. */
(function(root, factory) {
    const api = factory();
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    if (root) root.CommandGuide = api;
})(typeof window !== 'undefined' ? window : globalThis, function() {
    'use strict';
    // What a command can require of a host beyond its operating system.
    // A value the host does not state (init on FreeBSD, the package manager
    // of an unlisted Linux) hides nothing.
    const SYSTEMS = Object.freeze({
        debian: {os: 'linux', pm: 'apt', init: 'systemd', label: 'Debian / Ubuntu'},
        fedora: {os: 'linux', pm: 'dnf', init: 'systemd', label: 'Fedora / RHEL'},
        arch: {os: 'linux', pm: 'pacman', init: 'systemd', label: 'Arch Linux'},
        suse: {os: 'linux', pm: 'zypper', init: 'systemd', label: 'openSUSE'},
        alpine: {os: 'linux', pm: 'apk', init: 'openrc', label: 'Alpine Linux'},
        linux: {os: 'linux', label: 'Linux'},
        freebsd: {os: 'bsd', pm: 'pkg', label: 'FreeBSD'},
        macos: {os: 'macos', pm: 'brew', label: 'macOS'},
        windows: {os: 'windows', pm: 'winget', label: 'Windows'},
    });
    const NEEDS = Object.freeze({apt: 'pm', dnf: 'pm', pacman: 'pm', zypper: 'pm', apk: 'pm', pkg: 'pm', brew: 'pm',
        winget: 'pm', systemd: 'init', openrc: 'init'});
    // Platform ids of HostPlatform. A platform that is missing here (a router
    // OS, a bare "server") names no system, and nothing is filtered for it.
    const PLATFORMS = Object.freeze({
        ubuntu: 'debian', debian: 'debian', proxmox: 'debian', proxmoxbackup: 'debian', raspberrypi: 'debian',
        linuxmint: 'debian', popos: 'debian', kalilinux: 'debian',
        fedora: 'fedora', rockylinux: 'fedora', almalinux: 'fedora', redhat: 'fedora', centos: 'fedora',
        archlinux: 'arch', manjaro: 'arch', endeavouros: 'arch', opensuse: 'suse', alpinelinux: 'alpine',
        linux: 'linux', nixos: 'linux', gentoo: 'linux', voidlinux: 'linux', unraid: 'linux', synology: 'linux',
        qnap: 'linux', openwrt: 'linux', homeassistant: 'linux', truenas: 'linux',
        freebsd: 'freebsd', opnsense: 'freebsd', pfsense: 'freebsd', apple: 'macos', windows: 'windows',
    });
    const TOPICS = Object.freeze(['updates', 'packages', 'services', 'logs', 'disk', 'processes', 'system', 'users',
        'network', 'files', 'docker', 'git', 'database']);

    /** The system a detected platform stands for, or null when it names none. */
    function systemFor(platform) {
        return typeof platform === 'string' && Object.hasOwn(PLATFORMS, platform) ? PLATFORMS[platform] : null;
    }

    /** Whether a command runs on a system; an unknown system fits everything. */
    function fits(command, systemId) {
        if (!Object.hasOwn(SYSTEMS, systemId || '')) return true;
        const system = SYSTEMS[systemId];
        const list = Array.isArray(command?.os) && command.os.length ? command.os : ['all'];
        if (!list.some(os => ['all', system.os].includes(String(os).toLowerCase()))) return false;
        const dimension = NEEDS[command?.needs];
        return !dimension || !system[dimension] || system[dimension] === command.needs;
    }

    /**
     * What tells a command from others with the same name: the systems of its
     * package manager or init system, else its operating systems.
     */
    function labelOf(command) {
        const dimension = NEEDS[command?.needs];
        const named = dimension ? Object.values(SYSTEMS).filter(system => system[dimension] === command.needs) : [];
        if (named.length === 1) return named[0].label;
        if (dimension) return command.needs;
        const names = {linux: 'Linux', bsd: 'BSD', macos: 'macOS', windows: 'Windows'};
        return (Array.isArray(command?.os) ? command.os : []).map(os => names[os]).filter(Boolean).join(', ');
    }

    /**
     * The system of a platform as HostPlatform.resolve() reports it. A platform
     * guessed from the host name is not a detection and names no system.
     */
    function systemOfHost(resolved) {
        return resolved && resolved.source !== 'hint' ? systemFor(resolved.id) : null;
    }

    /** The system a kernel or OS name (uname, OS release) stands for, or null. */
    function systemOfName(name) {
        const text = String(name || '').toLowerCase();
        if (/windows|mingw|msys/.test(text)) return 'windows';
        if (/darwin|mac\s?os|os x/.test(text)) return 'macos';
        if (/bsd/.test(text)) return 'freebsd';
        if (/ubuntu|debian/.test(text)) return 'debian';
        if (/fedora|centos|rhel|red hat|rocky|alma/.test(text)) return 'fedora';
        if (/suse/.test(text)) return 'suse';
        if (/alpine/.test(text)) return 'alpine';
        if (/\barch\b/.test(text)) return 'arch';
        return /linux/.test(text) ? 'linux' : null;
    }

    /**
     * The options of a system selector as [value, label]: '' follows the
     * detected systems, then every system, then 'all'. `t(key, fallback)`
     * translates.
     */
    function systemOptions(detected, t) {
        const label = id => (id === 'linux' ? t('sessionCommands.systemLinux', 'Other Linux') : SYSTEMS[id].label);
        const known = (Array.isArray(detected) ? detected : []).filter(id => Object.hasOwn(SYSTEMS, id || ''));
        const follow = known.length > 1 ? t('sessionCommands.systemSeveral', 'Fits every selected host')
            : known.length ? t('sessionCommands.systemDetected', '{system} (detected)').replace('{system}', () => label(known[0]))
                : t('sessionCommands.systemUnknown', 'All systems (none detected)');
        return [['', follow], ...Object.keys(SYSTEMS).map(id => [id, label(id)]), ['all', t('sessionCommands.systemAll', 'All systems')]];
    }

    /** Fills a select element with the system options and marks the chosen one. */
    function fillSelect(select, detected, chosen, t) {
        select.replaceChildren(...systemOptions(detected, t).map(([value, text]) => {
            const option = select.ownerDocument.createElement('option');
            option.value = value;
            option.textContent = text;
            option.selected = value === chosen;
            return option;
        }));
    }

    return {SYSTEMS, TOPICS, systemFor, systemOfHost, systemOfName, systemOptions, fillSelect, fits, labelOf};
});
