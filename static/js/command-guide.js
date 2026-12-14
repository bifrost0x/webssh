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
        if (!list.some(os => os === 'all' || os === system.os)) return false;
        const dimension = NEEDS[command?.needs];
        return !dimension || !system[dimension] || system[dimension] === command.needs;
    }

    return {SYSTEMS, TOPICS, systemFor, fits};
});
