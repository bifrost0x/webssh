const test = require('node:test');
const assert = require('node:assert/strict');
const guide = require('../../static/js/command-guide.js');
const launcher = require('../../static/js/session-command-launcher.js');
const HostPlatform = require('../../static/js/host-platform.js');

const table = require('../../internal/commands/system_guide.json');
const catalog = ['system_commands.json', 'system_commands_more.json']
    .flatMap(name => require(`../../internal/commands/${name}`))
    .map(command => ({...command, ...table[command.id]}));
const byId = id => catalog.find(command => command.id === id);
const fitting = (system, topic) => catalog.filter(command => command.topic === topic && guide.fits(command, system));

test('the guide names exactly the built-in commands', () => {
    assert.deepEqual(Object.keys(table).sort(), catalog.map(command => command.id).sort());
});

test('a detected platform maps to a known system or to none', () => {
    for (const [platform, system] of [['ubuntu', 'debian'], ['proxmox', 'debian'], ['rockylinux', 'fedora'],
        ['manjaro', 'arch'], ['alpinelinux', 'alpine'], ['opnsense', 'freebsd'], ['apple', 'macos'], ['nixos', 'linux']]) {
        assert.equal(guide.systemFor(platform), system, platform);
    }
    for (const platform of ['server', 'mikrotik', 'cisco', undefined, 'constructor']) assert.equal(guide.systemFor(platform), null);
    for (const platform of Object.keys(HostPlatform.labels)) {
        const system = guide.systemFor(platform);
        assert.ok(system === null || Object.hasOwn(guide.SYSTEMS, system), platform);
    }
});

test('a host sees its own package manager and init system, not the others', () => {
    assert.equal(guide.fits(byId('sys-001'), 'debian'), true);
    assert.equal(guide.fits(byId('sys-001'), 'fedora'), false);
    assert.equal(guide.fits(byId('pkg-dnf-install'), 'fedora'), true);
    assert.equal(guide.fits(byId('pkg-dnf-install'), 'debian'), false);
    assert.equal(guide.fits(byId('sys-011'), 'alpine'), false);
    assert.equal(guide.fits(byId('svc-openrc-restart'), 'alpine'), true);
    assert.equal(guide.fits(byId('mac-001'), 'debian'), false);
    assert.equal(guide.fits(byId('docker-002'), 'windows'), true);
});

test('what is not known about a host hides nothing', () => {
    // An unlisted Linux states no package manager, so every Linux one stays.
    assert.equal(guide.fits(byId('sys-001'), 'linux'), true);
    assert.equal(guide.fits(byId('pkg-pacman-install'), 'linux'), true);
    assert.equal(guide.fits(byId('pkg-pkg-install'), 'linux'), false);
    for (const system of [null, undefined, 'all', 'plan9', 'constructor']) {
        assert.equal(catalog.every(command => guide.fits(command, system)), true, String(system));
    }
    assert.equal(guide.fits({os: ['linux']}, 'debian'), true);
    assert.equal(guide.fits({}, 'windows'), true);
});

test('every system has commands for the everyday topics', () => {
    const everyday = ['updates', 'packages', 'services', 'logs', 'disk', 'processes', 'system', 'users', 'network'];
    for (const system of Object.keys(guide.SYSTEMS)) {
        for (const topic of everyday) assert.ok(fitting(system, topic).length > 0, `${system}: ${topic}`);
        assert.ok(fitting(system, 'updates').some(command => command.featured), `${system}: a ready update`);
    }
    for (const command of catalog) assert.ok(guide.TOPICS.includes(command.topic), command.id);
});

test('one system never shows two package managers', () => {
    for (const [system, {pm}] of Object.entries(guide.SYSTEMS)) {
        if (!pm) continue;
        const managers = new Set([...fitting(system, 'updates'), ...fitting(system, 'packages')].map(command => command.needs));
        assert.deepEqual([...managers], [pm], system);
    }
});

test('built-in commands that need root carry sudo, a combination per step', () => {
    const entries = launcher.buildLauncherEntries(catalog, []);
    const entry = id => entries.find(item => item.id === id);
    assert.equal(entry('sys-001').autoSudo, true);
    assert.equal(entry('sys-001').insertText, 'apt update');
    assert.equal(entry('sys-001').sudoInsertText, 'sudo apt update');
    assert.equal(entry('sys-016').autoSudo, false);
    assert.equal(entry('ready-apt-update').sudoInsertText, 'sudo apt update && sudo apt upgrade -y');
    assert.equal(entry('ready-apt-check').sudoInsertText, 'sudo apt update && apt list --upgradable');
    assert.equal(entry('ready-disk-linux').sudoInsertText, 'df -h && sudo du -xh / --max-depth=1 2>/dev/null | sort -rh | head -15');
    // No step needs root: the user's own sudo choice prefixes the line as before.
    assert.equal(entry('ready-docker-overview').autoSudo, false);
    assert.equal(entry('ready-docker-overview').sudoInsertText, 'sudo docker ps -a && docker system df');
    assert.equal(entry('ready-brew-update').autoSudo, false);
});

test('only built-in commands are guided; an edited combination is plain text again', () => {
    const own = {...byId('sys-001'), isSystem: false};
    const [personal] = launcher.buildLauncherEntries([own], []);
    assert.equal(personal.autoSudo, false);
    assert.equal(personal.topic, '');
    const [forged] = launcher.buildLauncherEntries([{...byId('ready-apt-update'), isSystem: false}, ...catalog], []);
    assert.equal(forged.sudoInsertText, 'sudo apt update && apt upgrade -y');
    const edited = launcher.buildLauncherEntries([{...byId('ready-apt-update'), parameters: '; reboot'}, byId('sys-001'), byId('sys-002')], [])[0];
    assert.equal(edited.autoSudo, false);
    assert.equal(edited.sudoInsertText, 'sudo apt update && apt upgrade -y ; reboot');
    assert.equal(edited.safety, null);
});

test('the system of a host follows the detection until the user chooses one', () => {
    const panel = Object.create(launcher);
    panel.systems = {};
    panel.savePreferences = () => {};
    const session = {host: 'Edge-01.example', detectedPlatform: 'ubuntu'};
    assert.deepEqual(panel.systemChoice(session), {key: 'edge-01.example|22||', chosen: '', detected: 'debian', active: 'debian'});
    panel.setSystem(session, 'fedora');
    assert.equal(panel.systemChoice(session).active, 'fedora');
    assert.equal(panel.systemChoice({host: 'other', detectedPlatform: 'ubuntu'}).active, 'debian');
    panel.setSystem(session, 'all');
    assert.deepEqual(panel.systemChoice(session), {key: 'edge-01.example|22||', chosen: 'all', detected: 'debian', active: null});
    panel.setSystem(session, '');
    assert.equal(panel.systemChoice(session).active, 'debian');
    panel.systems = {'edge-01.example|22||': 'toString'};
    assert.equal(panel.systemChoice(session).chosen, '');
    assert.equal(panel.systemChoice({host: 'router', detectedPlatform: 'mikrotik'}).active, null);
    assert.equal(panel.systemChoice({host: 'constructor', detectedPlatform: 'ubuntu'}).active, 'debian');
    assert.equal(panel.systemChoice(undefined).active, null);
    panel.setSystem(session, 'fedora');
    assert.equal(panel.systemChoice({...session, port: 2222}).active, 'debian');
    assert.equal(panel.systemChoice({...session, jumpHostId: 'j1'}).active, 'debian');
});

test('the saved host of a session names its system when the session detected none', t => {
    const saved = {id: 'p1', name: 'fedora-box', host: 'edge-02.example', port: 22, username: 'ops', detected_platform: 'ubuntu'};
    globalThis.HostPlatform = HostPlatform;
    globalThis.ProfileManager = {profiles: [saved]};
    t.after(() => { delete globalThis.HostPlatform; delete globalThis.ProfileManager; });
    const panel = Object.create(launcher);
    panel.systems = {};
    const session = {host: 'edge-02.example', port: 22, username: 'ops', profileId: 'p1'};
    assert.equal(panel.systemChoice(session).detected, 'debian');
    assert.equal(panel.systemChoice({...session, detectedPlatform: 'fedora'}).detected, 'fedora');
    // Another endpoint than the saved host describes, and a platform only guessed from the name.
    assert.equal(panel.systemChoice({...session, host: 'elsewhere.example'}).detected, null);
    saved.detected_platform = '';
    assert.equal(HostPlatform.resolve(saved).source, 'hint');
    assert.equal(panel.systemChoice(session).detected, null);
    saved.platform_icon = 'archlinux';
    assert.equal(panel.systemChoice(session).detected, 'arch');
});

test('a system selector follows the detection and names what it follows', () => {
    const t = (key, fallback) => fallback;
    const follow = detected => guide.systemOptions(detected, t)[0];
    assert.deepEqual(follow([]), ['', 'All systems (none detected)']);
    assert.deepEqual(follow([null, 'nonsense']), ['', 'All systems (none detected)']);
    assert.deepEqual(follow(['debian']), ['', 'Debian / Ubuntu (detected)']);
    assert.deepEqual(follow(['debian', 'fedora']), ['', 'Fits every selected host']);
    const values = guide.systemOptions(['debian'], t).map(([value]) => value);
    assert.deepEqual(values, ['', ...Object.keys(guide.SYSTEMS), 'all']);
});

test('an OS name without a detected platform still names a system', () => {
    assert.equal(guide.systemOfName('Ubuntu 24.04.1 LTS'), 'debian');
    assert.equal(guide.systemOfName('Linux 6.8.0'), 'linux');
    assert.equal(guide.systemOfName('FreeBSD 14.1'), 'freebsd');
    assert.equal(guide.systemOfName('Darwin'), 'macos');
    assert.equal(guide.systemOfName('Windows Server 2022'), 'windows');
    assert.equal(guide.systemOfName('RouterOS'), null);
    assert.equal(guide.systemOfName(undefined), null);
});

test('the system of a command is matched without regard to case', () => {
    assert.equal(guide.fits({os: ['Windows']}, 'windows'), true);
    assert.equal(guide.fits({os: ['Windows']}, 'debian'), false);
});

test('a search lists the best match first and a ready combination before its single commands', () => {
    const found = launcher.buildLauncherEntries(catalog.map(command => ({...command, isSystem: true})), [], 'updat')
        .filter(entry => guide.fits(entry, 'debian'));
    const names = found.map(entry => entry.name);
    assert.equal(found[0].id, 'ready-apt-update');
    assert.ok(names.indexOf('Update Package Lists') < names.indexOf('Git Submodule Update'));
    assert.ok(names.indexOf('Git Submodule Update') < names.indexOf('Follow Log'));
});

test('a check that finds nothing answers instead of failing', () => {
    assert.match(byId('pkg-apt-reboot-needed').command, /\|\| echo /);
    assert.match(byId('log-messages').command, /\|\| echo /);
});

test('a corrected template replaces the original text, system and privileges', () => {
    const text = id => [byId(id).command, byId(id).parameters].filter(Boolean).join(' ');
    assert.equal(text('docker-016'), 'docker compose up -d');
    assert.equal(text('net-048'), 'resolvectl flush-caches');
    assert.equal(text('sys-014'), 'systemctl status service-name --no-pager');
    assert.equal(byId('docker-016').safety.command, 'docker compose up');
    assert.equal(byId('docker-compose-up'), undefined);
    for (const id of ['net-050', 'user-012', 'log-journal-errors', 'log-messages']) assert.equal(byId(id).sudo, true, id);
    assert.equal(guide.fits(byId('file-047'), 'macos'), false);
    assert.equal(guide.fits(byId('file-043'), 'fedora'), false);
    assert.equal(guide.fits(byId('net-004'), 'windows'), false);
    assert.equal(guide.fits(byId('net-win-tracert'), 'windows'), true);
});

test('a template offered on Windows needs no shell redirection or single quotes', () => {
    for (const command of catalog.filter(command => guide.fits(command, 'windows'))) {
        const bare = [command.command, command.parameters].join(' ').replace(/"[^"]*"/g, '');
        assert.doesNotMatch(bare, /[<>']|\$\(/, command.id);
    }
});

test('a command names the system that tells it from others with the same name', () => {
    const {labelOf} = require('../../static/js/command-guide.js');
    assert.equal(labelOf({os: ['linux'], needs: 'apt'}), 'Debian / Ubuntu');
    assert.equal(labelOf({os: ['linux'], needs: 'systemd'}), 'systemd');
    assert.equal(labelOf({os: ['linux'], needs: 'openrc'}), 'Alpine Linux');
    assert.equal(labelOf({os: ['macos', 'bsd']}), 'macOS, BSD');
    assert.equal(labelOf({os: ['all']}), '');
});
