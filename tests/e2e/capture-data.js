// Example data for the product captures: a small homelab with workflows,
// schedules and finished runs. Nothing here reaches a server or a host.
// The machines of the Proxmox host; four of them are saved hosts as well.
const MACHINES = [
    [100, 'qemu', 'docker-01', 'running'], [101, 'lxc', 'photos', 'running'], [102, 'lxc', 'cloud', 'running'],
    [103, 'lxc', 'media', 'running'], [104, 'lxc', 'pi-hole', 'running'], [105, 'lxc', 'paperless', 'running'],
    [106, 'lxc', 'git', 'running'], [110, 'qemu', 'hass', 'running'], [120, 'lxc', 'test', 'stopped'],
].map(([vmid, type, name, status]) => ({vmid, type, name, status}));
const HOSTS = [
    ['pve', 'pve.home.example', 'root', 'Infrastructure', {favorite: true, detected_platform: 'proxmox', detected_os_version: '9.1', detected_virt: 'bare-metal', detected_guests: MACHINES.length,
        guests: {checked_at: Math.floor(Date.now() / 1000) - 120, items: MACHINES}}],
    ['docker-01', 'docker-01.home.example', 'ops', 'Infrastructure', {favorite: true, detected_platform: 'debian', detected_os_version: '12', detected_virt: 'vm', detected_services: ['docker', 'portainer', 'traefik'], detected_container_access: 'ok'}],
    ['nas', 'nas.home.example', 'ops', 'Infrastructure', {detected_platform: 'truenas', detected_os_version: '24.10', detected_virt: 'bare-metal', detected_services: ['samba']}],
    ['photos', 'photos.home.example', 'ops', 'Services', {favorite: true, detected_platform: 'ubuntu', detected_os_version: '24.04', detected_virt: 'lxc', detected_services: ['immich', 'postgresql', 'docker']}],
    ['cloud', 'cloud.home.example', 'ops', 'Services', {detected_platform: 'debian', detected_os_version: '12', detected_virt: 'lxc', detected_services: ['nextcloud', 'mariadb', 'nginx']}],
    ['media', 'media.home.example', 'ops', 'Services', {detected_platform: 'debian', detected_os_version: '12', detected_virt: 'lxc', detected_services: ['jellyfin', 'docker']}],
    ['edge-01', 'edge-01.example', 'deploy', 'Cloud', {jump: true, detected_platform: 'ubuntu', detected_os_version: '24.04', detected_virt: 'vm', detected_services: ['caddy', 'wireguard']}],
    ['db-01', 'db-01.example', 'deploy', 'Cloud', {jump: true, detected_platform: 'rockylinux', detected_os_version: '9.4', detected_virt: 'vm', detected_services: ['postgresql']}],
];
const id = name => `capture-${name}`;
const step = (name, command, sudo = false) => ({name, command, timeout: 300, sudo});
const WORKFLOWS = [
    {id: 'upgrade', name: 'Update Debian hosts', stop_on_error: true, steps: [
        step('Refresh package lists', 'apt-get update', true),
        step('Install upgrades', 'DEBIAN_FRONTEND=noninteractive apt-get -y upgrade', true),
        step('Check for a required restart', 'test -f /run/reboot-required && echo restart || echo none')]},
    {id: 'disk', name: 'Disk space', stop_on_error: false, steps: [
        step('Free space', 'df -hP'), step('Largest logs', 'du -sh /var/log/* | sort -h | tail')]},
    {id: 'backup', name: 'Verify backups', stop_on_error: true, steps: [step('Newest snapshot', 'restic snapshots --latest 1')]},
    {id: 'certificates', name: 'Renew certificates', stop_on_error: true, steps: [
        step('Renew', 'certbot renew --quiet', true), step('Reload the web server', 'systemctl reload caddy', true)]},
];

function automation() {
    const at = hours => new Date(Date.now() + hours * 3_600_000).toISOString();
    const run = (key, workflow, hours, hosts, schedule) => {
        const {name, steps} = WORKFLOWS.find(item => item.id === workflow);
        return {id: `run-${key}`, runbook_id: workflow, schedule_id: schedule, name, status: 'succeeded', created_at: at(-hours), finished_at: at(-hours + 0.01),
            targets: hosts.map(host => ({id: id(host), name: host, host: HOSTS.find(item => item[0] === host)[1], username: 'ops', status: 'succeeded',
                steps: steps.map(item => ({name: item.name, status: 'succeeded', exit_code: 0, duration: 2.4, stdout: 'ok', stderr: '', execution: 'systemd'}))}))};
    };
    // The next local time with this hour, on a Sunday where asked.
    const next = (hour, minute, sunday = false) => {
        const due = new Date();
        due.setHours(hour, minute, 0, 0);
        if (due <= new Date()) due.setDate(due.getDate() + 1);
        if (sunday) due.setDate(due.getDate() + (7 - due.getDay()) % 7);
        return due.toISOString();
    };
    const debian = ['docker-01', 'photos', 'cloud', 'media'];
    const runs = [run('1', 'backup', 5, ['nas'], 'nightly')];
    for (let day = 0; day < 12; day += 1) {
        runs.push(run(`disk-${day}`, 'disk', 7 + day * 24, ['pve', ...debian], 'daily'));
        if (day % 5 === 1) runs.push(run(`upgrade-${day}`, 'upgrade', 9 + day * 24, debian, 'weekly'));
    }
    const schedule = (key, workflow, cron, hosts, due) => ({id: key, runbook_id: workflow, name: WORKFLOWS.find(item => item.id === workflow).name, cron,
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone, enabled: true, profile_ids: hosts.map(id), groups: [], last_status: 'succeeded', next_due: due});
    return {
        state: {enabled: true, runbooks: WORKFLOWS, profiles: HOSTS.map(([name, host, username, group]) => ({id: id(name), name, host, username, port: 22, group, auth_type: 'key', supported: true}))},
        runs: {runs},
        schedules: {schedules: [schedule('daily', 'disk', '30 6 * * *', ['pve', ...debian], next(6, 30)),
            schedule('weekly', 'upgrade', '0 4 * * 0', debian, next(4, 0, true)), schedule('nightly', 'backup', '0 3 * * *', ['nas'], next(3, 0))]},
    };
}

/** Answer the read requests with the example data; call it before the page loads. */
async function routeExampleData(page) {
    const data = automation();
    for (const [name, json] of Object.entries(data)) {
        await page.route(`**/api/automation/${name}`, route => (route.request().method() === 'GET' ? route.fulfill({json}) : route.abort()));
    }
    await page.route('**/api/overview/status', async route => {
        const response = await route.fetch();
        const body = await response.json();
        await route.fulfill({response, json: {...body, hosts: HOSTS.map(([name]) => ({id: id(name), state: 'ready', host_key: 'trusted', auth: 'ready'}))}});
    });
    await page.route('**/api/overview/reachability', route => route.fulfill({json: {
        results: Object.fromEntries(HOSTS.map(([name], index) => [id(name), {state: 'reachable', latency_ms: 2 + (index % 5) * 3}])),
        checked_at: Date.now() / 1000 - 90,
    }}));
    await page.route('**/api/profiles/*/context', route => route.fulfill({json: {
        notes: 'Runs the containers of the house. Compose files are in /opt/stacks.\nRestart order: traefik, then the rest.',
        directories: ['/opt/stacks', '/var/lib/docker/volumes'], command_sets: [], revision: 1,
    }}));
}

/** Replace the seeded hosts with the example hosts. */
async function showExampleHosts(page) {
    await page.evaluate(hosts => {
        const manager = window.ProfileManager;
        const template = manager.profiles.find(profile => profile.auth_type === 'key') || manager.profiles[0];
        const jump = window.JumpHostManager.jumpHosts[0]?.id || null;
        const now = Math.floor(Date.now() / 1000) - 7200;
        // Opening the Hosts page asks for the saved hosts, keys and jump hosts again.
        manager.loadProfiles = () => {};
        manager.loadKeys = () => {};
        window.JumpHostManager.load = () => {};
        manager.setKeys(manager.keys.map(key => ({...key, name: 'Operations Ed25519'})));
        manager.setProfiles(hosts.map(([id, name, host, username, group, {jump: viaJump, ...facts}]) => ({
            ...template, id, name, host, username, group, port: 22, favorite: false, jump_host_id: viaJump ? jump : null, socks_proxy_id: null,
            post_connect_mode: 'none', command_id: null, command_set_id: null, startup_commands: '',
            detection_state: 'detected', platform_checked_at: now, services_checked_at: now, ...facts,
        })));
    }, HOSTS.map(([name, ...rest]) => [id(name), name, ...rest]));
}

module.exports = {routeExampleData, showExampleHosts};
