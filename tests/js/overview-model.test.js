const test = require('node:test');
const assert = require('node:assert/strict');
const Model = require('../../static/js/overview-model.js');
require('../../static/js/host-identity.js');

const profiles = [
    {id: 'web', name: 'web-01', host: '10.0.0.1', port: 22, username: 'root', group: 'Prod'},
    {id: 'db', name: 'db-01', host: '10.0.0.2', port: 2222, username: 'pg', group: 'Prod', jump_host_id: 'j1', favorite: true},
    {id: 'nas', name: 'nas', host: '192.168.1.5', username: 'admin', jump_host_id: 'gone'},
];
const jumps = [{id: 'j1', name: 'bastion'}];

test('host states combine readiness, routes, reachability and open sessions', () => {
    const readiness = [{id: 'web', state: 'ready', host_key: 'trusted'}, {id: 'db', state: 'action', host_key: 'unknown'}, {id: 'nas', state: 'ready'}];
    const hosts = Model.hosts({profiles, jumps, jumpsLoaded: true, readiness, reachability: {web: {state: 'unreachable'}},
        sessions: [{id: 's1', connected: true, host: '10.0.0.2', port: 2222, username: 'pg', jumpHostId: 'j1'}]});
    const byId = Object.fromEntries(hosts.map(host => [host.id, host]));
    assert.equal(byId.web.state, 'unreachable');
    assert.equal(byId.db.state, 'live');
    assert.equal(byId.db.sessionId, 's1');
    assert.equal(byId.nas.state, 'broken');
    assert.equal(byId.db.destination, 'pg@10.0.0.2:2222');
    assert.equal(hosts[0].id, 'db', 'favorites sort first');
    assert.deepEqual(byId.db.route, {kind: 'jump', name: 'bastion', id: 'j1'});
});

test('a session or history entry counts only for the saved host with the same route', () => {
    const now = Date.parse('2026-11-07T10:00:00Z');
    const pair = [{id: 'direct', name: 'direct', host: '10.0.0.9', username: 'u'},
        {id: 'jumped', name: 'jumped', host: '10.0.0.9', username: 'u', jump_host_id: 'j1'}];
    const byId = sessions => Object.fromEntries(Model.hosts({profiles: pair, jumps, jumpsLoaded: true, sessions})
        .map(host => [host.id, host]));
    const direct = byId([{id: 's1', connected: true, host: '10.0.0.9', port: 22, username: 'u'}]);
    assert.equal(direct.direct.sessionId, 's1');
    assert.equal(direct.jumped.sessionId, null);
    const jumped = byId([{id: 's2', connected: true, host: '10.0.0.9', port: 22, username: 'u', jumpHostId: 'j1', viaJump: 'bastion'}]);
    assert.equal(jumped.jumped.sessionId, 's2');
    assert.equal(jumped.direct.sessionId, null);
    const hostList = Model.hosts({profiles: pair, jumps, jumpsLoaded: true});
    const events = Model.activity({hostList, now,
        history: [{host: '10.0.0.9', port: 22, username: 'u', jump_host_id: 'j1', timestamp: now - 1}]});
    assert.deepEqual(events.map(event => event.hostId), ['jumped']);
    // A history entry through an unsaved jump host belongs to neither.
    const adHoc = Model.activity({hostList, now,
        history: [{host: '10.0.0.9', port: 22, username: 'u', via_jump: 'bastion', timestamp: now - 1}]});
    assert.deepEqual(adHoc, []);
});

test('unknown readiness stays unknown until the server answers', () => {
    const [host] = Model.hosts({profiles: [profiles[0]], jumpsLoaded: true});
    assert.equal(host.state, 'unknown');
    const metrics = Model.metrics({hostList: [host]});
    assert.equal(metrics.hosts.loaded, false);
});

test('filter matches name, destination, group and route', () => {
    const hosts = Model.hosts({profiles, jumps, jumpsLoaded: true});
    assert.deepEqual(Model.filter(hosts, 'bastion').map(host => host.id), ['db']);
    assert.deepEqual(Model.filter(hosts, '192.168').map(host => host.id), ['nas']);
    assert.equal(Model.filter(hosts, '  ').length, 3);
});

test('filter also matches role, platform and service labels', () => {
    const identityProfiles = [
        {id: 'dock', name: 'alpha', host: '10.1.0.1', detected_platform: 'ubuntu', detected_services: ['docker', 'paperless']},
        {id: 'pve', name: 'beta', host: '10.1.0.2', detected_platform: 'proxmox'},
        {id: 'u2', name: 'gamma', host: '10.1.0.3', detected_platform: 'ubuntu'},
        {id: 'bare', name: 'delta', host: '10.1.0.4', group: 'Lab'},
    ];
    const hosts = Model.hosts({profiles: identityProfiles});
    const ids = query => Model.filter(hosts, query).map(host => host.id).sort();
    assert.deepEqual(ids('paperless'), ['dock']);
    assert.deepEqual(ids('hypervisor'), ['pve']);
    assert.deepEqual(ids('UBUNTU'), ['dock', 'u2']);
    assert.deepEqual(ids('lab'), ['bare']);
    assert.deepEqual(ids('server'), [], 'the default role of an unidentified host is not searchable');
    assert.equal(Model.filter(hosts, '').length, 4);
});

test('filter uses the translated role label and honours a manual server role', () => {
    const hosts = Model.hosts({profiles: [
        {id: 'doc', name: 'a', host: '10.2.0.1', detected_services: ['paperless']},
        {id: 'man', name: 'b', host: '10.2.0.2', role_override: 'server'},
    ]});
    globalThis.i18n = {t: key => (key === 'role.docs' ? 'Dokumente' : key)};
    try {
        assert.deepEqual(Model.filter(hosts, 'dokumente').map(host => host.id), ['doc']);
        assert.deepEqual(Model.filter(hosts, 'server').map(host => host.id), ['man']);
    } finally {
        delete globalThis.i18n;
    }
});

test('filter keeps the plain matching when the identity modules are absent', () => {
    const hosts = Model.hosts({profiles: [{id: 'doc', name: 'alpha', host: '10.2.0.1', detected_services: ['paperless']}]});
    const {HostIdentity, HostPlatform} = globalThis;
    delete globalThis.HostIdentity;
    delete globalThis.HostPlatform;
    try {
        assert.deepEqual(Model.filter(hosts, 'paperless'), []);
        assert.deepEqual(Model.filter(hosts, 'alpha').map(host => host.id), ['doc']);
    } finally {
        globalThis.HostIdentity = HostIdentity;
        globalThis.HostPlatform = HostPlatform;
    }
});

test('automation bins count fourteen local days and ignore older runs', () => {
    const now = new Date(2026, 10, 7, 12).getTime();
    const runs = [
        {created_at: new Date(2026, 10, 7, 9).toISOString(), outcome: 'succeeded'},
        {created_at: new Date(2026, 10, 7, 10).toISOString(), outcome: 'failed'},
        {created_at: new Date(2026, 10, 1, 10).toISOString(), outcome: 'unknown'},
        {created_at: new Date(2026, 9, 1, 10).toISOString(), outcome: 'succeeded'},
        {created_at: 'not a date', outcome: 'succeeded'},
    ];
    const bins = Model.automationBins(runs, now);
    assert.equal(bins.length, 14);
    assert.deepEqual([bins[13].succeeded, bins[13].failed], [1, 1]);
    assert.equal(bins.reduce((sum, bin) => sum + bin.other, 0), 1);
    const metrics = Model.metrics({runs, now});
    assert.equal(metrics.automation.runs, 3);
    assert.equal(metrics.automation.rate, 33);
});

test('next run is the earliest enabled future schedule', () => {
    const now = Date.parse('2026-11-07T10:00:00Z');
    const metrics = Model.metrics({now, schedules: [
        {name: 'later', enabled: true, next_due: '2026-11-08T09:00:00Z'},
        {name: 'paused', enabled: false, next_due: '2026-11-07T11:00:00Z'},
        {name: 'soon', enabled: true, next_due: '2026-11-07T12:00:00Z'},
    ]});
    assert.equal(metrics.nextRun.name, 'soon');
});

test('headline picks the most severe condition', () => {
    const ready = Model.hosts({profiles: [profiles[0]], readiness: [{id: 'web', state: 'ready'}]});
    assert.equal(Model.headline({hostList: ready}).key, 'ready');
    assert.equal(Model.headline({hostList: []}).key, 'empty');
    assert.equal(Model.headline({hostList: ready, attentionItems: [{}]}).tone, 'warning');
    // The headline counts what the items cover, like the KPI: four hosts plus one run are five.
    assert.equal(Model.headline({hostList: ready, attentionItems: [{kind: 'host-keys', count: 4}, {kind: 'run-failed'}]}).count, 5);
    assert.equal(Model.headline({connected: false, hostList: ready}).key, 'disconnected');
});

test('attention lists actionable items only', () => {
    const now = Date.parse('2026-11-07T10:00:00Z');
    const hosts = Model.hosts({profiles, jumps, jumpsLoaded: true, readiness: [
        {id: 'web', state: 'action', host_key: 'unknown', auth: 'prompt'},
        {id: 'db', state: 'action', host_key: 'trusted', auth: 'password_changed'},
        {id: 'nas', state: 'ready', host_key: 'trusted'},
    ]});
    const items = Model.attention({hostList: hosts, now,
        runs: [{id: 'r1', name: 'Backup', outcome: 'failed', created_at: '2026-11-07T08:00:00Z'},
            {id: 'r0', name: 'Old', outcome: 'failed', created_at: '2026-11-01T08:00:00Z'}],
        schedules: [{name: 'Nightly', last_status: 'needs_review'}, {name: 'Fine', last_status: 'succeeded'}]});
    assert.deepEqual(items.map(item => item.kind), ['host-keys', 'jump-missing', 'credentials', 'run-failed', 'schedule-review']);
    assert.equal(items[0].count, 1);
});

test('activity merges sessions, saved-host connections and runs, newest first', () => {
    const now = Date.parse('2026-11-07T10:00:00Z');
    const hosts = Model.hosts({profiles, jumps, jumpsLoaded: true,
        sessions: [{id: 's1', connected: true, host: '10.0.0.1', port: 22, username: 'root'}]});
    const events = Model.activity({hostList: hosts, now, sessions: [{id: 's1', connected: true, host: '10.0.0.1', port: 22, username: 'root'}],
        history: [{host: '192.168.1.5', port: 22, username: 'admin', jump_host_id: 'gone', timestamp: now - 3600000}, {host: 'unknown', port: 22, username: 'x', timestamp: now}],
        runs: [{id: 'r', name: 'Updates', outcome: 'succeeded', created_at: '2026-11-07T09:30:00Z'}]});
    assert.deepEqual(events.map(event => event.kind), ['session', 'run-succeeded', 'connection']);
});

test('platforms are counted and sorted by frequency', () => {
    const hosts = Model.hosts({profiles});
    const resolve = profile => ({id: profile.id === 'nas' ? 'truenas' : 'ubuntu'});
    assert.deepEqual(Model.platforms(hosts, resolve).map(entry => [entry.platform.id, entry.count]), [['ubuntu', 2], ['truenas', 1]]);
});

test('topology keeps labels away from the center and summarises large hubs', () => {
    const many = Array.from({length: 20}, (_, index) => ({id: `h${index}`, name: `host-${index}`, host: `10.1.0.${index}`, username: 'u',
        jump_host_id: index < 5 ? 'j1' : undefined}));
    const layout = Model.topology(Model.hosts({profiles: many, jumps, jumpsLoaded: true}), {perHub: 12});
    const direct = layout.hubs.find(hub => hub.kind === 'direct');
    assert.equal(direct.hidden, 3);
    for (const node of layout.nodes) {
        assert.ok(node.x >= 0 && node.x <= layout.width && node.y >= 0 && node.y <= layout.height);
        assert.equal(node.anchor, node.x < layout.center.x ? 'end' : 'start');
    }
    const directYs = layout.nodes.filter(node => node.hub === 'direct').map(node => node.y).sort((a, b) => a - b);
    assert.ok(directYs.every((y, index) => index === 0 || y - directYs[index - 1] >= 20), 'labels do not overlap vertically');
});

test('greeting follows the time of day', () => {
    assert.equal(Model.greetingKey(7), 'greetingMorning');
    assert.equal(Model.greetingKey(14), 'greetingDay');
    assert.equal(Model.greetingKey(21), 'greetingEvening');
});

test('topology height follows the inventory and stays bounded', () => {
    const make = (count, jump) => Model.hosts({profiles: Array.from({length: count}, (_, index) => ({id: `h${index}`, name: `h${index}`, host: `10.0.0.${index}`,
        jump_host_id: jump ? 'j1' : undefined})), jumps, jumpsLoaded: true});
    const small = Model.topology(make(1));
    assert.equal(small.height, 220, 'one host does not leave an empty canvas');
    assert.ok(small.center.x > small.width / 2, 'a direct-only drawing is centred instead of leaving the right half empty');
    assert.equal(Model.topology(make(40)).height, 520);
    assert.equal(Model.topology(make(3), {height: 440}).height, 440, 'an explicit height wins');
    for (const node of Model.topology(make(12, true)).nodes) assert.ok(node.x <= 1200 - 190, 'labels keep room on the right');
});

test('unchecked hosts count neither as reachable nor as down', () => {
    const hosts = Model.hosts({profiles, jumps, jumpsLoaded: true, reachability: {web: {state: 'unchecked'}, db: {state: 'reachable'}}});
    assert.notEqual(hosts.find(host => host.id === 'web').state, 'unreachable');
    const metrics = Model.metrics({hostList: hosts, reachability: {web: {state: 'unchecked'}, db: {state: 'reachable'}}});
    assert.deepEqual(metrics.reachability, {checked: 1, reachable: 1});
});

test('restart and security update facts become grouped attention items; unknown, stale and future-dated stay out', () => {
    const now = Date.UTC(2026, 10, 8, 12);
    const checked = now / 1000 - 3600;
    const facts = [
        {id: 'a', name: 'a', host: 'a.example', detected_maintenance: {reboot_required: true, updates: 3, security_updates: 1, checked_at: checked}},
        {id: 'b', name: 'b', host: 'b.example', detected_maintenance: {reboot_required: true, updates: 0, security_updates: 0, checked_at: checked}},
        {id: 'c', name: 'c', host: 'c.example', detected_maintenance: {reboot_required: null, updates: null, security_updates: null, checked_at: checked}},
        {id: 'd', name: 'd', host: 'd.example', detected_maintenance: {reboot_required: 'yes', updates: '5', security_updates: -1, checked_at: checked, extra: 1}},
        {id: 'e', name: 'e', host: 'e.example'},
        {id: 'stale', name: 'stale', host: 's.example', detected_maintenance: {reboot_required: true, updates: 9, security_updates: 9, checked_at: checked - 8 * 86400}},
        {id: 'future', name: 'future', host: 'f.example', detected_maintenance: {reboot_required: true, updates: 9, security_updates: 9, checked_at: checked + 2 * 86400}},
        {id: 'nodate', name: 'nodate', host: 'n.example', detected_maintenance: {reboot_required: true}},
    ];
    const hostList = Model.hosts({profiles: facts, readiness: facts.map(({id}) => ({id, state: 'ready'}))});
    const items = Model.attention({hostList, now});
    const reboot = items.find(item => item.kind === 'reboot');
    const security = items.find(item => item.kind === 'security-updates');
    assert.deepEqual(reboot.hostIds, ['a', 'b']);
    assert.deepEqual(security.hostIds, ['a']);
    assert.equal(reboot.key, Model.attentionKey({kind: 'reboot', hostIds: ['b', 'a']}));
    assert.deepEqual(Model.maintenance(facts[0], now), {reboot_required: true, updates: 3, security_updates: 1, checkedAt: checked * 1000});
    assert.deepEqual(Model.maintenance(facts[3], now), {reboot_required: null, updates: null, security_updates: null, checkedAt: checked * 1000});
    for (const index of [4, 5, 6, 7]) assert.equal(Model.maintenance(facts[index], now), null, facts[index].id);
    // Grouped items count the hosts they cover.
    assert.equal(Model.headline({hostList, attentionItems: items}).count, 3);
});

test('detached tmux sessions stay listed when open sessions fill the resume limit', () => {
    const hostList = Array.from({length: 7}, (_, index) => ({id: `h${index}`, name: `Host ${index}`, sessionId: `s${index}`}));
    const groups = Model.workFirst({hostList, detached: [{session_id: 'kept', host: '10.0.0.9', username: 'ops'}]});
    assert.equal(groups.resume.length, 6);
    assert.equal(groups.resume[0].id, 'detached:kept');
});

test('detached tmux sessions are offered under resume and skip malformed offers', () => {
    const groups = Model.workFirst({
        detached: [
            {session_id: 'abc', host: '10.0.0.9', port: 2222, username: 'ops', display_name: 'Build'},
            {host: 'no-id'},
            null,
        ],
    });
    assert.equal(groups.resume.length, 1);
    assert.equal(groups.resume[0].id, 'detached:abc');
    assert.equal(groups.resume[0].detachedId, 'abc');
    assert.equal(groups.resume[0].name, 'Build');
    assert.equal(groups.resume[0].destination, 'ops@10.0.0.9:2222');
    assert.equal(groups.saved.length, 0);
});

test('one session lights up only the saved host it belongs to (D3)', () => {
    const twins = [{id: 'a', name: 'a', host: 'twin.example', username: 'u', updated_at: '2026-01-01'},
        {id: 'b', name: 'b', host: 'Twin.example.', username: 'u', updated_at: '2026-02-01'}];
    const byId = sessions => Object.fromEntries(Model.hosts({profiles: twins, sessions}).map(host => [host.id, host]));
    const opened = byId([{id: 's1', connected: true, profileId: 'a', host: 'twin.example', port: 22, username: 'u'}]);
    assert.equal(opened.a.sessionId, 's1');
    assert.equal(opened.b.sessionId, null);
    const typed = byId([{id: 's2', connected: true, host: 'TWIN.example', port: 22, username: 'u'}]);
    assert.equal(typed.b.sessionId, 's2', 'without a saved host of its own the latest edited match owns the session');
    assert.equal(typed.a.sessionId, null);
});
