const test = require('node:test');
const assert = require('node:assert/strict');
const Model = require('../../static/js/overview-model.js');
const Route = require('../../static/js/saved-host-route.js');
const Plan = require('../../static/js/session-reconnect-plan.js');
const {openTarget, sessionEvent} = require('../../static/js/realtime-terminal.js');
const {createConnectionLauncher} = require('../../static/js/connection-launcher.js');
const {createController} = require('../../static/js/session-files-panel.js');
const {createCoordinator} = require('../../static/js/session-workspace.js');
require('../../static/js/host-identity.js');

const items = [
    {vmid: 200, type: 'qemu', name: 'win11', status: 'running'},
    {vmid: 102, type: 'lxc', name: 'paperless', status: 'stopped'},
    {vmid: 101, type: 'lxc', name: 'nextcloud', status: 'running'},
];
const pve = {id: 'pve', name: 'pve01', host: '10.0.0.5', port: 22, username: 'root', auth_type: 'key', key_id: 'k1',
    detected_platform: 'proxmox', guests: {checked_at: 1700000000, items}};
const session = {id: 's1', connected: true, host: '10.0.0.5', port: 22, username: 'root', profileId: 'pve',
    authType: 'key', keyId: 'k1', guest: 101, guestName: 'nextcloud'};

test('only running containers of a detected Proxmox host can be opened', () => {
    const guests = Model.guests(pve);
    assert.equal(guests.checkedAt, 1700000000000);
    assert.deepEqual(guests.items.map(item => [item.vmid, item.openable]), [[101, true], [102, false], [200, false]]);
    assert.equal(Model.guests({...pve, username: 'admin'}), null);
    assert.equal(Model.guests({...pve, platform_icon: 'proxmox'}), null);
    assert.equal(Model.guests({...pve, detected_platform: 'debian'}), null);
    assert.equal(Model.guests({...pve, guests: undefined}), null);
    assert.deepEqual(Model.guests({...pve, guests: {checked_at: 1, items: [null, {vmid: 'x', name: 'a'}, {vmid: 5}]}}).items, []);
});

test('the overview search finds a host by the name of its machines', () => {
    const hosts = Model.hosts({profiles: [pve, {id: 'web', name: 'web', host: '10.0.0.6', username: 'root'}], jumpsLoaded: true});
    assert.deepEqual(Model.filter(hosts, 'NextCloud').map(host => host.id), ['pve']);
    assert.equal(Model.guestMatches({name: 'nextcloud'}, ' Cloud '), true);
    assert.equal(Model.guestMatches({name: 'nextcloud'}, ''), false);
});

test('a container session is never taken for its host', () => {
    assert.equal(Route.sameEndpoint(session, pve), false);
    assert.equal(Route.ownerId(session, [pve]), null);
    assert.equal(Route.ownerId({...session, guest: null}, [pve]), 'pve');
    assert.equal(Model.hosts({profiles: [pve], jumpsLoaded: true, sessions: [session]})[0].sessionId, null);
    assert.equal(Route.guestLabel(session), 'nextcloud');
    assert.equal(Route.guestLabel({guest: 101}), 'CT 101');
    assert.equal(Route.guestLabel({host: 'h'}), '');
    const [entry] = Model.workFirst({sessions: [session]}).resume;
    assert.equal(entry.name, 'nextcloud');
});

test('a reconnect opens the same container and never the shell of the host', () => {
    const plan = Plan.reconnectPlan(session, {keys: [{id: 'k1', usable: true}], keysLoaded: true});
    const payload = Plan.reconnectPayload({...session, useHerdr: true}, plan);
    assert.equal(payload.guest, 101);
    assert.equal(payload.guest_name, 'nextcloud');
    assert.equal(payload.profile_id, 'pve');
    assert.equal(payload.use_herdr, undefined);
});

test('a container request carries no startup commands, tmux or Herdr', () => {
    const target = openTarget({host: 'h', username: 'root', auth_type: 'key', key_id: 'k1', profile_id: 'pve', guest: 101,
        startup_mode: 'free_text', startup_commands: 'reboot', use_tmux: true, use_herdr: true});
    assert.equal(target.guest, 101);
    assert.equal(target.profile_id, 'pve');
    for (const name of ['startup', 'use_tmux', 'use_herdr']) assert.equal(name in target, false, name);
    assert.equal('guest' in openTarget({host: 'h', username: 'root', auth_type: 'key', key_id: 'k1', guest: '101; id'}), false);
    assert.equal(sessionEvent({session_id: 's', guest: 101, guest_name: 'nextcloud'}).guest_name, 'nextcloud');
});

test('the launcher passes the container to the connection and to the review form', () => {
    const calls = [];
    const launcher = profile => createConnectionLauncher({getProfile: () => profile,
        getContext: () => ({keys: [{id: 'k1', usable: true}], jumpHosts: []}), getDefaultPaneIndex: () => 0, isBusy: () => false,
        startConnection: data => Boolean(calls.push(data)), openReview: (...args) => calls.push(args), notify() {}, refreshProfiles() {}});
    const guest = {vmid: 101, name: 'nextcloud'};
    assert.equal(launcher(pve).launch('pve', null, guest), 'connect');
    assert.equal(calls[0].guest, 101);
    assert.equal(calls[0].profile_id, 'pve');
    assert.equal(launcher({...pve, auth_type: 'password', key_id: null}).launch('pve', null, guest), 'review');
    assert.deepEqual(calls[1], ['pve', 0, 'password', guest]);
});

test('the tools panel explains why a container has no files and asks the server for none', () => {
    const states = [];
    const status = {hidden: true, textContent: ''};
    const filesPanel = createController({manager: {openEmbedded() { assert.fail('files opened'); }, closeEmbedded() {}, isEmbeddedOpen: () => false},
        container: {hidden: false}, status, translate: (_key, fallback) => fallback});
    const coordinator = createCoordinator({filesPanel, isWideDesktop: () => true, render: state => states.push(state)});
    coordinator.update({layout: 1, sessionId: 's1', session, sftpCapability: 'container'});
    assert.equal(states.at(-1).sftpProbeNeeded, false);
    assert.equal(coordinator.openSftpPanel(), false);
    assert.match(status.textContent, /inside a container.*root@10\.0\.0\.5/);
});

test('the drawing places containers behind their host without overlap and inside its edges', () => {
    const node = (id, count, extra = {}) => ({...pve, id, name: id, ...extra, guests: {checked_at: 1, items:
        Array.from({length: count}, (_, index) => ({vmid: 101 + index, type: 'lxc', name: `ct${index}`, status: 'running'}))}});
    const profiles = [node('a', 7), node('b', 2), {...pve, id: 'c', name: 'c', detected_platform: 'debian', guests: undefined},
        node('d', 3, {jump_host_id: 'j'}), node('e', 1, {jump_host_id: 'j'})];
    const layout = Model.topology(Model.hosts({profiles, jumps: [{id: 'j', name: 'bastion'}], jumpsLoaded: true}));
    const places = Object.fromEntries(layout.nodes.map(item => [item.host.id, item.guests]));
    assert.deepEqual(places.a.map(place => place.guest?.name || place.rest.map(guest => guest.name)), ['ct0', 'ct1', 'ct2', ['ct3', 'ct4', 'ct5', 'ct6']]);
    assert.deepEqual([places.b.length, places.c.length, places.d.length, places.e.length], [2, 0, 3, 1]);
    for (const side of ['end', 'start']) {
        const rows = layout.nodes.filter(item => item.anchor === side).flatMap(item => item.guests).map(place => place.y).sort((a, b) => a - b);
        rows.slice(1).forEach((y, index) => assert.ok(y - rows[index] >= 26, `${side}: rows ${rows[index]} and ${y} overlap`));
        assert.ok(rows[0] >= 13 && rows.at(-1) <= layout.height - 13, `${side}: rows leave the drawing`);
    }
    // 170 is the widest entry.
    for (const item of layout.nodes) for (const place of item.guests) assert.ok(place.x >= 170 && place.x <= layout.width - 170);
});
