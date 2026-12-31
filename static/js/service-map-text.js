/* The words of the service map: names of blocks, findings, sources and gaps.
   Everything from the server stays text; the page never turns it into markup. */
(function (root) {
    'use strict';

    const Model = root.ServiceMapModel;
    const t = (key, fallback, values) => root.i18n?.t(`serviceMap.${key}`, fallback, values) ?? fallback;
    const WEB = {nginx: 'nginx', npm: 'Nginx Proxy Manager', npmplus: 'NPMplus', caddy: 'Caddy', traefik: 'Traefik'};
    const webOf = kind => (Object.hasOwn(WEB, kind) ? WEB[kind] : '');
    const KINDS = {container: ['kindContainer', 'Container'], webserver: ['layerWeb', 'Web server'], program: ['kindProgram', 'Program'],
        remote: ['kindRemote', 'Other machine'], unknown: ['kindProgram', 'Program'], volume: ['kindVolume', 'Storage']};

    /** The number of a machine on its Proxmox host. */
    const machineId = machine => `${machine.type === 'lxc' ? 'CT' : 'VM'} ${machine.vmid}`;
    const machineName = machine => machine.name || (machine.vmid ? machineId(machine) : '');
    /** Where a machine that was recognised by its address runs. */
    const machinePlace = machine => (machine.vmid ? `${machineId(machine)} · ${t('onHost', 'on {name}', {name: machine.nodeName})}` : t('savedHost', 'Saved host'));

    const nodeName = node => (node?.machine && machineName(node.machine)) || node?.name || (node?.kind === 'unknown' && t('unknownProgram', 'Not visible')) || t('port', 'Port {port}', {port: node?.publish?.[0]?.host_port ?? String(node?.id || '').replace(/^\D+/, '')});
    const domainName = route => route.domain || t('otherDomainsLong', 'All other domains');
    const entryName = route => `${domainName(route)}${route.path && route.path !== '/' ? ` ${route.path}` : ''}`;
    const kindName = node => (node.account ? t('kindAccount', 'Account') : node.machine?.vmid ? (node.machine.type === 'lxc' ? t('kindLxc', 'LXC container') : t('kindVm', 'Virtual machine')) : t(...(KINDS[node.kind] || KINDS.program)));

    function refName(model, ref) {
        const [kind, id] = Model.split(ref);
        if (kind === 'node') return nodeName(model.nodes.get(id));
        if (kind === 'route') return entryName(model.routes.find(route => route.id === id));
        if (kind === 'ports') return t('portsOf', 'Ports of {name}', {name: nodeName(model.nodes.get(id))});
        if (kind === 'data') return t('storageOf', 'Data of {name}', {name: nodeName(model.nodes.get(id))});
        return domainName(model.routes.find(route => Model.domainRef(route) === ref));
    }

    function findingText(model, finding) {
        const route = model.routes.find(item => item.id === finding.route)
            || model.routes.find(item => finding.node && item.to === finding.node);
        const values = {name: finding.node ? nodeName(model.nodes.get(finding.node)) : '', domain: route ? domainName(route) : '',
            port: finding.port ?? 0, days: finding.days ?? 0};
        return {title: t(`finding.${finding.code}`, finding.code, values), hint: t(`hint.${finding.code}`, '', values)};
    }

    /**
     * Both sides of a conflict and the paths of one entry to one target are one
     * finding. Different ones that read alike are told apart by port or target.
     */
    function findingList(model) {
        const seen = new Set();
        const found = model.findings.map(finding => ({finding, ...findingText(model, finding)})).filter(({finding, title}) => {
            const key = [title, finding.node, finding.port].join('\n');
            return !seen.has(key) && seen.add(key);
        });
        const titles = new Map();
        for (const {title, finding} of found) {
            const alike = titles.get(title) || {count: 0, ports: new Set()};
            alike.count += 1;
            alike.ports.add(finding.port);
            titles.set(title, alike);
        }
        return found.map(entry => {
            const {count, ports} = titles.get(entry.title);
            const detail = ports.size > 1 ? entry.finding.port : entry.finding.node && nodeName(model.nodes.get(entry.finding.node));
            return count > 1 && detail ? {...entry, title: `${entry.title} (${detail})`} : entry;
        });
    }

    /** Where the way of an entry ends, in a few words. */
    function targetName(model, route) {
        if (route.to) return nodeName(model.nodes.get(route.to));
        if (route.kind === 'static') return t('fixedPage', 'Own pages');
        if (route.kind === 'redirect') return t('redirect', 'Redirect');
        return route.target || t('level.unreadable', 'Not readable');
    }
    /** What a web server without entries on the map says about them. */
    function entriesNote(model, id) {
        const source = model.sources.find(item => item.node === id);
        return source?.status === 'ok' && !source.notes?.length ? t('entriesNone', 'No entries') : t('entriesUnread', 'Entries not read');
    }
    const reason = route => (route.to || !route.reason ? '' : t(`reason.${route.reason}`, route.reason));
    const level = (model, route) => t(`level.${Model.certainty(model, route)}`, Model.certainty(model, route));

    function stateName(node) {
        if (node.state === 'running' && node.health === 'unhealthy') return t('state.unhealthy', 'Reports unhealthy');
        return node.state ? t(`state.${node.state}`, node.state) : '';
    }

    /** How a machine stands when it does not run, as far as its Proxmox host told last. */
    const machineState = machine => (!machine?.vmid || machine.status === 'running' ? ''
        : ['unknown', '', undefined].includes(machine.status) ? t('state.unknown', 'State unknown') : stateName({state: machine.status}));

    /** A container that does not run, or does not get to. */
    const isDown = node => (node.kind === 'container' && node.state !== 'running') || (node.kind === 'machine' && node.state === 'stopped');

    /** The worst finding of a block in two or three words, for its card. */
    function badge(model, ref) {
        const [kind, id] = Model.split(ref);
        const item = kind === 'node' && model.nodes.get(id);
        // Many machines are switched off on purpose; it matters where an entry leads to one.
        const matters = item && (item.kind !== 'machine' || model.routes.some(route => route.to === id));
        if (item && matters && (isDown(item) || item.health === 'unhealthy')) return stateName(item);
        const [finding] = Model.findingsOf(model, ref);
        return finding ? t(`badge.${finding.code}`, finding.code, {port: finding.port ?? 0}) : '';
    }

    function evidence(model, source) {
        const at = source?.file ? [source.file, source.line && t('line', 'line {line}', {line: source.line})].filter(Boolean).join(', ') : source?.label;
        const holder = source?.node && model.nodes.get(source.node);
        return [at, holder && nodeName(holder)].filter(Boolean).join(' · ');
    }

    function sourceName(model, source) {
        const name = webOf(source.kind) || t(`source.${source.kind}`, source.kind);
        const holder = source.node && model.nodes.get(source.node);
        return holder && nodeName(holder).toLowerCase() !== name.toLowerCase() ? `${name} · ${nodeName(holder)}` : name;
    }

    const language = () => root.i18n?.getLanguage?.() || undefined;
    /** The time of a reading, with its day when that was not today. */
    function moment(at) {
        const today = new Date(at).toDateString() === new Date().toDateString();
        return when(at / 1000, today ? {timeStyle: 'short'} : {dateStyle: 'medium', timeStyle: 'short'});
    }
    /** "3 minutes ago" in the language of the page. */
    function ago(ms) {
        const minutes = Math.max(0, Math.floor(ms / 60_000));
        const [count, unit] = minutes < 60 ? [minutes, 'minute'] : minutes < 1440 ? [Math.floor(minutes / 60), 'hour'] : [Math.floor(minutes / 1440), 'day'];
        return new Intl.RelativeTimeFormat(language()).format(-count, unit);
    }
    function when(value, options = {dateStyle: 'medium', timeStyle: 'short'}) {
        const date = new Date(typeof value === 'number' ? value * 1000 : value);
        return Number.isNaN(date.getTime()) ? '' : date.toLocaleString(language(), options);
    }

    root.ServiceMapText = {t, nodeName, domainName, entryName, kindName, refName, findingText, findingList, targetName, entriesNote, reason, level,
        isDown, badge, stateName, machineState, machineId, machinePlace, evidence, sourceName, when, moment, ago, webName: node => webOf(node?.proxy) || nodeName(node)};
}(window));
