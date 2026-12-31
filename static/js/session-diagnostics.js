(function (root, factory) {
    const api = factory(root);
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    }
    if (root && root.document) {
        root.SessionDiagnosticsModule = api;
    }
}(typeof globalThis !== 'undefined' ? globalThis : this, function (root) {
    'use strict';

    const HISTORY_LIMIT = 150;
    const STATUS_LABELS = {
        reconnecting: ['workspace.toolsReconnecting', 'Reconnecting — displayed data may be out of date.'],
        ready: ['diagnostics.statusLive', 'Live'],
        loading: ['diagnostics.statusSampling', 'Sampling'],
        stale: ['diagnostics.statusStale', 'Stale'],
        unavailable: ['diagnostics.statusUnavailable', 'Unavailable'],
        disconnected: ['diagnostics.statusOffline', 'Offline'],
    };
    const PERMISSION_NOTICES = {
        docker: ['diagnostics.permissionDocker', 'Docker is installed, but this SSH user cannot access the Docker daemon.'],
        processes: ['diagnostics.permissionProcesses', 'Process details are restricted for this SSH user.'],
        systemd: ['diagnostics.permissionSystemd', 'systemd service details are restricted for this SSH user.'],
    };
    function createTranslator(translate) {
        return (key, fallback, replacements = {}) => {
            const candidate = typeof translate === 'function' ? translate(key) : null;
            const source = candidate && candidate !== key ? candidate : (fallback || key);
            return Object.entries(replacements).reduce(
                (value, [name, replacement]) => value.replaceAll(`{${name}}`, String(replacement)),
                source,
            );
        };
    }

    function finiteNumber(value) {
        if ((typeof value !== 'number' && typeof value !== 'string')
            || (typeof value === 'string' && !value.trim())) {
            return null;
        }
        const number = Number(value);
        return Number.isFinite(number) && number >= 0 ? number : null;
    }

    function canOpenDiagnostics(state, session) {
        // A session in a container is not the host these values describe.
        return Boolean(state?.sessionId && session?.connected && !session.guest);
    }

    function contextState(state, session, requestedOpen) {
        const available = canOpenDiagnostics(state, session);
        return { available, open: Boolean(available && requestedOpen) };
    }

    function boundedPercent(value) {
        const number = finiteNumber(value);
        return number === null ? null : Math.max(0, Math.min(100, number));
    }

    function ratioPercent(used, total) {
        const numerator = finiteNumber(used);
        const denominator = finiteNumber(total);
        if (numerator === null || denominator === null || denominator <= 0) return null;
        return (numerator / denominator) * 100;
    }

    function formatKib(value) {
        const kib = finiteNumber(value);
        if (kib === null) return null;
        const mib = kib / 1024;
        if (mib < 1024) return `${mib.toFixed(1)} MiB`;
        return `${(mib / 1024).toFixed(1)} GiB`;
    }

    function formatRate(value) {
        const bytes = finiteNumber(value);
        if (bytes === null) return null;
        if (bytes < 1024) return `${Math.round(bytes)} B/s`;
        const kib = bytes / 1024;
        if (kib < 1024) return `${kib.toFixed(1)} KiB/s`;
        const mib = kib / 1024;
        if (mib < 1024) return `${mib.toFixed(1)} MiB/s`;
        return `${(mib / 1024).toFixed(1)} GiB/s`;
    }

    function formatUptime(seconds, t = createTranslator()) {
        const total = finiteNumber(seconds);
        if (total === null) return null;
        const days = Math.floor(total / 86400);
        const hours = Math.floor((total % 86400) / 3600);
        const minutes = Math.floor((total % 3600) / 60);
        if (days > 0) {
            return t('diagnostics.daysHours', `${days}d ${hours}h`, { days, hours });
        }
        return t('diagnostics.hoursMinutes', `${hours}h ${minutes}m`, { hours, minutes });
    }

    function formatPercent(value) {
        const number = finiteNumber(value);
        return number === null ? null : `${number.toFixed(1)}%`;
    }

    function formatTimestamp(seconds, locale) {
        const sampledAt = finiteNumber(seconds);
        if (sampledAt === null) return null;
        const date = new Date(sampledAt * 1000);
        if (Number.isNaN(date.getTime())) return null;
        return date.toLocaleString(locale || [], {
            year: 'numeric', month: 'short', day: '2-digit',
            hour: '2-digit', minute: '2-digit', second: '2-digit',
        });
    }

    function resource(percent, detail, historyKey, history, t, allowEmpty = false) {
        if (percent === null && !allowEmpty) return null;
        const threshold = historyKey === 'normalizedLoadPercent' ? 100 : 90;
        const severity = percent !== null && percent >= threshold ? 'warning' : 'normal';
        return {
            percent,
            barPercent: boundedPercent(percent) || 0,
            label: formatPercent(percent) || '--',
            detail,
            severity,
            severityLabel: severity === 'warning' ? `≥ ${threshold}%` : t('diagnostics.sample', 'Sample'),
            history: history.map(sample => finiteNumber(sample?.[historyKey])),
        };
    }

    function boundedProcesses(rows, percentageKey) {
        if (!Array.isArray(rows)) return [];
        return rows.slice(0, 5).map(row => {
            const percent = finiteNumber(row?.[percentageKey]);
            if (percent === null) return null;
            return {
                pid: String(row.pid),
                user: String(row.user),
                command: String(row.command),
                percent,
                barPercent: boundedPercent(percent),
                label: formatPercent(percent),
            };
        }).filter(Boolean);
    }

    function normalizedHistory(state) {
        const history = Array.isArray(state?.metricHistory) ? state.metricHistory : [];
        return history.slice(-HISTORY_LIMIT).map(sample => ({
            cpuPercent: finiteNumber(sample?.cpuPercent),
            memoryPercent: finiteNumber(sample?.memoryPercent),
            diskPercent: finiteNumber(sample?.diskPercent),
            normalizedLoadPercent: finiteNumber(sample?.normalizedLoadPercent),
            receivedBps: finiteNumber(sample?.receivedBps),
            transmittedBps: finiteNumber(sample?.transmittedBps),
        }));
    }

    function systemdModel(section, filters, t) {
        if (!section || typeof section !== 'object') return null;
        const services = Array.isArray(section.services) ? section.services : [];
        const status = ['all', 'active', 'failed', 'inactive'].includes(filters.systemdStatus)
            ? filters.systemdStatus
            : 'all';
        const query = String(filters.systemdQuery || '').trim().toLowerCase();
        const rows = services.map(service => ({
            unit: String(service?.unit ?? ''),
            load: String(service?.load ?? ''),
            active: String(service?.active ?? ''),
            sub: String(service?.sub ?? ''),
            description: String(service?.description ?? ''),
        })).filter(service => {
            const active = service.active.toLowerCase();
            const statusMatch = status === 'all'
                || active === status
                || (status === 'inactive' && active !== 'active' && active !== 'failed');
            const searchMatch = !query
                || service.unit.toLowerCase().includes(query)
                || service.description.toLowerCase().includes(query);
            return statusMatch && searchMatch;
        });
        const total = finiteNumber(section.total) || 0;
        const active = finiteNumber(section.active) || 0;
        const failed = finiteNumber(section.failed) || 0;
        const returned = finiteNumber(section.returned) || services.length;
        const inactive = Math.max(0, total - active - failed);
        return {
            state: String(section.state ?? ''),
            countsAvailable: finiteNumber(section.total) !== null,
            total,
            active,
            failed,
            inactive,
            returned,
            truncated: Boolean(section.truncated),
            rows,
            filterStatus: status,
            filterQuery: String(filters.systemdQuery || ''),
            truncationLabel: section.truncated
                ? t('diagnostics.showingServices', `Showing ${returned} of ${total} services`, { returned, total })
                : '',
            distribution: {
                active: total > 0 ? (active / total) * 100 : 0,
                failed: total > 0 ? (failed / total) * 100 : 0,
                inactive: total > 0 ? (inactive / total) * 100 : 0,
            },
        };
    }

    function dockerModel(section, filters, t) {
        if (!section || typeof section !== 'object') return null;
        const containers = Array.isArray(section.containers) ? section.containers : [];
        const query = String(filters.dockerQuery || '').trim().toLowerCase();
        const rows = containers.map(container => ({
            name: String(container?.name ?? ''),
            status: String(container?.status ?? ''),
        })).filter(container => !query
            || container.name.toLowerCase().includes(query)
            || container.status.toLowerCase().includes(query));
        const total = finiteNumber(section.total) || 0;
        const running = finiteNumber(section.running) || 0;
        const returned = finiteNumber(section.returned) || containers.length;
        const stopped = Math.max(0, total - running);
        return {
            version: String(section.version ?? ''),
            countsAvailable: finiteNumber(section.total) !== null,
            total,
            running,
            stopped,
            returned,
            truncated: Boolean(section.truncated),
            rows,
            filterQuery: String(filters.dockerQuery || ''),
            truncationLabel: section.truncated
                ? t('diagnostics.showingContainers', `Showing ${returned} of ${total} containers`, { returned, total })
                : '',
            distribution: {
                running: total > 0 ? (running / total) * 100 : 0,
                stopped: total > 0 ? (stopped / total) * 100 : 0,
            },
        };
    }

    function buildFindings(state, inventoryState, metrics, t) {
        if (state.status !== 'ready') {
            return [{ kind: 'stale', text: t('diagnostics.assessmentStale', 'No current assessment: measurements are unavailable or out of date. Wait for a new sample.') }];
        }
        const findings = [];
        const add = (kind, key, fallback) => findings.push({ kind, text: t(key, fallback) });
        if (Object.values(metrics).some(value => value === null)) {
            add('partial', 'diagnostics.assessmentPartial', 'Some measurements are missing. The available values give only a partial view.');
        }
        if (metrics.cpu >= 90) add('cpu', 'diagnostics.assessmentCpu', 'CPU usage is at least 90% in this sample. Check whether it stays high and compare the process list.');
        if (metrics.memory >= 90) add('memory', 'diagnostics.assessmentMemory', 'At most 10% of RAM is available. Compare the memory trend and largest processes before attributing a cause.');
        if (metrics.disk >= 90) add('disk', 'diagnostics.assessmentDisk', 'The root filesystem is at least 90% full. Check available space and large files or logs on that filesystem.');
        if (metrics.load >= 100) add('load', 'diagnostics.assessmentLoad', 'One-minute load is at least one task per CPU. Compare CPU usage and I/O waits; load includes runnable and uninterruptible tasks.');
        if (inventoryState.status === 'ready' && !inventoryState.permissionDenied?.includes('systemd')
                && finiteNumber(inventoryState.inventory?.systemd?.failed) > 0) {
            add('services', 'diagnostics.assessmentServices', 'The service inventory reports failed units. Open Services to inspect their status or logs.');
        }
        if (!findings.length) add('scope', 'diagnostics.assessmentScope', 'No guide threshold is exceeded in the available readings. These samples do not establish overall server health.');
        return findings;
    }

    function buildViewModel(state = {}, session = null, inventoryState = {}, filters = {}, translate) {
        const t = createTranslator(translate);
        const stats = state.stats || null;
        const host = session
            ? `${session.username}@${session.host}`
            : t('workspace.noActiveSession', 'No active session');
        const history = normalizedHistory(state);
        const scopedInventoryState = (
            state.sessionId && inventoryState?.sessionId === state.sessionId
        ) ? inventoryState : {};
        const permissionNotices = [];
        const addPermission = scope => {
            const definition = PERMISSION_NOTICES[scope];
            const notice = definition ? t(...definition) : null;
            if (notice && !permissionNotices.includes(notice)) permissionNotices.push(notice);
        };
        (Array.isArray(stats?.permission_denied) ? stats.permission_denied : []).forEach(addPermission);
        const inventoryPermissions = Array.isArray(scopedInventoryState.permissionDenied)
            ? scopedInventoryState.permissionDenied
            : [];
        inventoryPermissions.forEach(addPermission);

        const memoryPercent = ratioPercent(stats?.memory?.used_kib, stats?.memory?.total_kib);
        const diskPercent = finiteNumber(stats?.disk?.percent);
        const loadOne = finiteNumber(stats?.load?.one);
        const cpuCount = finiteNumber(stats?.load?.cpu_count);
        const loadPercent = loadOne !== null && cpuCount > 0 ? (loadOne / cpuCount) * 100 : null;
        const swapPercent = ratioPercent(stats?.swap?.used_kib, stats?.swap?.total_kib);
        const processes = stats?.processes;
        const topCpu = boundedProcesses(processes?.top_cpu, 'cpu_percent');
        const topMemory = boundedProcesses(processes?.top_memory, 'memory_percent');
        const uptime = formatUptime(stats?.uptime_seconds, t);
        const hasNetworkStats = (
            finiteNumber(stats?.network?.received_bytes) !== null
            && finiteNumber(stats?.network?.transmitted_bytes) !== null
        );
        const available = Boolean(state.sessionId && stats && (
            finiteNumber(state.cpuPercent) !== null
            || memoryPercent !== null
            || diskPercent !== null
            || loadPercent !== null
            || swapPercent !== null
            || uptime !== null
            || hasNetworkStats
            || topCpu.length
            || topMemory.length
            || (typeof stats.os_name === 'string' && stats.os_name.trim())
        ));
        const hasPressureHistory = ['cpuPercent', 'memoryPercent', 'normalizedLoadPercent', 'diskPercent'].some(
            key => history.filter(sample => sample[key] !== null).length >= 2,
        );
        const inventory = scopedInventoryState.inventory || null;
        const sampledAt = finiteNumber(scopedInventoryState.sampledAt);

        return {
            available,
            findings: buildFindings(state, scopedInventoryState, {
                cpu: finiteNumber(state.cpuPercent), memory: memoryPercent, disk: diskPercent, load: loadPercent,
            }, t),
            metricsUpdatedAt: formatTimestamp(finiteNumber(state.metricHistory?.at(-1)?.sampledAt) === null
                ? null : state.metricHistory.at(-1).sampledAt / 1000, root?.i18n?.getLanguage?.()),
            sampleCount: history.length,
            sampleTimes: (Array.isArray(state.metricHistory) ? state.metricHistory : []).slice(-HISTORY_LIMIT)
                .map(sample => finiteNumber(sample?.sampledAt)),
            host,
            os: stats?.os_name ? String(stats.os_name) : null,
            status: t(...(STATUS_LABELS[state.status] || STATUS_LABELS.disconnected)),
            statusClass: state.status || 'disconnected',
            resources: {
                cpu: available ? resource(
                    finiteNumber(state.cpuPercent),
                    t('diagnostics.cpuBasis', 'CPU time used between two samples'),
                    'cpuPercent', history, t,
                ) : null,
                memory: available ? resource(
                    memoryPercent,
                    memoryPercent === null ? '' : t(
                        'diagnostics.memoryAvailable',
                        '{available} available of {total}',
                        { available: formatKib(stats.memory.available_kib) || '--', total: formatKib(stats.memory.total_kib) || '--' },
                    ),
                    'memoryPercent', history, t,
                ) : null,
                disk: available ? resource(
                    diskPercent,
                    diskPercent === null ? '' : t(
                        'diagnostics.diskAvailable',
                        '{available} available on / ({total} total)',
                        { available: formatKib(stats.disk.available_kib) || '--', total: formatKib(stats.disk.total_kib) || '--' },
                    ),
                    'diskPercent', history, t,
                ) : null,
                load: available ? resource(
                    loadPercent,
                    loadPercent === null ? '' : t(
                        'diagnostics.loadAverages',
                        '1 / 5 / 15 min: {loads} · {cpus} CPUs',
                        { loads: [stats.load.one, stats.load.five, stats.load.fifteen].map(value => finiteNumber(value)?.toFixed(2) ?? '--').join(' / '), cpus: cpuCount },
                    ),
                    'normalizedLoadPercent', history, t,
                ) : null,
            },
            charts: {
                pressureHistory: history.map(sample => ({
                    cpuPercent: sample.cpuPercent,
                    memoryPercent: sample.memoryPercent,
                    diskPercent: sample.diskPercent,
                    normalizedLoadPercent: sample.normalizedLoadPercent,
                })),
                networkHistory: history.map(sample => ({
                    receivedBps: sample.receivedBps,
                    transmittedBps: sample.transmittedBps,
                })),
            },
            hasPressureHistory,
            secondary: {
                swap: swapPercent === null ? null : {
                    percent: swapPercent,
                    barPercent: boundedPercent(swapPercent),
                    label: formatPercent(swapPercent),
                    detail: t(
                        'diagnostics.memoryDetail',
                        `${formatKib(stats.swap.used_kib)} of ${formatKib(stats.swap.total_kib)}`,
                        { used: formatKib(stats.swap.used_kib), total: formatKib(stats.swap.total_kib) },
                    ),
                    severity: 'normal',
                },
                uptime,
                processTotal: finiteNumber(processes?.total),
                processZombies: finiteNumber(processes?.zombies),
                received: formatRate(state.networkRates?.received_bps),
                transmitted: formatRate(state.networkRates?.transmitted_bps),
            },
            processes: processes && (topCpu.length || topMemory.length)
                ? { total: finiteNumber(processes.total), zombies: finiteNumber(processes.zombies), topCpu, topMemory }
                : null,
            inventory: {
                status: scopedInventoryState.status || 'disconnected',
                stale: scopedInventoryState.status === 'stale',
                loading: scopedInventoryState.status === 'loading',
                sampledAt,
                sampledAtLabel: formatTimestamp(sampledAt, root?.i18n?.getLanguage?.()),
            },
            systemd: inventoryPermissions.includes('systemd')
                ? null
                : systemdModel(inventory?.systemd, filters, t),
            docker: inventoryPermissions.includes('docker')
                ? null
                : dockerModel(inventory?.docker, filters, t),
            permissionNotices,
        };
    }

    function hostAutomationRuns(runs, session) {
        if (!session?.profileId || !session.host || !session.username) return [];
        return (Array.isArray(runs) ? runs : []).flatMap(run => {
            const target = run.targets?.find(target => target.id === session.profileId
                && target.host === session.host && target.username === session.username
                && Number(target.port) === Number(session.port || 22));
            return target ? [{run, target}] : [];
        }).sort((a, b) => Date.parse(b.run.created_at) - Date.parse(a.run.created_at)).slice(0, 5);
    }

    // Session identity gates late responses; no background polling is needed here.
    function createAutomationRunsController({fetchRuns, render, enabled}) {
        let identity = '';
        let session = null;
        let visible = false;
        let generation = 0;
        let controller = null;
        function invalidate() { generation++; controller?.abort(); controller = null; }
        async function refresh() {
            invalidate();
            if (!visible || !enabled()) { render({status: 'hidden', rows: []}); return; }
            if (!session?.profileId) { render({status: 'unbound', rows: []}); return; }
            const request = generation;
            const captured = {...session};
            controller = typeof AbortController === 'function' ? new AbortController() : null;
            render({status: 'loading', rows: []});
            try {
                const result = await fetchRuns(controller?.signal);
                if (request !== generation) return;
                render({status: 'ready', rows: hostAutomationRuns(result.runs, captured)});
            } catch (error) {
                if (request !== generation) return;
                render({status: error?.code === 'disabled' ? 'hidden' : 'error', rows: []});
            }
        }
        return {
            update(nextSession, nextVisible) {
                const nextIdentity = JSON.stringify([nextSession?.id, nextSession?.profileId,
                    nextSession?.host, nextSession?.port, nextSession?.username, enabled()]);
                const changed = nextIdentity !== identity || visible !== Boolean(nextVisible);
                identity = nextIdentity; session = nextSession; visible = Boolean(nextVisible);
                if (changed) refresh();
            },
            refresh,
            destroy() { visible = false; invalidate(); },
        };
    }

    function createController(options) {
        const documentRef = options.document;
        const windowRef = options.window || root;
        const onOpenChange = options.onOpenChange || (() => {});
        const onRefreshInventory = options.onRefreshInventory || (() => {});
        const inventoryModule = options.inventoryModule || windowRef?.SessionRuntimeInventoryModule;
        const chartModule = options.chartModule || windowRef?.SessionDiagnosticsCharts;
        const translate = options.translate || (key => windowRef?.i18n?.t?.(key));
        const t = createTranslator(translate);
        const byId = id => documentRef.getElementById(id);
        const elements = {
            trigger: byId('contextDiagnosticsTab'), overlay: byId('sessionDiagnosticsOverlay'),
            mount: byId('contextDiagnosticsPanel'),
            drawer: documentRef.querySelector?.('.session-diagnostics-drawer'),
            backdrop: byId('sessionDiagnosticsBackdrop'), close: byId('sessionDiagnosticsClose'),
            expand: byId('sessionDiagnosticsExpand'),
            refresh: byId('sessionDiagnosticsRefresh'), lastUpdated: byId('sessionDiagnosticsLastUpdated'),
            host: byId('sessionDiagnosticsHost'), os: byId('sessionDiagnosticsOs'), state: byId('sessionDiagnosticsState'),
            assessmentTitle: byId('sessionDiagnosticsAssessmentTitle'),
            findings: byId('sessionDiagnosticsFindings'), metricsUpdated: byId('sessionDiagnosticsMetricsUpdated'),
            pressureScale: byId('sessionDiagnosticsPressureScale'), networkScale: byId('sessionDiagnosticsNetworkScale'),
            historyCaption: byId('sessionDiagnosticsHistoryCaption'),
            permissions: byId('sessionDiagnosticsPermissions'), permissionList: byId('sessionDiagnosticsPermissionList'),
            pressureSection: byId('sessionDiagnosticsPressureSection'), pressureChart: byId('sessionDiagnosticsPressureChart'),
            networkSection: byId('sessionDiagnosticsNetworkSection'), networkChart: byId('sessionDiagnosticsNetworkChart'),
            networkReceived: byId('sessionDiagnosticsNetworkReceived'), networkTransmitted: byId('sessionDiagnosticsNetworkTransmitted'),
            swapMetric: byId('sessionDiagnosticsSwapMetric'), swapValue: byId('sessionDiagnosticsSwapValue'),
            swapDetail: byId('sessionDiagnosticsSwapDetail'), swapBar: byId('sessionDiagnosticsSwapBar'),
            uptimeMetric: byId('sessionDiagnosticsUptimeMetric'), uptimeValue: byId('sessionDiagnosticsUptimeValue'),
            processMetric: byId('sessionDiagnosticsProcessMetric'), processValue: byId('sessionDiagnosticsProcessValue'),
            processDetail: byId('sessionDiagnosticsProcessDetail'), processesSection: byId('sessionDiagnosticsProcessesSection'),
            cpuProcessesPanel: byId('sessionDiagnosticsCpuProcessesPanel'), memoryProcessesPanel: byId('sessionDiagnosticsMemoryProcessesPanel'),
            cpuProcesses: byId('sessionDiagnosticsCpuProcesses'), memoryProcesses: byId('sessionDiagnosticsMemoryProcesses'),
            systemdSection: byId('sessionDiagnosticsSystemdSection'), systemdState: byId('sessionDiagnosticsSystemdState'),
            systemdCounts: byId('sessionDiagnosticsSystemdCounts'), systemdTruncation: byId('sessionDiagnosticsSystemdTruncation'),
            systemdDistribution: byId('sessionDiagnosticsSystemdDistribution'), systemdSearch: byId('sessionDiagnosticsSystemdSearch'),
            systemdServices: byId('sessionDiagnosticsSystemdServices'),
            dockerSection: byId('sessionDiagnosticsDockerSection'), dockerVersion: byId('sessionDiagnosticsDockerVersion'),
            dockerCounts: byId('sessionDiagnosticsDockerCounts'), dockerTruncation: byId('sessionDiagnosticsDockerTruncation'),
            dockerDistribution: byId('sessionDiagnosticsDockerDistribution'), dockerSearch: byId('sessionDiagnosticsDockerSearch'),
            dockerContainers: byId('sessionDiagnosticsDockerContainers'), clipboardFeedback: byId('sessionDiagnosticsClipboardFeedback'),
        };
        ['cpu', 'memory', 'disk', 'load'].forEach(key => {
            const title = key.charAt(0).toUpperCase() + key.slice(1);
            elements[`${key}Metric`] = byId(`sessionDiagnostics${title}Metric`);
            elements[`${key}Value`] = byId(`sessionDiagnostics${title}Value`);
            elements[`${key}Detail`] = byId(`sessionDiagnostics${title}Detail`);
        });
        if (!elements.trigger || !elements.overlay || !elements.mount) return null;

        let open = false;
        let expanded = false;
        let latestState = {};
        let latestSession = null;
        let latestInventoryState = {};
        let latestModel = null;
        const automationMount = elements.overlay.querySelector?.('.session-diagnostics-content');
        const automationSection = automationMount ? documentRef.createElement('section') : null;
        let automationView = {status: 'hidden', rows: []};
        const at = (key, fallback, values) => windowRef?.i18n?.t?.(`automation.${key}`, fallback, values) ?? fallback;
        function renderAutomation(view) {
            automationView = view;
            if (!automationSection) return;
            automationSection.hidden = view.status === 'hidden';
            automationSection.replaceChildren();
            const node = (tag, text, className) => {
                const element = documentRef.createElement(tag);
                element.textContent = text;
                if (className) element.className = className;
                return element;
            };
            automationSection.appendChild(node('h3', at('hostRunsTitle', 'Automation on this host')));
            automationSection.setAttribute('aria-busy', String(view.status === 'loading'));
            if (!view.rows.length) {
                const labels = {
                    loading: ['hostRunsLoading', 'Loading recent runs…'],
                    error: ['hostRunsError', 'Recent runs could not be loaded. Refresh diagnostics to retry.'],
                    unbound: ['hostRunsUnbound', 'Save this connection as a host to match automation runs.'],
                    ready: ['hostRunsEmpty', 'No recent runs for this host.'],
                };
                if (labels[view.status]) automationSection.appendChild(node('p', at(...labels[view.status])));
            }
            view.rows.forEach(({run, target}) => {
                const row = node('article', '', 'session-automation-run');
                row.appendChild(node('strong', run.name));
                const status = node('span', at(`state.${target.status}`, target.status), 'automation-state');
                status.dataset.state = target.status;
                row.appendChild(status);
                const date = new Date(run.created_at);
                const time = node('time', Number.isNaN(date.getTime()) ? '' : date.toLocaleString(windowRef?.i18n?.getLanguage?.() || []));
                time.dateTime = run.created_at;
                row.appendChild(time);
                const steps = Array.isArray(target.steps) ? target.steps : [];
                steps.forEach(step => {
                    const state = step.status === 'succeeded' && step.exit_code !== 0 ? 'unknown' : step.status;
                    row.appendChild(node('small', `${step.name} · ${at(`state.${state}`, state)} · ${at('stepMetrics', `Exit ${step.exit_code ?? '—'} · ${step.duration ?? '—'}s`, {exit: step.exit_code ?? '—', duration: step.duration ?? '—'})}`));
                });
                const link = node('button', at('viewRunLog', 'View full log'), 'btn btn-secondary');
                link.type = 'button';
                link.addEventListener('click', () => windowRef?.WebSSHAutomation?.openRun?.(run.id, target.id));
                row.appendChild(link);
                automationSection.appendChild(row);
            });
        }
        if (automationSection) {
            automationSection.id = 'sessionDiagnosticsAutomation';
            automationSection.className = 'session-diagnostics-automation';
            automationSection.setAttribute('aria-live', 'polite');
            automationSection.hidden = true;
            automationMount.appendChild(automationSection);
        }
        const automationRuns = createAutomationRunsController({
            // Over plain HTTP the page says the history would only be refused.
            enabled: () => Boolean(automationSection && documentRef.querySelector?.('main[data-native-automation]')?.dataset.automationEnabled === 'true')
                && !(documentRef.body?.dataset.automationSecure === 'false' && windowRef.location?.protocol !== 'https:'),
            render: renderAutomation,
            async fetchRuns(signal) {
                const appRoot = documentRef.querySelector?.('meta[name="app-root"]')?.content || '';
                const response = await windowRef.fetch(appRoot + '/api/automation/runs', {
                    credentials: 'same-origin', cache: 'no-store', signal,
                });
                const data = await response.json();
                if (!response.ok) { const error = new Error('Automation history unavailable'); error.code = data.code; throw error; }
                return data;
            },
        });
        const mapCard = byId('sessionDiagnosticsMapCard');
        mapCard?.addEventListener('click', () => windowRef?.ServiceMap?.open(latestState.sessionId, mapCard));
        const managementTrigger = byId('sessionServerManagement');
        managementTrigger?.addEventListener('click', () => {
            windowRef?.ServerOperations?.open(latestState.sessionId, 'system');
        });
        windowRef?.addEventListener?.('server-operation-completed', event => {
            if (event.detail?.sessionId === latestState.sessionId) elements.refresh?.click();
        });
        const resourceCards = ['service', 'container', 'process'].map(kind => {
            const title = kind[0].toUpperCase() + kind.slice(1);
            const button = byId(`sessionDiagnostics${title}Card`);
            const summary = byId(`sessionDiagnostics${title}Summary`);
            const handler = () => {
                if (latestSession?.connected && latestModel?.available) {
                    windowRef?.ServerOperations?.open(latestState.sessionId, kind);
                }
            };
            button?.addEventListener('click', handler);
            return {kind, button, summary, handler};
        });
        function renderResourceCards(model) {
            for (const {kind, button, summary} of resourceCards) {
                if (!button || !summary) continue;
                button.disabled = !model.available;
                const value = kind === 'service' ? model.systemd : kind === 'container' ? model.docker : model.secondary.processTotal;
                button.classList.toggle('warning', kind === 'service' && value?.countsAvailable && value.failed > 0);
                summary.textContent = value === null || value === undefined || value.countsAvailable === false
                    ? t('diagnostics.resourceUnavailable', 'Details unavailable for this session')
                    : kind === 'service' ? t('diagnostics.serviceOverview', '{active} active · {failed} failed', value)
                        : kind === 'container' ? t('diagnostics.containerOverview', '{running} running · {total} total', value)
                            : t('diagnostics.processOverview', '{total} processes · top 5 CPU / memory', {total: value});
                if (kind !== 'process' && value?.countsAvailable && model.inventory.stale) {
                    summary.textContent += ` · ${t('diagnostics.statusStale', 'Stale')}`;
                }
            }
        }
        let redrawFrame = null;
        let selectedView = 'processes';
        const viewButtons = Array.from(elements.overlay.querySelectorAll?.('[data-diagnostics-view]') || []);
        const filters = { systemdStatus: 'all', systemdQuery: '', dockerQuery: '' };
        const filterButtons = Array.from(elements.overlay.querySelectorAll?.('[data-systemd-filter]') || []);

        function updateExpandButton() {
            if (!elements.expand) return;
            const label = expanded
                ? t('diagnostics.collapse', 'Return diagnostics to side panel')
                : t('diagnostics.expand', 'Expand diagnostics');
            const icon = elements.expand.querySelector?.('.material-icons');
            if (icon) icon.textContent = expanded ? 'close_fullscreen' : 'open_in_full';
            elements.expand.setAttribute('aria-label', label);
            elements.expand.setAttribute('title', label);
            elements.expand.setAttribute('aria-pressed', String(expanded));
        }

        function applyExpandedState() {
            const parent = expanded ? documentRef.body : elements.mount;
            parent?.appendChild(elements.overlay);
            documentRef.body?.classList.toggle('session-diagnostics-open', expanded);
            elements.drawer?.setAttribute('role', expanded ? 'dialog' : 'region');
            if (expanded) elements.drawer?.setAttribute('aria-modal', 'true');
            else elements.drawer?.removeAttribute?.('aria-modal');
            if (elements.close) elements.close.hidden = !expanded;
            if (elements.backdrop) elements.backdrop.hidden = !expanded;
            updateExpandButton();
        }

        function setExpanded(nextExpanded) {
            const normalized = Boolean(nextExpanded && open && elements.expand);
            if (expanded === normalized) return false;
            expanded = normalized;
            applyExpandedState();
            scheduleRedraw();
            return true;
        }

        applyExpandedState();

        function defaultWriteClipboard(text) {
            if (windowRef?.navigator?.clipboard?.writeText) {
                return windowRef.navigator.clipboard.writeText(text);
            }
            return new Promise((resolve, reject) => {
                const input = documentRef.createElement('textarea');
                input.value = text;
                input.setAttribute('readonly', '');
                input.style.position = 'fixed';
                input.style.opacity = '0';
                documentRef.body?.appendChild(input);
                input.select?.();
                try {
                    if (!documentRef.execCommand?.('copy')) throw new Error('copy unavailable');
                    resolve();
                } catch (error) {
                    reject(error);
                } finally {
                    input.remove?.();
                }
            });
        }
        const writeClipboard = options.writeClipboard || defaultWriteClipboard;

        function setOpen(nextOpen) {
            const normalized = Boolean(nextOpen && !elements.trigger.disabled);
            if (!normalized && expanded) setExpanded(false);
            if (open === normalized) return;
            open = normalized;
            automationRuns.update(latestSession, open);
            elements.overlay.classList.toggle('hidden', !open);
            elements.overlay.setAttribute('aria-hidden', String(!open));
            if (open) {
                scheduleRedraw();
            }
            onOpenChange(open);
        }

        function replaceList(container, values) {
            container.replaceChildren();
            values.forEach(value => {
                const item = documentRef.createElement('li');
                item.textContent = value;
                container.appendChild(item);
            });
        }

        function setResource(key, value) {
            const wrapper = elements[`${key}Metric`];
            wrapper.hidden = !value;
            if (!value) return;
            wrapper.classList.remove('normal', 'warning', 'critical');
            wrapper.classList.add(value.severity);
            wrapper.style?.setProperty?.('--resource-fill', `${boundedPercent(value.barPercent) || 0}%`);
            elements[`${key}Value`].textContent = value.label;
            elements[`${key}Detail`].textContent = value.detail || '';
            wrapper.setAttribute('title', value.severityLabel);
        }

        function replaceProcesses(container, rows) {
            container.replaceChildren();
            rows.forEach(row => {
                const tr = documentRef.createElement('tr');
                [row.command, row.user, row.pid].forEach(value => {
                    const cell = documentRef.createElement('td');
                    cell.textContent = value;
                    cell.title = String(value);
                    tr.appendChild(cell);
                });
                const percentCell = documentRef.createElement('td');
                const percent = documentRef.createElement('div');
                const bar = documentRef.createElement('div');
                const fill = documentRef.createElement('span');
                const label = documentRef.createElement('span');
                percentCell.className = 'session-percent-cell';
                percent.className = 'session-process-percent';
                bar.className = 'session-diagnostics-bar';
                fill.style.width = `${row.barPercent}%`;
                label.textContent = row.label;
                bar.appendChild(fill);
                percent.append(bar, label);
                percentCell.appendChild(percent);
                tr.appendChild(percentCell);
                container.appendChild(tr);
            });
        }

        function emptyTableRow(container, columns, message) {
            const tr = documentRef.createElement('tr');
            const td = documentRef.createElement('td');
            td.colSpan = columns;
            td.className = 'ui-empty-table';
            td.textContent = message;
            tr.appendChild(td);
            container.appendChild(tr);
        }

        function copyActionButton(action, service) {
            const button = documentRef.createElement('button');
            const serviceContext = documentRef.createElement('span');
            button.type = 'button';
            button.dataset.action = action;
            const actionLabels = {
                start: ['diagnostics.actionStart', 'Start'],
                stop: ['diagnostics.actionStop', 'Stop'],
                restart: ['diagnostics.actionRestart', 'Restart'],
            };
            const actionLabel = t(...actionLabels[action]);
            button.textContent = actionLabel;
            serviceContext.className = 'sr-only';
            serviceContext.textContent = ` ${t(
                'diagnostics.forService',
                `for ${service.unit}`,
                { unit: service.unit },
            )}`;
            button.appendChild(serviceContext);
            button.addEventListener('click', async () => {
                try {
                    const command = await inventoryModule?.copySystemdCommand(action, service.unit, writeClipboard);
                    elements.clipboardFeedback.textContent = command
                        ? t(
                            'diagnostics.commandCopied',
                            `Command copied: ${action} ${service.unit}`,
                            { action: actionLabel, unit: service.unit },
                        )
                        : t('diagnostics.copyFailed', 'Copy failed');
                    if (command) {
                        windowRef?.showNotification?.(
                            t('diagnostics.commandCopiedClipboard', 'Command copied to clipboard'),
                            'success'
                        );
                    } else {
                        windowRef?.showNotification?.(
                            t('diagnostics.failedCopyCommand', 'Failed to copy command'),
                            'error'
                        );
                    }
                } catch {
                    elements.clipboardFeedback.textContent = t('diagnostics.copyFailed', 'Copy failed');
                    windowRef?.showNotification?.(
                        t('diagnostics.failedCopyCommand', 'Failed to copy command'),
                        'error'
                    );
                }
            });
            return button;
        }

        function renderSystemd(model) {
            elements.systemdSection.hidden = !model;
            if (!model) return;
            elements.systemdState.textContent = model.state;
            elements.systemdCounts.textContent = t(
                'diagnostics.serviceCounts',
                `${model.rows.length} shown - ${model.active} active - ${model.failed} failed - ${model.inactive} inactive`,
                {
                    shown: model.rows.length,
                    active: model.active,
                    failed: model.failed,
                    inactive: model.inactive,
                },
            );
            elements.systemdTruncation.textContent = model.truncationLabel;
            if (elements.systemdSearch.value !== model.filterQuery) {
                elements.systemdSearch.value = model.filterQuery;
            }
            filterButtons.forEach(button => {
                button.setAttribute('aria-pressed', String(button.dataset.systemdFilter === model.filterStatus));
            });
            const distribution = elements.systemdDistribution.children;
            if (distribution[0]) distribution[0].style.width = `${model.distribution.active}%`;
            if (distribution[1]) distribution[1].style.width = `${model.distribution.failed}%`;
            if (distribution[2]) distribution[2].style.width = `${model.distribution.inactive}%`;
            elements.systemdServices.replaceChildren();
            model.rows.forEach(service => {
                const tr = documentRef.createElement('tr');
                const unit = documentRef.createElement('th');
                const load = documentRef.createElement('td');
                const state = documentRef.createElement('td');
                const description = documentRef.createElement('td');
                const actions = documentRef.createElement('td');
                const stateChip = documentRef.createElement('span');
                const buttons = documentRef.createElement('div');
                unit.scope = 'row';
                unit.textContent = service.unit;
                load.textContent = service.load;
                stateChip.className = `session-state-chip ${service.active === 'active' || service.active === 'failed' ? service.active : 'inactive'}`;
                stateChip.textContent = `${service.active} / ${service.sub}`;
                state.appendChild(stateChip);
                description.textContent = service.description;
                buttons.className = 'session-service-actions';
                ['start', 'stop', 'restart'].forEach(action => buttons.appendChild(copyActionButton(action, service)));
                actions.appendChild(buttons);
                tr.append(unit, load, state, description, actions);
                elements.systemdServices.appendChild(tr);
            });
            if (!model.rows.length) {
                emptyTableRow(
                    elements.systemdServices,
                    5,
                    t('diagnostics.noMatchingServices', 'No matching services')
                );
            }
        }

        function renderDocker(model) {
            elements.dockerSection.hidden = !model;
            if (!model) return;
            elements.dockerVersion.textContent = model.version
                ? t('diagnostics.dockerVersion', `Docker ${model.version}`, { version: model.version })
                : 'Docker';
            elements.dockerCounts.textContent = t(
                'diagnostics.containerCounts',
                `${model.rows.length} shown - ${model.running} running - ${model.total} total`,
                { shown: model.rows.length, running: model.running, total: model.total },
            );
            elements.dockerTruncation.textContent = model.truncationLabel;
            if (elements.dockerSearch.value !== model.filterQuery) {
                elements.dockerSearch.value = model.filterQuery;
            }
            const distribution = elements.dockerDistribution.children;
            if (distribution[0]) distribution[0].style.width = `${model.distribution.running}%`;
            if (distribution[1]) distribution[1].style.width = `${model.distribution.stopped}%`;
            elements.dockerContainers.replaceChildren();
            model.rows.forEach(container => {
                const tr = documentRef.createElement('tr');
                const name = documentRef.createElement('td');
                const status = documentRef.createElement('td');
                name.textContent = container.name;
                status.textContent = container.status;
                tr.append(name, status);
                elements.dockerContainers.appendChild(tr);
            });
            if (!model.rows.length) {
                emptyTableRow(
                    elements.dockerContainers,
                    2,
                    t('diagnostics.noMatchingContainers', 'No matching containers')
                );
            }
        }

        function drawCharts() {
            if (!latestModel || !chartModule) return;
            const model = latestModel;
            windowRef?.ServerOperations?.updateSnapshot?.(latestState.sessionId, latestSession,
                buildViewModel(latestState, latestSession, latestInventoryState, {}, translate));
            if (!elements.pressureSection.hidden) {
                chartModule.drawLineChart(
                    elements.pressureChart,
                    chartModule.buildPressureSeries(model.charts.pressureHistory),
                    { formatValue: value => `${value.toFixed(1)}%`, sampleTimes: model.sampleTimes },
                );
            }
            if (!elements.networkSection.hidden && elements.networkSection.open) {
                chartModule.drawLineChart(
                    elements.networkChart,
                    chartModule.buildNetworkSeries(model.charts.networkHistory),
                    { formatValue: value => formatRate(value) || '0 B/s', sampleTimes: model.sampleTimes },
                );
            }
        }

        function scheduleRedraw() {
            if (!open || redrawFrame !== null) return;
            const requestFrame = windowRef?.requestAnimationFrame || (callback => setTimeout(callback, 0));
            redrawFrame = requestFrame(() => {
                redrawFrame = null;
                drawCharts();
            });
        }

        function focusedView() {
            const focused = documentRef.activeElement;
            return viewButtons.find(button => button === focused
                || elements[`${button.dataset.diagnosticsView}Section`]?.contains(focused))?.dataset.diagnosticsView;
        }

        function updateViews(previousFocus = focusedView()) {
            const available = viewButtons.filter(button => Boolean(latestModel?.[button.dataset.diagnosticsView]));
            const activeView = available.some(button => button.dataset.diagnosticsView === selectedView)
                ? selectedView : available[0]?.dataset.diagnosticsView;
            viewButtons.forEach(button => {
                const key = button.dataset.diagnosticsView;
                const exists = Boolean(latestModel?.[key]);
                const selected = exists && key === activeView;
                button.hidden = !exists;
                button.setAttribute('aria-selected', String(selected));
                button.tabIndex = selected ? 0 : -1;
                elements[`${key}Section`].hidden = !selected;
            });
            if (previousFocus && previousFocus !== activeView) {
                (available.find(button => button.dataset.diagnosticsView === activeView) || elements.refresh)?.focus();
            }
        }

        function render(state, session, inventoryState) {
            const previousFocus = focusedView();
            latestState = state || {};
            latestSession = session || null;
            latestInventoryState = inventoryState || {};
            automationRuns.update(latestSession, open && Boolean(latestSession?.connected));
            latestModel = buildViewModel(
                latestState,
                latestSession,
                latestInventoryState,
                filters,
                translate,
            );
            const model = latestModel;
            const context = contextState(latestState, latestSession, open);
            elements.trigger.disabled = !context.available;
            windowRef?.workspaceLayoutController?.setContextAvailability?.(
                'diagnostics', context.available
            );
            const selectedContext = windowRef?.workspaceLayoutController
                ?.getState?.().activeContext;
            if (selectedContext !== undefined) {
                setOpen(context.available && selectedContext === 'diagnostics');
            } else if (!context.open && open) {
                setOpen(false);
            }
            if (elements.assessmentTitle) {
                const labels = {
                    cpu: ['diagnostics.cpu', 'CPU'], memory: ['diagnostics.memory', 'Memory'],
                    disk: ['diagnostics.rootDisk', 'Root disk'], load: ['diagnostics.normalizedLoad', 'Normalized load'],
                    services: ['diagnostics.systemdServices', 'systemd services'],
                };
                elements.assessmentTitle.textContent = model.findings.map(finding => {
                    if (labels[finding.kind]) return `${t(...labels[finding.kind])}: ${finding.kind === 'services'
                        ? `${model.systemd?.failed || 0} ${t('diagnostics.failed', 'Failed')}`
                        : finding.kind === 'load' ? '≥ 100%' : '≥ 90%'}`;
                    if (finding.kind === 'stale') return model.status;
                    if (finding.kind === 'partial') return t('diagnostics.partialMeasurements', 'Partial readings');
                    return t('diagnostics.assessmentTitle', 'Reading these measurements');
                }).join(' · ');
            }
            if (elements.findings) {
                elements.findings.replaceChildren();
                model.findings.forEach(finding => {
                    const item = documentRef.createElement('li');
                    item.textContent = finding.text;
                    elements.findings.appendChild(item);
                });
            }
            if (elements.metricsUpdated) elements.metricsUpdated.textContent = model.metricsUpdatedAt
                ? t('diagnostics.metricsUpdated', 'Measurements received: {time}', { time: model.metricsUpdatedAt })
                : t('diagnostics.metricsWaiting', 'Waiting for measurements');
            if (elements.pressureScale) elements.pressureScale.textContent = formatPercent(Math.max(100,
                ...model.charts.pressureHistory.map(sample => sample.normalizedLoadPercent ?? 0)));
            if (elements.networkScale) elements.networkScale.textContent = formatRate(Math.max(1,
                ...model.charts.networkHistory.flatMap(sample => [sample.receivedBps ?? 0, sample.transmittedBps ?? 0])));
            if (elements.historyCaption) elements.historyCaption.textContent = model.sampleCount < 2
                ? t('diagnostics.historyCollecting', 'Collecting the next sample to build a trend…')
                : t('diagnostics.historySamples',
                '{count} samples over {seconds}s · newest at right · gaps indicate missing data',
                { count: model.sampleCount, seconds: model.sampleTimes.length > 1
                    && model.sampleTimes.every(value => value !== null)
                    ? Math.max(0, Math.round((model.sampleTimes.at(-1) - model.sampleTimes[0]) / 1000)) : '--' });
            if (elements.historyCaption) elements.historyCaption.hidden = model.sampleCount === 0;
            elements.host.textContent = model.host;
            elements.os.textContent = model.os || '';
            elements.os.hidden = !model.os;
            elements.state.textContent = model.status;
            elements.state.className = `session-insights-state ${model.statusClass}`;
            windowRef?.ServiceMapPorts?.show(latestState.sessionId);
            elements.refresh.disabled = !model.available || model.inventory.loading || latestState.status === 'reconnecting';
            elements.refresh.setAttribute('aria-busy', String(model.inventory.loading));
            elements.lastUpdated.textContent = model.inventory.sampledAtLabel
                ? (model.inventory.stale
                    ? t(
                        'diagnostics.inventoryStaleUpdated',
                        `Inventory stale - Last updated ${model.inventory.sampledAtLabel}`,
                        { time: model.inventory.sampledAtLabel },
                    )
                    : t(
                        'diagnostics.inventoryUpdated',
                        `Inventory updated ${model.inventory.sampledAtLabel}`,
                        { time: model.inventory.sampledAtLabel },
                    ))
                : (model.inventory.loading
                    ? t('diagnostics.loadingInventory', 'Loading inventory')
                    : t('diagnostics.inventoryNotLoaded', 'Inventory not loaded'));

            ['cpu', 'memory', 'disk', 'load'].forEach(key => setResource(key, model.resources[key]));
            elements.pressureSection.hidden = !model.hasPressureHistory;
            const hasNetwork = Boolean(
                model.secondary.received || model.secondary.transmitted
                || model.charts.networkHistory.some(sample => sample.receivedBps !== null || sample.transmittedBps !== null)
            );
            elements.networkSection.hidden = !hasNetwork;
            elements.networkReceived.textContent = model.secondary.received || '--';
            elements.networkTransmitted.textContent = model.secondary.transmitted || '--';

            const swap = model.secondary.swap;
            elements.swapMetric.hidden = !swap;
            if (swap) {
                elements.swapMetric.classList.remove('normal', 'warning', 'critical');
                elements.swapMetric.classList.add(swap.severity);
                elements.swapValue.textContent = swap.label;
                elements.swapDetail.textContent = swap.detail;
                elements.swapBar.style.width = `${swap.barPercent}%`;
            }
            elements.uptimeMetric.hidden = !model.secondary.uptime;
            elements.uptimeValue.textContent = model.secondary.uptime || '';
            elements.processMetric.hidden = model.secondary.processTotal === null;
            elements.processValue.textContent = model.secondary.processTotal === null ? '' : String(model.secondary.processTotal);
            elements.processDetail.textContent = model.secondary.processZombies === null
                ? ''
                : t(
                    'diagnostics.zombieCount',
                    `${model.secondary.processZombies} zombie${model.secondary.processZombies === 1 ? '' : 's'}`,
                    { count: model.secondary.processZombies },
                );

            elements.permissions.hidden = model.permissionNotices.length === 0;
            replaceList(elements.permissionList, model.permissionNotices);
            elements.processesSection.hidden = !model.processes;
            if (model.processes) {
                elements.cpuProcessesPanel.hidden = model.processes.topCpu.length === 0;
                elements.memoryProcessesPanel.hidden = model.processes.topMemory.length === 0;
                replaceProcesses(elements.cpuProcesses, model.processes.topCpu);
                replaceProcesses(elements.memoryProcesses, model.processes.topMemory);
            }
            renderResourceCards(model);
            renderSystemd(model.systemd);
            renderDocker(model.docker);
            updateViews(previousFocus);
            scheduleRedraw();
        }

        function rerenderLocal() {
            render(latestState, latestSession, latestInventoryState);
        }

        const viewHandlers = new Map();
        viewButtons.forEach(button => {
            const click = () => { selectedView = button.dataset.diagnosticsView; updateViews(); };
            const keydown = event => {
                const visible = viewButtons.filter(item => !item.hidden);
                const index = visible.indexOf(button);
                let next;
                if (event.key === 'ArrowRight') next = visible[(index + 1) % visible.length];
                if (event.key === 'ArrowLeft') next = visible[(index + visible.length - 1) % visible.length];
                if (event.key === 'Home') next = visible[0];
                if (event.key === 'End') next = visible.at(-1);
                if (!next) return;
                event.preventDefault();
                selectedView = next.dataset.diagnosticsView;
                updateViews();
                next.focus();
            };
            viewHandlers.set(button, { click, keydown });
            button.addEventListener('click', click);
            button.addEventListener('keydown', keydown);
        });
        elements.networkSection?.addEventListener('toggle', scheduleRedraw);
        byId('sessionDiagnosticsHistory')?.addEventListener('toggle', scheduleRedraw);
        const handleRefresh = () => { onRefreshInventory(); automationRuns.refresh(); };
        const handleExpand = () => setExpanded(!expanded);
        const handleCollapse = () => setExpanded(false);
        const handleKeydown = event => {
            if (event.key === 'Escape' && expanded) setExpanded(false);
        };
        const handleLanguageChanged = () => {
            updateExpandButton();
            renderAutomation(automationView);
            rerenderLocal();
        };
        let managementReturn = null;
        const handleManagementOpening = event => {
            if (event.detail?.sessionId !== latestState.sessionId || !expanded) return;
            managementReturn = {sessionId: latestState.sessionId, session: latestSession};
            setExpanded(false);
        };
        const handleManagementClosed = event => {
            const previous = managementReturn;
            managementReturn = null;
            if (previous && event.detail?.sessionId === previous.sessionId
                && latestState.sessionId === previous.sessionId && latestSession === previous.session
                && latestSession?.connected && open) {
                setExpanded(true);
                managementTrigger?.focus();
            }
        };
        const handlePrimaryWorkspaceChange = event => {
            if (event?.detail?.view === 'workspaces') { scheduleRedraw(); if (open) automationRuns.refresh(); }
        };
        const handleSystemdSearch = event => { filters.systemdQuery = event.target.value; rerenderLocal(); };
        const handleDockerSearch = event => { filters.dockerQuery = event.target.value; rerenderLocal(); };
        const filterHandlers = new Map();
        filterButtons.forEach(button => {
            const handler = () => { filters.systemdStatus = button.dataset.systemdFilter; rerenderLocal(); };
            filterHandlers.set(button, handler);
            button.addEventListener('click', handler);
        });
        elements.refresh?.addEventListener('click', handleRefresh);
        elements.expand?.addEventListener('click', handleExpand);
        elements.close?.addEventListener('click', handleCollapse);
        elements.backdrop?.addEventListener('click', handleCollapse);
        elements.systemdSearch?.addEventListener('input', handleSystemdSearch);
        elements.dockerSearch?.addEventListener('input', handleDockerSearch);
        windowRef?.addEventListener?.('server-management-opening', handleManagementOpening);
        windowRef?.addEventListener?.('server-management-closed', handleManagementClosed);
        windowRef?.addEventListener?.('themeChanged', scheduleRedraw);
        windowRef?.addEventListener?.('languageChanged', handleLanguageChanged);
        windowRef?.addEventListener?.('primary-workspace-change', handlePrimaryWorkspaceChange);
        windowRef?.addEventListener?.('keydown', handleKeydown);
        const ResizeObserverCtor = options.ResizeObserver || windowRef?.ResizeObserver;
        const resizeObserver = ResizeObserverCtor ? new ResizeObserverCtor(scheduleRedraw) : null;
        if (resizeObserver && elements.drawer) resizeObserver.observe(elements.drawer);
        elements.trigger.disabled = true;

        return {
            render,
            redraw: scheduleRedraw,
            isOpen: () => open,
            isExpanded: () => expanded,
            setOpen,
            setExpanded,
            close: () => setOpen(false),
            destroy() {
                setOpen(false);
                automationRuns.destroy();
                elements.refresh?.removeEventListener('click', handleRefresh);
                elements.expand?.removeEventListener('click', handleExpand);
                elements.close?.removeEventListener('click', handleCollapse);
                elements.backdrop?.removeEventListener('click', handleCollapse);
                elements.systemdSearch?.removeEventListener('input', handleSystemdSearch);
                elements.dockerSearch?.removeEventListener('input', handleDockerSearch);
                filterHandlers.forEach((handler, button) => button.removeEventListener('click', handler));
                elements.networkSection?.removeEventListener('toggle', scheduleRedraw);
                byId('sessionDiagnosticsHistory')?.removeEventListener('toggle', scheduleRedraw);
                resourceCards.forEach(({button, handler}) => button?.removeEventListener('click', handler));
                viewHandlers.forEach(({ click, keydown }, button) => {
                    button.removeEventListener('click', click);
                    button.removeEventListener('keydown', keydown);
                });
                windowRef?.removeEventListener?.('server-management-opening', handleManagementOpening);
                windowRef?.removeEventListener?.('server-management-closed', handleManagementClosed);
                windowRef?.removeEventListener?.('themeChanged', scheduleRedraw);
                windowRef?.removeEventListener?.('languageChanged', handleLanguageChanged);
                windowRef?.removeEventListener?.('primary-workspace-change', handlePrimaryWorkspaceChange);
                windowRef?.removeEventListener?.('keydown', handleKeydown);
                resizeObserver?.disconnect?.();
                if (redrawFrame !== null) {
                    windowRef?.cancelAnimationFrame?.(redrawFrame);
                    redrawFrame = null;
                }
            },
        };
    }

    return { buildViewModel, canOpenDiagnostics, contextState, createController, formatRate, hostAutomationRuns, createAutomationRunsController };
}));
