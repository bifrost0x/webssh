// Shared setup of the session workspace specs: a seeded Linux session and
// the capture helpers of the product screenshots.
const fs = require('node:fs');
const { expect } = require('playwright/test');
const { captureOutputPath } = require('./capture-output');

function captureAssetsEnabled() {
    return process.env.WEBSSH_CAPTURE_ASSETS === '1';
}

function capturePath(filename) {
    return captureOutputPath(filename);
}

function pngSize(filePath) {
    const png = fs.readFileSync(filePath);
    return { width: png.readUInt32BE(16), height: png.readUInt32BE(20) };
}

async function seedLinuxSession(page, options = {}) {
    await expect.poll(() => page.evaluate(() => (
        typeof Terminal === 'function'
        && typeof SessionManager !== 'undefined'
        && typeof SessionManager.createSession === 'function'
    ))).toBe(true);
    await page.evaluate(seedOptions => {
        const originalEmit = window.socket.emit.bind(window.socket);
        let insightSample = 0;
        window.__workspaceEvents = [];
        window.__workspaceInventoryRequests = 0;
        window.__workspaceInventoryMode = 'full';
        window.__workspaceClipboard = null;
        window.__workspaceDirectory = {
            path: '/srv/webssh/current', shell_ready: true, shell_id: '42', shell: 'bash',
            tmux: seedOptions.useTmux === true,
            bracketed_paste: seedOptions.legacyTmux ? undefined : seedOptions.useTmux === true,
        };
        window.__workspaceChartSamples = { pressure: 0, network: 0 };
        const fileRows = [
            { name: 'releases', is_dir: true, size: 0, permissions: 'drwxr-xr-x' },
            { name: 'compose.yaml', is_dir: false, size: 2841, permissions: '-rw-r--r--' },
            { name: 'healthcheck.sh', is_dir: false, size: 912, permissions: '-rwxr-xr-x' },
            { name: 'README.md', is_dir: false, size: 4876, permissions: '-rw-r--r--' },
        ];
        const linuxFileSource = {
            source_id: 'sftp-session:workspace-linux',
            kind: 'sftp',
            label: 'Production Edge',
            endpoint: 'edge-01.example:22',
            protocol: 'SFTP',
            capabilities: [
                'list', 'read', 'write', 'mkdir', 'rename', 'delete',
                'preview', 'edit', 'recursive', 'remote-transfer',
            ],
            ephemeral: false,
            security: { host_key_verified: true },
        };
        const systemd = {
            state: 'degraded',
            total: 3,
            active: 1,
            failed: 1,
            returned: 3,
            truncated: false,
            services: [
                { unit: 'nginx.service', load: 'loaded', active: 'active', sub: 'running', description: 'A high performance web server' },
                { unit: 'backup.service', load: 'loaded', active: 'failed', sub: 'failed', description: 'Nightly backup job' },
                { unit: 'cleanup.service', load: 'loaded', active: 'inactive', sub: 'dead', description: 'Temporary file cleanup' },
            ],
        };
        const docker = {
            version: '27.5.1',
            running: 1,
            total: 2,
            returned: 2,
            truncated: false,
            containers: [
                { name: 'webssh', status: 'Up 3 hours (healthy)' },
                { name: 'worker', status: 'Exited (1) 12 minutes ago' },
            ],
        };

        const originalDrawLineChart = window.SessionDiagnosticsCharts.drawLineChart;
        window.SessionDiagnosticsCharts.drawLineChart = function recordChartSamples(canvas, series, options) {
            const sampleCount = Math.max(0, ...series.map(item => item.values?.length || 0));
            if (canvas.id === 'sessionDiagnosticsPressureChart') {
                window.__workspaceChartSamples.pressure = sampleCount;
                window.__workspacePressureSeries = series;
            } else if (canvas.id === 'sessionDiagnosticsNetworkChart') {
                window.__workspaceChartSamples.network = sampleCount;
            }
            return originalDrawLineChart.call(this, canvas, series, options);
        };
        Object.defineProperty(navigator, 'clipboard', {
            configurable: true,
            value: {
                writeText(text) {
                    window.__workspaceClipboard = text;
                    return Promise.resolve();
                },
            },
        });

        function deliver(event, payload) {
            queueMicrotask(() => window.socket.listeners(event).forEach(listener => listener(payload)));
        }

        window.socket.emit = function workspaceTestEmit(event, payload, ...rest) {
            let recordedPayload = payload;
            try {
                recordedPayload = structuredClone(payload);
            } catch {
                // Socket callbacks are not part of the observability requests under test.
            }
            window.__workspaceEvents.push({ event, payload: recordedPayload });
            if (event === 'list_profiles') {
                deliver('profiles_list', { profiles: [] });
                return window.socket;
            }
            if (payload?.session_id === 'workspace-cisco') {
                if (event === 'probe_session_sftp') {
                    deliver('session_sftp_capability', {
                        success: true,
                        available: false,
                        session_id: payload.session_id,
                        request_id: payload.request_id,
                    });
                    return window.socket;
                }
                if (event === 'request_session_insights') {
                    deliver('session_insights', {
                        success: false,
                        unsupported: true,
                        session_id: payload.session_id,
                        request_id: payload.request_id,
                    });
                    return window.socket;
                }
                if (['ssh_input', 'ssh_resize'].includes(event)) return window.socket;
            }
            if (payload?.session_id === 'workspace-linux'
                    || payload?.source_id === linuxFileSource.source_id) {
                if (seedOptions.directorySync && event === 'request_session_directory') {
                    const acknowledge = rest.find(value => typeof value === 'function');
                    queueMicrotask(() => acknowledge({success: true, directory: {...window.__workspaceDirectory}}));
                    return window.socket;
                }
                if (seedOptions.directorySync && event === 'ssh_input') {
                    const match = /^cd -- '([^']+)'\r$/.exec(payload.data);
                    if (match) {
                        window.__workspaceDirectory.path = match[1];
                        if (window.__workspaceDirectory.prompt) {
                            window.__workspaceDirectory.prompt.generation += 1;
                            const key = TerminalManager.sessionTerminals['workspace-linux'][0];
                            TerminalManager.terminals[key].write('\r\nops@edge$ ');
                        }
                    }
                    return window.socket;
                }
                if (event === 'probe_session_sftp') {
                    const sendCapability = () => deliver('session_sftp_capability', {
                        success: true,
                        available: seedOptions.sftpAvailable !== false,
                        session_id: payload.session_id,
                        request_id: payload.request_id,
                    });
                    if (seedOptions.sftpProbeDelayMs) {
                        setTimeout(sendCapability, seedOptions.sftpProbeDelayMs);
                    } else {
                        sendCapability();
                    }
                    return window.socket;
                }
                if (event === 'request_session_runtime_inventory') {
                    window.__workspaceInventoryRequests += 1;
                    const response = {
                        success: true,
                        session_id: payload.session_id,
                        request_id: payload.request_id,
                        sampled_at: 1786350000 + window.__workspaceInventoryRequests,
                        docker,
                    };
                    if (window.__workspaceInventoryMode === 'generic') {
                        deliver('session_runtime_inventory', {
                            success: false,
                            session_id: payload.session_id,
                            request_id: payload.request_id,
                            error: 'Runtime inventory unavailable',
                        });
                    } else if (window.__workspaceInventoryMode === 'permission') {
                        deliver('session_runtime_inventory', {
                            ...response,
                            permission_denied: ['systemd'],
                        });
                    } else {
                        deliver('session_runtime_inventory', { ...response, systemd });
                    }
                    return window.socket;
                }
                if (event === 'request_session_insights') {
                    insightSample += 1;
                    window.__workspaceInsightSample = insightSample;
                    const cpuSamples = [
                        [200, 0, 150, 950],
                        [260, 0, 180, 1060],
                        [400, 0, 260, 1120],
                    ];
                    const memory = {
                        total_kib: 16 * 1024 * 1024,
                        available_kib: 6 * 1024 * 1024,
                        used_kib: 10 * 1024 * 1024,
                    };
                    const stats = seedOptions.partialMetrics ? { memory } : {
                        cpu: cpuSamples[Math.min(insightSample - 1, cpuSamples.length - 1)].map(
                            (value, index) => value + Math.max(0, insightSample - cpuSamples.length) * [60, 0, 30, 110][index],
                        ),
                        memory,
                        disk: {
                            total_kib: 100 * 1024 * 1024,
                            available_kib: 39 * 1024 * 1024,
                            used_kib: 61 * 1024 * 1024,
                            percent: 61,
                        },
                        uptime_seconds: 93784,
                        os_name: 'Ubuntu 24.04.2 LTS',
                    };
                    if (payload.include_diagnostics === true) {
                        window.__workspaceExpandedRequests = (
                            window.__workspaceExpandedRequests || 0
                        ) + 1;
                        Object.assign(stats, {
                            load: seedOptions.highLoad
                                ? { one: 4, five: 3, fifteen: 2, cpu_count: 3 }
                                : { one: 1.25, five: 0.75, fifteen: 0.5, cpu_count: 8 },
                            swap: {
                                total_kib: 2 * 1024 * 1024,
                                available_kib: 1536 * 1024,
                                used_kib: 512 * 1024,
                            },
                            network: {
                                received_bytes: 1000000 + insightSample * 8192,
                                transmitted_bytes: 500000 + insightSample * 4096,
                            },
                            processes: {
                                total: 215,
                                zombies: 1,
                                top_cpu: [
                                    { pid: 812, user: 'postgres', command: 'postgres', cpu_percent: 32.5, memory_percent: 4.1 },
                                    { pid: 924, user: 'deploy', command: 'python3', cpu_percent: 18, memory_percent: 2.5 },
                                ],
                                top_memory: [
                                    { pid: 177, user: 'redis', command: 'redis-server', cpu_percent: 3.5, memory_percent: 12.4 },
                                ],
                            },
                        });
                    }
                    if (seedOptions.diskOnlyMetrics) {
                        Object.keys(stats).forEach(key => delete stats[key]);
                        const percent = insightSample === 1 ? 20 : 80;
                        stats.disk = {
                            total_kib: 100 * 1024 * 1024,
                            used_kib: percent * 1024 * 1024,
                            available_kib: (100 - percent) * 1024 * 1024,
                            percent,
                        };
                    }
                    deliver('session_insights', {
                        success: true,
                        session_id: payload.session_id,
                        request_id: payload.request_id,
                        stats,
                    });
                    return window.socket;
                }
                if (event === 'get_home_directory') {
                    deliver('home_directory', {
                        source_id: payload.source_id,
                        path: '/srv/webssh/current',
                        request_id: payload.request_id,
                    });
                    return window.socket;
                }
                if (event === 'list_directory') {
                    deliver('directory_listing', {
                        source_id: payload.source_id,
                        path: payload.remote_path,
                        files: fileRows,
                        request_id: payload.request_id,
                    });
                    return window.socket;
                }
                if (event === 'rename_file') {
                    const acknowledgement = rest.find(value => typeof value === 'function');
                    acknowledgement?.({
                        success: true,
                        source_id: payload.source_id,
                        old_path: payload.old_path,
                        new_path: payload.new_path,
                        request_id: payload.request_id,
                    });
                    return window.socket;
                }
                if (['ssh_input', 'ssh_resize'].includes(event)) return window.socket;
            }
            return originalEmit(...arguments);
        };

        window.__createWorkspaceSession = function createWorkspaceSession() {
            if (seedOptions.bufferedOutput) {
                TerminalManager.seedRestoredOutput(
                    'workspace-linux',
                    seedOptions.bufferedOutput,
                    1,
                );
            }
            SessionManager.createSession({
                session_id: 'workspace-linux',
                host: 'edge-01.example',
                port: 22,
                username: 'ops',
                display_name: 'Production Edge',
                file_source: linuxFileSource,
                use_tmux: seedOptions.useTmux === true,
                tmux_session_name: seedOptions.useTmux
                    ? 'webssh_ops_edge_01'
                    : null,
            });
            SessionManager.assignSessionToPane('workspace-linux', 0);
            if (seedOptions.initialLiveOutput) {
                TerminalManager.writeOutput('workspace-linux', seedOptions.initialLiveOutput);
            }
        };
        window.__createWorkspaceSwitchSession = function createWorkspaceSwitchSession() {
            SessionManager.createSession({
                session_id: 'workspace-cisco',
                host: 'core-switch.example',
                port: 22,
                username: 'operator',
                display_name: 'Core Switch',
            });
            SessionManager.assignSessionToPane('workspace-cisco', 0);
        };
        window.__createWorkspaceSession();
        document.querySelector('.account-name').textContent = 'operator';
        if (!seedOptions.initialLiveOutput) setTimeout(() => {
            TerminalManager.writeOutput('workspace-linux', [
                '\u001b[1;36mProduction Edge - Ubuntu 24.04 LTS\u001b[0m',
                'ops@edge-01:~$ systemctl is-active webssh',
                'active',
                'ops@edge-01:~$ uptime',
                ' 10:42:18 up 1 day, 2:03, load average: 0.18, 0.12, 0.09',
                'ops@edge-01:~$ ',
            ].join('\r\n'));
        }, 250);
        document.getElementById('sessionNotepad').value = [
            'Release checklist',
            '',
            '- Review service status',
            '- Verify deployment health',
            '- Archive audit notes',
        ].join('\n');
    }, options);
}

module.exports = { captureAssetsEnabled, capturePath, pngSize, seedLinuxSession };
