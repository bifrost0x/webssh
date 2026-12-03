// Reads and resets the Herdr session of the disposable lab for the browser
// spec, over the system ssh client. Every remote command is fixed; only a
// validated pane id or workspace label is passed through. The host key comes
// from the lab container, so the connection never trusts an unknown key.
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const HOST = '127.0.0.1';
const USERNAME = 'agentuser';
const HERDR = '$HOME/.local/bin/herdr';

// The disposable Herdr host of tests/integration/herdr/run-go-browser.sh,
// which passes its port, password and compose project.
function labConfig(env = process.env) {
    const config = {
        port: Number(env.WEBSSH_HERDR_PORT || 0),
        password: env.WEBSSH_HERDR_PASSWORD || '',
        compose: ['compose', '-f', env.WEBSSH_HERDR_COMPOSE_FILE || '', '--project-name', env.WEBSSH_HERDR_COMPOSE_PROJECT || ''],
    };
    if (env.WEBSSH_HERDR_DISPOSABLE_LAB !== '1' || !Number.isSafeInteger(config.port) || config.port <= 0
        || !config.password || !config.compose.every(Boolean)) {
        throw new Error('This probe requires the disposable Herdr host (tests/integration/herdr/run-go-browser.sh)');
    }
    return config;
}

// A private directory with the lab's host key and an askpass helper that
// hands the password to ssh from the environment, never from argv.
function prepare(config) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-herdr-probe-'));
    const hostKey = execFileSync('docker', [...config.compose, 'exec', '-T', 'herdr', 'cat', '/etc/ssh/ssh_host_ed25519_key.pub'],
        {encoding: 'utf8', timeout: 30_000}).trim();
    if (!/^ssh-ed25519 [A-Za-z0-9+/=]+( |$)/.test(hostKey)) throw new Error('The lab host key could not be read');
    const knownHosts = path.join(directory, 'known_hosts');
    fs.writeFileSync(knownHosts, `[${HOST}]:${config.port} ${hostKey}\n`, {mode: 0o600});
    const askpass = path.join(directory, 'askpass');
    fs.writeFileSync(askpass, '#!/bin/sh\nprintf \'%s\\n\' "$WEBSSH_HERDR_PASSWORD"\n', {mode: 0o700});
    return {directory, knownHosts, askpass};
}

// Runs one fixed command on the lab host; returns its exit status and output.
function run(config, files, command) {
    try {
        const output = execFileSync('ssh', [
            '-F', '/dev/null', '-p', String(config.port),
            '-o', `UserKnownHostsFile=${files.knownHosts}`, '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'PubkeyAuthentication=no',
            '-o', 'PreferredAuthentications=password,keyboard-interactive', '-o', 'NumberOfPasswordPrompts=1',
            '-o', 'ConnectTimeout=10', '-o', 'LogLevel=ERROR',
            `${USERNAME}@${HOST}`, command,
        ], {
            encoding: 'utf8', timeout: 15_000, stdio: ['ignore', 'pipe', 'pipe'],
            env: {...process.env, SSH_ASKPASS: files.askpass, SSH_ASKPASS_REQUIRE: 'force', WEBSSH_HERDR_PASSWORD: config.password},
        });
        return {status: 0, output};
    } catch (error) {
        // 255 is ssh's own failure (connection, host key, authentication).
        if (typeof error.status !== 'number' || error.status === 255) throw error;
        return {status: error.status, output: error.stdout || ''};
    }
}

function snapshot(config, files) {
    const {status, output} = run(config, files, `${HERDR} api snapshot`);
    if (status !== 0) return {running: false};
    const state = JSON.parse(output).result.snapshot;
    return {
        running: true,
        panes: state.panes.length,
        tabs: state.tabs.length,
        workspaces: state.workspaces.map(workspace => workspace.label ?? null),
        focused: state.focused_pane_id ?? null,
    };
}

function lab(action, ...args) {
    const config = labConfig();
    const files = prepare(config);
    try {
        if (action === 'reset') {
            run(config, files, `${HERDR} server stop >/dev/null 2>&1; rm -rf "$HOME/.config/herdr"`);
            return {running: snapshot(config, files).running};
        }
        if (action === 'snapshot') return snapshot(config, files);
        if (action === 'split') {
            // The probe is not inside a pane, so it names the focused one.
            const focused = snapshot(config, files).focused || '';
            if (!/^[A-Za-z0-9:_-]{1,64}$/.test(focused)) throw new Error('No focused pane');
            const {status} = run(config, files, `${HERDR} pane split ${focused} --direction right >/dev/null`);
            return {split: status === 0, ...snapshot(config, files)};
        }
        if (action === 'workspace') {
            const label = args[0] || '';
            if (!/^[a-z0-9-]{1,32}$/.test(label)) throw new Error('Invalid workspace label');
            const {status} = run(config, files, `${HERDR} workspace create --label ${label} --no-focus >/dev/null`);
            return {created: status === 0, ...snapshot(config, files)};
        }
        throw new Error(`Unknown action: ${action}`);
    } finally {
        fs.rmSync(files.directory, {recursive: true, force: true});
    }
}

module.exports = {lab, labConfig};
