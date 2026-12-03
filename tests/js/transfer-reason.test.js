// Why an upload failed: answers of a proxy in front of WebSSH, a broken
// connection and the fixed reasons of the server, never server text.
const assert = require('node:assert/strict');
const test = require('node:test');

global.document = {
    querySelector: () => ({ content: 'csrf' }),
    createElement: () => ({ click() {}, remove() {}, style: {} }),
    body: { appendChild() {} },
};
global.AbortController = class { constructor() { this.signal = {}; } abort() {} };

const BinaryTransferClient = require('../../static/js/binary-transfer-client.js');

const flush = () => new Promise(resolve => setImmediate(resolve));

function preparedSocket(ack = { success: true, transfer_id: 'srv', url: '/api/transfers/t/upload' }) {
    return { on() {}, emit(event, _payload, reply) { if (event === 'prepare_transfer') reply(ack); } };
}

async function failUpload(fetchImpl, ack) {
    global.fetch = fetchImpl;
    const client = new BinaryTransferClient(preparedSocket(ack));
    const failures = [];
    client.on('error', data => failures.push(data));
    client.uploadFile({ name: 'big.iso', size: 5 << 20 }, '/big.iso', 'sftp-session:s');
    await flush();
    await flush();
    assert.equal(failures.length, 1);
    return failures[0];
}

const html = status => async () => ({
    ok: false, status, async json() { throw new SyntaxError('Unexpected token <'); },
});

test('a 413 that is not from WebSSH is a proxy refusing the size', async () => {
    const failure = await failUpload(html(413));
    assert.equal(failure.errorCode, 'TRANSFER_UNAVAILABLE');
    assert.equal(failure.reason, 'proxy_size');
});

test('a gateway error that is not from WebSSH means the proxy got no answer', async () => {
    for (const status of [502, 503, 504]) {
        const failure = await failUpload(html(status));
        assert.equal(failure.reason, 'proxy_unavailable', String(status));
    }
});

test('a JSON body of a proxy without an error code is not a WebSSH answer', async () => {
    const failure = await failUpload(async () => ({
        ok: false, status: 413, async json() { return { message: 'Request Entity Too Large' }; },
    }));
    assert.equal(failure.reason, 'proxy_size');
});

test('a 413 of WebSSH itself stays the upload limit', async () => {
    const failure = await failUpload(async () => ({
        ok: false, status: 413,
        async json() { return { error_code: 'LIMIT_EXCEEDED', limit_kind: 'upload', limit_bytes: 10, actual_bytes: 20 }; },
    }));
    assert.equal(failure.errorCode, 'LIMIT_EXCEEDED');
    assert.equal(failure.reason, undefined);
    assert.equal(failure.limitBytes, 10);
});

test('a broken connection during the upload is named', async () => {
    const failure = await failUpload(async () => { throw new TypeError('Failed to fetch'); });
    assert.equal(failure.errorCode, 'TRANSFER_UNAVAILABLE');
    assert.equal(failure.reason, 'interrupted');
});

test('the server reasons pass, anything else is dropped', async () => {
    for (const reason of ['read_only', 'no_space', 'write_refused', 'length_required']) {
        const failure = await failUpload(async () => ({
            ok: false, status: 500, async json() { return { error_code: 'TRANSFER_UNAVAILABLE', reason }; },
        }));
        assert.equal(failure.reason, reason);
    }
    const forged = await failUpload(async () => ({
        ok: false, status: 500, async json() { return { error_code: 'TRANSFER_UNAVAILABLE', reason: '<img src=x>' }; },
    }));
    assert.equal(forged.reason, undefined);
});

test('a preparation refused for a full transfer quota keeps the reason', async () => {
    const failure = await failUpload(async () => assert.fail('no upload'), {
        success: false, error: 'Transfer unavailable', reason: 'transfer_quota',
    });
    assert.equal(failure.errorCode, 'TRANSFER_UNAVAILABLE');
    assert.equal(failure.reason, 'transfer_quota');
});

test('a transfer_finished event carries the reason of the server', () => {
    const handlers = {};
    const socket = { on(name, fn) { handlers[name] = fn; }, emit() {} };
    const client = new BinaryTransferClient(socket);
    const failures = [];
    client.on('error', data => failures.push(data));
    const transfer = client.createTransfer({ type: 'download', filename: 'x', transferId: 'srv' });
    handlers.transfer_finished({ transfer_id: 'srv', status: 'failed', error_code: 'TRANSFER_UNAVAILABLE', reason: 'no_space' });
    assert.equal(transfer.terminalized, true);
    assert.equal(failures[0].reason, 'no_space');
});
