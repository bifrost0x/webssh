const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const {withHttpClient} = require('./support/http-client');

function node(tag) {
    const listeners = new Map();
    return {
        tagName: tag, children: [], listeners, isConnected: true, value: '', className: '',
        setAttribute() {}, removeAttribute() {}, remove() {},
        append(...items) {
            // A select shows its first option until another is chosen.
            if (tag === 'select' && !this.children.length && items.length) this.value = items[0].value;
            this.children.push(...items);
        },
        replaceChildren(...items) { this.children = items; },
        addEventListener(type, handler) { listeners.set(type, handler); },
    };
}

function openDialog(previewResult) {
    const nodes = [];
    const documentListeners = new Map();
    const requests = [];
    const buttons = {importProfilesBtn: node('button'), exportProfilesBtn: node('button')};
    const context = {
        window: {i18n: {t: key => key}, ModalManager: {open() {}, close() {}}},
        document: {
            querySelector: () => null,
            createElement: tag => { const created = node(tag); nodes.push(created); return created; },
            createTextNode: text => ({textContent: text}),
            body: node('body'),
            addEventListener: (type, handler) => documentListeners.set(type, handler),
            removeEventListener() {},
            getElementById: id => buttons[id] || null,
        },
        fetch: async (url, init) => {
            requests.push(JSON.parse(init.body));
            return {ok: true, headers: {get: () => 'application/json'}, json: async () => previewResult};
        },
    };
    context.window.window = context.window;
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../../static/js/profile-exchange.js'), 'utf8'), withHttpClient(context));
    documentListeners.get('DOMContentLoaded')();
    buttons.importProfilesBtn.listeners.get('click')();
    const selects = nodes.filter(item => item.tagName === 'select');
    const inputs = nodes.filter(item => item.tagName === 'input');
    return {
        nodes, requests,
        format: selects[0],
        file: inputs.find(item => item.type === 'file'),
        source: nodes.find(item => item.tagName === 'textarea'),
        preview: nodes.find(item => item.textContent === 'exchange.preview'),
    };
}

const exported = '{"format":"webssh-hosts","version":1,"hosts":[]}';

test('choosing a WebSSH export selects the WebSSH JSON format', async () => {
    for (const name of ['webssh-hosts.json', 'hosts.txt']) {
        const dialog = openDialog({records: [], warnings: []});
        assert.equal(dialog.format.value, 'openssh');
        dialog.file.files = [{name, size: exported.length, text: async () => exported}];
        await dialog.file.listeners.get('change')();
        assert.equal(dialog.source.value, exported);
        assert.equal(dialog.format.value, 'json', name);
    }
    const dialog = openDialog({records: [], warnings: []});
    const config = 'Host a\n    HostName a.example\n';
    dialog.file.files = [{name: 'config', size: config.length, text: async () => config}];
    await dialog.file.listeners.get('change')();
    assert.equal(dialog.format.value, 'openssh');
});

test('a jump alias that names an existing jump host is mapped to it in the preview', async () => {
    const dialog = openDialog({
        warnings: [],
        keys: [],
        jump_hosts: [{id: 'j-other', name: 'other'}, {id: 'j-bastion', name: 'Bastion'}],
        records: [
            {name: 'app', username: 'u', host: 'app.example', port: 22, warnings: [], requires_jump: true, jump_alias: 'bastion'},
            {name: 'lone', username: 'u', host: 'lone.example', port: 22, warnings: [], requires_jump: true, jump_alias: 'missing'},
        ],
    });
    await dialog.preview.listeners.get('click')();
    const jumpSelects = dialog.nodes.filter(item => item.tagName === 'select').slice(1)
        .filter(select => select.children.some(option => String(option.value).startsWith('j-')));
    assert.deepEqual(jumpSelects.map(select => select.value), ['j-bastion', '']);
});
