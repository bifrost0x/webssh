const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

function element(tag = 'div') {
    const classes = new Set();
    return {tag, children: [], dataset: {}, attributes: {},
        classList: {add: value => classes.add(value), remove: value => classes.delete(value),
            contains: value => classes.has(value), toggle(value, active) {if (active) classes.add(value); else classes.delete(value);}},
        append(...children) {for (const child of children) {child.parent = this; this.children.push(child);}},
        replaceChildren(...children) {this.children = []; this.append(...children);},
        setAttribute(key, value) {this.attributes[key] = value;},
        appendChild(child) {this.append(child);},
        remove() {this.parent.children = this.parent.children.filter(child => child !== this);},
        focus() {this.focused = true;},
        querySelectorAll() {return [];},
        closest() {return null;},
    };
}

function libraryState() {
    const panel = element();
    const list = element();
    const find = (root, id) => root.id === id ? root : root.children.map(child => find(child, id)).find(Boolean);
    const document = {createElement: element, getElementById(id) {
        if (id === 'commandLibraryPanel') return panel;
        if (id === 'commandsList') return list;
        return find(panel, id);
    }};
    const shown = [];
    const window = {CommandWorkspace: {favoriteButton: () => element('favorite')},
        CommandDetails: {show: (...args) => shown.push(args), open() {}}};
    vm.runInNewContext(fs.readFileSync('static/js/command-library.js', 'utf8'), {window, document});
    const library = window.CommandLibrary;
    library.shown = shown;
    library.commands = [
        {id: 'system', name: '<img onerror=bad>', command: 'df', parameters: '-h', description: 'Disk usage', os: ['linux'], isSystem: true},
        {id: 'personal', name: 'Mine', command: 'echo', parameters: 'safe', description: 'Personal command', os: ['all']},
    ];
    return {library, panel, document, window};
}

test('choosing a command shows it in the details and marks its row', () => {
    const {library, panel, document} = libraryState();
    const row = (id, name) => ({dataset: {commandId: id}, classList: element().classList, querySelector: () => name});
    const name = () => Object.assign(element('button'), {removeAttribute(key) {delete this.attributes[key];}});
    const names = {system: name(), personal: name()};
    const rows = Object.entries(names).map(([id, button]) => row(id, button));
    document.getElementById('commandsList').querySelectorAll = () => rows;
    library.selectCommand('system');
    library.selectCommand('personal');
    assert.equal(library.selectedCommandId, 'personal');
    assert.deepEqual(library.shown.map(([target, type, command]) => [target === panel, type, command.id]),
        [[true, 'command', 'system'], [true, 'command', 'personal']]);
    assert.deepEqual(rows.map(item => item.classList.contains('is-selected')), [false, true]);
    assert.deepEqual(names.system.attributes, {});
    assert.deepEqual(names.personal.attributes, {'aria-current': 'true'});
    library.selectCommand('missing');
    assert.equal(library.selectedCommandId, 'personal');
});

test('the details follow the filtered list and go back to it when their command is gone', () => {
    const {library, panel} = libraryState();
    library.renderNextChunk = () => {};
    library.filteredCommands = library.commands;
    library.renderCommandsList();
    assert.equal(library.selectedCommandId, 'system');
    library.selectCommand('personal');
    panel.classList.add('has-details');
    library.commands[1].description = 'Updated safely';
    library.renderCommandsList();
    assert.equal(library.shown.at(-1)[2].description, 'Updated safely');
    assert.ok(panel.classList.contains('has-details'));
    library.filteredCommands = [library.commands[0]];
    library.renderCommandsList();
    assert.equal(library.shown.at(-1)[2].id, 'system');
    assert.equal(panel.classList.contains('has-details'), false);
    library.filteredCommands = [];
    library.renderCommandsList();
    assert.equal(library.shown.at(-1)[2], null);
    assert.equal(library.selectedCommandId, null);
});

test('the compact catalog loads subsequent chunks from its scrolling wrapper', () => {
    const {library, document} = libraryState();
    const list = document.getElementById('commandsList');
    const wrapper = {scrollTop: 0, clientHeight: 200, scrollHeight: 1200};
    list.closest = selector => selector === '.commands-table-wrapper' ? wrapper : null;
    library.filteredCommands = library.commands;
    let chunks = 0;
    library.renderNextChunk = () => {chunks++;};
    library.renderCommandsList();
    assert.equal(chunks, 1);
    wrapper.onscroll();
    assert.equal(chunks, 1);
    wrapper.scrollTop = 1000;
    wrapper.onscroll();
    assert.equal(chunks, 2);
});

test('selecting the currently edited host preserves its unsaved draft', () => {
    const modal = element();
    modal.classList.add('has-profile-editor');
    const input = element('input');
    input.value = 'Unsaved destination';
    const window = {};
    const document = {getElementById: id => id === 'profileManagementModal' ? modal : input};
    vm.runInNewContext(fs.readFileSync('static/js/profile-manager.js', 'utf8'), {window, document});
    window.ProfileManager.editingProfileId = 'one';
    window.ProfileManager.openEditor('one');
    assert.equal(input.value, 'Unsaved destination');
    assert.equal(input.focused, true);
});

test('switching host waits for discard confirmation and preserves later edits', async () => {
    const modal = element();
    modal.classList.add('has-profile-editor');
    const form = {elements: [{id: 'profileEditorHost', value: 'changed'}]};
    let resolve;
    const window = {CommandSetManager: {confirmDialog: () => new Promise(done => {resolve = done;})}};
    const document = {getElementById: id => id === 'profileManagementModal' ? modal : form};
    vm.runInNewContext(fs.readFileSync('static/js/profile-manager.js', 'utf8'), {window, document});
    const manager = window.ProfileManager;
    manager.editorBaseline = 'previous';
    manager.editingProfileId = 'one';
    manager.openEditor('two');
    assert.equal(manager.editingProfileId, 'one');
    form.elements[0].value = 'newer edit';
    resolve(true);
    await Promise.resolve();
    assert.equal(manager.editingProfileId, 'one');
    assert.equal(form.elements[0].value, 'newer edit');
});


test('command row selection respects nested controls and code text selection', () => {
    const {library, window} = libraryState();
    const row = {dataset: {commandId: 'personal'}};
    const calls = [];
    library.selectCommand = id => calls.push(id);
    const container = {contains: node => node === row};
    library.attachCommandListeners(container);
    let interactive = false;
    const target = {closest(selector) {
        if (selector === 'button[data-cmd-id]') return null;
        if (selector === '.command-row[data-command-id]') return row;
        return interactive ? {} : null;
    }};
    container.onclick({target});
    assert.deepEqual(calls, ['personal']);
    interactive = true;
    container.onclick({target});
    assert.equal(calls.length, 1);
    interactive = false;
    window.getSelection = () => ({type: 'Range', containsNode: node => node === row});
    container.onclick({target});
    assert.equal(calls.length, 1);
    window.getSelection = () => ({type: 'Range', containsNode: () => false});
    container.onclick({target});
    assert.deepEqual(calls, ['personal', 'personal']);
});
