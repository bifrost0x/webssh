const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function setup(overrides = {}, systems = ['linux']) {
    const values = {commandFormName: 'List', commandFormCommand: 'ls', commandFormParams: '', commandFormDescription: 'List files', commandFormCategory: 'custom', ...overrides};
    const notifications = [];
    const emitted = [];
    const elements = {};
    const handlers = {};
    const confirmations = [];
    const window = {
        CommandGuide: require('../../static/js/command-guide.js'),
        i18n: {t: key => `localized:${key}`},
        showNotification: message => notifications.push(message),
        socket: {emit: (...args) => emitted.push(args), on: (event, handler) => { handlers[event] = handler; }},
        ModalManager: {open() {}},
        WebSSHConfirm: {ask: async request => { confirmations.push(request.message); return false; }},
    };
    const document = {
        getElementById: id => elements[id] ||= {value: values[id], classList: {remove() {}}, replaceChildren() {}, appendChild(child) { this.textContent = child.textContent; }},
        createElement: () => ({}),
        querySelectorAll: () => systems.map(value => ({value})),
    };
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../../static/js/command-library.js'), 'utf8'), {
        window, document,
    });
    return {library: window.CommandLibrary, window, notifications, emitted, elements, handlers, confirmations};
}

test('missing command fields show localized validation without sending', () => {
    const state = setup({commandFormName: ''});
    state.library.saveCommand();
    assert.deepEqual(state.notifications, ['localized:commands.requiredFields']);
    assert.equal(state.emitted.length, 0);
});

test('missing operating system shows localized validation without sending', () => {
    const state = setup({}, []);
    state.library.saveCommand();
    assert.deepEqual(state.notifications, ['localized:commands.osRequired']);
    assert.equal(state.emitted.length, 0);
});

test('failed command save retains the form and reports a localized error', () => {
    const state = setup();
    let closed = false;
    state.library.closeCommandForm = () => { closed = true; };
    state.library.saveCommand();
    state.emitted[0][2]({success: false, error: 'Failed to add command'});
    assert.deepEqual(state.notifications, ['localized:commands.saveFailed']);
    assert.equal(closed, false);
});

test('a command save the server refuses names the cause, also after the form was closed', () => {
    const state = setup();
    state.library.saveCommand();
    const answer = state.emitted[0][2];
    answer({success: false, code: 'quota_exceeded', error: 'Command storage quota exceeded: too many commands'});
    assert.deepEqual(state.notifications, ['Command storage quota exceeded: too many commands']);
    state.library.saveCommand();
    state.library.formEpoch += 1;
    state.emitted[1][2]({success: false, code: 'storage_error', error: 'Failed to add command'});
    assert.equal(state.notifications[1], 'localized:commands.saveFailed');
});

test('command success notifications use the active language', () => {
    const state = setup();
    state.library.loadCommands = () => {};
    state.library.setupEventListeners = () => {};
    state.library.init();
    for (const event of ['added', 'updated', 'deleted']) state.handlers[`command_${event}`]();
    assert.deepEqual(state.notifications, ['localized:commands.added', 'localized:commands.updated', 'localized:commands.deleted']);
});

test('add copy and edit form titles are translated', () => {
    const state = setup();
    state.library.commands = [{id: 'one', name: 'ls', command: 'ls', os: ['linux']}];
    state.library.showAddCommandForm();
    assert.equal(state.elements.commandFormTitle.textContent, 'localized:commands.addCommand');
    state.library.copyCommand('one');
    assert.equal(state.elements.commandFormTitle.textContent, 'localized:commands.copyToMine');
    state.library.editCommand('one');
    assert.equal(state.elements.commandFormTitle.textContent, 'localized:commands.editCommand');
});

test('delete confirmation translates the prompt and preserves the literal command name', async () => {
    const state = setup();
    state.window.i18n.t = key => key === 'commands.deleteConfirm' ? 'Löschen: {name}?' : key;
    state.library.commands = [{id: 'one', name: '$& command'}];
    await state.library.deleteCommand('one');
    assert.deepEqual(state.confirmations, ['Löschen: $& command?']);
    assert.equal(state.emitted.length, 0);
});

test('library system filter keeps the shared catalog and combines search across catalog refreshes', () => {
    const state = setup();
    state.library.renderCommandsList = () => {};
    state.library.renderTopics = () => {};
    const commands = [
        {id: 'linux', name: 'Linux status', os: ['linux']},
        {id: 'win', name: 'Windows status', os: ['Windows']},
        {id: 'all', name: 'Common status', os: ['all']},
    ].map(command => ({command: '', parameters: '', description: '', category: 'custom', ...command}));
    state.library.currentSystem = 'windows';
    state.library.setCommands(commands);
    assert.deepEqual(Array.from(state.library.commands, command => command.id), ['linux', 'win', 'all']);
    assert.deepEqual(Array.from(state.library.filteredCommands, command => command.id), ['win', 'all']);
    state.library.searchCommands('Windows');
    state.library.setCommands(commands);
    assert.deepEqual(Array.from(state.library.filteredCommands, command => command.id), ['win']);
    state.library.searchCommands('');
    assert.deepEqual(Array.from(state.library.filteredCommands, command => command.id), ['win', 'all']);
    state.library.loadCommands();
    assert.equal(state.emitted.at(-1)[1].os_filter, null);
});

test('library source selection combines with system and text filters across refreshes', () => {
    const {library} = setup();
    library.renderCommandsList = () => {};
    library.renderTopics = () => {};
    const commands = [
        {id: 'system', name: 'Memory status', os: ['linux'], isSystem: true},
        {id: 'personal', name: 'Memory status', os: ['linux'], isSystem: false},
        {id: 'windows', name: 'Memory status', os: ['windows'], isSystem: false},
        {id: 'other', name: 'Disk status', os: ['linux'], isSystem: false},
    ].map(command => ({command: '', parameters: '', description: '', category: 'custom', ...command}));
    library.currentSource = 'personal';
    library.currentSystem = 'linux';
    library.setCommands(commands);
    library.searchCommands('Memory');
    assert.deepEqual(Array.from(library.filteredCommands, command => command.id), ['personal']);
    library.setCommands(commands);
    assert.deepEqual(Array.from(library.filteredCommands, command => command.id), ['personal']);
    library.currentSource = 'system';
    library.searchCommands('Memory');
    assert.deepEqual(Array.from(library.filteredCommands, command => command.id), ['system']);
});

test('empty library uses existing translations in all six languages', () => {
    const state = setup();
    require('./i18n-locales.js').runI18n({window: state.window, document: {addEventListener() {}}});
    const expected = {en: 'No commands found', de: 'Keine Befehle gefunden', vi: 'Không tìm thấy lệnh', fr: 'Aucune commande trouvée', es: 'No se encontraron comandos', zh: '未找到命令'};
    for (const [language, text] of Object.entries(expected)) {
        state.window.i18n.currentLang = language;
        state.library.renderCommandsList();
        assert.equal(state.elements.commandsList.textContent, text);
    }
});

test('deferred command-library autofocus preserves a scroll made before the timer runs', () => {
    for (const entryPoint of ['openLibrary', 'libraryButton']) {
        const timers = [];
        let scrollTop = 0;
        let focused = false;
        let click;
        const search = {
            addEventListener() {},
            focus(options) {
                focused = true;
                if (!options?.preventScroll) scrollTop = 0;
            },
        };
        const button = {addEventListener(event, handler) { if (event === 'click') click = handler; }};
        const window = {
            CommandGuide: require('../../static/js/command-guide.js'),
            CommandWorkspace: {activeSection: 'library', open() {}},
            addEventListener() {},
        };
        const document = {
            getElementById: id => ({commandLibraryBtn: button, commandSearchInput: search}[id] || null),
            querySelectorAll: () => [],
        };
        vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../../static/js/command-library.js'), 'utf8'), {
            window, document, setTimeout: callback => timers.push(callback),
        });
        const library = window.CommandLibrary;
        library.refreshSystem = () => {};
        if (entryPoint === 'openLibrary') library.openLibrary();
        else {
            library.setupEventListeners();
            click();
        }
        assert.equal(focused, false, `${entryPoint} keeps deferred autofocus`);
        assert.equal(timers.length, 1);
        scrollTop = 680;
        timers[0]();
        assert.equal(focused, true, `${entryPoint} still focuses search`);
        assert.equal(scrollTop, 680, `${entryPoint} must preserve the user's scroll`);
    }
});

test('editing waits for successful acknowledgement and retains fields on failure', () => {
    const state = setup();
    state.library.editingCommandId = 'mine';
    let closed = false;
    state.library.closeCommandForm = () => { closed = true; };
    state.library.saveCommand();
    assert.equal(closed, false);
    assert.equal(typeof state.emitted[0][2], 'function');
    state.emitted[0][2]({success: false});
    assert.equal(closed, false);
    assert.equal(state.elements.commandFormCommand.value, 'ls');
    assert.deepEqual(state.notifications, ['localized:commands.saveFailed']);
});

test('command submission is single flight and a rejected save can be retried', () => {
    const state = setup();
    state.library.saveCommand();
    state.library.saveCommand();
    assert.equal(state.emitted.length, 1);
    state.emitted[0][2]({success: false});
    state.library.saveCommand();
    assert.equal(state.emitted.length, 2);
});

test('late save acknowledgement cannot close a newly opened command draft', () => {
    const state = setup();
    state.library.saveCommand();
    state.library.showAddCommandForm({name: 'New draft'});
    let closed = false;
    state.library.closeCommandForm = () => { closed = true; };
    state.emitted[0][2]({success: true, command: {id: 'saved'}});
    assert.equal(closed, false);
    assert.equal(state.elements.commandFormName.value, 'New draft');
});

test('a timed out command attempt cannot acknowledge a later retry', () => {
    const state = setup();
    state.library.saveCommand();
    const first = state.emitted[0][2];
    first({success: false});
    state.library.saveCommand();
    let closed = false;
    state.library.closeCommandForm = () => { closed = true; };
    first({success: true, command: {id: 'late'}});
    assert.equal(closed, false);
    state.emitted[1][2]({success: true, command: {id: 'current'}});
    assert.equal(closed, true);
});

test('edits made while command save is pending survive its successful acknowledgement', () => {
    const state = setup();
    let closed = false;
    state.library.closeCommandForm = () => { closed = true; };
    state.library.saveCommand();
    state.elements.commandFormCommand.value = 'printf newer';
    state.emitted[0][2]({success: true, command: {id: 'saved-id'}});
    assert.equal(closed, false);
    assert.equal(state.elements.commandFormCommand.value, 'printf newer');
    assert.equal(state.library.editingCommandId, 'saved-id');
    state.library.saveCommand();
    assert.equal(state.emitted[1][0], 'update_command');
    assert.equal(state.emitted[1][1].command, 'printf newer');
});

test('declining command draft discard retains content and stale confirmation cannot close newer edits', async () => {
    const state = setup();
    state.library.showAddCommandForm({name:'Initial'});
    state.elements.commandFormName.value = 'Changed';
    let answer;
    state.window.CommandSetManager = {t: key => key, confirmDialog: () => new Promise(resolve => {answer = resolve;})};
    let closed = false;
    state.library.closeCommandForm = () => {closed = true;};
    const first = state.library.requestCloseCommandForm();
    answer(false);
    assert.equal(await first, false);
    assert.equal(closed, false);
    const second = state.library.requestCloseCommandForm();
    state.elements.commandFormName.value = 'Changed again';
    answer(true);
    assert.equal(await second, false);
    assert.equal(closed, false);
});

test('unknown command save outcome needs explicit confirmation before a retry', async () => {
    const state = setup();
    state.library.saveOutcomeUnknown = true;
    let answer;
    state.window.CommandSetManager = {t:key=>key, confirmDialog:()=>new Promise(resolve=>{answer=resolve;})};
    state.library.saveCommand();
    assert.equal(state.emitted.length, 0);
    answer(false);
    await Promise.resolve();
    assert.equal(state.emitted.length, 0);
    state.library.saveCommand();
    answer(true);
    await Promise.resolve();
    assert.equal(state.emitted.length, 1);
});

test('default browsing hides known disruptive templates but search and all-tasks retain them', () => {
    const {library} = setup();
    library.renderCommandsList = () => {};
    library.renderTopics = () => {};
    const records = JSON.parse(fs.readFileSync(path.join(__dirname, '../../internal/commands/system_commands.json'), 'utf8'));
    library.setCommands(records);
    assert.equal(library.filteredCommands.some(item => item.id === 'file-006'), false);
    assert.equal(library.filteredCommands.some(item => item.id === 'sys-016'), true);
    library.searchCommands('rm -rf');
    assert.equal(library.filteredCommands.some(item => item.id === 'file-006'), true);
    library.currentImpact = 'all';
    library.searchCommands('');
    assert.equal(library.filteredCommands.length, records.length);
});

test('catalog explicitly classifies known effects and provides a correct Windows ping template', () => {
    const records = ['system_commands.json', 'system_commands_more.json']
        .flatMap(name => JSON.parse(fs.readFileSync(path.join(__dirname, '../../internal/commands', name), 'utf8')));
    for (const record of records) {
        assert.ok(['read-only', 'changes-system', 'deletes-data', 'network-load'].includes(record.safety?.impact), record.id);
        assert.ok(record.safety.tool, record.id);
    }
    assert.equal(records.find(item => item.id === 'file-006').safety.impact, 'deletes-data');
    assert.equal(records.find(item => item.id === 'net-050').safety.impact, 'network-load');
    const unix = records.find(item => item.id === 'net-003');
    assert.equal(unix.os.includes('windows'), false);
    assert.equal(unix.os.includes('all'), false);
    assert.equal(records.find(item => item.id === 'net-050').os.includes('all'), false);
    assert.ok(records.some(item => item.command === 'ping' && item.os.includes('windows') && item.parameters === '-n 4 hostname'));
});

test('GNU-specific templates stay on Linux and Windows receives native netstat arguments', () => {
    const records = JSON.parse(fs.readFileSync(path.join(__dirname, '../../internal/commands/system_commands.json'), 'utf8'));
    for (const id of ['net-007','perf-011','perf-012','file-038','file-039','file-040']) {
        assert.deepEqual(records.find(item => item.id === id).os, ['linux'], id);
    }
    const windows = records.find(item => item.command === 'netstat' && item.os.includes('windows'));
    assert.ok(windows);
    assert.equal(windows.parameters, '-ano');
    assert.equal(windows.safety.impact, 'read-only');
});

test('topics narrow the library together with the search and count what the filters leave', () => {
    const {library} = setup();
    const counts = [];
    library.renderCommandsList = () => {};
    library.renderTopics = commands => counts.push(commands.length);
    library.setCommands([
        {id: 'df', category: 'system'}, {id: 'ls', category: 'files'}, {id: 'own', category: 'custom'}, {id: 'odd', category: 'unknown'},
    ].map(command => ({name: command.id, command: command.id, parameters: '', description: '', os: ['all'], ...command})));
    const choose = topic => {
        library.currentTopic = topic;
        library.searchCommands('');
        return Array.from(library.filteredCommands, command => command.id);
    };
    assert.deepEqual(choose('files'), ['ls']);
    assert.equal(counts.at(-1), 4, 'the topics keep their own counts');
    assert.deepEqual(choose('custom'), ['own', 'odd'], 'an unknown category is listed with the own commands');
    assert.equal(choose('docker').length, 4, 'a topic without matches falls back to all');
});
