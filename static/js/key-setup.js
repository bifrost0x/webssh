/* Moves a saved host from password to key sign-in: the server creates the
   key, adds it to the host, tests it and changes the saved host only when the
   key works. The passwords typed here stay in this dialog until it closes.
   Hosts that still sign in with a password are marked and lead here. */
(function (root) {
    'use strict';
    const t = (key, fallback, values) => root.i18n?.t(key, fallback, values) ?? fallback;
    const {node, icon, button} = root.DetailView;
    const STEPS = ['connect', 'key', 'install', 'verify', 'save'];
    const PAGES = ['prepare', 'run', 'done'];
    const DOTS = 8;
    // A switch often takes less than a second. Every step stays long enough
    // to be seen, except for users who want less motion.
    const STEP_TIME = 560;

    let socket = null;
    let closePrompts = () => {};
    let modal = null;
    let stage = null;
    // {profile, opener, requestId, run, cancelling, finishing, lost, step, shown, secrets, refused, keyId, manual}
    let wizard = null;

    /** Only a host that signs in with a password itself can be moved. */
    const offered = profile => profile?.auth_type === 'password' && !String(profile.username || '').includes(':');

    // The password sign-ins on the way: name of the request field, resource
    // of the saved password and label.
    function passwords(profile) {
        const jump = root.JumpHostManager?.jumpHosts.find(item => item.id === profile.jump_host_id);
        const proxy = root.SocksProxyManager?.socksProxies.find(item => item.id === profile.socks_proxy_id);
        const named = (label, name) => `${label} · ${name}`;
        return [
            {field: 'password', resource: profile.id, label: named(t('auth.password', 'Password'), `${profile.username}@${profile.host}`)},
            jump?.auth_type === 'password' && !jump.key_id
                && {field: 'jump_password', resource: `jump:${jump.id}`, label: named(t('connection.jumpHostPassword', 'Jump Host Password'), jump.name)},
            proxy?.auth_type === 'password'
                && {field: 'socks_password', resource: `socks:${proxy.id}`, label: named(t('connection.socksProxyPassword', 'SOCKS5 Proxy Password'), proxy.name)},
        ].filter(Boolean);
    }
    const savedField = field => `${field.replace(/password$/, '')}saved_password`;
    // A saved password the host refused is asked for instead.
    const isSaved = entry => !wizard.refused.has(entry.field) && root.NativeCredentials?.savedPasswordReady?.(entry.resource) === true;
    const refusedField = answer => (answer.code === 'socks_auth_failed' ? 'socks_password'
        : answer.code === 'auth_failed' ? {jump_host: 'jump_password', target: 'password'}[answer.hop] : null);

    function stepName(step) {
        return {
            connect: t('keySetup.stepConnect', 'Sign in with the password'),
            key: t('keySetup.stepKey', 'Get the key ready'),
            install: t('keySetup.stepInstall', 'Add the public key on the host'),
            verify: t('keySetup.stepVerify', 'Test the sign-in with the key alone'),
            save: t('keySetup.stepSave', 'Change the saved host'),
        }[step];
    }

    function build() {
        modal = node('div', 'modal key-setup-modal');
        modal.id = 'keySetupModal';
        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');
        modal.setAttribute('aria-labelledby', 'keySetupTitle');
        modal.setAttribute('aria-hidden', 'true');
        const box = node('div', 'modal-content');
        const header = node('div', 'modal-header');
        const title = node('h2');
        title.id = 'keySetupTitle';
        const leave = node('button', 'close material-icons', 'close');
        leave.type = 'button';
        leave.addEventListener('click', dismiss);
        header.append(title, leave);
        stage = buildStage();
        const body = node('div', 'modal-body');
        // The picture stays while the pages change, so it can move on.
        body.append(stage, node('div', 'key-setup-page'));
        box.append(header, body, node('div', 'modal-footer'));
        modal.append(box);
        // A stray click beside the dialog does not cancel a running switch.
        modal.addEventListener('click', event => { if (event.target === modal && !wizard?.requestId) dismiss(); });
        // Also when the focus is not in the dialog; a question on top of it
        // takes the key first.
        root.document.addEventListener('keydown', event => {
            if (event.key !== 'Escape' || event.defaultPrevented || root.ModalManager.activeModal !== modal
                    || root.document.querySelector('dialog[open]')) return;
            event.preventDefault();
            event.stopImmediatePropagation();
            dismiss();
        }, true);
        root.document.body.append(modal);
    }

    // WebSSH, the way to the host and what travels on it: first the password,
    // then the key. The texts say the same, so it is hidden from readers.
    function buildStage() {
        const picture = node('div', 'key-setup-stage');
        picture.setAttribute('aria-hidden', 'true');
        const end = name => {
            const element = node('div', `key-setup-end is-${name}`);
            element.append(node('span', 'key-setup-node'), node('span', 'key-setup-name'));
            return element;
        };
        const own = end('webssh');
        const logo = root.document.querySelector('.app-brand-logo')?.cloneNode(true);
        logo?.removeAttribute('id');
        own.firstChild.append(logo || icon('terminal'));
        own.lastChild.textContent = 'WebSSH';
        const way = node('div', 'key-setup-way');
        const password = node('span', 'key-setup-password');
        password.append(...Array.from({length: DOTS}, () => node('i')));
        const key = node('span', 'key-setup-key');
        key.append(icon('key'));
        way.append(node('span', 'key-setup-track'), node('span', 'key-setup-track is-key'), password, key);
        picture.append(own, way, end('host'));
        return picture;
    }

    // ask, one of STEPS, done, failed or manual.
    function picture(state) {
        stage.dataset.state = state;
        const lock = stage.querySelector('.key-setup-lock');
        if (lock) lock.textContent = ['save', 'done'].includes(state) ? 'lock' : 'lock_open';
    }
    function pictureHost(profile) {
        const host = stage.querySelector('.is-host');
        host.firstChild.replaceChildren(root.HostPlatform.render(profile), icon('lock_open', 'key-setup-lock'));
        host.lastChild.textContent = profile.name;
        typed(DOTS);
    }
    function typed(count) {
        stage.querySelectorAll('.key-setup-password i').forEach((dot, index) => dot.classList.toggle('is-on', index < count));
    }

    // One page of the wizard: where it is, its content and its buttons.
    function show(page, content, actions, title = t('keySetup.title', 'Switch {name} to an SSH key', {name: wizard.profile.name})) {
        const place = node('ol', 'key-setup-pages');
        PAGES.forEach((name, index) => {
            const past = index < PAGES.indexOf(page);
            const item = node('li');
            const mark = node('span', 'key-setup-number', past ? null : String(index + 1));
            if (past) mark.append(icon('check'));
            item.append(mark, node('span', '', {
                prepare: t('keySetup.pagePrepare', 'Password'), run: t('keySetup.pageRun', 'Set up key'), done: t('keySetup.pageDone', 'Done'),
            }[name]));
            if (name === page) item.setAttribute('aria-current', 'step');
            item.classList.toggle('is-done', past);
            place.append(item);
        });
        modal.querySelector('#keySetupTitle').textContent = title;
        modal.querySelector('.modal-header .close').setAttribute('aria-label', t('common.close', 'Close'));
        modal.querySelector('.key-setup-page').replaceChildren(...(page === 'intro' ? [] : [place]), ...content);
        modal.querySelector('.modal-footer').replaceChildren(...actions);
        modal.dataset.page = page;
    }

    function note(glyph, text, className = '') {
        const element = node('p', `key-setup-note ${className}`.trim());
        element.append(icon(glyph), node('span', '', text));
        return element;
    }

    function plain(label, className, onClick) {
        const element = node('button', `btn ${className}`, label);
        element.type = 'button';
        element.addEventListener('click', onClick);
        return element;
    }

    /** Why a key is better and the three steps to it. */
    function intro() {
        const {profile} = wizard;
        const saved = passwords(profile).every(isSaved);
        const steps = node('ol', 'key-setup-steps-ahead');
        [
            [saved ? t('keySetup.way1Saved', 'Use the saved password once more') : t('keySetup.way1', 'Enter the password once more'),
                t('keySetup.way1Text', 'Only so that WebSSH can get in and set up the key.')],
            [t('keySetup.way2', 'WebSSH sets up the key'), t('keySetup.way2Text', 'It creates the key, adds it on the host and tests it. You just watch.')],
            [t('keySetup.way3', 'Sign in with the key'), t('keySetup.way3Text', 'From then on this host no longer needs its password.')],
        ].forEach(([title, text], index) => {
            const item = node('li');
            const copy = node('div');
            copy.append(node('strong', '', title), node('span', '', text));
            item.append(node('span', 'key-setup-number', String(index + 1)), copy);
            steps.append(item);
        });
        const go = plain(t('keySetup.begin', "Let's go"), 'btn-primary', prepare);
        picture('ask');
        show('intro', [
            node('p', 'key-setup-lead', t('keySetup.introText', 'A password can be guessed, reused or read along on the host. An SSH key is much safer: its secret part never leaves WebSSH. We help you switch, in 3 simple steps.')),
            steps,
        ], [plain(t('keySetup.later', 'Not now'), 'btn-secondary', dismiss), go],
        t('keySetup.introTitle', '{name} still signs in with a password', {name: profile.name}));
        go.focus();
    }

    function more(summary, ...content) {
        const element = node('details', 'key-setup-more');
        element.append(node('summary', '', summary), ...content);
        return element;
    }

    function prepare() {
        const {profile} = wizard;
        wizard.manual = null;
        picture('ask');
        const form = node('form', 'key-setup-form');
        form.id = 'keySetupForm';
        form.noValidate = true;
        const plan = node('ul', 'key-setup-plan');
        [
            t('keySetup.planKey', 'WebSSH creates a key for this host and stores it encrypted.'),
            t('keySetup.planInstall', 'It adds the public part to the account {user} on the host.', {user: profile.username}),
            t('keySetup.planVerify', 'It tests the sign-in with the key alone. The saved host only changes when that works.'),
        ].forEach(text => plan.append(node('li', '', text)));
        const field = (id, label, input) => {
            const wrapper = node('label', 'confirm-dialog-field');
            wrapper.htmlFor = input.id = id;
            input.className = 'form-control';
            wrapper.append(node('span', '', label), input);
            return wrapper;
        };
        const choice = node('select');
        const fresh = node('option', '', t('keySetup.newKey', 'New key for this host (recommended)'));
        fresh.value = '';
        const own = (root.ProfileManager?.keys || []).filter(key => key.usable === true);
        choice.append(fresh, ...own.map(key => {
            const option = node('option', '', key.name);
            option.value = key.id;
            return option;
        }));
        choice.value = wizard.keyId || '';
        if (choice.selectedIndex < 0) choice.value = '';
        const missing = passwords(profile).filter(entry => !isSaved(entry));
        const inputs = missing.map(entry => {
            const input = node('input');
            input.type = 'password';
            input.autocomplete = 'off';
            input.maxLength = 4096;
            input.name = entry.field;
            input.value = wizard.secrets[entry.field] || '';
            if (entry.field === 'password') {
                input.addEventListener('input', () => typed(input.value.length));
                typed(input.value.length);
            }
            return {entry, input};
        });
        form.append(...inputs.map(({entry, input}) => field(`keySetup_${entry.field}`, entry.label, input)));
        if (!inputs.length) form.append(note('check_circle', t('keySetup.savedUsed', 'WebSSH uses the saved password. There is nothing to type.')));
        if (own.length) {
            const other = more(t('keySetup.ownKey', 'Use a key you already have'), field('keySetupKey', t('fm.qc.sshKey', 'SSH Key'), choice));
            other.open = Boolean(choice.value);
            form.append(other);
        }
        const error = node('p', 'key-setup-error');
        error.setAttribute('role', 'alert');
        form.addEventListener('submit', event => {
            event.preventDefault();
            const empty = inputs.find(({input}) => !input.value);
            if (empty) {
                error.textContent = t('keySetup.passwordMissing', 'Enter the password. It is used for this switch only and is not saved.');
                empty.input.focus();
                return;
            }
            wizard.keyId = choice.value;
            wizard.secrets = Object.fromEntries(inputs.map(({entry, input}) => [entry.field, input.value]));
            error.textContent = '';
            start(submit, error);
        });
        const submit = node('button', 'btn btn-primary', t('keySetup.start', 'Switch now'));
        submit.type = 'submit';
        submit.setAttribute('form', form.id);
        show('prepare', [form, error,
            note('info', t('keySetup.passwordStays', 'The password on the host itself stays valid, so you can always get back in.')),
            note('schedule', t('keySetup.schedules', 'Schedules that use this host need a new approval afterwards.')),
            more(t('keySetup.details', 'What exactly happens?'), plan)], [plain(t('common.cancel', 'Cancel'), 'btn-secondary', dismiss), submit]);
        (inputs[0]?.input || submit).focus();
    }

    function progress(failure = null) {
        const list = node('ol', 'key-setup-steps');
        const current = STEPS.indexOf(wizard.step);
        const steps = wizard.manual ? ['verify', 'save'] : STEPS;
        steps.forEach(step => {
            const index = STEPS.indexOf(step);
            const state = index < current ? 'done' : index > current ? 'waiting' : failure ? 'failed' : 'running';
            const item = node('li', `is-${state}`);
            const mark = state === 'running' ? node('span', 'btn-spinner') : icon({done: 'check_circle', waiting: 'radio_button_unchecked', failed: 'error'}[state]);
            mark.setAttribute('aria-hidden', 'true');
            const label = {
                done: t('keySetup.stateDone', 'done'), waiting: t('keySetup.stateWaiting', 'waiting'),
                running: t('keySetup.stateRunning', 'in progress'), failed: t('keySetup.stateFailed', 'failed'),
            }[state];
            item.append(mark, node('span', '', stepName(step)), node('span', 'sr-only', `(${label})`));
            list.append(item);
        });
        return list;
    }

    function running() {
        const now = node('p', 'sr-only', stepName(wizard.step));
        now.setAttribute('role', 'status');
        picture(wizard.step);
        show('run', [progress(), now, note('info', t('keySetup.runningHint', 'If the host asks for something, such as a one-time code, the question appears here.'))],
            [plain(t('common.cancel', 'Cancel'), 'btn-secondary', dismiss)]);
        const stop = modal.querySelector('.modal-footer button');
        stop.disabled = wizard.cancelling;
        stop.focus();
    }

    // Shows what the server reported in order, each step for its time.
    function shown(mine, act) {
        const {requestId} = mine;
        const wait = root.matchMedia?.('(prefers-reduced-motion: reduce)').matches ? 0 : STEP_TIME;
        mine.shown = mine.shown.then(async () => {
            if (wizard !== mine || mine.run !== requestId) return;
            act();
            await new Promise(resolve => { root.setTimeout(resolve, wait); });
        });
    }

    // The next step began: only the list changes, so the focus stays.
    function advance(step) {
        wizard.step = step;
        picture(step);
        modal.querySelector('.key-setup-steps')?.replaceWith(progress());
        const now = modal.querySelector('[role="status"]');
        if (now) now.textContent = stepName(step);
    }

    function failed(answer) {
        if (refusedField(answer)) wizard.refused.add(refusedField(answer));
        const jump = root.JumpHostManager?.jumpHosts.find(item => item.id === wizard.profile.jump_host_id);
        // Refusals of this feature and of the typed password have their own
        // text; the others are those of a connection.
        const text = wizard.lost
            ? t('keySetup.unknown', 'The connection to WebSSH was lost. Check the sign-in shown in the host details before you try again.')
            : refusedField(answer) === 'password'
                ? t('keySetup.passwordRefused', 'The host refused the password. Check it and try again.')
                : String(answer.reason || '').startsWith('key_')
                    ? root.WebSSHServerText.message(answer)
                    : root.SSHErrorUI.describeSSHError({...answer, details: answer}, key => t(key), '', {jumpHostName: jump?.name}).message;
        const problem = node('p', 'key-setup-error', text);
        problem.setAttribute('role', 'alert');
        picture('failed');
        const again = plain(t('keys.loadRetry', 'Try again'), 'btn-primary', () => (wizard.manual ? manual(wizard.manual) : prepare()));
        show('run', [progress(true), problem,
            ...(wizard.lost ? [] : [note('undo', t('keySetup.unchanged', 'The saved host has not changed: it still signs in with the password.'))]),
            ...(answer.key_left_on_host === true ? [note('warning', t('keySetup.leftover',
                'WebSSH could not remove the added line from ~/.ssh/authorized_keys on the host. It ends with a comment that starts with webssh-. Delete it there.'), 'is-warning')] : []),
        ], [plain(t('common.close', 'Close'), 'btn-secondary', dismiss), again]);
        again.focus();
    }

    /** The host has no shell WebSSH can use: the user adds the key, WebSSH tests it. */
    function manual(answer) {
        wizard.manual = answer;
        picture('manual');
        const line = node('pre', 'key-setup-line', answer.authorized_key);
        line.tabIndex = 0;
        line.setAttribute('aria-label', t('keySetup.publicKey', 'Public key'));
        const check = plain(t('keySetup.check', 'Added, test it now'), 'btn-primary', () => run());
        show('run', [
            node('p', '', t('keySetup.manualIntro', 'WebSSH cannot add the key on this host itself, for example because it is a router, a NAS or a Windows server. Add this line there to the allowed SSH keys of {user}: in ~/.ssh/authorized_keys or on the device\'s page for SSH keys.', {user: wizard.profile.username})),
            line, button('content_copy', t('keys.copyPublicKey', 'Copy public key'), 'btn btn-secondary btn-sm', () => root.DetailView.copy(answer.authorized_key)),
            note('info', t('keySetup.manualLater', 'You can also do this later: the key "{name}" stays under SSH keys and can be chosen here again.', {name: answer.key_name})),
        ], [plain(t('common.close', 'Close'), 'btn-secondary', dismiss), check]);
        check.focus();
    }

    function done(answer) {
        const {profile} = wizard;
        picture('done');
        const connect = plain(t('connection.connect', 'Connect'), 'btn-primary', () => {
            dismiss();
            root.ProfileManager?.connect(profile.id);
        });
        const head = node('div', 'key-setup-done');
        head.append(icon('verified_user'), node('p', 'key-setup-lead', t('keySetup.done', 'Tested and ready: the key "{key}" opens the host, without the password.', {key: answer.key_name})));
        head.setAttribute('role', 'status');
        const content = [head, note('info', t('keySetup.passwordStays', 'The password on the host itself stays valid, so you can always get back in.'))];
        if (answer.unused_credential_id && root.NativeCredentials?.deletePassword) {
            const row = node('div', 'key-setup-cleanup');
            const remove = plain(t('keySetup.deletePassword', 'Delete saved password'), 'btn-secondary btn-sm', async () => {
                remove.disabled = true;
                try {
                    await root.NativeCredentials.deletePassword(answer.unused_credential_id);
                    row.replaceChildren(note('check_circle', t('keySetup.passwordDeleted', 'The saved password is deleted.')));
                } catch (error) {
                    remove.disabled = false;
                    if (error.name !== 'AbortError' && error.name !== 'NotAllowedError') root.showNotification?.(error.message, 'error');
                }
            });
            row.append(node('span', '', t('keySetup.passwordUnused', 'No host uses the password saved in WebSSH any more.')), remove);
            content.push(row);
        }
        show('done', content, [plain(t('common.close', 'Close'), 'btn-secondary', dismiss), connect],
            t('keySetup.doneTitle', '{name} now signs in with an SSH key', {name: profile.name}));
        connect.focus();
    }

    // A new key is a change of the key store, which the user confirms once.
    async function start(submit, error) {
        const mine = wizard;
        if (mine.keyId) {
            run();
            return;
        }
        submit.disabled = true;
        try {
            const grant = await root.NativeCredentials.keyUploadGrant(() => wizard === mine);
            if (wizard === mine) run(grant);
        } catch (failure) {
            if (wizard !== mine) return;
            submit.disabled = false;
            if (!['AbortError', 'NotAllowedError'].includes(failure.name)) error.textContent = failure.message;
            submit.focus();
        }
    }

    function run(grant = null) {
        const mine = wizard;
        mine.requestId = mine.run = `keysetup_${root.crypto.randomUUID()}`;
        mine.shown = Promise.resolve();
        mine.cancelling = false;
        mine.lost = false;
        mine.step = mine.manual ? 'verify' : 'connect';
        const request = {request_id: mine.requestId, profile_id: mine.profile.id};
        const keyId = mine.manual?.key_id || mine.keyId;
        if (keyId) request.key_id = keyId;
        if (grant) request.step_up = grant;
        if (mine.manual) request.installed = true;
        passwords(mine.profile).forEach(entry => {
            if (!isSaved(entry)) request[entry.field] = mine.secrets[entry.field];
            else request[savedField(entry.field)] = true;
        });
        running();
        shown(mine, () => {});
        root.SSHGatewayDialog?.prepare({username: mine.profile.username, client_request_id: mine.requestId}, cancel);
        socket.emit('start_key_setup', request, answer => {
            const id = mine.requestId;
            // Nothing is left to cancel; the last steps may still be on their way.
            mine.finishing = true;
            shown(mine, () => finish(answer || {}));
            mine.requestId = null;
            if (wizard === mine) modal.querySelector('.modal-footer button').disabled = true;
            root.SSHGatewayDialog?.close(id);
            closePrompts(id);
            root.ProfileManager?.loadProfiles();
            root.ProfileManager?.loadKeys();
            root.NativeCredentials?.load().catch(() => {});
        });
    }

    function finish(answer) {
        wizard.finishing = false;
        if (answer.success && answer.outcome === 'manual') manual(answer);
        else if (answer.success) done(answer);
        else if (wizard.cancelling && !wizard.lost && answer.key_left_on_host !== true) prepare();
        else failed(answer);
    }

    function cancel() {
        const mine = wizard;
        if (!mine?.requestId || mine.cancelling) return;
        mine.cancelling = true;
        socket.emit('cancel_key_setup', {request_id: mine.requestId}, answer => {
            // Not running yet or already over: the user may try once more.
            if (answer?.success || wizard !== mine || !mine.requestId) return;
            mine.cancelling = false;
            running();
        });
        running();
    }

    // While a switch runs, closing means cancelling it; the server then takes
    // back what it did and the first page returns.
    function dismiss() {
        if (wizard?.requestId) {
            cancel();
            return;
        }
        if (wizard?.finishing) return;
        const opener = wizard?.opener;
        wizard = null;
        root.ModalManager.close(modal);
        modal.querySelector('.key-setup-page').replaceChildren();
        // The host details are drawn again after a run, without the old button.
        const back = opener?.isConnected ? opener : ['[data-key-setup]', '[data-profile-action="connect"]'].map(selector =>
            root.document.querySelector(`#profileDetailView ${selector}`)).find(Boolean);
        back?.focus({preventScroll: true});
    }

    async function open(profile) {
        if (!offered(profile) || wizard) return;
        if (!modal) build();
        wizard = {profile, opener: root.document.activeElement, requestId: null, cancelling: false, lost: false,
            step: 'connect', shown: Promise.resolve(), secrets: {}, refused: new Set(), keyId: '', manual: null};
        const mine = wizard;
        // Which passwords are saved decides what is asked.
        await root.NativeCredentials?.load().catch(() => {});
        if (wizard !== mine) return;
        pictureHost(profile);
        root.ModalManager.open(modal);
        intro();
    }

    const opens = (element, profile) => {
        element.dataset.keySetup = profile.id;
        element.addEventListener('click', event => {
            event.stopPropagation();
            open(profile);
        });
        return element;
    };

    /** The password sign-in of a host as a button that leads to the switch. */
    function mark(profile, label) {
        const element = opens(button('lock_open', label, 'key-setup-mark'), profile);
        element.append(icon('chevron_right', 'key-setup-mark-go'));
        element.title = t('keySetup.action', 'Switch to an SSH key');
        element.setAttribute('aria-label', `${label} · ${element.title} · ${profile.name}`);
        return element;
    }

    /** The offer in the details of a host. */
    function offer(profile) {
        const element = node('div', 'key-setup-offer');
        const copy = node('div');
        copy.append(node('strong', '', t('keySetup.offerTitle', 'Still signing in with a password?')),
            node('span', '', t('keySetup.hint', 'An SSH key is safer. We take you there in 3 simple steps.')));
        element.append(icon('key'), copy, opens(button('arrow_forward', t('keySetup.action', 'Switch to an SSH key'), 'btn btn-secondary btn-sm'), profile));
        return element;
    }

    root.KeySetup = {
        init(connection, closePromptsOf) {
            socket = connection;
            closePrompts = closePromptsOf;
            socket.on('key_setup_step', data => {
                if (!wizard?.requestId || data?.request_id !== wizard.requestId || !STEPS.includes(data.step)) return;
                shown(wizard, () => advance(data.step));
            });
            socket.on('disconnect', () => { if (wizard?.requestId) wizard.lost = true; });
        },
        open, offered, mark, offer,
        /** Prompts of the running switch are this page's own. */
        expects: requestId => Boolean(requestId) && wizard?.requestId === requestId && !wizard.cancelling,
    };
}(window));
