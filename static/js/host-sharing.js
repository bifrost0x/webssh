/* Saved hosts shared between the accounts of this server: what others share
   with this account, and the dialog in which an owner shares a host. The page
   loads this file only while the administration allows sharing. */
(function (root) {
    'use strict';
    const t = (key, fallback, values) => root.i18n?.t(key, fallback, values) ?? fallback;
    const {node, icon, button, iconButton, block, chips} = root.DetailView;
    const DAYS = [1, 7, 30, 90, 365];

    let given = [];
    let received = [];
    let latest = 0;

    async function request(path, options = {}) {
        const response = await root.WebSSHHttp.send(path, {cache: 'no-store', ...options});
        const data = await root.WebSSHHttp.json(response) || {};
        if (response.ok) return data;
        const text = root.WebSSHServerText.message(data, t('hostSharing.failed', 'The request failed. Try again.'));
        throw Object.assign(new Error(text), {code: data.code});
    }

    function repaint() {
        root.ProfileManager?.renderManagementList();
        root.dispatchEvent(new Event('shared-hosts-change'));
        const hint = root.document.getElementById('overviewSharedHosts');
        if (hint) hint.hidden = !received.length;
    }

    /** Reads the shares again; a failed read keeps what is shown. */
    async function load() {
        const mine = ++latest;
        try {
            const data = await request('/api/host-shares');
            if (mine !== latest) return;
            const before = JSON.stringify([given, received]);
            given = data.given || [];
            received = data.received || [];
            if (JSON.stringify([given, received]) !== before) repaint();
        } catch { /* The next visit of the host list asks again. */ }
    }

    const until = share => new Date(share.expires_at * 1000)
        .toLocaleString(root.i18n?.getLanguage?.() || undefined, {dateStyle: 'medium', timeStyle: 'short'});
    const target = share => `${share.username}@${share.host}:${share.port}`;

    /** What a recipient reads about a share: [[icon, text, warning]]. */
    function facts(share) {
        const lines = [['person', t('hostSharing.sharedBy', 'Shared by {name}', {name: share.owner})]];
        if (share.state === 'changed') {
            lines.push(['warning', t('hostSharing.changedHint', 'The host was changed. {name} has to share it again.', {name: share.owner}), true]);
        } else if (share.expires_at) {
            lines.push(['schedule', t('hostSharing.until', 'Until {date}', {date: until(share)})]);
        }
        return lines;
    }

    function connect(share) {
        return root.connectSharedHost({
            profile_id: `share:${share.id}`, host: share.host, port: share.port, username: share.username, auth_type: 'password',
        });
    }

    async function end(share, question) {
        if (!await root.WebSSHConfirm.ask(question)) return false;
        await request(`/api/host-shares/${encodeURIComponent(share.id)}`, {method: 'DELETE'});
        await load();
        return true;
    }

    async function remove(share) {
        try {
            await end(share, {
                title: t('hostSharing.removeTitle', 'Remove {name} from your list?', {name: share.name}),
                message: t('hostSharing.removeHint', 'Open sessions on this host close. Only {name} can share it with you again.', {name: share.owner}),
                confirmLabel: t('hostSharing.removeAction', 'Remove'),
            });
        } catch (error) {
            root.showNotification?.(error.message, 'error');
        }
    }

    function card(share) {
        const element = node('article', 'profile-management-item is-shared');
        const mark = icon('folder_shared', 'profile-row-platform');
        const info = node('div', 'profile-management-info');
        info.append(node('strong', 'profile-inspect-button', share.name));
        if (share.state === 'active') info.append(node('span', 'profile-management-target', target(share)));
        const about = node('div', 'profile-card-facts');
        facts(share).forEach(([glyph, text, warning]) => {
            const line = node('span', warning ? 'is-warning' : '');
            line.title = text;
            line.append(icon(glyph), node('span', '', text));
            about.append(line);
        });
        const actions = node('div', 'profile-management-actions');
        actions.append(iconButton('close', t('hostSharing.remove', 'Remove {name}', {name: share.name}), () => remove(share)));
        element.append(mark, info, about, actions);
        if (share.state === 'active') {
            const open = button('arrow_forward', t('connection.connect', 'Connect'), 'btn btn-secondary profile-row-connect', () => connect(share));
            open.append(open.firstChild);
            open.setAttribute('aria-label', `${t('connection.connect', 'Connect')} ${share.name}`);
            element.append(open);
        }
        return element;
    }

    /** The hosts others share, below the user's own; null without any that match. */
    function section(query = '') {
        const wanted = String(query).trim().toLowerCase();
        const shown = received.filter(share => [share.name, share.host, share.username, share.owner]
            .some(value => String(value || '').toLowerCase().includes(wanted)));
        if (!shown.length) return null;
        const element = node('section', 'profile-management-section shared-hosts');
        element.style.setProperty('--hosts', String(shown.length));
        const heading = node('h3', 'profile-management-section-title');
        const title = node('span', 'shared-hosts-title');
        title.append(node('span', '', t('hostSharing.received', 'Shared with you')),
            node('span', 'profile-management-section-count', String(shown.length)));
        heading.append(title);
        const items = node('div', 'profile-management-section-items');
        items.append(...shown.map(card));
        element.append(heading, items);
        return element;
    }

    /** The accounts a host is shared with, for its details; null without any. */
    function sharedWith(profile) {
        const names = given.filter(share => share.host_id === profile.id && share.state === 'active').map(share => share.recipient);
        if (!names.length) return null;
        const label = t('hostSharing.sharedWith', 'Shared with');
        return block('sharing', 'group', label, chips(label, names));
    }

    function stateOf(share) {
        if (share.state === 'expired') return [t('hostSharing.stateExpired', 'Expired'), true];
        if (share.state === 'changed') return [t('hostSharing.stateChanged', 'Paused: address, user or route changed. Share it again.'), true];
        if (share.state === 'missing') return [t('hostSharing.stateMissing', 'This account no longer exists.'), true];
        return [share.expires_at ? t('hostSharing.until', 'Until {date}', {date: until(share)}) : t('hostSharing.noEnd', 'No end date'), false];
    }

    // The server names what is wrong before it asks for the confirmation,
    // which counts for this host and this account only.
    async function give(body) {
        const send = headers => request('/api/host-shares', {method: 'POST', body, headers});
        try {
            return await send({});
        } catch (error) {
            if (error.code !== 'step_up_required') throw error;
            return send(await root.NativeCredentials.confirmIdentity('host.share', `${body.host_id}:${body.username}`));
        }
    }

    /** The dialog of an owner: who may use the host, and sharing it with one more account. */
    function open(profile) {
        const doc = root.document;
        const opener = doc.activeElement;
        const dialog = node('dialog', 'confirm-dialog host-share-dialog');
        dialog.setAttribute('aria-labelledby', 'hostShareTitle');
        dialog.setAttribute('aria-describedby', 'hostShareHint');
        const form = node('form', 'modal-content');
        form.noValidate = true;
        const title = node('h3', '', t('hostSharing.title', 'Share {name}', {name: profile.name}));
        title.id = 'hostShareTitle';
        const hint = node('p', '', t('hostSharing.hint', 'The other person gets a terminal and the files of this host as {user} and can do everything this user can. Your key or password is used on the server and never shown to them.', {user: profile.username}));
        hint.id = 'hostShareHint';
        const list = node('ul', 'host-share-list');
        const problem = node('p', 'host-share-error');
        problem.setAttribute('role', 'alert');

        const field = (label, input, id) => {
            const wrapper = node('label', 'confirm-dialog-field');
            input.id = id;
            wrapper.htmlFor = id;
            input.className = 'form-control';
            wrapper.append(node('span', '', label), input);
            return wrapper;
        };
        const name = node('input');
        name.autocomplete = 'off';
        name.autocapitalize = 'none';
        name.spellcheck = false;
        name.maxLength = 255;
        const days = node('select');
        DAYS.forEach(count => {
            const option = node('option', '', count === 1 ? t('hostSharing.dayOne', '1 day') : t('hostSharing.days', '{count} days', {count}));
            option.value = String(count);
            days.append(option);
        });
        const forever = node('option', '', t('hostSharing.noEnd', 'No end date'));
        forever.value = '0';
        days.append(forever);
        days.value = '7';
        const fields = node('div', 'host-share-fields');
        fields.append(field(t('hostSharing.account', 'WebSSH username'), name, 'hostShareAccount'),
            field(t('hostSharing.duration', 'Duration'), days, 'hostShareDays'));

        const close = node('button', 'btn btn-secondary', t('common.close', 'Close'));
        close.type = 'button';
        const submit = node('button', 'btn btn-primary', t('hostSharing.share', 'Share'));
        submit.type = 'submit';
        const footer = node('div', 'modal-footer');
        footer.append(close, submit);
        form.append(title, hint);
        if (root.KeySetup?.offered(profile)) {
            const offer = node('div', 'host-share-key');
            const change = node('button', 'btn btn-secondary btn-sm', t('keySetup.action', 'Switch to an SSH key'));
            change.type = 'button';
            change.addEventListener('click', () => {
                dialog.close();
                root.KeySetup.open(profile);
            });
            offer.append(node('span', '', t('keySetup.shareHint', 'This host signs in with a password. Whoever has administrator rights on it can read that password there when WebSSH signs in. With a key there is nothing to read.')), change);
            form.append(offer);
        }
        form.append(list, fields, problem, footer);
        dialog.append(form);
        doc.body.prepend(dialog); // not last, see confirm-dialog.js

        function renderList() {
            const shares = given.filter(share => share.host_id === profile.id);
            list.hidden = !shares.length;
            list.replaceChildren(...shares.map(share => {
                const row = node('li');
                const [text, warning] = stateOf(share);
                const copy = node('div');
                copy.append(node('strong', '', share.recipient || t('hostSharing.formerAccount', 'Deleted account')), node('small', warning ? 'is-warning' : '', text));
                row.append(copy, iconButton('close', t('hostSharing.end', 'Stop sharing with {name}', {name: share.recipient}), async () => {
                    problem.textContent = '';
                    try {
                        const ended = await end(share, {
                            title: t('hostSharing.endTitle', 'Stop sharing {host} with {name}?', {host: profile.name, name: share.recipient}),
                            message: t('hostSharing.endHint', 'Sessions this account has open on the host close at once.'),
                            confirmLabel: t('hostSharing.endAction', 'Stop sharing'),
                        });
                        if (ended) { renderList(); name.focus(); }
                    } catch (error) {
                        problem.textContent = error.message;
                    }
                }));
                return row;
            }));
        }

        form.addEventListener('submit', async event => {
            event.preventDefault();
            problem.textContent = '';
            const username = name.value.trim();
            if (!username) {
                problem.textContent = t('hostSharing.accountMissing', 'Enter the WebSSH username of the other person.');
                name.focus();
                return;
            }
            submit.disabled = true;
            try {
                await give({host_id: profile.id, username, days: Number(days.value)});
                name.value = '';
                await load();
                renderList();
                root.showNotification?.(t('hostSharing.done', '{host} is shared with {name}.', {host: profile.name, name: username}), 'success');
            } catch (error) {
                if (error.name !== 'AbortError' && error.name !== 'NotAllowedError') problem.textContent = error.message;
            } finally {
                submit.disabled = false;
                name.focus();
            }
        });
        close.addEventListener('click', () => dialog.close());
        dialog.addEventListener('keydown', event => event.stopPropagation());
        dialog.addEventListener('close', () => {
            dialog.remove();
            if (opener?.isConnected) opener.focus({preventScroll: true});
        });
        renderList();
        load().then(renderList);
        dialog.showModal();
        name.focus();
    }

    root.HostSharing = {open, section, sharedWith, received: () => received, facts, target, connect, remove, load};
    root.document.getElementById('overviewSharedHosts')?.addEventListener('click', () => {
        root.primaryWorkspaceController?.open('hosts', root.document.getElementById('profileManagementModal'));
    });
    root.document.addEventListener('DOMContentLoaded', load);
    root.addEventListener('primary-workspace-change', load);
}(window));
