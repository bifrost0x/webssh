(function () {
    'use strict';
    // Calendar controls translate to cron; the server remains the authority for due times and DST.
    const scheduleBuilder = {
        cron({frequency, time = '09:00', minute = '0', weekday = '1', monthday = '1', custom = ''}) {
            const integer = (value, min, max) => /^\d+$/.test(String(value)) && Number(value) >= min && Number(value) <= max;
            if (frequency === 'custom') return custom;
            if (frequency === 'hourly') return integer(minute, 0, 59) ? `${Number(minute)} * * * *` : null;
            if (!/^\d{2}:\d{2}$/.test(time)) return null;
            const [hour, min] = time.split(':');
            if (!integer(hour, 0, 23) || !integer(min, 0, 59)) return null;
            const clock = `${Number(min)} ${Number(hour)}`;
            if (frequency === 'daily') return clock + ' * * *';
            if (frequency === 'weekdays') return clock + ' * * 1-5';
            if (frequency === 'weekly' && integer(weekday, 0, 6)) return clock + ' * * ' + Number(weekday);
            if (frequency === 'monthly' && integer(monthday, 1, 31)) return clock + ' ' + Number(monthday) + ' * *';
            return null;
        },
        parse(expression) {
            const custom = {frequency:'custom', custom:expression};
            const fields = expression.trim().split(/\s+/);
            if (fields.length !== 5) return custom;
            const [minute, hour, day, month, weekday] = fields;
            const time = hour.padStart(2,'0') + ':' + minute.padStart(2,'0');
            const candidate = {time, minute, weekday, monthday:day};
            if (hour === '*' && day === '*' && month === '*' && weekday === '*') candidate.frequency = 'hourly';
            else if (day === '*' && month === '*' && weekday === '*') candidate.frequency = 'daily';
            else if (day === '*' && month === '*' && weekday === '1-5') candidate.frequency = 'weekdays';
            else if (day === '*' && month === '*') candidate.frequency = 'weekly';
            else if (month === '*' && weekday === '*') candidate.frequency = 'monthly';
            // Recognize only exact canonical expressions, leaving all advanced semantics untouched.
            return this.cron(candidate) === expression ? candidate : custom;
        }
    };
    window.AutomationSchedule = scheduleBuilder;
    const $ = id => document.getElementById(id);
    if (!document.getElementById('automationApp')) return;
    const nativeCredentials = !!document.querySelector('main[data-native-automation]');
    // The page says when its request failed the HTTPS check of automation.
    // While automation is on, every automation route then refuses with
    // https_required (a page that reports it off still asks, because the
    // routes answer "disabled" first). A page loaded over https:// still asks:
    // behind a proxy the server does not trust, its requests pass the check
    // through Origin or Referer.
    const httpsRefused = () => document.body.dataset.automationSecure === 'false'
        && window.location.protocol !== 'https:'
        && document.querySelector('main[data-native-automation]')?.dataset.automationEnabled === 'true';
    const stepDetails = new WeakMap();
    const tr = (key, values) => window.i18n.t(`automation.${key}`, undefined, values);
    // Built-in templates are translated by id; command sets and library commands carry their own text.
    const templateText = (template, field) => typeof template?.[field] === 'string' ? template[field] : tr(`template.${template.id}.${field}`);
    // Built-in step names are stored in English and translated when a template is opened,
    // so a saved runbook keeps the names in the language it was created in.
    const templateStepName = name => {
        const key = 'templateStep.' + name.replace(/[^A-Za-z0-9]+(.)?/g, (_, next) => next ? next.toUpperCase() : '').replace(/^./, first => first.toLowerCase());
        const text = tr(key);
        return text === `automation.${key}` ? name : text;
    };
    const builtInTemplate = id => {
        const template = window.AutomationTemplates?.create(id);
        return template && {...template, steps: template.steps.map(step => ({...step, name: templateStepName(step.name)}))};
    };
    const node = (tag, text, className) => {
        const element = document.createElement(tag);
        if (text !== undefined) element.textContent = text;
        if (className) element.className = className;
        return element;
    };
    let model = {runbooks: [], profiles: []};
    let selectedId = null;
    let dirty = false;
    let editRevision = 0;
    let lastStateRefresh = 0;
    let lastRunsRefresh = 0;
    let runStartedAt = 0;
    let preview = null;
    let busy = false;
    let polling = false;
    let historySignature = '';
    let historyTag = '';
    let runsStale = false;
    let knownRuns = [];
    let knownSchedules = [];
    let runsLoaded = false;
    let runsEnabled = document.querySelector('main[data-native-automation]')?.dataset.automationEnabled === 'true'
        || document.body.dataset.automationEnabled === 'true';
    function getRunSnapshot() {
        return {enabled: runsEnabled, loaded: runsLoaded, stale: runsStale, runs: knownRuns.map(run => {
            const steps = run.targets.flatMap(target => target.steps || []);
            const confirmed = run.status === 'succeeded' && run.targets.length > 0 && steps.length > 0
                && run.targets.every(target => target.status === 'succeeded' && target.steps?.length > 0)
                && steps.every(step => step.status === 'succeeded' && step.exit_code === 0);
            const outcome = confirmed ? 'succeeded' : run.status === 'failed' ? 'failed'
                : ['unknown', 'succeeded'].includes(run.status) ? 'unknown' : 'other';
            return {id: run.id, name: run.name, created_at: run.created_at, status: run.status,
                outcome, targetIds: run.targets.map(target => target.id).filter(Boolean)};
        }), schedules: knownSchedules.map(schedule => ({id: schedule.id, name: schedule.name, enabled: schedule.enabled === true,
            last_status: schedule.last_status || null, next_due: schedule.next_due || null}))};
    }
    function publishRunSnapshot() {
        window.dispatchEvent(new CustomEvent('automation-runs-updated', {detail: getRunSnapshot()}));
    }
    // Automation was turned off or the sign-in ended: the runs known so far
    // are no longer shown, also in the overview.
    function forgetRuns() {
        knownRuns = []; historySignature = ''; runsEnabled = false; publishRunSnapshot();
    }
    let promptResolve = null;
    let selectedTab = 'library';
    // The system chosen in the step library: '' follows the selected hosts.
    let sourceSystem = '';
    let shownId = null;
    let starting = false;
    let detailSignature = '';
    let fieldSequence = 0;
    let authorizationGeneration = 0;
    let stateRequestSequence = 0;
    let currentAuthorization = null;
    function assertAuthorizationCurrent(generation) {
        if (generation !== authorizationGeneration) throw new DOMException('Cancelled', 'AbortError');
    }
    const errors = new Set(['disabled', 'https_required', 'authentication_required', 'busy', 'vault_locked',
        'vault_missing', 'vault_unlock_failed', 'vault_exists', 'vault_unreadable', 'credential_missing',
        'invalid_passphrase', 'invalid_runbook', 'invalid_request', 'invalid_targets', 'unsupported_target',
        'key_unavailable', 'preview_changed', 'invalid_intent', 'confirmation_required', 'step_up_required', 'step_up_failed',
        'invalid_schedule', 'storage_limit', 'storage_unavailable', 'not_found', 'acknowledgement_required', 'unavailable',
        'credentials_disabled', 'credential_target_changed', 'credential_unreadable', 'credential_unavailable',
        'host_key_required', 'cancelled', 'run_active', 'not_running']);
    function notify(message, error = false) {
        const target = $(error ? 'automationError' : 'automationNotice');
        target.textContent = message;
        target.hidden = !message;
    }
    let scheduleHome;
    function availability(enabled) {
        $('automationApp').hidden = !enabled;
        $('automationDisabled').hidden = enabled;
        $('automationInsecure').hidden = true;
        const schedules = $('auto-schedules');
        if (schedules) {
            if (!scheduleHome) { scheduleHome = document.createComment('schedule section'); schedules.before(scheduleHome); }
            if (enabled) { scheduleHome.after(schedules); schedules.hidden = selectedTab !== 'schedules'; }
            else { $('automationDisabled').append(schedules); schedules.hidden = false; }
        }
    }
    // Without HTTPS nothing on the page works, so the explanation takes its place.
    function showInsecure() {
        if (!$('automationDisabled').hidden) return;
        $('automationApp').hidden = true;
        $('automationInsecure').hidden = false;
        // The overview card says the runs are unavailable instead of loading forever.
        if (!runsLoaded) setRunsStale(true);
    }
    async function api(path, options = {}) {
        if (path.startsWith('/api/automation/') && httpsRefused()) {
            showInsecure();
            const error = new Error(tr('error.https_required', {hosts: tr('hostsSelected')}));
            error.code = 'https_required';
            throw error;
        }
        const {onTag, ...request} = options;
        const response = await window.WebSSHHttp.send(path, {cache: 'no-store', ...request});
        if (response.status === 304) return null;
        onTag?.(response.headers?.get?.('ETag') || '');
        const data = await window.WebSSHHttp.json(response);
        if (data === null) throw new Error(tr('requestFailed'));
        if (!response.ok) {
            if (data.code === 'disabled') availability(false);
            if (data.code === 'https_required' && path.startsWith('/api/automation/')) showInsecure();
            if (['disabled', 'authentication_required'].includes(data.code)) {
                authorizationGeneration += 1;
                stateRequestSequence += 1;
                currentAuthorization?.controller.abort();
                currentAuthorization?.popup?.close();
                preview = null;
                schedulePreview = null;
                model = {...model, profiles: []};
                renderTargets();
                $('runPreview').close();
                $('scheduleReview')?.close();
                forgetRuns();
            }
            // Never fall back to an unexplained message: an unmapped code is
            // still shown so the user or an administrator can act on it.
            const hosts = Array.isArray(data.hosts) ? data.hosts.filter(name => typeof name === 'string').slice(0, 5).join(', ') : '';
            const message = errors.has(data.code) ? tr(`error.${data.code}`, {hosts: hosts || tr('hostsSelected')})
                : typeof data.code === 'string' && /^[a-z_]{1,64}$/.test(data.code) ? tr('requestFailedCode', {code: data.code})
                    : tr('requestFailed');
            const error = new Error(message);
            error.code = data.code;
            error.reason = data.reason;
            throw error;
        }
        return data;
    }
    async function action(task, {automationPreviewError = false} = {}) {
        if (busy) return;
        busy = true;
        notify('', true);
        notify('');
        const controls = [...document.querySelectorAll('#automationApp button[type="submit"], .automation-dialog button[type="submit"], #changeRunHosts, #reviewWorkspace, #scheduleList button, #workflowDetail button, #newRunbook, #workflowTemplates button, #editorSources button')].filter(button => !button.disabled);
        controls.forEach(button => { button.disabled = true; });
        document.body.setAttribute('aria-busy', 'true');
        try { await task(); } catch (error) {
            if (error.name !== 'AbortError' && $('automationInsecure').hidden) {
                if (automationPreviewError && $('runPreview').open) {
                    $('automationPreviewError').textContent = error.message;
                    $('automationPreviewError').hidden = false;
                } else notify(error.message, true);
            }
        } finally {
            busy = false;
            controls.forEach(button => { button.disabled = false; });
            document.body.removeAttribute('aria-busy');
        }
    }
    function translate() {
        document.querySelectorAll('[data-auto-i18n]').forEach(element => { element.textContent = tr(element.dataset.autoI18n); });
        document.querySelectorAll('[data-auto-label]').forEach(element => { element.setAttribute('aria-label', tr(element.dataset.autoLabel)); });
        document.querySelectorAll('[data-auto-placeholder]').forEach(element => { element.placeholder = tr(element.dataset.autoPlaceholder); });
        const language = window.i18n.getLanguage();
        document.querySelectorAll('main[data-native-automation], .automation-dialog').forEach(element => {
            element.lang = language;
        });
        renderTemplates();
    }
    function selectedTemplate(value) {
        if (!value.startsWith('set:')) return builtInTemplate(value);
        const set = window.CommandSetManager?.commandSets.find(item => item.id === value.slice(4));
        if (!set) return null;
        return {title:set.name, requires:set.description || '', writes:true, commandSet:set,
            steps:[{name:set.name, command:set.resolved_command || '', timeout:30, sudo:false}]};
    }
    const icon = name => { const glyph = node('span', name, 'material-icons'); glyph.setAttribute('aria-hidden', 'true'); return glyph; };
    const groupIcons = {system:'monitor_heart', network:'lan', services:'settings_suggest', containers:'view_in_ar', packages:'system_update_alt'};
    function renderTemplates() {
        const mount = $('workflowTemplates');
        if (!mount || !window.AutomationTemplates) return;
        const card = ({id, glyph, title, hint, writes}) => {
            const button = node('button', undefined, 'automation-template'); button.type = 'button'; button.dataset.template = id;
            const copy = node('span', undefined, 'automation-template-copy');
            copy.append(node('strong', title), node('small', hint));
            button.append(icon(glyph), copy);
            if (writes) button.append(node('span', tr('templateChanges'), 'automation-template-writes'));
            button.addEventListener('click', () => action(() => startFrom(id)));
            return button;
        };
        const section = (title, cards) => {
            const group = node('section', undefined, 'automation-template-group');
            const list = node('div', undefined, 'automation-template-list'); list.append(...cards);
            group.append(node('h3', title), list);
            return group;
        };
        const groups = {};
        window.AutomationTemplates.list().forEach(template => {
            (groups[template.group] ||= []).push(card({id:template.id, glyph:groupIcons[template.group], title:templateText(template, 'title'),
                hint:templateText(template, 'requires'), writes:template.writes}));
        });
        const own = (window.CommandSetManager?.commandSets || []).map(set => card({id:'set:' + set.id, glyph:'account_tree', title:set.name, hint:set.description || tr('commandSetCopy')}));
        mount.replaceChildren(card({id:'', glyph:'add', title:tr('startEmpty'), hint:tr('startEmptyHint')}));
        if (own.length) mount.append(section(tr('ownCommandSets'), own));
        Object.entries(groups).forEach(([name, cards]) => mount.append(section(tr(`templateGroup${name[0].toUpperCase()}${name.slice(1)}`), cards)));
        renderEditorSources();
    }
    async function startFrom(id) {
        const template = id ? selectedTemplate(id) : null;
        if (id && !template) throw new Error(tr('commandSetUnavailable'));
        if (!await discardChanges()) return;
        const revision = editRevision, generation = authorizationGeneration;
        if (template && !await resolveSource(template)) return;
        assertAuthorizationCurrent(generation);
        if (editRevision !== revision || selectedTab !== 'library') throw new Error(tr('importChanged'));
        edit(template ? {name:templateText(template, 'title'), steps:template.steps, stop_on_error:true} : undefined);
        $('editorTitle').textContent = tr('newRunbook');
        if (template) changed();
        tab('runbooks'); $('runbookName').focus();
    }
    async function resolveSource(template) {
        if (template.commandSet) {
            const set = template.commandSet;
            let command = set.resolved_command;
            if (set.parameters?.length) {
                const values = {};
                for (const parameter of set.parameters) {
                    const value = await question(parameter.name, tr('commandSetParameterHint'));
                    if (value === null) return false;
                    values[parameter.name] = value;
                }
                const response = await new Promise(resolve => {
                    if (!window.socket?.connected) return resolve(null);
                    window.socket.timeout(10000).emit('resolve_command_set_parameters', {command_set_id:set.id,values,use_sudo:set.use_sudo === true}, (error, result) => resolve(error ? null : result));
                });
                if (!response?.success) throw new Error(tr('commandSetUnavailable'));
                command = response.resolved_command;
            } else if (set.resolution_error) throw new Error(tr('commandSetUnavailable'));
            if (typeof command !== 'string' || !command.trim() || new TextEncoder().encode(command).length > 8192) throw new Error(tr('commandSetUnavailable'));
            template.steps[0].command = command;
        }
        return true;
    }
    function editorSource(value) {
        if (!value.startsWith('command:')) return selectedTemplate(value);
        const command = window.CommandLibrary?.commands.find(item => String(item.id) === value.slice(8));
        if (!command) return null;
        // A built-in combination becomes one step per command, so each reports its own result.
        const parts = (command.isSystem && Array.isArray(command.steps) ? command.steps : [])
            .map(id => window.CommandLibrary.commands.find(item => item.isSystem && item.id === id));
        if (parts.length > 1 && parts.every(Boolean)) {
            return {steps:parts.map(part => ({name:part.name, command:part.command + (part.parameters ? ' ' + part.parameters : ''), timeout:30, sudo:false}))};
        }
        return {steps:[{name:command.name, command:command.command + (command.parameters ? ' ' + command.parameters : ''), timeout:30, sudo:false}], libraryCommand:command};
    }
    // The systems of the selected hosts, as far as their platform is known.
    function targetSystems() {
        const saved = window.ProfileManager?.profiles || [];
        return [...new Set(selectedTargets().targets.map(target => {
            const profile = saved.find(item => item.id === target.id);
            return profile ? window.CommandGuide.systemOfHost(window.HostPlatform?.resolve(profile)) : null;
        }).filter(Boolean))];
    }
    function renderEditorSources() {
        const mount = $('editorSources');
        if (!mount || $('editorLibrary').hidden) return;
        const shared = (key, fallback) => { const text = window.i18n.t(key); return text === key ? fallback : text; };
        const detected = targetSystems();
        window.CommandGuide.fillSelect($('editorSourceSystem'), detected, sourceSystem, shared);
        $('editorSourceSystem').setAttribute('aria-label', shared('sessionCommands.system', 'Show commands for'));
        const systems = sourceSystem === 'all' ? [] : sourceSystem ? [sourceSystem] : detected;
        const fits = command => systems.every(system => window.CommandGuide.fits(command, system));
        const search = $('editorSourceSearch').value.trim().toLocaleLowerCase();
        const groups = [
            [tr('ownCommandSets'), 'account_tree', (window.CommandSetManager?.commandSets || []).map(set => ({id:'set:' + set.id, name:set.name, text:set.resolved_command || set.description || ''}))],
            [tr('editorSourceCommands'), 'code', (window.CommandLibrary?.commands || []).filter(fits).map(command => ({id:'command:' + command.id, name:command.name, text:command.command + (command.parameters ? ' ' + command.parameters : '')}))],
            [tr('editorSourceTemplates'), 'playlist_play', (window.AutomationTemplates?.list() || []).map(template => ({id:template.id, name:templateText(template, 'title'), text:tr('stepCount', {count:template.stepCount})}))],
        ];
        mount.replaceChildren();
        groups.forEach(([label, glyph, items]) => {
            const matches = items.filter(item => !search || `${item.name} ${item.text}`.toLocaleLowerCase().includes(search));
            if (!matches.length) return;
            mount.append(node('h4', label), ...matches.map(item => {
                const button = node('button', undefined, 'automation-source'); button.type = 'button'; button.dataset.source = item.id;
                button.append(icon(glyph), node('strong', item.name), node('code', item.text), icon('add'));
                button.addEventListener('click', () => action(() => addSource(item.id)));
                return button;
            }));
        });
        if (!mount.children.length) mount.append(node('p', tr('noMatches'), 'automation-hint'));
    }
    async function addSource(value) {
        const source = editorSource(value);
        if (!source) throw new Error(tr('commandSetUnavailable'));
        const revision = editRevision, generation = authorizationGeneration;
        const first = $('runbookSteps').firstElementChild, detail = first && stepDetails.get(first);
        const emptyStarter = $('runbookSteps').children.length === 1 && !first.querySelector('[data-field="name"]').value
            && !detail.querySelector('[data-field="command"]').value && detail.querySelector('[data-field="timeout"]').value === '30'
            && !detail.querySelector('[data-field="sudo"]').checked;
        if ($('runbookSteps').children.length - (emptyStarter ? 1 : 0) + source.steps.length > 20) throw new Error(tr('editorSourceLimit'));
        if (source.libraryCommand?.parameters) {
            const parameters = await question(tr('commandParameters'), tr('commandParametersHint'), {initialValue:source.libraryCommand.parameters, allowEmpty:true});
            if (parameters === null) return;
            source.steps[0].command = source.libraryCommand.command + (parameters ? ' ' + parameters : '');
        }
        if (!await resolveSource(source)) return;
        assertAuthorizationCurrent(generation);
        if (editRevision !== revision || selectedTab !== 'runbooks') throw new Error(tr('importChanged'));
        const rows = source.steps.map(step => stepElement(step));
        if (emptyStarter) first.remove();
        $('runbookSteps').append(...rows); renumber(); changed(); selectStep(rows[0], true);
        notify(tr('editorSourceAdded', {count:rows.length}));
    }
    function showLibrary(open) {
        $('editorLibrary').hidden = !open;
        $('toggleEditorLibrary').setAttribute('aria-expanded', String(open));
        if (open) { renderEditorSources(); $('editorSourceSearch').focus(); }
    }
    // "runbooks" is the editor; it belongs to the list of workflows.
    function tab(name) {
        if (nativeCredentials && name === 'credentials') { window.dispatchEvent(new CustomEvent('webssh:credentials')); return; }
        if (!['library', 'runbooks', 'schedules', 'runs'].includes(name)) name = 'library';
        selectedTab = name;
        document.querySelectorAll('[data-auto-tab]').forEach(button => {
            if (button.dataset.autoTab === (name === 'runbooks' ? 'library' : name)) button.setAttribute('aria-current', 'page');
            else button.removeAttribute('aria-current');
        });
        const panel = $(`auto-${name}`);
        const entering = panel.hidden;
        ['library', 'runbooks', 'schedules', 'runs'].forEach(key => { $(`auto-${key}`).hidden = key !== name; });
        if (window.AutomationTools.animatePanelEntry({entering, reducedMotion: window.matchMedia('(prefers-reduced-motion: reduce)').matches})) {
            panel.getAnimations?.().forEach(animation => animation.cancel());
            panel.animate?.([{opacity:.5,transform:'translateY(10px)'},{opacity:1,transform:'translateY(0)'}],{duration:220,easing:'cubic-bezier(.16,1,.3,1)'});
        }
        if (!document.getElementById('automationNativeView')) history.replaceState(null, '', `#${name}`);
        if (name === 'library') { renderBooks(); renderDetail(); }
        if (name === 'schedules') { renderSchedules(); action(async () => { await loadSchedules(); await loadRuns(); }); }
        if (name === 'runs') action(loadRuns);
    }
    function iconButton(icon, label, callback) {
        const button = node('button', undefined, 'automation-icon-button');
        button.type = 'button';
        button.title = label;
        button.setAttribute('aria-label', label);
        const glyph = node('span', icon, 'material-icons');
        glyph.setAttribute('aria-hidden', 'true');
        button.append(glyph);
        button.addEventListener('click', callback);
        return button;
    }
    function motion(row, direction = 1) {
        if (!window.matchMedia('(prefers-reduced-motion: reduce)').matches && row.animate) {
            row.animate([{transform: `translateY(${direction * 12}px)`, opacity: .65}, {transform: 'translateY(0)', opacity: 1}], {duration:260, easing:'cubic-bezier(.16,1,.3,1)'});
        }
    }
    const scheduling = () => $('auto-runbooks').dataset.when === 'schedule';
    // The editor asks three questions on one page; this moves to one of them.
    function showSection(name) {
        const section = document.querySelector(`.automation-question[data-section="${name}"]`);
        const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        section.scrollIntoView({block:'start', behavior:reduced ? 'auto' : 'smooth'});
        (name === 'editor' ? $('runbookName') : name === 'targets' ? $('targetSearch') : document.querySelector('[name="automationWhen"]:checked')).focus({preventScroll:true});
    }
    function setWhen(value) {
        $('auto-runbooks').dataset.when = value;
        document.querySelectorAll('[name="automationWhen"]').forEach(input => { input.checked = input.value === value; });
        $('scheduleForm').hidden = value !== 'schedule';
        const key = value === 'schedule' ? 'reviewSchedule' : 'review';
        $('reviewWorkspace').dataset.autoI18n = key; $('reviewWorkspace').textContent = tr(key);
        updateSummary();
    }
    const hostNames = targets => targets.slice(0, 3).map(target => target.name || target.host).join(', ') + (targets.length > 3 ? ' +' + (targets.length - 3) : '');
    // What the workflow does so far, and what is still missing for a run.
    function updateSummary() {
        const steps = [...$('runbookSteps').children];
        if (!steps.length) return;
        const complete = steps.filter(row => stepDetails.get(row).querySelector('[data-field="command"]').value.trim() && row.querySelector('[data-field="name"]').value.trim()).length;
        const {targets} = selectedTargets();
        const names = hostNames(targets);
        const entry = (section, glyph, done, text) => {
            const item = node('li'); const button = node('button', undefined, 'automation-summary-entry'); button.type = 'button';
            button.dataset.done = String(done); button.append(icon(done ? glyph : 'radio_button_unchecked'), node('span', text));
            button.addEventListener('click', () => showSection(section)); item.append(button);
            return item;
        };
        $('automationSummary').replaceChildren(
            entry('editor', 'check_circle', complete === steps.length, complete === steps.length ? tr(steps.length === 1 ? 'oneStep' : 'stepCount', {count:steps.length}) : tr('missingSteps')),
            entry('targets', 'check_circle', targets.length > 0, targets.length ? names : tr('missingHosts')),
            entry('schedule', 'check_circle', !scheduling() || $('scheduleSummary').textContent !== tr('scheduleChooseTime'), scheduling() ? $('scheduleSummary').textContent : tr('whenOnce')));
    }
    function selectStep(row, focus = false) {
        document.querySelectorAll('.automation-step').forEach(step => {
            const active = step === row;
            step.classList.toggle('is-active', active);
            stepDetails.get(step).hidden = !active;
            step.querySelector('.automation-step-toggle').setAttribute('aria-expanded', String(active));
            step.querySelector('.automation-step-preview').hidden = active;
        });
        motion(stepDetails.get(row));
        if (focus) row.querySelector('[data-field="name"]').focus();
    }
    function changed() { updateSummary(); editRevision += 1; dirty = true; $('saveState').textContent = tr('unsaved'); }
    function stepElement(step = {}) {
        const row = node('section', undefined, 'automation-step');
        const index = $('runbookSteps').children.length + 1;
        const heading = node('div', undefined, 'automation-step-heading');
        const number = node('span', String(index), 'automation-step-number');
        number.setAttribute('aria-hidden', 'true');
        const name = node('input');
        name.className = 'form-control'; name.required = true; name.maxLength = 128;
        name.value = step.name || ''; name.placeholder = tr('stepName'); name.dataset.field = 'name';
        name.setAttribute('aria-label', tr('stepName'));
        const tools = node('div', undefined, 'automation-step-tools');
        tools.append(iconButton('arrow_upward', tr('moveUp'), () => {
            const focus = row.contains(document.activeElement) ? document.activeElement : null;
            if (row.previousElementSibling) row.previousElementSibling.before(row);
            renumber(); changed();
            focus?.focus({preventScroll:true});
        }), iconButton('arrow_downward', tr('moveDown'), () => {
            const focus = row.contains(document.activeElement) ? document.activeElement : null;
            if (row.nextElementSibling) row.nextElementSibling.after(row);
            renumber(); changed();
            focus?.focus({preventScroll:true});
        }), iconButton('delete_outline', tr('removeStep'), () => {
            if ($('runbookSteps').children.length > 1) { const next = row.nextElementSibling || row.previousElementSibling; row.remove(); renumber(); changed(); selectStep(next, true); }
        }));
        const toggle = iconButton('unfold_more', tr('editStep'), () => selectStep(row, true));
        toggle.classList.add('automation-step-toggle'); toggle.setAttribute('aria-expanded', 'true');
        heading.append(number, name, toggle, tools);
        name.addEventListener('focus', () => { if (!row.classList.contains('is-active')) selectStep(row); });
        const commandLabel = node('label', tr('command'));
        const command = node('textarea');
        command.className = 'form-control'; command.required = true; command.maxLength = 8192;
        command.value = step.command || ''; command.spellcheck = false; command.dataset.field = 'command';
        command.id = `command-${++fieldSequence}`; commandLabel.htmlFor = command.id;
        const options = node('div', undefined, 'automation-step-options');
        const timeoutGroup = node('div', undefined, 'automation-timeout');
        const timeout = node('input');
        timeout.type = 'number'; timeout.min = '1'; timeout.max = '300'; timeout.required = true;
        timeout.value = String(step.timeout || 30); timeout.dataset.field = 'timeout'; timeout.className = 'form-control';
        timeout.id = `timeout-${++fieldSequence}`;
        const timeoutLabel = node('label', tr('timeout')); timeoutLabel.htmlFor = timeout.id;
        timeoutGroup.append(timeoutLabel, timeout);
        const sudoLabel = node('label', undefined, 'automation-check');
        const sudo = node('input'); sudo.type = 'checkbox'; sudo.checked = step.sudo === true; sudo.dataset.field = 'sudo';
        sudoLabel.append(sudo, node('span', tr('sudo')));
        options.append(timeoutGroup, sudoLabel);
        const detail = node('div', undefined, 'automation-step-detail'); detail.append(commandLabel, command, options);
        const guidance = node('div', undefined, 'automation-step-guidance');
        guidance.setAttribute('aria-live', 'polite'); detail.append(guidance);
        const updateGuidance = () => {
            const hints = window.AutomationGuidance?.stepHints({command:command.value, timeout:Number(timeout.value), sudo:sudo.checked}) || [];
            guidance.replaceChildren(...hints.map(key => node('p', tr(key), 'automation-hint')));
            guidance.hidden = !hints.length;
        };
        [command, timeout, sudo].forEach(field => field.addEventListener('input', updateGuidance));
        updateGuidance();
        const snippet = node('button', step.command || tr('command'), 'automation-step-preview'); snippet.type = 'button';
        snippet.addEventListener('click', () => { selectStep(row); command.focus(); });
        command.addEventListener('input', () => { snippet.textContent = command.value || tr('command'); });
        stepDetails.set(row, detail);
        row.append(heading, snippet);
        row.append(detail);
        return row;
    }
    function renumber() {
        [...$('runbookSteps').children].forEach((row, index) => { row.querySelector('.automation-step-number').textContent = String(index + 1); });
        $('addStep').disabled = $('runbookSteps').children.length >= 20;
    }
    function draft() {
        return { ...(selectedId ? {id: selectedId} : {}), name: $('runbookName').value.trim(),
            stop_on_error: $('stopOnError').checked,
            steps: [...$('runbookSteps').children].map(row => ({
                name: row.querySelector('[data-field="name"]').value.trim(),
                command: stepDetails.get(row).querySelector('[data-field="command"]').value,
                timeout: Number(stepDetails.get(row).querySelector('[data-field="timeout"]').value),
                sudo: stepDetails.get(row).querySelector('[data-field="sudo"]').checked
            }))};
    }
    function edit(book, {preserveSchedule = false} = {}) {
        if (!preserveSchedule) {
            editingScheduleId = null; setScheduleDraft(); setWhen('once');
            document.querySelectorAll('#targetHosts input, #targetGroups input').forEach(input => { input.checked = false; });
            updateTargetCount();
        }
        selectedId = book?.id || null;
        $('runbookName').value = book?.name || '';
        $('stopOnError').checked = book?.stop_on_error !== false;
        $('runbookSteps').replaceChildren();
        (book?.steps || [{}]).forEach(step => { $('runbookSteps').append(stepElement(step)); });
        $('editorTitle').textContent = book ? tr('editRunbook') : tr('newRunbook');
        $('deleteRunbook').hidden = !selectedId;
        dirty = false; $('saveState').textContent = '';
        renumber(); selectStep($('runbookSteps').firstElementChild); updateSummary();
    }
    const schedulesOf = bookId => knownSchedules.filter(schedule => schedule.runbook_id === bookId);
    const runsOf = bookId => knownRuns.filter(run => run.runbook_id === bookId);
    const scheduleState = schedule => schedule.last_status === 'needs_review' ? 'needs_review' : schedule.running ? 'running' : !schedule.enabled ? 'paused' : 'waiting';
    const scheduledHosts = schedules => model.profiles.filter(profile => schedules.some(schedule =>
        (schedule.profile_ids || []).includes(profile.id) || (schedule.groups || []).includes(profile.group)));
    // Where the workflow runs by schedule, otherwise where it ran last.
    function usualHosts(bookId) {
        const scheduled = schedulesOf(bookId);
        if (scheduled.length) return scheduledHosts(scheduled);
        const ids = new Set(runsOf(bookId)[0]?.targets.map(target => target.id));
        return model.profiles.filter(profile => ids.has(profile.id));
    }
    function relativeTime(value) {
        const seconds = (Date.parse(value) - Date.now()) / 1000;
        const [unit, size] = [['day', 86400], ['hour', 3600], ['minute', 60]].find(([, length]) => Math.abs(seconds) >= length) || ['minute', 60];
        return new Intl.RelativeTimeFormat(window.i18n.getLanguage(), {numeric:'auto'}).format(Math.round(seconds / size), unit);
    }
    // What the list says about a workflow: what needs a person first, then what comes next, then the last result.
    function workflowState(bookId) {
        const schedules = schedulesOf(bookId), last = runsOf(bookId)[0];
        if (last && ['running', 'queued'].includes(last.status)) return {state:last.status, text:tr(`state.${last.status}`)};
        if (schedules.some(schedule => scheduleState(schedule) === 'needs_review')) return {state:'needs_review', text:tr('scheduleState.needs_review')};
        const next = schedules.filter(schedule => schedule.enabled && schedule.next_due).sort((a, b) => Date.parse(a.next_due) - Date.parse(b.next_due))[0];
        const state = last?.status || 'none';
        if (last && ['failed', 'unknown'].includes(last.status)) return {state, text:`${tr(`state.${last.status}`)} · ${relativeTime(last.created_at)}`};
        if (next) return {state, text:`${tr('nextRun')}: ${Date.parse(next.next_due) < Date.now() ? tr('waitingForSlot') : relativeTime(next.next_due)}`};
        if (schedules.length) return {state, text:tr('scheduleState.paused')};
        return {state, text:last ? `${tr(`state.${last.status}`)} · ${relativeTime(last.created_at)}` : tr('neverRan')};
    }
    // A schedule outlives its workflow until it is deleted, so it stays in the list.
    function listedBooks() {
        const orphans = knownSchedules.filter(schedule => !model.runbooks.some(book => book.id === schedule.runbook_id));
        return [...model.runbooks, ...new Map(orphans.map(schedule => [schedule.runbook_id, {id:schedule.runbook_id, name:schedule.name, steps:null}])).values()];
    }
    const stateIcons = {needs_review:'assignment_late', succeeded:'check_circle', failed:'error', unknown:'help', running:'sync', queued:'schedule', cancelled:'cancel', none:'radio_button_unchecked'};
    function renderBooks() {
        const search = $('runbookSearch').value.trim().toLocaleLowerCase();
        const books = listedBooks(), shown = books.filter(book => book.name.toLocaleLowerCase().includes(search));
        const focused = $('runbookList').contains(document.activeElement) ? document.activeElement.dataset.bookId : null;
        $('runbookList').replaceChildren(...shown.map(book => {
            const button = node('button', undefined, 'automation-library-entry'); button.type = 'button'; button.dataset.bookId = book.id;
            if (book.id === shownId && !starting) button.setAttribute('aria-current', 'true');
            const {state, text} = workflowState(book.id);
            button.dataset.state = state;
            const copy = node('span', undefined, 'automation-library-copy');
            copy.append(node('strong', book.name), node('small', text));
            button.append(icon(stateIcons[state] || stateIcons.none), copy);
            button.addEventListener('click', () => { shownId = book.id; starting = false; renderBooks(); renderDetail(); $('auto-library').dataset.pane = 'detail'; $('workflowDetail').focus({preventScroll:true}); });
            return button;
        }));
        if (books.length && !shown.length) $('runbookList').append(node('p', tr('noMatches'), 'automation-hint'));
        if (focused) [...$('runbookList').children].find(button => button.dataset.bookId === focused)?.focus({preventScroll:true});
    }
    function renderDetail() {
        const books = listedBooks(), mount = $('workflowDetail');
        if (!books.some(book => book.id === shownId)) { shownId = books[0]?.id || null; $('auto-library').dataset.pane = 'list'; detailSignature = ''; }
        const start = starting || !books.length;
        if (start) $('auto-library').dataset.pane = 'start';
        else if ($('auto-library').dataset.pane === 'start') $('auto-library').dataset.pane = 'list';
        $('workflowStart').hidden = !start; mount.hidden = start; $('closeWorkflowStart').hidden = !books.length;
        renderBooks();
        if (start) return;
        const book = books.find(item => item.id === shownId), schedules = schedulesOf(book.id), runs = runsOf(book.id), hosts = usualHosts(book.id);
        // Polling rebuilds the view only for a change, so the focus and a selection survive. The minute keeps relative times current.
        const signature = JSON.stringify([book, schedules, runs, hosts, Math.floor(Date.now() / 60000)]);
        if (signature === detailSignature) return;
        const switched = mount.dataset.bookId !== book.id;
        const focusKey = mount.contains(document.activeElement) ? document.activeElement.dataset.key : null;
        detailSignature = signature; mount.dataset.bookId = book.id; mount.setAttribute('aria-label', book.name);
        const button = (key, label, className, callback, glyph) => {
            const element = node('button', undefined, className); element.type = 'button'; element.dataset.key = key;
            if (glyph) element.append(icon(glyph));
            element.append(node('span', label)); element.addEventListener('click', callback);
            return element;
        };
        const back = button('back', tr('backToWorkflows'), 'btn btn-secondary automation-back automation-detail-back', () => { $('auto-library').dataset.pane = 'list'; [...$('runbookList').children].find(item => item.dataset.bookId === book.id)?.focus(); }, 'arrow_back');
        const heading = node('header', undefined, 'automation-detail-heading');
        const tools = node('div', undefined, 'automation-detail-actions');
        heading.append(node('h2', book.name), tools);
        const block = (glyph, title, ...content) => {
            const section = node('section', undefined, 'automation-block'); const head = node('h3'); head.append(icon(glyph), node('span', title));
            section.append(head, ...content);
            return section;
        };
        const parts = [back, heading];
        if (book.steps) {
            tools.append(button('run', tr('executeNow'), 'btn btn-primary', () => action(() => runNow(book, hosts)), 'play_arrow'),
                button('edit', tr('editWorkflow'), 'btn btn-secondary', () => action(() => openEditor(book.id, {schedule:schedules.length === 1 ? schedules[0] : null})), 'edit'));
            const remove = iconButton('delete_outline', tr('deleteRunbook'), () => action(() => deleteBook(book))); remove.dataset.key = 'delete'; tools.append(remove);
            const last = runs[0];
            const steps = node('ol', undefined, 'automation-flow');
            book.steps.forEach((step, index) => {
                const item = node('li');
                // The worst result of this step on any host of the last run.
                const results = last?.targets.map(target => target.steps?.[index]?.status).filter(Boolean) || [];
                const state = ['failed', 'unknown', 'running', 'cancelled', 'queued', 'skipped', 'succeeded'].find(value => results.includes(value));
                if (state) { item.dataset.state = state; item.title = tr(`state.${state}`); }
                const copy = node('div'); copy.append(node('strong', step.name), node('code', (step.sudo ? 'sudo ' : '') + step.command.split('\n')[0]));
                item.append(copy); steps.append(item);
            });
            const where = node('ul', undefined, 'automation-hosts');
            hosts.forEach(host => { const item = node('li'); item.append(icon('dns'), node('strong', host.name || host.host), node('small', `${host.username}@${host.host}`)); where.append(item); });
            const when = schedules.length ? schedules.map(scheduleRow) : [node('p', tr('onlyByHand'), 'automation-hint')];
            when.push(button('add-schedule', tr('addSchedule'), 'automation-text-button', () => action(() => openEditor(book.id, {when:'schedule', section:'schedule'})), 'add'));
            const grid = node('div', undefined, 'automation-blocks');
            const side = node('div', undefined, 'automation-blocks-side');
            side.append(block('schedule', tr('detailWhen'), ...when), block('dns', tr('detailWhere'), ...(hosts.length ? [where] : [node('p', tr('hostsWhenRun'), 'automation-hint')])));
            grid.append(block('terminal', tr('detailWhat'), steps), side);
            parts.push(grid);
        } else parts.push(node('p', tr('scheduleWorkflowDeleted'), 'automation-warning'), block('schedule', tr('detailWhen'), ...schedules.map(scheduleRow)));
        parts.push(block('history', tr('detailResults'), runs.length ? recentRuns(runs.slice(0, 5)) : node('p', tr('neverRan'), 'automation-hint')));
        mount.replaceChildren(...parts);
        if (focusKey) [...mount.querySelectorAll('[data-key]')].find(item => item.dataset.key === focusKey)?.focus({preventScroll:true});
        if (switched) motion(mount);
    }
    function recentRuns(runs, {planned = false} = {}) {
        const history = node('ol', undefined, 'automation-recent');
        runs.forEach(run => {
            const item = node('li'), open = node('button', undefined, 'automation-recent-run');
            open.type = 'button'; open.dataset.key = 'run-' + run.id; open.dataset.state = run.status;
            open.append(icon(stateIcons[run.status] || stateIcons.none), node('strong', tr(`state.${run.status}`)),
                node('span', [!planned && tr(run.schedule_id ? 'scheduledRun' : 'manualRun'), hostNames(run.targets), runDuration(run)].filter(Boolean).join(' · ')), node('time', relativeTime(run.created_at)));
            open.addEventListener('click', () => openRun(run.id));
            item.append(open); history.append(item);
        });
        return history;
    }
    // What is planned: what needs a person first, then by the next time, paused ones last.
    let schedulesSignature = '';
    function renderSchedules() {
        const off = $('automationApp').hidden, mount = $('scheduleList');
        const active = knownSchedules.filter(schedule => ['waiting', 'running'].includes(scheduleState(schedule))).length;
        const review = knownSchedules.some(schedule => scheduleState(schedule) === 'needs_review');
        $('scheduleCount').hidden = !active && !review;
        $('scheduleCount').textContent = review ? '!' : String(active);
        $('scheduleCount').dataset.state = review ? 'needs_review' : 'waiting';
        $('newSchedule').hidden = off || !model.runbooks.length;
        if (off) { schedulesSignature = ''; mount.replaceChildren(...knownSchedules.map(schedule => scheduleRow(schedule, {named:true}))); return; }
        const signature = JSON.stringify([knownSchedules, knownRuns.filter(run => run.schedule_id), model.runbooks, model.profiles, Math.floor(Date.now() / 60000)]);
        if (signature === schedulesSignature) return;
        schedulesSignature = signature;
        const focusKey = mount.contains(document.activeElement) ? document.activeElement.dataset.key : null;
        const rank = {needs_review:0, running:1, waiting:2, paused:3};
        const order = schedule => [rank[scheduleState(schedule)], Date.parse(schedule.next_due) || 0];
        mount.replaceChildren(...[...knownSchedules].sort((a, b) => order(a)[0] - order(b)[0] || order(a)[1] - order(b)[1]).map(schedule => {
            const row = scheduleRow(schedule, {named:true});
            const results = node('div', undefined, 'automation-schedule-results');
            const runs = knownRuns.filter(run => run.schedule_id === schedule.id).slice(0, 3);
            results.append(node('h4', tr('plannedRuns')), runs.length ? recentRuns(runs, {planned:true}) : node('p', tr('noPlannedRun'), 'automation-hint'));
            row.append(results);
            return row;
        }));
        if (!knownSchedules.length) {
            const empty = node('div', undefined, 'automation-results-empty'), start = node('button', tr(model.runbooks.length ? 'newSchedule' : 'newRunbook'), 'btn btn-primary');
            start.type = 'button'; start.addEventListener('click', () => action(planWorkflow));
            empty.append(icon('event_repeat'), node('h3', tr('noSchedulesTitle')), node('p', tr('noSchedules'), 'automation-hint'), start);
            mount.append(empty);
        }
        if (focusKey) [...mount.querySelectorAll('[data-key]')].find(item => item.dataset.key === focusKey)?.focus({preventScroll:true});
    }
    // A schedule belongs to a workflow, so that is asked first.
    async function planWorkflow() {
        if (!model.runbooks.length) { starting = true; tab('library'); $('workflowStartTitle').focus(); return; }
        const bookId = model.runbooks.length === 1 ? model.runbooks[0].id
            : await question(tr('newSchedule'), tr('newScheduleHint'), {choices:model.runbooks.map(book => ({value:book.id, label:book.name}))});
        if (bookId) await openEditor(bookId, {when:'schedule', section:'schedule'});
    }
    // With known hosts the review opens at once; it names them and can change them.
    async function runNow(book, hosts) {
        const chooseHosts = () => action(() => openEditor(book.id, {when:'once', section:'targets'}));
        const ids = hosts.filter(host => host.supported).map(host => host.id);
        if (!ids.length) {
            await openEditor(book.id, {when:'once', section:'targets'});
            if (selectedTab === 'runbooks') notify(tr('chooseRunTargets'));
            return;
        }
        const generation = authorizationGeneration;
        const result = await api('/api/automation/preview', {method:'POST', body:{runbook_id:book.id, profile_ids:ids, groups:[]}});
        assertAuthorizationCurrent(generation);
        showRunPreview(result, chooseHosts);
    }
    function scheduleRow(schedule, {named = false} = {}) {
        const row = node('section', undefined, 'automation-schedule'), state = scheduleState(schedule), off = $('automationApp').hidden;
        row.dataset.state = state; row.dataset.scheduleId = schedule.id;
        const heading = node('div', undefined, 'automation-schedule-heading');
        heading.append(node('strong', named ? schedule.name : scheduleDescription(schedule)), node('span', tr(`scheduleState.${state}`), 'automation-state'));
        row.append(heading);
        if (named) row.append(node('p', [scheduleDescription(schedule), hostNames(scheduledHosts([schedule]))].filter(Boolean).join(' · '), 'automation-hint'));
        // A due time in the past is an occurrence waiting for a free run slot.
        const waiting = Date.parse(schedule.next_due) < Date.now();
        if (schedule.next_due && schedule.enabled) row.append(node('p', waiting ? tr('waitingForSlot') : `${tr('nextRun')}: ${relativeTime(schedule.next_due)} · ${scheduleTime(schedule.next_due, schedule.timezone)}`, 'automation-hint automation-schedule-next'));
        // The last planned runs stand beside a named schedule; only a time without a run needs words there.
        const notRun = ['missed', 'overlap', 'skipped'].includes(schedule.last_status);
        if (schedule.last_status && schedule.last_status !== state && (notRun || !named)) row.append(node('p', tr('lastResult') + ': ' + tr(`scheduleState.${schedule.last_status}`)
            + (notRun ? '. ' + tr(`notRun.${schedule.last_status}`) : ''), 'automation-hint'));
        const needsReview = state === 'needs_review';
        if (needsReview) row.append(node('p', scheduleReviewReason(schedule), 'automation-warning'));
        const tools = node('div', undefined, 'automation-actions');
        const tool = (key, label, className, task) => {
            const button = node('button', tr(label), className); button.type = 'button'; button.dataset.key = `${key}-${schedule.id}`;
            button.addEventListener('click', () => action(task)); tools.append(button);
        };
        const path = '/api/automation/schedules/' + encodeURIComponent(schedule.id);
        // Both a review and a resumed schedule need the approval of exactly what will run.
        const approve = () => previewSchedule({runbook_id: schedule.runbook_id,
            profile_ids: schedule.profile_ids || [], groups: [], cron: schedule.cron, timezone: schedule.timezone, schedule_id: schedule.id});
        // Without its workflow or a host there is nothing to approve as it was.
        if (needsReview && !off && !['workflow_deleted', 'host_deleted'].includes(schedule.review_reason)) {
            tool('approve', 'approveAgain', 'btn btn-primary', approve);
        }
        if (state === 'paused' && !off && model.runbooks.some(book => book.id === schedule.runbook_id)) tool('resume', 'resumeSchedule', 'btn btn-primary', approve);
        if (!off && model.runbooks.some(book => book.id === schedule.runbook_id)) tool('change', 'changeSchedule', 'btn btn-secondary', () => openEditor(schedule.runbook_id, {schedule, section:'schedule'}));
        // With several schedules the run of the workflow covers the hosts of all; this one covers its own, as approved.
        if (!off && (named || schedulesOf(schedule.runbook_id).length > 1) && model.runbooks.some(book => book.id === schedule.runbook_id)) tool('execute', 'executeNow', 'btn btn-secondary', async () => {
            const generation = authorizationGeneration;
            const result = await api(path + '/preview-run', {method:'POST', body:{}});
            assertAuthorizationCurrent(generation); showRunPreview(result);
        });
        if (!needsReview && (schedule.enabled || schedule.running)) tool('pause', 'pauseSchedule', 'btn btn-secondary', async () => { await api(path + '/pause', {method:'POST', body:{}}); await loadSchedules(); });
        tool('remove', 'delete', 'automation-text-button danger', async () => {
            if (await question(tr('deleteSchedule'), tr('deleteScheduleHint'), {confirm:true, submitLabel:tr('delete'), danger:true}) !== '') return;
            await api(path, {method:'DELETE'}); await loadSchedules();
        });
        row.append(tools);
        return row;
    }
    async function discardChanges() {
        return !dirty || await question(tr('unsavedTitle'), tr('discardHint'), {confirm: true}) === '';
    }
    // The current schedules of a workflow. When they cannot be read, the last known ones count.
    async function workflowSchedules(bookId) {
        try { await loadSchedules(); } catch (error) { if (error.code === 'authentication_required') throw error; }
        return knownSchedules.filter(schedule => schedule.runbook_id === bookId);
    }
    function notifySchedulesToApprove(schedules) {
        if (!schedules.length) return;
        notify(tr('schedulesNeedApproval', {schedules: schedules.map(scheduleDescription).join('; ')}) + ' ');
        const open = node('button', tr('openSchedules'), 'automation-text-button'); open.type = 'button';
        open.addEventListener('click', () => { tab('schedules'); $('auto-schedules').focus(); });
        $('automationNotice').append(open);
        $('automationNotice').scrollIntoView({block: 'center'});
    }
    async function saveBook() {
        if (nativeCredentials) {
            for (const row of $('runbookSteps').children) {
                const invalid = [...stepDetails.get(row).querySelectorAll('input,textarea')].find(field => !field.checkValidity());
                if (invalid) { showSection('editor'); selectStep(row); invalid.reportValidity(); throw new DOMException('Invalid form', 'AbortError'); }
            }
        }
        if (!$('runbookForm').checkValidity()) { showSection('editor'); $('runbookForm').reportValidity(); throw new DOMException('Invalid form', 'AbortError'); }
        // A schedule approves the exact workflow, its name included: a change stops its run and its next runs.
        const stored = model.runbooks.find(book => book.id === selectedId);
        const changesStored = Boolean(stored) && !window.AutomationTools.sameWorkflow(stored, draft());
        if (changesStored && (await workflowSchedules(stored.id)).some(schedule => schedule.running)
            && await question(tr('saveStopsRun'), tr('saveStopsRunHint'), {confirm: true, submitLabel: tr('saveAnyway')}) !== '') throw new DOMException('Cancelled', 'AbortError');
        const revision = editRevision;
        const result = await api('/api/automation/runbooks', {method: 'POST', body: draft()});
        selectedId = result.runbook.id;
        model.runbooks = model.runbooks.filter(book => book.id !== selectedId).concat(result.runbook);
        dirty = editRevision !== revision; $('saveState').textContent = tr(dirty ? 'unsaved' : 'saved'); $('deleteRunbook').hidden = false;
        $('editorTitle').textContent = tr('editRunbook'); shownId = selectedId; renderBooks();
        if (changesStored) notifySchedulesToApprove((await workflowSchedules(selectedId)).filter(schedule => schedule.enabled && (schedule.running || schedule.last_status === 'needs_review')));
        return result.runbook;
    }
    function selectedTargets() {
        const ids = [...document.querySelectorAll('#targetHosts input:checked')].map(input => input.value);
        const groups = [...document.querySelectorAll('#targetGroups input:checked')].map(input => input.value);
        const targets = model.profiles.filter(profile => ids.includes(profile.id) || groups.includes(profile.group));
        return {ids, groups, targets};
    }
    function updateTargetCount() {
        $('targetCount').textContent = String(selectedTargets().targets.length);
        updateSummary();
        renderEditorSources();
        const selectedIds = new Set(selectedTargets().targets.map(profile => profile.id));
        document.querySelectorAll('#targetGroups input').forEach(input => {
            const members = model.profiles.filter(profile => profile.group === input.value);
            const selected = members.filter(profile => selectedIds.has(profile.id)).length;
            input.indeterminate = selected > 0 && selected < members.length;
        });
    }
    function hopCredentialStatus(authType, status, available) {
        if (authType === 'key') return 'sshKey';
        if (status === 'ready' || available === true) return 'storedUnverified';
        if (status === 'changed') return 'credentialChanged';
        return 'missingPassword';
    }
    function targetCredentialStatus(profile) {
        if (!profile.supported) return 'unsupported';
        const own = hopCredentialStatus(profile.auth_type, profile.credential_status, profile.credential_available);
        if (!profile.route_id || ['missingPassword', 'credentialChanged'].includes(own)) return own;
        // A run needs both hops; name the jump host when only its password is missing.
        const route = hopCredentialStatus(profile.route_auth_type, profile.route_credential_status);
        return route === 'missingPassword' ? 'jumpPasswordMissing' : route === 'credentialChanged' ? 'jumpCredentialChanged' : own;
    }

    function openCredential(profileId) {
        window.dispatchEvent(new CustomEvent('webssh:credentials', {detail:{resourceId:profileId}}));
    }
    function renderTargets() {
        const previous = selectedTargets();
        $('targetHosts').replaceChildren(); $('targetGroups').replaceChildren();
        const groupNames = [...new Set(model.profiles.map(profile => profile.group).filter(Boolean))];
        groupNames.forEach(group => {
            const members = model.profiles.filter(profile => profile.group === group);
            const label = node('label', undefined, 'automation-check');
            const input = node('input'); input.type = 'checkbox'; input.value = group;
            const support = window.AutomationTools.groupSupport(members);
            input.disabled = support.unsupported > 0; input.checked = !input.disabled && previous.groups.includes(group);
            const note = {none: '', some: ` · ${tr('groupUnsupported', {count: support.unsupported})}`, all: ` · ${tr('unsupported')}`}[support.label];
            label.append(input, node('span', `${group} (${members.length})${note}`));
            input.addEventListener('change', updateTargetCount); $('targetGroups').append(label);
        });
        model.profiles.forEach(profile => {
            const row = node('div', undefined, 'automation-host');
            row.dataset.search = `${profile.name} ${profile.host} ${profile.group || ''}`.toLowerCase();
            const input = node('input'); input.type = 'checkbox'; input.value = profile.id;
            input.id = `target-${profile.id}`; input.disabled = !profile.supported; input.checked = !input.disabled && previous.ids.includes(profile.id);
            const label = node('label'); label.htmlFor = input.id;
            label.append(node('strong', profile.name || profile.host), node('small', `${profile.username}@${profile.host}:${profile.port || 22}${profile.via ? ` · ${tr('viaJump', {name: profile.via})}` : ''}${profile.group ? ` · ${profile.group}` : ''}${profile.runs_webssh === true ? ` · ${tr('selfHostBadge')}` : ''}`));
            const marker = node('span', 'dns', 'material-icons automation-host-icon'); marker.setAttribute('aria-hidden', 'true');
            const statusKey = targetCredentialStatus(profile);
            const status = node('span', profile.socks_proxy_id ? window.i18n.t('connection.socksProxyAutomation') : tr(statusKey), 'automation-state'); status.dataset.credentialStatus = profile.id;
            label.append(status); row.append(input, marker, label);
            const jumpCredential = ['jumpPasswordMissing', 'jumpCredentialChanged'].includes(statusKey);
            if (profile.supported && (profile.auth_type !== 'key' || jumpCredential)) {
                const resourceId = jumpCredential ? profile.route_id : profile.id;
                const button = iconButton('key', tr(['credentialChanged', 'jumpCredentialChanged'].includes(statusKey) ? 'replacePassword' : 'credentials'), () => openCredential(resourceId));
                button.dataset.credentialAction = profile.id; row.append(button);
            }
            input.addEventListener('change', updateTargetCount); $('targetHosts').append(row);
        });
        $('noHosts').hidden = model.profiles.length > 0;
        filterTargets();
        updateTargetCount();
    }
    async function loadState({initial = false} = {}) {
        const generation = authorizationGeneration;
        const sequence = ++stateRequestSequence;
        const result = await api('/api/automation/state');
        if (generation !== authorizationGeneration || sequence !== stateRequestSequence) return;
        availability(true);
        const targetsChanged = JSON.stringify(model.profiles) !== JSON.stringify(result.profiles);
        const booksChanged = JSON.stringify(model.runbooks) !== JSON.stringify(result.runbooks);
        model = {...result, runbooks: result.runbooks || []};
        lastStateRefresh = Date.now();
        if (initial || targetsChanged) renderTargets();
        if (initial) edit();
        if (initial || booksChanged || targetsChanged) { renderBooks(); renderDetail(); renderSchedules(); }
    }
    function settlePrompt(value) {
        $('promptInput').value = '';
        $('automationPrompt').close();
        const resolve = promptResolve; promptResolve = null;
        if (resolve) resolve(value);
    }
    function question(title, hint, {secret = false, choices = null, confirm = false, numeric = false, initialValue = '', allowEmpty = false, submitLabel = tr('continue'), danger = false} = {}) {
        if (promptResolve) settlePrompt(null);
        $('promptTitle').textContent = title; $('promptHint').textContent = hint;
        $('promptInput').value = initialValue; $('promptInput').hidden = Boolean(choices) || confirm;
        $('promptInput').required = !choices && !confirm && !allowEmpty;
        $('promptInput').type = secret ? 'password' : 'text';
        $('promptInput').inputMode = numeric ? 'numeric' : 'text';
        $('promptLabel').textContent = title; $('promptLabel').hidden = Boolean(choices) || confirm;
        $('promptSelect').hidden = !choices; $('promptSelectLabel').hidden = !choices; $('promptSelectLabel').textContent = title;
        $('promptSelect').replaceChildren();
        if (choices) choices.forEach(method => {
            const option = node('option', typeof method === 'object' ? method.label : tr(`method.${method}`)); option.value = typeof method === 'object' ? method.value : method; $('promptSelect').append(option);
        });
        const submit = $('promptForm').querySelector('button[type="submit"]');
        submit.textContent = submitLabel; submit.disabled = false;
        submit.classList.toggle('btn-danger', danger); submit.classList.toggle('btn-primary', !danger);
        $('automationPrompt').showModal();
        (choices ? $('promptSelect') : confirm ? $('promptCancel') : $('promptInput')).focus();
        return new Promise(resolve => { promptResolve = resolve; });
    }
    async function authorize(actionName, token, generation = authorizationGeneration) {
        assertAuthorizationCurrent(generation);
        const context = {controller: new AbortController(), popup: null};
        currentAuthorization = context;
        const guarded = callback => async (...args) => {
            assertAuthorizationCurrent(generation);
            const result = await callback(...args);
            assertAuthorizationCurrent(generation);
            return result;
        };
        const stepUp = window.WebSSHSecurityUI.createAccountStepUpClient({api: guarded(api),
        chooseMethod: guarded(methods => question(tr('authMethod'), tr('authHint'), {choices: methods})),
        requestSecret: guarded((method, message) => question(tr(method === 'totp' ? 'authCode' : method === 'bootstrap' ? 'bootstrapCode' : 'accountPassword'), message || tr('authHint'), {secret: true, numeric: method === 'totp'})),
        getPasskeyAssertion: guarded(options => navigator.credentials.get({signal: context.controller.signal,
            publicKey: window.WebSSHSecurityUI.decodeAssertionOptions(options)})),
        openAuthorization: url => {
            assertAuthorizationCurrent(generation);
            const popup = window.WebSSHSecurityUI.openAuthorizationWindow(url, 'webssh-automation-auth');
            if (!popup) throw new Error(tr('popupHint'));
            context.popup = popup;
        }
        });
        try {
            const grant = await stepUp.authorize(actionName, token);
            assertAuthorizationCurrent(generation);
            if (!grant) throw new DOMException('Cancelled', 'AbortError');
            return stepUp.header(grant);
        } finally {
            context.popup?.close();
            if (currentAuthorization === context) currentAuthorization = null;
        }
    }
    function reviewContext(scheduled = false) {
        const selected = selectedTargets();
        return JSON.stringify({revision:editRevision, tab:selectedTab,
            view:window.primaryWorkspaceController?.getActiveView(), when:$('auto-runbooks').dataset.when,
            targets:selected.ids, groups:selected.groups,
            ...(scheduled ? {schedule:editingScheduleId, cron:$('scheduleCron').value, timezone:$('scheduleTimezone').value} : {})});
    }
    function assertReviewCurrent(context, scheduled = false) {
        if (context !== reviewContext(scheduled)) throw new Error(tr('reviewChanged'));
    }
    async function review() {
        const generation = authorizationGeneration;
        const context = reviewContext();
        if (!selectedTargets().targets.length) { showSection('targets'); throw new Error(tr('error.invalid_targets')); }
        const book = await saveBook();
        assertAuthorizationCurrent(generation);
        assertReviewCurrent(context);
        const selected = selectedTargets();
        const result = await api('/api/automation/preview', {method: 'POST', body: {runbook_id: book.id, profile_ids: selected.ids, groups: selected.groups}});
        assertAuthorizationCurrent(generation);
        assertReviewCurrent(context);
        showRunPreview(result);
    }
    // What is approved fits on one screen: hosts, commands and what cannot be undone. The rest opens on request.
    function reviewContent(content, review, {lines = [], notice, more}) {
        const disclosure = (className, ...summary) => {
            const element = node('details', undefined, className), head = node('summary');
            head.append(...summary); element.append(head);
            return element;
        };
        const hosts = node('ul');
        review.targets.forEach(target => hosts.append(node('li', `${target.name} · ${target.username}@${target.host}:${target.port || 22}` + (target.runs_webssh === true ? ` · ${tr('selfHostBadge')}` : ''))));
        const hostList = disclosure('automation-review-hosts', node('span', tr('hostCount', {count: review.targets.length})), node('small', hostNames(review.targets)));
        hostList.open = review.targets.length <= 3;
        hostList.append(hosts);
        const steps = review.runbook.steps.map((step, index) => {
            const element = disclosure('automation-review-step', node('span', `${index + 1}. ${step.name}`), node('code', (step.sudo ? 'sudo -n ' : '') + step.command));
            element.append(node('pre', (step.sudo ? 'sudo -n ' : '') + step.command), node('p', `${tr('timeout')}: ${step.timeout}`, 'automation-hint'));
            return element;
        });
        const details = disclosure('automation-review-more', node('span', tr('reviewMore')));
        appendHostOrder(details, review);
        [tr(review.runbook.stop_on_error === false ? 'continueOnError' : 'stopOnError'), ...more, tr('resultsHint')].forEach(text => details.append(node('p', text, 'automation-hint')));
        content.replaceChildren(node('h3', review.runbook.name), ...lines.map(line => node('p', line, 'automation-review-line')), hostList, ...steps);
        appendSelfHostWarning(content, review);
        content.append(node('p', notice, 'automation-review-notice'), details);
    }
    function showRunPreview(result, chooseHosts = null) {
        preview = result;
        reviewContent($('automationPreviewContent'), preview, {notice: tr('runNoUndo'), more: [tr('previewWarning')]});
        $('runConfirmationLabel').textContent = tr('typeCount', {count: preview.confirmation});
        $('runConfirmation').value = ''; $('automationPreviewError').hidden = true;
        $('changeRunHosts').hidden = !chooseHosts;
        $('changeRunHosts').onclick = chooseHosts && (() => { $('runPreview').close(); preview = null; chooseHosts(); });
        $('runPreview').showModal(); $('runConfirmation').focus();
    }
    // Preserve disclosure, focus, selection and output scroll during polling.
    function runPart(parent, key, tag, className) {
        let child = [...parent.children].find(item => item.dataset.resultKey === key);
        if (!child) { child = node(tag, undefined, className); child.dataset.resultKey = key; parent.append(child); }
        return child;
    }
    function runText(parent, key, tag, text, className) {
        const child = runPart(parent, key, tag, className);
        if (child.textContent !== text) child.textContent = text;
        return child;
    }
    const diagnosticReasons = new Set(['nonzero_exit','timeout','cancelled','output_limit','channel_lost','acknowledgement_lost','dispatch_failed','run_interrupted']);
    // How many hosts work at the same time, as the server runs them. With stop on error the first host runs alone (the canary).
    function appendHostOrder(content, review) {
        const {key, count} = window.AutomationTools.hostOrder(review);
        const order = node('p', tr(key, {count}), 'automation-warning automation-host-order');
        order.setAttribute('role', 'note');
        content.append(order);
    }
    // A target that runs WebSSH itself runs last and alone; the review names it and says what a restart of WebSSH does to its steps.
    function appendSelfHostWarning(content, review) {
        const own = review.targets.filter(target => target.runs_webssh === true);
        if (!own.length) return;
        const names = own.map(target => target.name || target.host).join(', ');
        const text = tr('selfHostWarning', {names}) + ' ' + tr(review.detached_steps === true ? 'selfHostDetached' : 'selfHostAttached');
        const warning = node('p', text, 'automation-warning automation-self-host-warning');
        warning.setAttribute('role', 'note');
        content.append(warning);
    }
    const runIcons = {succeeded:'check_circle', failed:'error', unknown:'help', running:'sync', queued:'schedule', cancelled:'cancel', skipped:'remove_circle_outline'};
    const runIcon = state => runIcons[state] || 'radio_button_unchecked';
    const runFilters = {attention:['failed','unknown'], running:['queued','running'], succeeded:['succeeded'], cancelled:['cancelled']};
    const stepState = step => step.status === 'succeeded' && step.exit_code !== 0 ? 'unknown' : step.status;
    // The run on display: its step follows the work until a person picks one.
    let shownRun = null, runFilter = '';
    function duration(seconds) {
        return seconds < 60 ? tr('durationSeconds', {seconds}) : tr('durationMinutes', {minutes: Math.floor(seconds / 60), seconds: Math.round(seconds % 60)});
    }
    function runDuration(run) {
        if (!run.finished_at) return '';
        const seconds = Math.max(0, Math.round((Date.parse(run.finished_at) - Date.parse(run.created_at)) / 1000));
        return Number.isFinite(seconds) ? duration(seconds) : '';
    }
    async function deleteRun(run) {
        if (await question(tr('deleteRun'), run.name + '\n\n' + tr('deleteRunHint'), {confirm:true, submitLabel:tr('delete'), danger:true}) !== '') return;
        await api('/api/automation/runs/' + encodeURIComponent(run.id), {method:'DELETE'});
        notify(tr('runDeleted')); await loadRuns();
    }
    async function clearRuns() {
        const finished = knownRuns.filter(window.AutomationTools.canDeleteRun).length;
        if (!finished) { notify(tr('noFinishedRuns')); return; }
        if (await question(tr('clearRuns'), tr('clearRunsHint', {count: finished}), {confirm:true, submitLabel:tr('delete'), danger:true}) !== '') return;
        const result = await api('/api/automation/runs/clear', {method:'POST', body:{}});
        notify(tr('runsDeleted', {count: result.deleted})); await loadRuns();
    }
    let runsRequest = 0;
    async function loadRuns() {
        const request = ++runsRequest;
        lastRunsRefresh = Date.now();
        let result;
        // The tag only counts while the history it belongs to is still shown.
        const tag = historySignature ? historyTag : '';
        let receivedTag = '';
        try {
            result = await api('/api/automation/runs', {
                ...(tag ? {headers: {'If-None-Match': tag}} : {}),
                onTag: value => { receivedTag = value; },
            });
        } catch (error) {
            if (request === runsRequest) {
                if (['disabled','authentication_required'].includes(error.code)) { runsEnabled=false; knownRuns=[]; historySignature=''; }
                setRunsStale(true);
            }
            throw error;
        }
        if (request !== runsRequest) return;
        runsLoaded = true;
        runsEnabled = true;
        setRunsStale(false);
        if (result === null) return;
        historyTag = receivedTag;
        const signature = JSON.stringify(result.runs);
        if (signature === historySignature) return;
        historySignature = signature;
        knownRuns = result.runs; renderBooks(); renderDetail(); renderSchedules();
        publishRunSnapshot();
        renderRuns(); renderRun(); filterRuns();
    }
    function dayLabel(value) {
        const day = new Date(value), today = new Date(), language = window.i18n.getLanguage();
        const days = Math.round((new Date(day).setHours(0, 0, 0, 0) - today.setHours(0, 0, 0, 0)) / 86400000);
        const text = Math.abs(days) < 2 ? new Intl.RelativeTimeFormat(language, {numeric:'auto'}).format(days, 'day')
            : new Intl.DateTimeFormat(language, {weekday:'long', day:'numeric', month:'long', year:'numeric'}).format(day);
        return text.charAt(0).toLocaleUpperCase(language) + text.slice(1);
    }
    function emptyRuns(history) {
        const empty = runPart(history, 'empty', 'div', 'automation-results-empty');
        runText(empty, 'icon', 'span', 'history', 'material-icons').setAttribute('aria-hidden', 'true');
        runText(empty, 'title', 'h3', tr('noResultsTitle'));
        runText(empty, 'hint', 'p', tr('noRuns'), 'automation-hint');
        const browse = runText(empty, 'browse', 'button', tr('browseWorkflows'), 'btn btn-secondary');
        browse.type = 'button'; browse.onclick = () => tab('library');
        return empty;
    }
    // One line per run; the bars show its steps, grouped by host.
    function runRow(history, run) {
        const row = runPart(history, run.id, 'button', 'automation-run');
        if (!row.dataset.runId) {
            row.type = 'button'; row.dataset.runId = run.id; row.setAttribute('aria-controls', 'runDetail');
            row.addEventListener('click', () => showRun(run.id));
        }
        row.dataset.state = run.status;
        runText(row, 'icon', 'span', runIcon(run.status), 'material-icons automation-run-badge').setAttribute('aria-hidden', 'true');
        const heading = runPart(row, 'heading', 'span', 'automation-run-heading');
        runText(heading, 'name', 'strong', run.name);
        runText(heading, 'meta', 'span', [tr(run.schedule_id ? 'scheduledRun' : 'manualRun'), hostNames(run.targets)].filter(Boolean).join(' · '), 'automation-run-meta');
        const progress = runPart(row, 'progress', 'span', 'automation-run-progress');
        progress.setAttribute('aria-hidden', 'true');
        // Many hosts or steps: one bar per host.
        const perStep = run.targets.reduce((sum, target) => sum + target.steps.length, 0) <= 24;
        progress.replaceChildren(...run.targets.slice(0, 24).map(target => {
            const host = node('span');
            host.title = `${target.name}: ${tr(`state.${target.status}`)}`;
            (perStep && target.steps.length ? target.steps.map(stepState) : [target.status]).forEach(state => {
                const bar = node('i'); bar.dataset.state = state; host.append(bar);
            });
            return host;
        }));
        runText(row, 'status', 'span', tr(`state.${run.status}`), 'automation-run-status');
        runText(row, 'duration', 'span', runDuration(run), 'automation-run-duration');
        const date = new Date(run.created_at), language = window.i18n.getLanguage();
        const time = runText(row, 'date', 'time', date.toLocaleTimeString(language, {hour:'2-digit', minute:'2-digit'}));
        time.dateTime = run.created_at; time.title = date.toLocaleString(language);
        return row;
    }
    function renderRuns() {
        const history = $('runHistory'), entries = [];
        let day = '';
        knownRuns.forEach(run => {
            const key = 'day-' + new Date(run.created_at).toDateString();
            if (key !== day) { day = key; entries.push(runText(history, key, 'h3', dayLabel(run.created_at), 'automation-run-day')); }
            entries.push(runRow(history, run));
        });
        if (!entries.length) entries.push(emptyRuns(history));
        [...history.children].forEach(child => { if (!entries.includes(child)) child.remove(); });
        entries.forEach((entry, index) => { if (history.children[index] !== entry) history.insertBefore(entry, history.children[index] || null); });
        $('clearRuns').disabled = !knownRuns.some(window.AutomationTools.canDeleteRun);
    }
    function showRun(runId, targetIndex = -1) {
        shownRun = {id: runId, only: targetIndex};
        renderRun();
        $('runDetail').scrollTop = 0;
        const row = [...$('runHistory').children].find(item => item.dataset.runId === runId);
        row?.scrollIntoView({block:'nearest'});
        // On a narrow screen the run takes the place of the list.
        if (!row?.getClientRects().length) $('runDetail').focus();
    }
    function closeRun() {
        const id = shownRun?.id;
        shownRun = null; renderRun();
        [...$('runHistory').children].find(item => item.dataset.runId === id)?.focus();
    }
    // Shows the step at work, otherwise the one that failed, and stays with a step a person picked.
    function followRun(run) {
        if (shownRun.picked) return;
        const places = run.targets.flatMap((target, host) => target.steps.map((step, index) => ({host, index, state: stepState(step)})))
            .filter(place => shownRun.only < 0 || place.host === shownRun.only);
        const same = place => place.host === shownRun.host;
        const wanted = ['running', 'failed', 'unknown'].map(state => places.find(place => place.state === state && same(place)) || places.find(place => place.state === state)).find(Boolean)
            || places.find(place => same(place) && place.index === shownRun.index) || places[0];
        shownRun.host = wanted?.host ?? 0; shownRun.index = wanted?.index ?? 0;
    }
    function pick(place) {
        Object.assign(shownRun, {compare:false, picked:true}, place);
        renderRun();
        if (window.matchMedia('(max-width: 800px)').matches) $('runDetail').querySelector('.automation-run-output')?.scrollIntoView({block:'nearest'});
    }
    function renderRun() {
        const run = knownRuns.find(item => item.id === shownRun?.id), detail = $('runDetail');
        $('runsLayout').classList.toggle('has-run', Boolean(run));
        detail.hidden = !run;
        document.querySelectorAll('#runHistory > .automation-run').forEach(row => {
            if (row.dataset.runId === run?.id) row.setAttribute('aria-current', 'true'); else row.removeAttribute('aria-current');
        });
        if (!run) { shownRun = null; detail.replaceChildren(); delete detail.dataset.runId; return; }
        if (detail.dataset.runId !== run.id || detail.lang !== window.i18n.getLanguage()) {
            detail.dataset.runId = run.id; detail.lang = window.i18n.getLanguage();
            detail.replaceChildren(window.DetailView.closeButton(closeRun));
        }
        followRun(run);
        renderRunHeading(detail, run);
        const active = window.AutomationTools.isRunActive(run);
        const comparison = run.targets.length > 1 && !active ? window.AutomationTools.compareRun(run) : null;
        if (!comparison) shownRun.compare = false;
        const body = runPart(detail, 'body', 'div', 'automation-run-body');
        renderRunSteps(runPart(body, 'steps', 'nav', 'automation-run-steps'), run, comparison);
        const place = shownRun.compare ? 'compare' : `${shownRun.host}-${shownRun.index}`;
        const output = runPart(body, 'output', 'section', 'automation-run-output');
        if (output.dataset.place !== place) { output.dataset.place = place; output.replaceChildren(); }
        if (shownRun.compare) renderComparison(output, comparison);
        else renderOutput(output, run);
    }
    function renderRunHeading(detail, run) {
        const heading = runPart(detail, 'heading', 'header', 'automation-run-header');
        heading.dataset.state = run.status;
        const active = window.AutomationTools.isRunActive(run);
        const title = runPart(heading, 'title', 'div', 'automation-run-title');
        runText(title, 'name', 'h3', run.name).id = 'runDetailTitle';
        runText(title, 'status', 'span', tr(`state.${run.status}`), 'automation-run-status');
        const steps = run.targets.flatMap(target => target.steps);
        runText(heading, 'meta', 'p', [tr(run.schedule_id ? 'scheduledRun' : 'manualRun'), new Date(run.created_at).toLocaleString(window.i18n.getLanguage()), runDuration(run),
            tr('runTotals', {hosts: run.targets.length, confirmed: steps.filter(step => step.status === 'succeeded' && step.exit_code === 0).length, total: steps.length})].filter(Boolean).join(' · '), 'automation-run-meta');
        const actions = runPart(heading, 'actions', 'div', 'automation-run-actions');
        // After a restart of WebSSH, a step may still run on its host; the server says so while it holds an open job not stopped yet.
        const onHost = run.stoppable === true;
        // A stop that has not reached the host yet can be sent again, for example once its host key or password is fixed.
        const stopping = run.stopping === true;
        const button = (key, label, callback, className) => {
            const element = runText(actions, key, 'button', label, className);
            element.type = 'button'; element.onclick = () => action(callback);
            return element;
        };
        button('cancel', tr('cancelRun'), async () => {
            await api('/api/automation/runs/' + encodeURIComponent(run.id) + '/cancel', {method:'POST',body:{}});
            notify(tr('cancellationRequested')); await loadRuns();
        }, 'btn btn-secondary').hidden = !active && !onHost && !stopping;
        const book = model.runbooks.find(item => item.id === run.runbook_id);
        const hosts = model.profiles.filter(profile => run.targets.some(target => target.id === profile.id));
        button('again', tr('runAgain'), () => runNow(book, hosts), 'btn btn-secondary').hidden = active || !book || !hosts.length;
        ['json','csv'].forEach(format => {
            const link = runText(actions, format, 'a', tr('exportRun', {format: format.toUpperCase()}), 'automation-text-button');
            link.href = (document.querySelector('meta[name="app-root"]')?.content || '').replace(/\/$/, '') + '/api/automation/runs/' + encodeURIComponent(run.id) + '/export?format=' + format;
            link.setAttribute('download', 'workflow-run.' + format);
        });
        button('delete', tr('deleteRun'), () => deleteRun(run), 'automation-text-button danger automation-run-delete').hidden = !window.AutomationTools.canDeleteRun(run);
        // Such a run is deleted only after Stop: deleted, the step would run on unseen and could no longer be stopped.
        runText(heading, 'onHost', 'p', tr('runOnHostHint'), 'automation-hint').hidden = active || !onHost;
        runText(heading, 'stopping', 'p', tr('runStoppingHint'), 'automation-hint').hidden = active || onHost || !stopping;
    }
    function renderRunSteps(nav, run, comparison) {
        nav.setAttribute('aria-label', tr('runSteps'));
        const entry = (parent, key, state, icon, text, aside, current, callback) => {
            const button = runPart(parent, key, 'button', 'automation-run-step');
            button.type = 'button'; button.dataset.state = state; button.onclick = callback;
            if (current) button.setAttribute('aria-current', 'true'); else button.removeAttribute('aria-current');
            runText(button, 'icon', 'span', icon, 'material-icons').setAttribute('aria-hidden', 'true');
            runText(button, 'name', 'span', text, 'automation-run-step-name');
            runText(button, 'status', 'span', tr(`state.${state}`), 'automation-sr-only');
            runText(button, 'duration', 'span', aside, 'automation-run-duration');
            return button;
        };
        // Identical results across hosts, grouped per step; differences stand out.
        const compare = runPart(nav, 'compare', 'div', 'automation-run-compare-entry');
        compare.hidden = !comparison;
        if (comparison) {
            const differing = comparison.steps.filter(step => !step.uniform).length;
            entry(compare, 'open', differing ? 'unknown' : 'succeeded', 'compare_arrows', tr(!differing ? 'compareUniform' : differing === 1 ? 'compareDiffersOne' : 'compareDiffers', {count: differing}), '',
                shownRun.compare, () => pick({compare:true})).querySelector('.automation-sr-only').hidden = true;
        }
        run.targets.forEach((target, host) => {
            const section = runPart(nav, 'target-' + host, 'section', 'automation-run-target');
            section.dataset.state = target.status;
            const title = runPart(section, 'title', 'h4', 'automation-run-target-title');
            runText(title, 'name', 'span', target.name, 'automation-run-target-name');
            runText(title, 'status', 'span', tr(`state.${target.status}`), 'automation-state').dataset.state = target.status;
            runText(title, 'address', 'span', target.username + '@' + target.host, 'automation-run-target-address');
            const waiting = target.waiting_for_session === true && !target.reason;
            const notice = window.AutomationTools.targetNotice(target, errors).map(key => tr(key)).join(' ');
            runText(section, 'reason', 'p', waiting ? tr('waitingForSession') : notice, 'automation-hint').hidden = !notice && !waiting;
            target.steps.forEach((step, index) => {
                const state = stepState(step);
                entry(section, 'step-' + index, state, runIcon(state), step.name, Number.isFinite(step.duration) ? duration(step.duration) : '',
                    !shownRun.compare && shownRun.host === host && shownRun.index === index, () => pick({host, index}));
            });
        });
    }
    function renderOutput(output, run) {
        const target = run.targets[shownRun.host], step = target?.steps[shownRun.index];
        if (!step) return;
        const state = stepState(step);
        output.dataset.state = state;
        output.setAttribute('aria-label', `${target.name}: ${step.name}`);
        const title = runPart(output, 'title', 'h4', 'automation-run-output-title');
        runText(title, 'name', 'span', step.name);
        runText(title, 'host', 'span', target.name, 'automation-run-target-address');
        runText(title, 'status', 'span', tr(`state.${state}`), 'automation-state').dataset.state = state;
        runText(output, 'metrics', 'p', tr('stepMetrics', {exit:step.exit_code ?? '—', duration:step.duration ?? '—'}), 'automation-run-metrics');
        const specificReason = window.AutomationGuidance?.resultHint(step);
        // A detached step that the host ended has a known end, unlike one that lost its session.
        const hostEnded = ['systemd','systemd-user','setsid'].includes(step.execution) && ['failed','cancelled'].includes(step.status) && ['timeout','cancelled'].includes(step.reason);
        const reason = specificReason ? tr(specificReason) : hostEnded ? tr(`diagnostic.${step.reason}Ended`) : diagnosticReasons.has(step.reason) ? tr(`diagnostic.${step.reason}`) : tr('diagnostic.unconfirmed');
        const open = ['queued','running'].includes(state);
        runText(output, 'reason', 'p', reason, 'automation-hint').hidden = state === 'succeeded' || (open && !step.reason);
        const captured = typeof step.stdout === 'string' && typeof step.stderr === 'string';
        runText(output, 'legacy', 'p', tr('diagnostic.legacy'), 'automation-hint').hidden = captured;
        runText(output, 'truncated', 'p', tr('diagnostic.truncated'), 'automation-warning').hidden = !step.output_truncated;
        runText(output, 'recovered', 'p', tr('diagnostic.recovered'), 'automation-hint automation-run-recovered').hidden = step.recovered !== true;
        runText(output, 'attached', 'p', tr('diagnostic.attached'), 'automation-hint').hidden = step.execution !== 'attached';
        // An empty stream is named only when the step wrote nothing at all.
        ['stdout','stderr'].forEach(stream => {
            const section = runPart(output, stream, 'section', 'automation-output-stream');
            section.hidden = !captured || (!step[stream] && (stream === 'stderr' || Boolean(step.stderr)));
            const bar = runPart(section, 'bar', 'div', 'automation-output-bar');
            runText(bar, 'label', 'h5', stream);
            const copy = runText(bar, 'copy', 'button', tr('copyOutput'), 'automation-text-button');
            copy.type = 'button'; copy.hidden = !step[stream]; copy.onclick = () => window.DetailView.copy(step[stream]);
            const pre = runText(section, 'text', 'pre', captured ? step[stream] || tr(open ? 'diagnostic.pending' : 'diagnostic.empty') : '');
            pre.tabIndex = 0; pre.setAttribute('aria-label', step.name + ': ' + stream);
        });
    }
    function renderComparison(output, result) {
        const comparison = runPart(output, 'compare', 'div', 'automation-run-compare');
        delete output.dataset.state;
        const differing = result.steps.filter(step => !step.uniform).length;
        output.setAttribute('aria-label', tr('compareHosts'));
        runText(comparison, 'title', 'h4', tr('compareHosts'), 'automation-run-output-title');
        // Long workflows: show only the steps that differ, unless all agree.
        const filter = runPart(comparison, 'filter', 'label', 'automation-check automation-compare-filter');
        if (!filter.firstChild) {
            const toggle = node('input'); toggle.type = 'checkbox'; toggle.checked = true;
            toggle.addEventListener('change', () => { comparison.dataset.onlyDiffering = String(toggle.checked); });
            filter.append(toggle, node('span', tr('compareOnlyDiffering')));
            comparison.dataset.onlyDiffering = 'true';
        }
        filter.hidden = !differing || differing === result.steps.length;
        comparison.dataset.filterActive = String(!filter.hidden);
        const steps = runPart(comparison, 'steps', 'div', 'automation-compare-steps');
        const text = value => value.length > 2000 ? value.slice(0, 2000) + '…' : value;
        steps.replaceChildren(...result.steps.map(step => {
            const section = node('section', undefined, 'automation-compare-step');
            section.dataset.uniform = String(step.uniform);
            section.append(node('h5', step.name));
            step.groups.forEach(group => {
                const entry = node('div', undefined, 'automation-compare-group');
                entry.dataset.state = group.status;
                entry.append(node('p', tr(group.hosts.length === 1 ? 'compareGroupOne' : 'compareGroup', {count: group.hosts.length, hosts: group.hosts.join(', '),
                    exit: group.exitCode ?? '—', state: tr(`state.${group.status}`)}), 'automation-compare-hosts'));
                if (group.output !== null) {
                    const pre = node('pre', text(group.output) || tr('diagnostic.empty'));
                    pre.tabIndex = 0;
                    entry.append(pre);
                }
                if (group.errors) {
                    const errors = node('pre', text(group.errors), 'automation-compare-stderr');
                    errors.tabIndex = 0; errors.setAttribute('aria-label', 'stderr');
                    entry.append(errors);
                }
                if (group.truncated) entry.append(node('p', tr('diagnostic.truncated'), 'automation-warning'));
                section.append(entry);
            });
            return section;
        }));
    }
    function setRunsStale(value) {
        runsStale = value;
        publishRunSnapshot();
    }
    function openRun(runId, targetProfileId) {
        return action(async()=>{
            window.primaryWorkspaceController?.open('automation',$('automationNativeView'));
            $('runSearch').value=''; runFilter=''; tab('runs'); await loadRuns(); filterRuns();
            const run=knownRuns.find(item=>item.id===runId);
            if (!run) {notify(tr('runUnavailable'),true);return;}
            showRun(runId, targetProfileId ? run.targets.findIndex(target=>target.id===targetProfileId) : -1);
            $('runDetail').focus({preventScroll:true});
        });
    }
    function filterRuns() {
        const query = $('runSearch').value.trim().toLocaleLowerCase();
        const counts = Object.fromEntries(Object.entries(runFilters).map(([name, states]) => [name, knownRuns.filter(run => states.includes(run.status)).length]));
        if (runFilter && !counts[runFilter]) runFilter = '';
        document.querySelectorAll('#runStatusFilter button').forEach(button => {
            const name = button.dataset.runStatus;
            button.hidden = Boolean(name) && !counts[name];
            button.setAttribute('aria-pressed', String(name === runFilter));
            button.querySelector('small').textContent = name ? counts[name] : knownRuns.length;
        });
        let matches = 0, day = null;
        for (const item of $('runHistory').children) {
            if (item.matches('.automation-run-day')) { day = item; day.hidden = true; continue; }
            const run = knownRuns.find(entry => entry.id === item.dataset.runId);
            if (!run) continue;
            const names = [run.name, ...run.targets.map(target => target.name + ' ' + target.host)].join(' ').toLocaleLowerCase();
            item.hidden = Boolean(runFilter && !runFilters[runFilter].includes(run.status)) || !names.includes(query);
            if (!item.hidden) { matches++; if (day) day.hidden = false; }
        }
        $('runFilterEmpty').hidden = !knownRuns.length || matches > 0;
    }
    $('runSearch').addEventListener('input', filterRuns);
    document.querySelectorAll('#runStatusFilter button').forEach(button => button.addEventListener('click', () => { runFilter = button.dataset.runStatus; filterRuns(); }));
    $('runsLayout').addEventListener('keydown', event => { if (event.key === 'Escape' && shownRun) { event.preventDefault(); closeRun(); } });
    let schedulePreview = null;
    let editingScheduleId = null;
    const scheduleTime = (value, timezone) => {
        try { return new Intl.DateTimeFormat(document.documentElement.lang, {dateStyle:'medium',timeStyle:'short',timeZone:timezone || undefined}).format(new Date(value)); }
        catch { return String(value || '—'); }
    };
    function scheduleDescription(schedule) {
        const pattern = scheduleBuilder.parse(schedule.cron);
        return (pattern.frequency === 'custom' ? schedule.cron : tr(`summary.${pattern.frequency}`, {...pattern, day: tr(`weekday.${pattern.weekday}`)})) + ' · ' + schedule.timezone;
    }
    function updateScheduleBuilder({preserveCron = false} = {}) {
        if (!$('scheduleFrequency')) return;
        const frequency = $('scheduleFrequency').value;
        const fields = {Time: !['hourly','custom'].includes(frequency), Minute: frequency === 'hourly', Weekday: frequency === 'weekly', Monthday: frequency === 'monthly', Custom: frequency === 'custom'};
        Object.entries(fields).forEach(([name, visible]) => {
            $(`schedule${name}Field`).hidden = !visible;
            $(`schedule${name}Field`).querySelectorAll('input,select').forEach(input => { input.disabled = !visible; });
        });
        const options = {frequency, time:$('scheduleTime').value, minute:$('scheduleMinute').value, weekday:$('scheduleWeekday').value, monthday:$('scheduleMonthday').value, custom:$('scheduleCron').value};
        const cron = scheduleBuilder.cron(options);
        if (!preserveCron && cron !== null) $('scheduleCron').value = cron;
        let summary = '';
        if (cron !== null) summary = tr(`summary.${frequency}`, {...options, day: tr(`weekday.${options.weekday}`), cron:options.custom});
        $('scheduleSummary').textContent = summary ? summary + ' · ' + $('scheduleTimezone').value : tr('scheduleChooseTime');
        updateSummary();
    }
    function setScheduleBuilder(expression) {
        const values = scheduleBuilder.parse(expression);
        $('scheduleFrequency').value = values.frequency;
        $('scheduleTime').value = values.time && /^\d{2}:\d{2}$/.test(values.time) ? values.time : '09:00';
        $('scheduleMinute').value = values.frequency === 'hourly' ? values.minute : '0';
        $('scheduleWeekday').value = values.frequency === 'weekly' ? values.weekday : '1';
        $('scheduleMonthday').value = values.frequency === 'monthly' ? values.monthday : '1';
        updateScheduleBuilder({preserveCron:true});
    }
    $('scheduleForm')?.addEventListener('input', () => updateScheduleBuilder());
    $('scheduleFrequency')?.addEventListener('change', () => updateScheduleBuilder());
    function setScheduleDraft(schedule) {
        $('scheduleCron').value = schedule?.cron || '0 9 * * 1-5';
        $('scheduleTimezone').value = schedule?.timezone || Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
        setScheduleBuilder($('scheduleCron').value);
    }
    function selectHosts(ids = [], groups = []) {
        document.querySelectorAll('#targetHosts input').forEach(input => { input.checked = !input.disabled && ids.includes(input.value); });
        document.querySelectorAll('#targetGroups input').forEach(input => { input.checked = !input.disabled && groups.includes(input.value); });
        updateTargetCount();
    }
    // Open a saved workflow in the editor, with the hosts and the time of one of its schedules.
    async function openEditor(bookId, {schedule = null, section = null, when = null} = {}) {
        if (!await discardChanges()) return;
        if (!model.runbooks.some(item => item.id === bookId)) await loadState();
        const book = model.runbooks.find(item => item.id === bookId);
        if (!book) throw new Error(tr('scheduleWorkflowDeleted'));
        edit(book);
        if (schedule) {
            selectHosts(schedule.profile_ids, schedule.groups);
            editingScheduleId = schedule.id; setScheduleDraft(schedule); setWhen('schedule');
        } else {
            selectHosts(usualHosts(bookId).map(host => host.id));
            if (when) setWhen(when);
        }
        dirty = false; $('saveState').textContent = '';
        tab('runbooks');
        if (section) showSection(section); else $('runbookName').focus({preventScroll:true});
    }
    let schedulesRequest = 0;
    async function loadSchedules() {
        if (!$('scheduleList')) return;
        const request = ++schedulesRequest;
        const off = () => $('automationApp')?.hidden === true;
        let result;
        try { result = await api('/api/automation/schedules'); } catch (error) {
            // With automation off the notice above says all there is: no HTTPS error and no empty list.
            if (off() && ['disabled', 'https_required'].includes(error.code)) {
                if (request === schedulesRequest && $('auto-schedules')) $('auto-schedules').hidden = true;
                return;
            }
            throw error;
        }
        // An older answer must not bring back a schedule that was just paused or deleted.
        if (request !== schedulesRequest) return;
        knownSchedules = Array.isArray(result.schedules) ? result.schedules : [];
        publishRunSnapshot();
        // While automation is off, existing schedules are listed only so they can be paused or deleted.
        if ($('disabledSchedulesHint')) $('disabledSchedulesHint').hidden = !off();
        if (off() && $('auto-schedules')) $('auto-schedules').hidden = !knownSchedules.length;
        renderSchedules();
        if (!off()) renderDetail();
    }
    // What changed since the approval, as the server found it.
    function scheduleReviewReason(schedule) {
        const reason = ['workflow_changed', 'workflow_deleted', 'host_changed', 'host_deleted', 'key_changed', 'password_changed',
            'account_changed', 'policy_changed'].includes(schedule.review_reason) ? schedule.review_reason
            : ['credential_missing', 'credential_target_changed', 'credentials_disabled'].includes(schedule.review_reason) ? 'password_changed' : 'other';
        const named = schedule.review_host && ['host_changed', 'host_deleted', 'key_changed'].includes(reason);
        return (named ? schedule.review_host + ': ' : '') + tr(`reviewReason.${reason}`);
    }
    async function reviewSchedule() {
        const context = reviewContext(true);
        if (!selectedTargets().targets.length) { showSection('targets'); throw new Error(tr('error.invalid_targets')); }
        const book=await saveBook();
        assertReviewCurrent(context, true);
        const selected=selectedTargets();
        const cron = $('scheduleCron').value.trim(), timezone = $('scheduleTimezone').value.trim();
        await previewSchedule({runbook_id:book.id,profile_ids:selected.ids,groups:selected.groups,cron,timezone,...(editingScheduleId?{schedule_id:editingScheduleId}:{})}, () => assertReviewCurrent(context, true));
    }
    async function previewSchedule(body, assertCurrent = () => {}) {
        const {cron, timezone} = body, generation = authorizationGeneration;
        const result=await api('/api/automation/schedules/preview',{method:'POST',body});
        assertAuthorizationCurrent(generation); assertCurrent();
        schedulePreview=result;
        const pattern = scheduleBuilder.parse(cron), times = schedulePreview.next_runs.map(value => scheduleTime(value, timezone));
        const summary = pattern.frequency === 'custom' ? cron : tr(`summary.${pattern.frequency}`, {...pattern,day:tr(`weekday.${pattern.weekday}`)});
        reviewContent($('scheduleReviewContent'), schedulePreview, {lines: [summary + ' · ' + timezone, ...times.slice(0, 1).map(time => `${tr('nextRun')}: ${time}`)], notice: tr('scheduleUnattended'),
            more: [...(times.length > 1 ? [`${tr('nextRuns')}: ${times.join(' · ')}`] : []), tr('scheduleBoundary'), tr('previewExpires',{minutes:Math.ceil((schedulePreview.expires_in||300)/60)})]});
        $('scheduleConfirmationLabel').textContent=tr('typeCount',{count:schedulePreview.targets.length});$('scheduleConfirmation').value='';$('scheduleReviewError').hidden=true;$('scheduleReview').showModal();
    }
    document.querySelectorAll('[name="automationWhen"]').forEach(input => input.addEventListener('change', () => setWhen(input.value)));
    $('newSchedule').addEventListener('click', () => action(planWorkflow));
    $('refreshSchedules')?.addEventListener('click',()=>action(loadSchedules));
    $('scheduleForm')?.addEventListener('submit',event=>{event.preventDefault();action(reviewSchedule);});
    $('closeScheduleReview')?.addEventListener('click',()=>{if(!busy){$('scheduleReview').close();schedulePreview=null;}});
    $('scheduleReview')?.addEventListener('cancel',event=>{if(busy)event.preventDefault();else schedulePreview=null;});
    $('scheduleStartForm')?.addEventListener('submit',event=>{event.preventDefault();action(async()=>{
        try {
            if(!schedulePreview||$('scheduleConfirmation').value!==schedulePreview.confirmation)throw new Error(tr('error.confirmation_required'));
            $('scheduleReviewError').hidden=true;
            const generation=authorizationGeneration;const intent=schedulePreview.intent;
            const headers=await authorize('automation.schedule',intent,generation);assertAuthorizationCurrent(generation);
            await api('/api/automation/schedules',{method:'POST',headers,body:{intent,confirmation:$('scheduleConfirmation').value}});assertAuthorizationCurrent(generation);
            const bookId=schedulePreview.runbook.id;schedulePreview=null;$('scheduleReview').close();
            // An approval from the list of schedules leaves an unsaved draft alone.
            if(!dirty)edit();
            shownId=bookId;starting=false;tab('schedules');await loadSchedules();notify(tr('scheduleEnabled'));
        }catch(error){if(error.name==='AbortError')return;$('scheduleReviewError').textContent=error.message;$('scheduleReviewError').hidden=false;}
    });});
    document.querySelectorAll('[data-auto-tab]').forEach(button => { button.addEventListener('click', () => {
        // An unsaved draft waits while the schedules or runs are open; leaving the editor for the list asks first.
        if (['runs', 'schedules'].includes(button.dataset.autoTab) || !dirty) tab(button.dataset.autoTab);
        else if (selectedTab !== 'runbooks') tab('runbooks');
        else $('backToWorkflows').click();
    }); });
    $('runbookForm').addEventListener('input', event => { if (!event.target.closest('.automation-source-picker')) changed(); });
    // Enter in the search of the library must not save the workflow.
    $('editorSourceSearch').addEventListener('keydown', event => { if (event.key === 'Enter') event.preventDefault(); });
    $('editorSourceSystem').addEventListener('change', event => { sourceSystem = event.target.value; renderEditorSources(); });
    $('toggleEditorLibrary').addEventListener('click', () => showLibrary($('editorLibrary').hidden));

    $('runbookForm').addEventListener('invalid', event => { const row = event.target.closest('.automation-step'); if (row) selectStep(row); }, true);
    $('runbookForm').addEventListener('submit', event => { event.preventDefault(); action(saveBook); });
    $('addStep').addEventListener('click', () => { if ($('runbookSteps').children.length < 20) { const row = stepElement(); $('runbookSteps').append(row); renumber(); changed(); selectStep(row, true); } });
    $('newRunbook').addEventListener('click', () => { starting = true; renderDetail(); $('workflowStartTitle').focus(); });
    $('closeWorkflowStart').addEventListener('click', () => { starting = false; renderDetail(); $('newRunbook').focus(); });
    async function deleteBook(book) {
        if (!book || (book.id === selectedId && !await discardChanges())) return;
        const schedules = (await workflowSchedules(book.id)).filter(schedule => schedule.enabled || schedule.running);
        const hint = [book.name, tr('deleteRunbookHint')];
        if (schedules.length) hint.push(tr('deleteStopsSchedules') + '\n' + schedules.map(scheduleDescription).join('\n'));
        if (schedules.some(schedule => schedule.running)) hint.push(tr('deleteStopsRun'));
        if (await question(tr('deleteRunbook'), hint.join('\n\n'), {confirm:true, submitLabel:tr('delete'), danger:true}) !== '') return;
        await api(`/api/automation/runbooks/${encodeURIComponent(book.id)}`, {method:'DELETE'});
        model.runbooks = model.runbooks.filter(item => item.id !== book.id);
        if (book.id === selectedId) edit();
        if (schedules.length) await workflowSchedules(book.id);
        shownId = null; tab('library'); $('runbookSearch').focus();
        notify(tr('deleted'));
    }
    $('deleteRunbook').addEventListener('click', () => action(() => deleteBook(model.runbooks.find(book => book.id === selectedId))));
    function filterTargets() {
        const search = $('targetSearch').value.toLowerCase();
        document.querySelectorAll('.automation-host[data-search]').forEach(row => { row.hidden = !row.dataset.search.includes(search); });
    }
    $('backToWorkflows').addEventListener('click', () => action(async () => {
        if (!await discardChanges()) return;
        edit(); tab('library'); $('runbookSearch').focus();
    }));
    $('editorSourceSearch')?.addEventListener('input', renderEditorSources);
    $('runbookSearch').addEventListener('input', renderBooks);
    $('targetSearch').addEventListener('input', filterTargets);
    $('reviewWorkspace').addEventListener('click', () => {
        if (scheduling()) $('scheduleForm').requestSubmit();
        else action(review);
    });
    $('closePreview').addEventListener('click', () => { if (!busy) { $('runPreview').close(); preview = null; } });
    $('runPreview').addEventListener('cancel', event => { if (busy) event.preventDefault(); else preview = null; });
    $('startRunForm').addEventListener('submit', event => {
        event.preventDefault(); action(async () => {
            if (!preview || $('runConfirmation').value !== preview.confirmation) throw new Error(tr('error.confirmation_required'));
            $('automationPreviewError').hidden = true;
            const generation = authorizationGeneration;
            const payload = {intent: preview.intent, confirmation: $('runConfirmation').value};
            const headers = await authorize('automation.run', payload.intent, generation);
            assertAuthorizationCurrent(generation);
            const started = await api('/api/automation/start', {method:'POST',headers,body:payload});
            runStartedAt = Date.now();
            assertAuthorizationCurrent(generation);
            preview = null; $('runPreview').close(); tab('runs'); await loadRuns();
            assertAuthorizationCurrent(generation); showRun(started.run?.id);
        }, {automationPreviewError:true});
    });
    $('promptForm').addEventListener('submit', event => { event.preventDefault(); settlePrompt($('promptSelect').hidden ? $('promptInput').value : $('promptSelect').value); });
    $('promptCancel').addEventListener('click', () => settlePrompt(null));
    $('automationPrompt').addEventListener('cancel', event => { event.preventDefault(); settlePrompt(null); });
    $('refreshRuns').addEventListener('click', () => action(loadRuns));
    $('clearRuns')?.addEventListener('click', () => action(clearRuns));
    window.addEventListener('pagehide', () => {
        document.querySelectorAll('input[type="password"]').forEach(input => { input.value = ''; });
    });
    window.addEventListener('beforeunload', event => { if (dirty) { event.preventDefault(); event.returnValue = ''; } });
    window.addEventListener('languageChanged', () => {
        const currentDraft = draft(); const wasDirty = dirty; 
        translate(); edit(currentDraft, {preserveSchedule:true}); dirty = wasDirty; renderTargets(); updateScheduleBuilder({preserveCron:true}); detailSignature = ''; schedulesSignature = ''; renderBooks(); renderDetail(); renderSchedules();
        historySignature = ''; if (selectedTab === 'runs') action(loadRuns);
    });
    // Open a built-in template as an unsaved draft with the given hosts selected.
    // Used by the overview; nothing is saved or run without the usual review.
    function openTemplate(templateId, hostIds = []) {
        return action(async () => {
            window.primaryWorkspaceController?.open('automation', $('automationNativeView'));
            const template = builtInTemplate(templateId);
            if (!template || !await discardChanges()) return;
            if (!model.profiles.length) await loadState();
            edit({name: templateText(template, 'title'), steps: template.steps, stop_on_error: true});
            changed(); tab('runbooks');
            selectHosts(hostIds);
            notify(tr('templateOpenedFor', {count: [...document.querySelectorAll('#targetHosts input:checked')].length}));
        });
    }
    window.WebSSHAutomation = {openRun, openTemplate, getRunSnapshot, activate: () => action(async () => { try { await loadState(); } catch(error) { if(error.code !== 'disabled')throw error; availability(false); await loadSchedules(); return; } await loadSchedules(); if (selectedTab === 'runs') await loadRuns(); })};
    window.addEventListener('load',()=>{window.socket?.on('command_sets_list',()=>setTimeout(renderTemplates,0));window.socket?.on('commands_list',()=>setTimeout(renderEditorSources,0));renderTemplates();});
    translate(); edit();
    if (document.body.dataset.automationEnabled === 'true' || document.querySelector('main[data-native-automation]')?.dataset.automationEnabled === 'true' || nativeCredentials) {
        $('automationApp').inert = true;
        action(async () => {
            try {
                // The page already says when automation is off; skip the state request that would only answer 403.
                if (nativeCredentials && document.querySelector('main[data-native-automation]')?.dataset.automationEnabled === 'false') { lastStateRefresh = Date.now(); availability(false); await loadSchedules(); return; }
                try { await loadState({initial:true}); tab(location.hash.slice(1)); await loadRuns(); await loadSchedules(); }
                catch(error) { if(error.code !== 'disabled' || !nativeCredentials) { if (selectedTab === 'library') tab('library'); throw error; } availability(false); await loadSchedules(); return; }
            }
            finally { $('automationApp').inert = false; }
        });
        const schedule = window.AutomationTools;
        async function poll({overviewOpened = false} = {}) {
            if (polling || busy || document.hidden) return;
            const view = window.primaryWorkspaceController?.getActiveView?.();
            const available = !$('automationApp').hidden;
            const overviewVisible = available && view === 'overview';
            const plan = schedule.pollPlan({now: Date.now(), lastRuns: lastRunsRefresh, lastState: lastStateRefresh,
                automationVisible: view === 'automation', overviewVisible, runsTabOpen: available && selectedTab !== 'runbooks',
                runActive: available && (knownRuns.some(schedule.isRunActive) || knownSchedules.some(item => item.running)),
                runExpected: available && Date.now() - runStartedAt < schedule.POLL.startedRunGrace});
            const refreshRuns = plan.runs || (overviewOpened && overviewVisible);
            const refreshState = plan.state || (!available
                && schedule.unavailableStateDue({now: Date.now(), lastState: lastStateRefresh, overviewOpened}));
            if (!refreshRuns && !refreshState) return;
            polling = true;
            try {
                if (refreshRuns) await loadRuns();
                if (refreshState) { lastStateRefresh = Date.now(); await loadState(); }
                // A host, key or password changed elsewhere can end the approval of a schedule the overview announces.
                if ((overviewOpened && overviewVisible) || (refreshState && ['library', 'schedules'].includes(selectedTab))) await loadSchedules();
            } catch (error) { if(!['disabled','https_required'].includes(error.code))notify(error.message,true); else if(error.code==='disabled'&&nativeCredentials)$('automationDisabled').hidden=false; } finally { polling = false; }
        }
        setInterval(poll, schedule.POLL.tick);
        // Entering automation refreshes through activate(); the overview gets its own immediate refresh.
        window.addEventListener('primary-workspace-change', event => { if (event.detail?.view === 'overview') poll({overviewOpened: true}); });
    }
}());
