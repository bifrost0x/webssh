(function () {
    'use strict';

    const APP_ROOT = (document.querySelector('meta[name="app-root"]')?.content || '').replace(/\/$/, '');
    const CURRENT_USER = document.querySelector('meta[name="current-user"]')?.content || '';
    const OIDC_ENABLED = document.querySelector('meta[name="oidc-enabled"]')?.content === 'true';
    const LDAP_ENABLED = document.querySelector('meta[name="ldap-enabled"]')?.content === 'true';
    const RECOVERY_ENABLED = document.querySelector('meta[name="recovery-enabled"]')?.content === 'true';

    const t = (key, fallback) => window.i18n?.t(key, fallback) ?? fallback ?? key;

    function escapeHtml(s) {
        return String(s == null ? '' : s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function labelResponsiveTableRows(table) {
        if (!table) { return; }
        const labels = Array.from(table.querySelectorAll('thead th'))
            .map(header => header.textContent.trim());
        table.querySelectorAll('tbody tr').forEach(row => {
            Array.from(row.children).forEach((cell, index) => {
                if (cell.colSpan > 1) {
                    delete cell.dataset.label;
                    return;
                }
                cell.dataset.label = labels[index] || '';
            });
        });
    }

    // Toasts follow those of the main page (app.js showNotification):
    // errors and warnings stay 8 s and can be closed, every toast waits while
    // the pointer or focus is on it, and at most four are shown (two on narrow
    // screens). Successes are dismissed first, so one never pushes out an
    // error; a success that finds only errors waits for a free place.
    const noticeDismissers = new WeakMap();
    const queuedNotices = [];
    let placingNotice = false;

    function notify(message, type) {
        const container = document.getElementById('notificationContainer');
        if (!container) { return; }
        const kind = type || 'info';
        const urgent = kind === 'error' || kind === 'warning';
        const el = document.createElement('div');
        el.className = 'notification notification-' + kind;
        el.setAttribute('role', kind === 'error' ? 'alert' : 'status');
        const copy = document.createElement('span');
        copy.className = 'notification-copy';
        copy.textContent = message;
        el.appendChild(copy);
        let timer = null;
        let remaining = urgent ? 8000 : 2500;
        let startedAt = 0;
        let holds = 0;
        let returnFocus = null;
        const dismiss = () => {
            if (el.classList.contains('fade-out')) { return; }
            clearTimeout(timer);
            const hadFocus = el.contains(document.activeElement);
            el.classList.add('fade-out');
            setTimeout(() => el.remove(), 300);
            if (hadFocus && returnFocus?.isConnected) { returnFocus.focus(); }
            if (!placingNotice) { queuedNotices.shift()?.(); }
        };
        const run = () => {
            if (holds || !el.isConnected || el.classList.contains('fade-out')) { return; }
            startedAt = Date.now();
            timer = setTimeout(dismiss, remaining);
        };
        const hold = () => {
            if (holds++ > 0) { return; }
            clearTimeout(timer);
            remaining = Math.max(1000, remaining - (Date.now() - startedAt));
        };
        const release = () => { holds = Math.max(0, holds - 1); run(); };
        el.addEventListener('mouseenter', hold);
        el.addEventListener('mouseleave', release);
        el.addEventListener('focusin', event => {
            if (el.contains(event.relatedTarget)) { return; }
            if (event.relatedTarget && !container.contains(event.relatedTarget)) { returnFocus = event.relatedTarget; }
            hold();
        });
        el.addEventListener('focusout', event => { if (!el.contains(event.relatedTarget)) { release(); } });
        if (urgent) {
            const close = document.createElement('button');
            close.type = 'button';
            close.className = 'notification-close';
            close.setAttribute('aria-label', t('common.dismissNotification', 'Dismiss notification'));
            const icon = document.createElement('span');
            icon.className = 'material-icons';
            icon.setAttribute('aria-hidden', 'true');
            icon.textContent = 'close';
            close.appendChild(icon);
            close.addEventListener('click', dismiss);
            el.classList.add('notification-dismissible');
            el.appendChild(close);
            el.addEventListener('keydown', event => {
                if (event.key !== 'Escape') { return; }
                event.preventDefault();
                event.stopPropagation();
                dismiss();
            });
        }
        el.dataset.urgent = String(urgent);
        noticeDismissers.set(el, dismiss);
        const place = () => {
            const limit = window.matchMedia?.('(max-width: 599px)').matches ? 2 : 4;
            const visible = Array.from(container.children)
                .filter(item => noticeDismissers.has(item) && !item.classList.contains('fade-out'));
            const excess = visible.length + 1 - limit;
            const calm = visible.filter(item => item.dataset.urgent !== 'true');
            if (excess > 0 && !urgent && calm.length < excess) {
                queuedNotices.push(place);
                if (queuedNotices.length > 8) { queuedNotices.shift(); }
                return;
            }
            placingNotice = true;
            try {
                [...calm, ...visible.filter(item => item.dataset.urgent === 'true')]
                    .slice(0, Math.max(0, excess)).forEach(item => noticeDismissers.get(item)());
            } finally {
                placingNotice = false;
            }
            container.appendChild(el);
            run();
        };
        place();
    }

    async function api(path, options) {
        const res = await window.WebSSHHttp.send(path, options);
        const data = await window.WebSSHHttp.json(res);
        if (!res.ok) {
            const described = window.WebSSHSecurityUI
                ?.describeAuthenticationError?.(data, t);
            const msg = described
                || window.WebSSHServerText?.message(data)
                || ((data && data.error) ? data.error : t('common.requestFailed', 'Request failed (HTTP {status}).').replace('{status}', res.status));
            const error = new Error(msg);
            error.status = res.status;
            error.code = data && data.code;
            error.setting = data && data.setting;
            throw error;
        }
        return data;
    }

    let stepUpGeneration = 0;
    let activeStepUpPrompt = null;
    let stepUpReturnFocus = null;

    function closeStepUpPrompt(error, value) {
        const pending = activeStepUpPrompt;
        activeStepUpPrompt = null;
        const modal = document.getElementById('stepUpModal');
        modal?.classList.remove('show');
        modal?.setAttribute('aria-hidden', 'true');
        ['stepUpPassword', 'stepUpTotp'].forEach(id => {
            const input = document.getElementById(id);
            if (input) { input.value = ''; }
        });
        setStepUpBusy(false);
        showStepUpError('');
        if (!pending) { return; }
        if (error && pending.inFlight) {
            // Cancelled while the server checks the value: the caller stays
            // pending until that answer arrives, so no second request can
            // start beside it. The late answer itself is discarded.
            pending.inFlight.then(() => pending.reject(error), () => pending.reject(error));
        } else if (error) { pending.reject(error); } else { pending.resolve(value); }
        setTimeout(() => {
            if (!activeStepUpPrompt && pending.returnFocus?.isConnected
                && !pending.returnFocus.disabled && pending.returnFocus.getClientRects().length) {
                pending.returnFocus.focus();
            }
        }, 0);
    }

    function showStepUpError(message) {
        const error = document.getElementById('stepUpError');
        if (!error) { return; }
        error.textContent = message || '';
        error.classList.toggle('hidden', !message);
    }

    function setStepUpBusy(busy) {
        ['stepUpSubmit', 'stepUpPassword', 'stepUpTotp'].forEach(id => {
            const element = document.getElementById(id);
            if (element) { element.disabled = busy; }
        });
        document.getElementById('stepUpModal')?.setAttribute('aria-busy', busy ? 'true' : 'false');
    }

    // Answers that let the administrator try again in the open dialog: a
    // wrong value (403 invalid_value) or throttling (429), whose wait time
    // must be read before retrying. Anything else ends the prompt.
    function stepUpRetryMessage(error, method) {
        if (error?.status === 429) {
            return error.code === 'rate_limited'
                ? error.message
                : t('admin.stepUpThrottled', 'Too many attempts. Wait a moment and try again.');
        }
        if (error?.status === 403 && error.code === 'invalid_value') {
            return method === 'totp'
                ? t('security.codeNotAccepted', 'Code not accepted. Each code works once: wait for the next one in your app.')
                : t('admin.stepUpRejected', 'Authentication failed. Check the value and try again.');
        }
        return null;
    }

    // Other refusals (factor removed, account now uses MFA or LDAP, session
    // ended) cannot succeed with another value.
    function stepUpFailure(error) {
        if (error?.status !== 401 && error?.status !== 403) { return error; }
        const failure = new Error(t(
            'admin.stepUpUnavailable',
            'Additional authentication is not available for this account right now. Reload the page and try again.'
        ));
        failure.status = error.status;
        failure.code = error.code;
        return failure;
    }

    // ``verify`` sends the entered value to the server; the dialog stays open
    // until it answers so rejections and throttling are shown in place.
    function requestStepUpValue(method, purpose, verify) {
        if (activeStepUpPrompt) {
            closeStepUpPrompt(new Error('Additional authentication was replaced'));
        }
        showStepUpError('');
        setStepUpBusy(false);
        const password = method === 'password';
        document.getElementById('stepUpPasswordGroup')?.classList.toggle('hidden', !password);
        document.getElementById('stepUpTotpGroup')?.classList.toggle('hidden', password);
        const purposeText = document.getElementById('stepUpPurpose');
        if (purposeText) {
            purposeText.textContent = [purpose?.title, purpose?.warning].filter(Boolean).join('\n');
            purposeText.classList.toggle('hidden', !purpose);
        }
        const modal = document.getElementById('stepUpModal');
        modal?.classList.add('show');
        modal?.setAttribute('aria-hidden', 'false');
        return new Promise((resolve, reject) => {
            const pending = { method, verify, resolve, reject, busy: false, returnFocus: stepUpReturnFocus || document.activeElement };
            activeStepUpPrompt = pending;
            setTimeout(() => {
                if (activeStepUpPrompt === pending) {
                    document.getElementById(password ? 'stepUpPassword' : 'stepUpTotp')?.focus();
                }
            }, 0);
        });
    }

    function initStepUpDialog() {
        const modal = document.getElementById('stepUpModal');
        document.addEventListener('click', event => {
            const trigger = event.target.closest('button, a');
            if (trigger && !modal?.contains(trigger)) { stepUpReturnFocus = trigger; }
        }, true);
        const cancel = () => {
            stepUpGeneration += 1;
            closeStepUpPrompt(new Error(t('admin.stepUpCancelled', 'Additional authentication was cancelled')));
        };
        document.getElementById('stepUpCancel')?.addEventListener('click', cancel);
        document.getElementById('stepUpCancelButton')?.addEventListener('click', cancel);
        document.getElementById('stepUpModal')?.addEventListener('click', event => {
            if (event.target.id === 'stepUpModal') { cancel(); }
        });
        const submit = async () => {
            const pending = activeStepUpPrompt;
            if (!pending || pending.busy) { return; }
            const field = document.getElementById(
                pending.method === 'password'
                    ? 'stepUpPassword'
                    : 'stepUpTotp'
            );
            const value = field?.value || '';
            if (!value) {
                field?.focus();
                return;
            }
            if (!pending.verify) {
                closeStepUpPrompt(null, value);
                return;
            }
            pending.busy = true;
            setStepUpBusy(true);
            showStepUpError('');
            pending.inFlight = pending.verify(value);
            try {
                const result = await pending.inFlight;
                pending.inFlight = null;
                if (activeStepUpPrompt === pending) { closeStepUpPrompt(null, result); }
            } catch (error) {
                pending.inFlight = null;
                if (activeStepUpPrompt !== pending) { return; }
                const message = stepUpRetryMessage(error, pending.method);
                if (!message) {
                    closeStepUpPrompt(stepUpFailure(error));
                    return;
                }
                pending.busy = false;
                setStepUpBusy(false);
                showStepUpError(message);
                if (field) {
                    field.value = '';
                    field.focus();
                }
            }
        };
        document.getElementById('stepUpSubmit')?.addEventListener('click', submit);
        document.addEventListener('keydown', event => {
            if (!activeStepUpPrompt || event.isComposing) { return; }
            if (event.key === 'Escape') {
                event.preventDefault();
                event.stopPropagation();
                cancel();
            } else if (event.key === 'Enter'
                && ['stepUpPassword', 'stepUpTotp'].includes(event.target.id)) {
                event.preventDefault();
                submit();
            } else if (event.key === 'Tab') {
                const fields = Array.from(modal.querySelectorAll('button, input'))
                    .filter(field => !field.disabled && field.getClientRects().length);
                const index = fields.indexOf(document.activeElement);
                if (index < 0 || (event.shiftKey && index === 0)
                    || (!event.shiftKey && index === fields.length - 1)) {
                    event.preventDefault();
                    (event.shiftKey ? fields.at(-1) : fields[0])?.focus();
                }
            }
        });
    }

    function cancelPendingStepUp() {
        stepUpGeneration += 1;
        closeStepUpPrompt(new Error(t('admin.stepUpCancelled', 'Additional authentication was cancelled')));
    }

    async function oidcStepUp(action, target, generation) {
        const started = await api('/api/step-up/oidc/start', {
            method: 'POST',
            body: { action, target }
        });
        assertCurrentStepUp(generation);
        const popup = window.WebSSHSecurityUI.openAuthorizationWindow(started.authorization_url, 'webssh-oidc-step-up');
        if (!popup) { throw new Error('Allow the OIDC authentication popup and try again'); }
        const deadline = Date.now() + 300000;
        while (Date.now() < deadline && generation === stepUpGeneration) {
            await new Promise(resolve => setTimeout(resolve, 500));
            if (generation !== stepUpGeneration) { break; }
            const response = await window.WebSSHHttp.send('/api/step-up/oidc/result');
            if (response.ok) {
                const result = await response.json();
                popup.close();
                assertCurrentStepUp(generation);
                return result.grant;
            }
            if (response.status !== 404) {
                popup.close();
                const payload = await response.json().catch(() => ({}));
                throw new Error(payload.error || 'OIDC authentication failed');
            }
            if (popup.closed) { break; }
        }
        popup.close();
        throw new Error('Additional authentication was cancelled or expired');
    }

    function assertCurrentStepUp(generation) {
        if (generation !== stepUpGeneration) {
            throw new Error(t('admin.stepUpCancelled', 'Additional authentication was cancelled'));
        }
    }

    // The password and code dialog states the purpose; the other methods
    // have no dialog, so a purpose with a warning is confirmed first.
    async function confirmStepUpPurpose(purpose) {
        if (purpose?.warning && !await window.WebSSHConfirm.ask({
            title: purpose.title, message: purpose.warning, confirmLabel: t('admin.continue', 'Continue'),
        })) {
            throw new Error(t('admin.stepUpCancelled', 'Additional authentication was cancelled'));
        }
    }

    async function acquireStepUp(action, target, purpose) {
        const generation = stepUpGeneration;
        const intent = await api('/api/step-up/intents', {
            method: 'POST', body: { action, target }
        });
        assertCurrentStepUp(generation);
        if (intent.grant) {
            await confirmStepUpPurpose(purpose);
            return intent.grant;
        }
        const methods = intent.methods || [intent.method];
        if (methods.includes('passkey') && window.PublicKeyCredential) {
            await confirmStepUpPurpose(purpose);
            const options = window.WebSSHSecurityUI.decodeAssertionOptions(await api('/api/step-up/passkey/options', {
                method: 'POST', body: { action, target }
            }));
            assertCurrentStepUp(generation);
            const credential = await navigator.credentials.get({ publicKey: options });
            assertCurrentStepUp(generation);
            const result = await api('/api/step-up/passkey/verify', {
                method: 'POST', body: { credential: window.WebSSHSecurityUI.serializeAssertion(credential) }
            });
            if (generation !== stepUpGeneration) {
                throw new Error(t('admin.stepUpCancelled', 'Additional authentication was cancelled'));
            }
            return result.grant;
        }
        if (methods.includes('totp')) {
            const result = await requestStepUpValue('totp', purpose, code => api('/api/step-up/totp', {
                method: 'POST', body: { action, target, code }
            }));
            assertCurrentStepUp(generation);
            return result.grant;
        }
        if (methods.includes('oidc')) {
            await confirmStepUpPurpose(purpose);
            return oidcStepUp(action, target, generation);
        }
        const result = await requestStepUpValue('password', purpose, password => api('/api/step-up/password', {
            method: 'POST', body: { action, target, password }
        }));
        assertCurrentStepUp(generation);
        return result.grant;
    }

    async function stepUpApi(action, target, path, options, purpose) {
        const generation = stepUpGeneration;
        const grant = await acquireStepUp(action, target, purpose);
        assertCurrentStepUp(generation);
        const opts = Object.assign({}, options || {});
        opts.headers = Object.assign({}, opts.headers || {}, {
            'X-WebSSH-Step-Up': grant
        });
        return api(path, opts);
    }

    function fmtDate(iso) {
        if (!iso) { return '—'; }
        const d = window.WebSSHSecurityUI.parseServerTime(iso);
        if (isNaN(d.getTime())) { return iso; }
        // Dates follow the interface language, not the browser's.
        return d.toLocaleString(window.i18n?.getLanguage?.() || undefined);
    }

    // ---- Tabs ----
    function initTabs() {
        document.querySelectorAll('.admin-tab[data-tab]').forEach(tab => {
            tab.addEventListener('click', () => {
                document.querySelectorAll('.admin-tab[data-tab]').forEach(x => x.classList.remove('active'));
                tab.classList.add('active');
                const name = tab.dataset.tab;
                ['users', 'audit', 'settings', 'backup', 'operations'].forEach(n => {
                    document.getElementById('tab-' + n)?.classList.toggle('hidden', n !== name);
                });
                const settingsSection = tab.dataset.settingsSection || 'authentication';
                document.querySelectorAll('[data-settings-panel]').forEach(panel => {
                    panel.classList.toggle(
                        'hidden',
                        name !== 'settings' || panel.dataset.settingsPanel !== settingsSection
                    );
                });
                if (name === 'audit') { loadAudit(); }
                if (name === 'settings') { loadSettings(); }
                if (name === 'settings' && settingsSection === 'integrations') { loadLocalSources(); }
                if (name === 'settings' && settingsSection === 'key-exchange') { loadKeyExchanges(); }
                if (name === 'settings' && settingsSection === 'host-sharing') { loadHostShares(); }
                if (name === 'backup') { loadRestoreStatus(); }
                if (name === 'operations') { loadOperations(); }
                const target = name === 'settings' ? settingsSection : name;
                history.replaceState(null, '', `#${target}`);
            });
        });

        const requested = String(location.hash || '').slice(1);
        const requestedTab = Array.from(document.querySelectorAll('.admin-tab[data-tab]')).find(tab => (
            tab.dataset.settingsSection === requested || tab.dataset.tab === requested || (requested && tab.dataset.settingsAlias === requested)
        ));
        if (requestedTab && !requestedTab.classList.contains('active')) {
            requestedTab.click();
        }
    }

    // ---- Instance operations ----
    let operationsLoading = false;
    let operationsSnapshot = null;
    let operationsUpdatedAt = null;
    let operationsFailed = false;
    let operationsMaintenance = false;
    let operationsView = 'sessions';
    let operationsDetails = null;
    let operationsDetailsLoading = false;
    let operationsDetailsFailed = false;
    let operationsActionBusy = false;

    function renderOperations() {
        const status = document.getElementById('operationsStatus');
        if (!status) return;
        document.querySelectorAll('[data-operation]').forEach(element => {
            const [group, key] = element.dataset.operation.split('.');
            const value = operationsSnapshot?.[group]?.[key];
            element.textContent = Number.isInteger(value) && value >= 0 ? String(value) : '—';
        });
        const reasons = [];
        if (operationsSnapshot?.maintenance || operationsMaintenance) reasons.push(t('operations.maintenance', 'Maintenance mode'));
        if (operationsSnapshot?.jobs?.accepting_work === false) reasons.push(t('operations.stopping', 'Runtime is shutting down'));
        if (operationsSnapshot?.sockets?.active >= operationsSnapshot?.sockets?.limit) {
            reasons.push(t('operations.full', 'Socket capacity reached'));
        }
        if (operationsSnapshot?.jobs?.queued > 0) reasons.push(t('operations.queuedHint', 'Background work is waiting for a worker'));
        const notice = document.getElementById('operationsNotice');
        if (notice) {
            notice.textContent = reasons.join(' · ');
            notice.classList.toggle('hidden', reasons.length === 0);
        }
        status.textContent = operationsLoading
            ? t('operations.loading', 'Loading…')
            : operationsMaintenance
                ? t('operations.maintenance', 'Maintenance mode')
                : (operationsFailed || operationsDetailsFailed)
                ? t('operations.failed', 'Could not load instance status. Please retry.')
                : operationsUpdatedAt
                    ? `${t('operations.updated', 'Updated')} ${operationsUpdatedAt.toLocaleTimeString(window.i18n?.getLanguage() || undefined)}`
                    : t('operations.notLoaded', 'Not loaded');
        document.getElementById('operationsRefresh').disabled = operationsLoading || operationsDetailsLoading || operationsActionBusy;
        document.getElementById('tab-operations').setAttribute('aria-busy', String(operationsLoading));
    }

    // The security check: one line per fact, a warning mark only where the
    // administrator may want to act, and a link to the page that explains it.
    const SECURITY_CHECK_WIKI = 'https://github.com/bifrost0x/webssh/wiki/';
    function securityCheckLines(check) {
        const line = (attention, key, fallback, page, values = {}) => ({
            attention,
            text: Object.entries(values).reduce((text, [name, value]) => text.replaceAll(`{${name}}`, String(value)), t(key, fallback)),
            href: SECURITY_CHECK_WIKI + page,
        });
        const admins = check.administrators;
        const without = check.administrators_without_second_factor;
        return [
            check.browser_https
                ? line(false, 'securityCheck.httpsOn', 'This page reached WebSSH over HTTPS.', 'Reverse-Proxy-and-Subfolder-Deployment')
                : line(true, 'securityCheck.httpsOff', 'This page reached WebSSH over plain HTTP. Sign-in data crosses the network unencrypted; saved passwords and passkeys need HTTPS.', 'Reverse-Proxy-and-Subfolder-Deployment'),
            check.secure_cookie
                ? line(false, 'securityCheck.cookieSecure', 'Sign-in cookies are sent over HTTPS only.', 'Security-Model-and-Hardening')
                : line(check.browser_https, 'securityCheck.cookieNotSecure', 'Sign-in cookies are also sent over plain HTTP (SESSION_COOKIE_SECURE is off).', 'Security-Model-and-Hardening'),
            check.host_restriction
                ? line(false, 'securityCheck.hostsSet', 'ALLOWED_HOSTS limits the host names WebSSH answers to.', 'Configuration-Reference')
                : line(true, 'securityCheck.hostsUnset', 'ALLOWED_HOSTS is not set: WebSSH answers to every host name, which leaves it open to DNS rebinding.', 'Configuration-Reference'),
            {
                off: line(false, 'securityCheck.proxyOff', 'Forwarded client addresses are not trusted (TRUSTED_PROXIES is 0).', 'Reverse-Proxy-and-Subfolder-Deployment'),
                restricted: line(false, 'securityCheck.proxyRestricted', 'Forwarded client addresses are trusted only from TRUSTED_PROXY_CIDRS.', 'Reverse-Proxy-and-Subfolder-Deployment'),
                any_peer: line(true, 'securityCheck.proxyAnyPeer', 'Forwarded client addresses are trusted from any sender. Set TRUSTED_PROXY_CIDRS, or audit addresses and rate limits can be forged.', 'Reverse-Proxy-and-Subfolder-Deployment'),
            }[check.proxy_trust],
            check.registration_open
                ? line(true, 'securityCheck.registrationOpen', 'Registration is open: anyone who reaches the sign-in page can create an account.', 'Users-and-Account-Management')
                : line(false, 'securityCheck.registrationClosed', 'Registration is closed.', 'Users-and-Account-Management'),
            without > 0
                ? line(true, 'securityCheck.adminsWithoutFactor', '{count} of {total} administrators sign in without a second factor.', 'Passkeys-and-Recovery-Codes', {count: without, total: admins})
                : line(false, 'securityCheck.adminsWithFactor', 'Every administrator signs in with a second factor.', 'Passkeys-and-Recovery-Codes'),
            check.internal_ssh_blocked
                ? line(false, 'securityCheck.internalBlocked', 'SSH to internal and private addresses is blocked.', 'Security-Model-and-Hardening')
                : line(false, 'securityCheck.internalAllowed', 'SSH to internal and private addresses is allowed.', 'Security-Model-and-Hardening'),
            line(false, 'securityCheck.profile', 'Deployment profile {profile}, version {version}.', 'Production-Deployment', {profile: check.profile, version: check.version}),
        ].filter(Boolean);
    }

    function validSecurityCheck(check) {
        return check && ['browser_https', 'secure_cookie', 'host_restriction', 'registration_open', 'internal_ssh_blocked']
            .every(key => typeof check[key] === 'boolean')
            && ['off', 'restricted', 'any_peer'].includes(check.proxy_trust)
            && Number.isInteger(check.administrators) && Number.isInteger(check.administrators_without_second_factor)
            && /^[a-z]{1,16}$/.test(check.profile) && typeof check.version === 'string' && check.version.length <= 64;
    }

    // The last answer, kept so a language change renders it again; null
    // until one arrived, false after a failed load.
    let securityCheckSnapshot = null;
    let securityCheckRequest = 0;

    async function loadSecurityCheck() {
        const list = document.getElementById('securityCheckList');
        const status = document.getElementById('securityCheckStatus');
        if (!list || !status) return;
        const request = ++securityCheckRequest;
        status.textContent = t('operations.loading', 'Loading…');
        let check = null;
        try {
            check = await api('/admin/api/security-check', { cache: 'no-store' });
        } catch {
            check = null;
        }
        if (request !== securityCheckRequest) return; // a newer load answers
        securityCheckSnapshot = validSecurityCheck(check) ? check : false;
        renderSecurityCheck();
    }

    function renderSecurityCheck() {
        const list = document.getElementById('securityCheckList');
        const status = document.getElementById('securityCheckStatus');
        const summary = document.getElementById('securityCheckSummary');
        if (!list || !status || securityCheckSnapshot === null) return;
        if (securityCheckSnapshot === false) {
            list.replaceChildren();
            if (summary) summary.hidden = true;
            status.textContent = t('securityCheck.failed', 'The security check could not be loaded.');
            return;
        }
        status.textContent = '';
        const lines = securityCheckLines(securityCheckSnapshot);
        const open = lines.filter(line => line.attention).length;
        if (summary) {
            summary.hidden = false;
            summary.classList.toggle('needs-attention', open > 0);
            summary.textContent = open > 0
                ? t('securityCheck.summaryAttention', 'Needs attention: {count}').replace('{count}', String(open))
                : t('securityCheck.summaryOk', 'Nothing needs attention');
        }
        // What needs a decision stands first; the order within each part stays.
        list.replaceChildren(...[...lines.filter(line => line.attention), ...lines.filter(line => !line.attention)].map(({attention, text, href}) => {
            const item = document.createElement('li');
            item.classList.toggle('needs-attention', attention);
            const icon = document.createElement('span');
            icon.className = 'material-icons security-check-icon';
            icon.setAttribute('aria-hidden', 'true');
            icon.textContent = attention ? 'warning' : 'check';
            item.appendChild(icon);
            const body = document.createElement('span');
            body.className = 'security-check-text';
            if (attention) {
                const label = document.createElement('span');
                label.className = 'sr-only';
                label.textContent = t('securityCheck.warning', 'Needs attention:') + ' ';
                body.appendChild(label);
            }
            // A setting's name is set apart, so it can be found in the configuration.
            text.split(/\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\b/).forEach((part, index) => {
                if (!part) return;
                const node = index % 2 ? document.createElement('code') : document.createTextNode(part);
                if (index % 2) node.textContent = part;
                body.appendChild(node);
            });
            item.appendChild(body);
            const link = document.createElement('a');
            link.className = 'security-check-link';
            link.href = href;
            link.target = '_blank';
            link.rel = 'noopener noreferrer';
            link.textContent = t('securityCheck.learnMore', 'Learn more');
            link.setAttribute('aria-label', t('securityCheck.learnMoreAbout', 'Learn more (opens in a new tab): {text}').replace('{text}', () => text));
            const arrow = document.createElement('span');
            arrow.className = 'material-icons';
            arrow.setAttribute('aria-hidden', 'true');
            arrow.textContent = 'open_in_new';
            link.appendChild(arrow);
            item.appendChild(link);
            return item;
        }));
    }

    async function loadOperations() {
        if (operationsLoading || operationsActionBusy || !document.getElementById('tab-operations')) return;
        operationsLoading = true;
        loadSecurityCheck();
        operationsFailed = false;
        operationsMaintenance = false;
        operationsSnapshot = null;
        renderOperations();
        renderOperationDetails();
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 10000);
        try {
            const snapshot = await api('/admin/api/operations', { cache: 'no-store', signal: controller.signal });
            const groups = {
                sessions: ['active', 'users', 'tmux'],
                sockets: ['active', 'limit', 'per_user_limit', 'http_reserve', 'rejected_total', 'rejected_per_user'],
                jobs: ['workers', 'running', 'queued', 'cancelling'],
                transfers: ['pending', 'running', 'cancelling'],
            };
            if (!snapshot || typeof snapshot.maintenance !== 'boolean'
                    || typeof snapshot.jobs?.accepting_work !== 'boolean'
                    || !Object.entries(groups).every(([group, keys]) => keys.every(key => (
                        Number.isInteger(snapshot[group]?.[key]) && snapshot[group][key] >= 0
                    )))) {
                throw new Error('Invalid instance status');
            }
            operationsSnapshot = snapshot;
            operationsUpdatedAt = new Date();
        } catch (error) {
            operationsFailed = true;
            operationsMaintenance = error.code === 'maintenance';
            operationsSnapshot = null;
            operationsUpdatedAt = null;
        } finally {
            clearTimeout(timeout);
            if (operationsView) await loadOperationDetails();
            operationsLoading = false;
            renderOperations();
            renderOperationDetails();
        }
    }

    function renderOperationDetails() {
        const panel = document.getElementById('operationsDetails');
        if (!panel || !operationsView) return;
        panel.classList.remove('hidden');
        const titleKeys = { sessions: 'sessions', connections: 'sockets', transfers: 'transfers', jobs: 'jobs' };
        document.getElementById('operationsDetailsTitle').textContent = t(`operations.${titleKeys[operationsView]}`);
        document.getElementById('operationsDetailsHint').textContent = t(`operations.${operationsView}Hint`);
        const data = operationsDetails?.[operationsView];
        document.getElementById('operationsDetailsStatus').textContent = operationsDetailsLoading
            ? t('operations.loading') : operationsDetailsFailed ? t('operations.failed')
                : data?.items.length ? t('operations.showing').replace('{shown}', data.items.length).replace('{total}', data.total)
                    : t('operations.empty');
        document.querySelectorAll('[data-operation-view]').forEach(button => {
            button.disabled = operationsActionBusy;
            button.setAttribute('aria-pressed', String(button.dataset.operationView === operationsView));
        });
        const columns = {
            sessions: ['user', 'sshTarget', 'connectionType', 'connectedSince', 'actions'],
            transfers: ['user', 'directionLabel', 'state', 'age', 'actions'],
            connections: ['user', 'connectedSince', 'actions'],
            jobs: ['task', 'state', 'age'],
        }[operationsView];
        const labelFor = key => t(key === 'actions' ? 'common.actions' : `operations.${key}`);
        const head = document.getElementById('operationsDetailHead');
        head.replaceChildren();
        columns.forEach(key => {
            const cell = document.createElement('th');
            cell.scope = 'col';
            cell.textContent = labelFor(key);
            head.appendChild(cell);
        });
        const rows = document.getElementById('operationsDetailRows');
        rows.replaceChildren();
        for (const [index, item] of (data?.items || []).entries()) {
            const row = document.createElement('tr');
            const view = operationsView;
            const state = item.cancelling ? 'cancelling' : item.state;
            const stateKey = ['pending', 'queued'].includes(state) ? 'waiting' : state;
            const values = {
                user: item.username || t('operations.unknownUser'), sshTarget: item.target,
                connectionType: item.tmux ? 'SSH / tmux' : 'SSH', connectedSince: fmtDate(item.created_at),
                directionLabel: t(`operations.direction.${item.direction}`),
                state: t(`operations.${stateKey}`, state), age: `${item.age_seconds} s`,
                task: t(`operations.kind.${item.kind}`, t('operations.kind.other')),
            };
            let detailRow;
            for (const key of columns) {
                const cell = document.createElement('td');
                cell.dataset.label = labelFor(key);
                if (key !== 'actions') {
                    cell.textContent = values[key];
                    if (key === 'sshTarget' || key === 'user') cell.classList.add('operations-identity');
                    if (key === 'state' || key === 'connectionType') {
                        const badge = document.createElement('span');
                        badge.className = 'admin-badge';
                        badge.textContent = values[key];
                        cell.replaceChildren(badge);
                    }
                } else {
                    const controls = document.createElement('div');
                    controls.className = 'operations-row-actions';
                    const detailsButton = document.createElement('button');
                    detailsButton.type = 'button';
                    detailsButton.className = 'btn btn-secondary';
                    detailsButton.textContent = t('operations.details');
                    detailsButton.setAttribute('aria-expanded', 'false');
                    detailRow = document.createElement('tr');
                    detailRow.id = `operations-entry-${index}`;
                    detailRow.className = 'operations-entry-details hidden';
                    detailsButton.setAttribute('aria-controls', detailRow.id);
                    const detailCell = document.createElement('td');
                    detailCell.colSpan = columns.length;
                    const reference = document.createElement('p');
                    reference.textContent = `${t('operations.reference')}: ${item.id}`;
                    detailCell.appendChild(reference);
                    if (view === 'sessions') {
                        const explanation = document.createElement('p');
                        explanation.textContent = t('operations.sessionDetailsHint');
                        detailCell.appendChild(explanation);
                    }
                    detailRow.appendChild(detailCell);
                    detailsButton.addEventListener('click', () => {
                        const open = detailsButton.getAttribute('aria-expanded') !== 'true';
                        detailsButton.setAttribute('aria-expanded', String(open));
                        detailRow.classList.toggle('hidden', !open);
                    });
                    controls.appendChild(detailsButton);
                    const button = document.createElement('button');
                    button.type = 'button';
                    button.className = 'btn btn-danger';
                    const actionKey = { sessions: 'disconnectSsh', connections: 'disconnect', transfers: 'cancelTransfer' }[view];
                    button.textContent = t(`operations.${actionKey}`);
                    button.disabled = operationsLoading || operationsDetailsLoading || operationsActionBusy || state === 'cancelling';
                    button.addEventListener('click', () => runOperationAction(view, item));
                    controls.appendChild(button);
                    cell.appendChild(controls);
                }
                row.appendChild(cell);
            }
            rows.appendChild(row);
            if (detailRow) rows.appendChild(detailRow);
        }
        if (!data?.items.length) {
            const row = document.createElement('tr');
            const cell = document.createElement('td');
            cell.colSpan = columns.length;
            cell.className = 'operations-empty';
            cell.textContent = t(operationsDetailsLoading ? 'operations.loading'
                : operationsDetailsFailed ? 'operations.failed' : 'operations.empty');
            row.appendChild(cell);
            rows.appendChild(row);
        }
    }

    async function loadOperationDetails() {
        if (!operationsView || operationsDetailsLoading || operationsActionBusy) return;
        operationsDetailsLoading = true;
        operationsDetailsFailed = false;
        operationsDetails = null;
        renderOperationDetails();
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 10000);
        try {
            const data = await api('/admin/api/operations/details', { cache: 'no-store', signal: controller.signal });
            const valid = ['sessions', 'connections', 'transfers', 'jobs'].every(group => {
                const section = data?.[group];
                return Number.isInteger(section?.total) && section.total >= 0
                    && Array.isArray(section.items) && section.items.length <= 200
                    && section.items.every(item => item && (group === 'jobs'
                        ? typeof item.kind === 'string' && Number.isInteger(item.age_seconds)
                        : typeof item.id === 'string' && (typeof item.username === 'string' || item.username === null)
                            && (group !== 'sessions' || (typeof item.target === 'string' && typeof item.tmux === 'boolean'))));
            });
            if (!valid) throw new Error('Invalid instance details');
            operationsDetails = data;
        } catch {
            operationsDetailsFailed = true;
        } finally {
            clearTimeout(timeout);
            operationsDetailsLoading = false;
            renderOperationDetails();
        }
    }

    async function runOperationAction(view, item) {
        if (operationsLoading || operationsActionBusy || operationsDetailsLoading) return;
        const disconnect = view !== 'transfers';
        const confirmationKey = { sessions: 'disconnectSshConfirm', connections: 'disconnectConfirm', transfers: 'cancelConfirm' }[view];
        const confirmation = t(`operations.${confirmationKey}`)
            .replace('{user}', () => item.username || t('operations.unknownUser')).replace('{id}', () => item.id.slice(0, 12))
            .replace('{target}', () => item.target || '');
        if (!await window.WebSSHConfirm.ask({title: confirmation, confirmLabel: t('common.confirm', 'Confirm')})
            || operationsLoading || operationsActionBusy || operationsDetailsLoading) return;
        operationsActionBusy = true;
        renderOperations();
        renderOperationDetails();
        const status = document.getElementById('operationsActionStatus');
        status.textContent = t('operations.authorizing');
        try {
            const action = { sessions: 'operations.session.disconnect', connections: 'operations.connection.disconnect', transfers: 'operations.transfer.cancel' }[view];
            const grant = await acquireStepUp(action, item.id);
            const controller = new AbortController();
            const timeout = setTimeout(() => controller.abort(), 10000);
            let result;
            try {
                result = await api(`/admin/api/operations/${view}/${encodeURIComponent(item.id)}/${disconnect ? 'disconnect' : 'cancel'}`, {
                    method: 'POST', signal: controller.signal, headers: { 'X-WebSSH-Step-Up': grant },
                });
            } finally { clearTimeout(timeout); }
            const states = ['disconnected', 'cancelled', 'cancelling', 'completed', 'failed', 'unavailable'];
            if (!states.includes(result?.state)) throw new Error('Invalid action result');
            const resultKey = view === 'sessions' && result.state === 'disconnected' ? 'sshDisconnected' : result.state;
            status.textContent = t(`operations.result.${resultKey}`);
        } catch (error) {
            status.textContent = error.code === 'unavailable' ? t('operations.result.unavailable') : t('operations.actionUnconfirmed');
        } finally {
            operationsActionBusy = false;
            await loadOperations();
            renderOperationDetails();
        }
    }

    // ---- Users ----
    function userActionsHtml(u) {
        const isSelf = u.username === CURRENT_USER;
        const parts = [];
        if (u.is_admin) {
            // The server refuses it too: ADMIN_USERS would promote the account again.
            const demoteState = u.admin_managed_by_config
                ? `disabled title="${escapeHtml(t('admin.configManagedAdmin', 'set by ADMIN_USERS'))}"`
                : (isSelf ? 'disabled' : '');
            parts.push(`<button class="btn btn-secondary" data-act="demote" ${demoteState}>${escapeHtml(t('admin.demote', 'Demote'))}</button>`);
        } else if (!u.ldap_managed && !u.github_managed) {
            parts.push(`<button class="btn btn-secondary" data-act="promote">${escapeHtml(t('admin.promote', 'Promote'))}</button>`);
        }
        if (u.is_locked) {
            parts.push(`<button class="btn btn-secondary" data-act="unlock">${escapeHtml(t('admin.unlock', 'Unlock'))}</button>`);
        } else {
            parts.push(`<button class="btn btn-secondary" data-act="lock" ${isSelf ? 'disabled' : ''}>${escapeHtml(t('admin.lock', 'Lock'))}</button>`);
        }
        if (RECOVERY_ENABLED && !u.ldap_managed) {
            parts.push(`<button class="btn btn-secondary" data-act="recovery">${escapeHtml(t('admin.recovery', 'Recovery'))}</button>`);
        }
        if (OIDC_ENABLED && !u.ldap_managed && !u.github_managed) {
            parts.push(`<button class="btn btn-secondary" data-act="oidc-link">${escapeHtml(t('admin.oidcLink', 'Link OIDC'))}</button>`);
        }
        if (LDAP_ENABLED && !u.is_admin && !u.github_managed) {
            const label = u.ldap_managed
                ? t('admin.ldapManage', 'Manage LDAP identity')
                : t('admin.ldapLink', 'Link LDAP');
            parts.push(`<button class="btn btn-secondary" data-act="ldap-link">${escapeHtml(label)}</button>`);
        }
        if (u.mfa_enabled) {
            parts.push(`<button class="btn btn-secondary" data-act="mfa-reset">${escapeHtml(t('admin.mfaReset', 'Reset MFA'))}</button>`);
        }
        parts.push(`<button class="btn btn-danger" data-act="delete" ${isSelf ? 'disabled' : ''}>${escapeHtml(t('admin.delete', 'Delete'))}</button>`);
        return `<details class="admin-action-menu"><summary class="btn btn-secondary material-icons" aria-label="${escapeHtml(t('admin.colActions', 'Actions'))}">more_horiz</summary><div class="admin-actions">${parts.join('')}</div></details>`;
    }

    function filterUsers() {
        const query = (document.getElementById('adminUserSearch')?.value || '')
            .trim().toLowerCase();
        const filter = document.getElementById('adminUserFilter')?.value || 'all';
        document.getElementById('adminUserEmptyRow')?.remove();
        const rows = Array.from(document.querySelectorAll('#adminUsersBody tr'));
        let visible = 0;
        rows.forEach(row => {
            const matchesQuery = !query || (row.dataset.username || '').toLowerCase().includes(query);
            const matchesFilter = (
                filter === 'all'
                || filter === row.dataset.role
                || (filter === 'locked' && row.dataset.locked === 'true')
            );
            row.hidden = !(matchesQuery && matchesFilter);
            if (!row.hidden) { visible += 1; }
        });
        if (!visible) {
            const row = document.createElement('tr');
            row.id = 'adminUserEmptyRow';
            const cell = document.createElement('td');
            cell.className = 'ui-empty-table';
            cell.colSpan = document.querySelectorAll('#adminUsersTable thead th').length || 1;
            cell.textContent = t('sessionCommands.noResults', 'No matching entries.');
            row.appendChild(cell);
            document.getElementById('adminUsersBody')?.appendChild(row);
        }
        const status = document.getElementById('adminUserFilterStatus');
        if (status) {
            status.textContent = (query || filter !== 'all')
                ? t('admin.filteredUserCount', '{visible} of {total} users')
                    .replace('{visible}', String(visible))
                    .replace('{total}', String(rows.length))
                : (rows.length === 1
                    ? t('admin.oneUser', '1 user')
                    : t('admin.userCount', '{count} users')
                        .replace('{count}', String(rows.length)));
        }
    }

    let renderedUsers = null;

    function renderUsers(users) {
        renderedUsers = users;
        const body = document.getElementById('adminUsersBody');
        body.replaceChildren();
        users.forEach(u => {
            const tr = document.createElement('tr');
            tr.dataset.userId = u.id;
            tr.dataset.username = u.username;
            tr.dataset.role = u.is_admin ? 'admin' : 'user';
            tr.dataset.locked = String(u.is_locked === true);
            tr.dataset.mfa = String(u.mfa_enabled === true);
            const role = u.is_admin
                ? `<span class="admin-badge admin">${escapeHtml(t('admin.roleAdmin', 'Admin'))}</span>`
                : `<span class="admin-badge">${escapeHtml(t('admin.roleUser', 'User'))}</span>`;
            const status = u.is_locked
                ? `<span class="admin-badge locked">${escapeHtml(t('admin.statusLocked', 'Locked'))}</span>`
                : `<span class="admin-badge">${escapeHtml(t('admin.statusActive', 'Active'))}</span>`;
            tr.innerHTML =
                trustedHTML(`<td>${u.id}</td>` +
                `<td>${escapeHtml(u.username)}${u.ldap_managed ? ' <span class="admin-muted">(LDAP)</span>' : ''}${u.github_managed ? ' <span class="admin-muted">(GitHub)</span>' : ''}${u.admin_managed_by_config ? ' <span class="admin-muted">(' + escapeHtml(t('admin.configManagedAdmin', 'set by ADMIN_USERS')) + ')</span>' : ''}${u.username === CURRENT_USER ? ' <span class="admin-muted">(' + escapeHtml(t('admin.you', 'you')) + ')</span>' : ''}</td>` +
                `<td>${role}</td>` +
                `<td>${status}</td>` +
                `<td>${escapeHtml(fmtDate(u.created_at))}</td>` +
                `<td>${escapeHtml(fmtDate(u.last_login))}</td>` +
                `<td>${userActionsHtml(u)}</td>`);
            body.appendChild(tr);
        });
        labelResponsiveTableRows(document.getElementById('adminUsersTable'));
        filterUsers();
    }

    async function loadUsers() {
        try {
            const data = await api('/admin/api/users');
            renderUsers(data.users || []);
        } catch (e) {
            notify(e.message, 'error');
        }
    }

    async function doUserAction(userId, action) {
        try {
            if (action === 'mfa-reset') {
                const row = document.querySelector(`tr[data-user-id="${CSS.escape(String(userId))}"]`);
                const username = row?.dataset.username || '';
                const confirmation = await window.WebSSHConfirm.promptText({
                    title: t('admin.mfaResetTitle', 'Reset MFA for {username}?').replace('{username}', () => username),
                    message: t('admin.mfaResetHint', 'Every MFA factor of this account is removed. Type the username to confirm.'),
                    label: t('admin.username', 'Username'),
                    expected: username,
                    confirmLabel: t('admin.mfaReset', 'Reset MFA'),
                    danger: true,
                });
                if (confirmation === null) { return; }
                await stepUpApi('user.mfa_reset', userId, `/admin/api/users/${userId}/mfa`, {
                    method: 'DELETE', body: { confirm_username: confirmation }
                });
            } else {
                const username = document.querySelector(`tr[data-user-id="${CSS.escape(String(userId))}"]`)?.dataset.username || '';
                const labels = {
                    promote: t('admin.promote', 'Promote'), demote: t('admin.demote', 'Demote'),
                    lock: t('admin.lock', 'Lock'), unlock: t('admin.unlock', 'Unlock'), delete: t('admin.delete', 'Delete')
                };
                await stepUpApi('user.manage', `${userId}:${action}`, `/admin/api/users/${userId}/${action}`, { method: 'POST' }, {
                    title: `${labels[action] || action}: ${username}`,
                    warning: action === 'lock' ? fillParts(t(
                        'admin.lockEndsSessions',
                        "This signs {username} out and ends the account's SSH sessions, including the tmux sessions of connected terminals."
                    ), { username }) : ''
                });
            }
            await loadUsers();
            notify(t('admin.actionDone', 'Done'), 'success');
        } catch (e) {
            notify(e.message, 'error');
        }
    }

    const securityRequests = window.WebSSHSecurityUI.createRequestCoordinator({
        persistentChannels: ['action']
    });
    let currentLdapIdentityId = null;

    function clearSecurityReauthentication() {
        ['securityActionConfirmation'].forEach(id => {
            const field = document.getElementById(id);
            if (field) { field.value = ''; }
        });
    }

    function clearSecurityActionFields() {
        ['securityActionConfirmation', 'securityActionSubject', 'securityActionDirectoryUsername', 'securityActionNewPassword', 'securityActionResult']
            .forEach(id => {
                const field = document.getElementById(id);
                if (field) { field.value = ''; }
            });
    }

    function setSecurityActionPending(pending) {
        const submit = document.getElementById('submitSecurityAction');
        if (submit) { submit.disabled = pending; }
        document.querySelectorAll(
            '#securityActionOidcList button[data-oidc-identity-id]'
        ).forEach(button => { button.disabled = pending; });
    }

    function closeSecurityAction() {
        cancelPendingStepUp();
        securityRequests.close();
        const modal = document.getElementById('securityActionModal');
        modal?.classList.remove('show');
        modal?.setAttribute('aria-hidden', 'true');
        setSecurityActionPending(securityRequests.isPending('action'));
        clearSecurityActionFields();
        document.getElementById('securityActionResultGroup')?.classList.add('hidden');
        document.getElementById('securityActionOidcListGroup')?.classList.add('hidden');
        const oidcList = document.getElementById('securityActionOidcList');
        if (oidcList) { oidcList.textContent = ''; }
        currentLdapIdentityId = null;
    }

    // ---- Local directories (read-only view of LOCAL_SOURCES_FILE) ----
    const LOCAL_SOURCE_STATES = {
        ready: ['admin.localStateReady', 'Ready'],
        unknown: ['admin.localStateUnknown', 'Not checked'],
        missing: ['admin.localStateMissing', 'Directory missing'],
        no_access: ['admin.localStateNoAccess', 'No access for the WebSSH account'],
        marker_missing: ['admin.localStateMarker', 'Marker file missing (mount missing?)'],
        blocked: ['admin.localStateBlocked', 'Blocked: overlaps a protected directory'],
        unverified: ['admin.localStateUnverified', 'Not fully checked: folders cannot be renamed, deleted or have their permissions changed'],
        partly_checked: ['admin.localStatePartial', 'Partly checked: folders WebSSH cannot read, and the folders above and below them, cannot be renamed, deleted or have their permissions changed'],
        not_responding: ['admin.localStateHanging', 'Not responding'],
        error: ['admin.localStateError', 'Error, see the server log'],
    };

    // A read-write source on a file system mounted read-only can only be
    // read; the admin sees that here instead of on the first refused upload.
    function localSourceMode(source) {
        if (source.mode !== 'read-write') { return t('admin.localReadOnly', 'Read-only'); }
        if (source.mounted_read_only === true) {
            return t('admin.localMountedReadOnly', 'Read and write configured, but mounted read-only');
        }
        return t('admin.localReadWrite', 'Read and write');
    }

    // Why the server could not check a source completely (state_reason).
    const LOCAL_SOURCE_REASONS = {
        time_limit: ['admin.localReasonTime', 'the check reached its time limit'],
        folder_limit: ['admin.localReasonFolders', 'the check reached its folder limit'],
        unreadable_folders: ['admin.localReasonUnread', 'WebSSH cannot read some folders'],
        internal_error: ['admin.localReasonInternal', 'the check failed, see the server log'],
    };

    // What the administrator can do about a source not fully checked.
    const LOCAL_SOURCE_REMEDIES = {
        unverified: ['admin.localRemedyUnverified', 'Share a narrower directory, or make its folders readable for WebSSH.'],
        partly_checked: ['admin.localRemedyPartial', 'Make the folder readable for WebSSH, or share a narrower directory.'],
    };

    // Joins the parts with the punctuation of the language; the values are
    // inserted literally.
    function fillParts(template, parts) {
        return template.replace(/\{(\w+)\}/g, (match, name) => (Object.hasOwn(parts, name) ? parts[name] : match));
    }

    // The state, with the reason the server gives for a source it could
    // not check completely, and the remedy.
    function localSourceState(source) {
        const state = LOCAL_SOURCE_STATES[source.state] || LOCAL_SOURCE_STATES.error;
        let text = t(state[0], state[1]);
        let reason = null;
        if (source.state_folder) {
            reason = fillParts(t('admin.localReasonUnreadFirst', 'first folder WebSSH cannot read: {folder}'), { folder: source.state_folder });
        } else if (Object.hasOwn(LOCAL_SOURCE_REASONS, source.state_reason ?? '')) {
            const known = LOCAL_SOURCE_REASONS[source.state_reason];
            reason = t(known[0], known[1]);
        }
        if (reason !== null) {
            text = fillParts(t('admin.localStateWithReason', '{state} ({reason})'), { state: text, reason });
        }
        const remedy = Object.hasOwn(LOCAL_SOURCE_REMEDIES, source.state) ? LOCAL_SOURCE_REMEDIES[source.state] : null;
        return remedy
            ? fillParts(t('admin.localStateWithRemedy', '{state}. {remedy}'), { state: text, remedy: t(remedy[0], remedy[1]) })
            : text;
    }

    async function loadLocalSources() {
        const body = document.getElementById('localSourcesList');
        if (!body) { return; }
        let data;
        try {
            data = await api('/admin/api/local-sources', { cache: 'no-store' });
        } catch (e) {
            notify(e.message, 'error');
            return;
        }
        const sources = Array.isArray(data?.sources) ? data.sources : [];
        document.getElementById('localSourcesEmpty')?.classList.toggle('hidden', sources.length > 0);
        document.getElementById('localSourcesHint')?.classList.toggle('hidden', sources.length === 0);
        document.getElementById('localSourcesTableWrap')?.classList.toggle('hidden', sources.length === 0);
        body.textContent = '';
        for (const source of sources) {
            const row = document.createElement('tr');
            const grants = [];
            if (source.granted_users > 0) {
                grants.push(t('admin.localGrantUsers', 'Named accounts: {count}').replace('{count}', source.granted_users));
            }
            for (const role of source.roles || []) {
                grants.push(role === 'admin'
                    ? t('admin.localGrantAdmins', 'all administrators')
                    : t('admin.localGrantEveryone', 'every account'));
            }
            const cells = [
                [source.name, 'admin.localSourceName'],
                [source.path, 'admin.localSourcePath'],
                [localSourceMode(source), 'admin.localSourceMode'],
                [grants.join(', '), 'admin.localSourceGrants'],
                [localSourceState(source), 'admin.localSourceState'],
            ];
            for (const [text, label] of cells) {
                const cell = document.createElement('td');
                cell.dataset.label = t(label, '');
                cell.textContent = String(text ?? '');
                // The state can be a long sentence: it wraps instead of
                // widening the table past its panel.
                if (label === 'admin.localSourceState') { cell.className = 'admin-cell-wrap'; }
                row.append(cell);
            }
            row.dataset.state = source.state;
            body.append(row);
        }
    }

    async function checkLdapStatus() {
        const button = document.getElementById('ldapStatusCheck');
        const result = document.getElementById('ldapStatusResult');
        if (!button || !result) { return; }
        button.disabled = true;
        result.textContent = t('admin.ldapChecking', 'Checking...');
        try {
            const data = await api('/admin/api/ldap/status');
            result.textContent = t(
                'admin.ldapReady',
                'Ready ({transport}, provider {provider})'
            ).replace('{transport}', data.transport)
                .replace('{provider}', data.provider);
        } catch (e) {
            result.textContent = t('admin.unavailable', 'Unavailable');
            notify(e.message, 'error');
        } finally {
            button.disabled = false;
        }
    }

    async function loadLdapIdentity() {
        const context = securityRequests.current();
        if (context?.mode !== 'ldap-link' || !context.userId) { return; }
        const requestState = securityRequests.begin('list', { replace: true });
        if (!requestState) { return; }
        try {
            const data = await api(`/admin/api/users/${requestState.context.userId}/ldap-identity`);
            if (!securityRequests.isCurrent(requestState)) { return; }
            const identity = data.identity;
            currentLdapIdentityId = identity?.id || null;
            const usernameField = document.getElementById('securityActionDirectoryUsername');
            if (usernameField) {
                usernameField.value = identity?.directory_username || requestState.context.username;
                usernameField.disabled = Boolean(identity);
            }
            document.getElementById('securityActionNewPasswordGroup')?.classList.toggle('hidden', !identity);
            document.getElementById('submitSecurityAction').textContent = identity
                ? t('admin.ldapUnlink', 'Unlink LDAP')
                : t('admin.ldapLink', 'Link LDAP');
        } catch (e) {
            if (securityRequests.isCurrent(requestState)) { notify(e.message, 'error'); }
        } finally {
            securityRequests.finish(requestState);
        }
    }

    async function loadOidcIdentities() {
        const context = securityRequests.current();
        if (context?.mode !== 'oidc-link' || !context.userId) { return; }
        const requestState = securityRequests.begin('list', { replace: true });
        if (!requestState) { return; }
        const list = document.getElementById('securityActionOidcList');
        if (!list) {
            securityRequests.finish(requestState);
            return;
        }
        list.textContent = t('admin.loading', 'Loading...');
        try {
            const data = await api(
                `/admin/api/users/${requestState.context.userId}/oidc-identities`
            );
            if (!securityRequests.isCurrent(requestState)) { return; }
            const identities = data.identities || [];
            if (!identities.length) {
                list.textContent = t('admin.oidcNone', 'No linked OIDC identities');
                return;
            }
            list.innerHTML = trustedHTML(identities.map(identity => (
                `<div class="admin-oidc-identity">` +
                    `<div class="admin-oidc-identity-details">` +
                        `<code>${escapeHtml(identity.subject)}</code>` +
                        `<small>${escapeHtml(identity.issuer)}</small>` +
                    `</div>` +
                    `<button type="button" class="btn btn-danger" data-oidc-identity-id="${escapeHtml(identity.id)}">` +
                        `${escapeHtml(t('admin.oidcUnlink', 'Unlink'))}` +
                    `</button>` +
                `</div>`
            )).join(''));
            setSecurityActionPending(securityRequests.isPending('action'));
        } catch (e) {
            if (!securityRequests.isCurrent(requestState)) { return; }
            list.textContent = e.message;
            notify(e.message, 'error');
        } finally {
            securityRequests.finish(requestState);
        }
    }

    function openSecurityAction(mode, userId, username) {
        securityRequests.open({
            mode,
            userId: String(userId),
            username: String(username)
        });
        setSecurityActionPending(securityRequests.isPending('action'));
        clearSecurityActionFields();
        const isOidc = mode === 'oidc-link';
        const isLdap = mode === 'ldap-link';
        document.getElementById('securityActionTitle').textContent = isLdap
            ? t('admin.ldapManage', 'Manage LDAP identity')
            : isOidc
            ? t('admin.oidcManage', 'Manage OIDC identities')
            : t('admin.generateRecoveryCodes', 'Generate recovery codes');
        document.getElementById('securityActionHint').textContent = isLdap
            ? t(
                'admin.ldapManageHint',
                'Link {username} to exactly one verified directory identity. LDAP accounts cannot use local fallback authentication.'
            ).replace('{username}', () => username)
            : isOidc
            ? t(
                'admin.oidcManageHint',
                'Manage stable provider subjects for {username}. Confirm the target username before linking or unlinking.'
            ).replace('{username}', () => username)
            : t(
                'admin.recoveryGenerateHint',
                'Generate a new one-time recovery set for {username}. Existing recovery codes will stop working. A code replaces the second factor, not the password.'
            ).replace('{username}', () => username)
                + (document.querySelector(`tr[data-user-id="${CSS.escape(String(userId))}"]`)?.dataset.mfa === 'false'
                    ? ' ' + t('admin.recoveryMfaOff', 'MFA is off for this account, so sign-in does not ask for these codes.') : '');
        document.getElementById('securityActionSubjectGroup')?.classList.toggle('hidden', !isOidc);
        document.getElementById('securityActionDirectoryUsernameGroup')?.classList.toggle('hidden', !isLdap);
        document.getElementById('securityActionNewPasswordGroup')?.classList.add('hidden');
        document.getElementById('securityActionOidcListGroup')?.classList.toggle('hidden', !isOidc);
        document.getElementById('securityActionResultGroup')?.classList.add('hidden');
        document.getElementById('submitSecurityAction').textContent = isLdap
            ? t('admin.ldapLink', 'Link LDAP')
            : isOidc
            ? t('admin.oidcLinkIdentity', 'Link OIDC identity')
            : t('admin.continue', 'Continue');
        const modal = document.getElementById('securityActionModal');
        modal?.classList.add('show');
        modal?.setAttribute('aria-hidden', 'false');
        if (isOidc) { loadOidcIdentities(); }
        if (isLdap) { loadLdapIdentity(); }
        document.getElementById('securityActionConfirmation')?.focus();
    }

    // Checked here as well so that a typing mistake does not cost a
    // reauthentication; the server compares the same way.
    function securityActionConfirmed(context) {
        const input = document.getElementById('securityActionConfirmation');
        if (input.value.trim() === context.username) { return true; }
        notify(fillParts(t('admin.confirmationNameMismatch', 'The name does not match. Type "{username}" to confirm.'),
            { username: context.username }), 'error');
        input.focus();
        return false;
    }

    function showingRecoveryCodes() {
        return Boolean(document.getElementById('securityActionResult')?.value);
    }

    async function unlinkOidcIdentity(identityId) {
        const context = securityRequests.current();
        if (context?.mode !== 'oidc-link' || !context.userId || !securityActionConfirmed(context)) { return; }
        if (!await window.WebSSHConfirm.ask({title: t('admin.oidcUnlinkConfirm', 'Unlink this OIDC identity?'),
            confirmLabel: t('common.confirm', 'Confirm')}) || securityRequests.current() !== context) { return; }
        const requestState = securityRequests.begin('action');
        if (!requestState) { return; }
        const body = {
            confirm_username: document.getElementById('securityActionConfirmation').value.trim()
        };
        setSecurityActionPending(true);
        try {
            await stepUpApi(
                'oidc.unlink',
                `${requestState.context.userId}:${identityId}`,
                `/admin/api/users/${requestState.context.userId}/oidc-identities/${identityId}`,
                { method: 'DELETE', body }
            );
            if (!securityRequests.isCurrent(requestState)) { return; }
            clearSecurityReauthentication();
            notify(t('admin.oidcUnlinked', 'OIDC identity unlinked'), 'success');
            await loadOidcIdentities();
        } catch (e) {
            if (securityRequests.isCurrent(requestState)) {
                notify(e.message, 'error');
            }
        } finally {
            securityRequests.finish(requestState);
            if (securityRequests.current()) {
                setSecurityActionPending(securityRequests.isPending('action'));
            }
        }
    }

    async function submitSecurityAction() {
        const context = securityRequests.current();
        if (!context?.mode || !context.userId || !securityActionConfirmed(context)) { return; }
        const requestState = securityRequests.begin('action');
        if (!requestState) { return; }
        const body = {
            confirm_username: document.getElementById('securityActionConfirmation').value.trim()
        };
        let path = `/admin/api/users/${requestState.context.userId}/recovery`;
        let stepUpAction = 'recovery.reset';
        let stepUpTarget = requestState.context.userId;
        if (requestState.context.mode === 'oidc-link') {
            body.subject = document.getElementById('securityActionSubject').value.trim();
            path = `/admin/api/users/${requestState.context.userId}/oidc-link`;
            stepUpAction = 'oidc.link';
        } else if (requestState.context.mode === 'ldap-link') {
            body.directory_username = document.getElementById('securityActionDirectoryUsername').value.trim();
            if (currentLdapIdentityId) {
                body.new_password = document.getElementById('securityActionNewPassword').value;
                path = `/admin/api/users/${requestState.context.userId}/ldap-identities/${currentLdapIdentityId}`;
                stepUpAction = 'ldap.unlink';
                stepUpTarget = `${requestState.context.userId}:${currentLdapIdentityId}`;
            } else {
                path = `/admin/api/users/${requestState.context.userId}/ldap-link`;
                stepUpAction = 'ldap.link';
            }
        }
        setSecurityActionPending(true);
        try {
            const method = requestState.context.mode === 'ldap-link' && currentLdapIdentityId ? 'DELETE' : 'POST';
            const result = await stepUpApi(stepUpAction, stepUpTarget, path, { method, body });
            if (!securityRequests.isCurrent(requestState)) { return; }
            clearSecurityReauthentication();
            if (requestState.context.mode === 'recovery') {
                const codes = result.codes || [];
                document.getElementById('securityActionResult').value = codes.join('\n');
                document.getElementById('securityActionCodeActions')
                    ?.replaceChildren(window.WebSSHAccountControls.recoveryCodeActions(codes, notify));
                document.getElementById('securityActionResultGroup')?.classList.remove('hidden');
                notify(t('admin.recoveryGenerated', 'Recovery codes generated'), 'success');
            } else if (requestState.context.mode === 'oidc-link') {
                notify(t('admin.oidcLinked', 'OIDC identity linked'), 'success');
                document.getElementById('securityActionSubject').value = '';
                await loadOidcIdentities();
            } else {
                notify(
                    currentLdapIdentityId
                        ? t('admin.ldapUnlinked', 'LDAP identity unlinked')
                        : t('admin.ldapLinked', 'LDAP identity linked'),
                    'success'
                );
                currentLdapIdentityId = null;
                closeSecurityAction();
                await loadUsers();
            }
        } catch (e) {
            if (securityRequests.isCurrent(requestState)) {
                notify(e.message, 'error');
            }
        } finally {
            securityRequests.finish(requestState);
            if (securityRequests.current()) {
                setSecurityActionPending(securityRequests.isPending('action'));
            }
        }
    }

    function initUsers() {
        const closeUserMenus = () => document.querySelectorAll('.admin-action-menu[open]').forEach(menu => { menu.open = false; });
        window.addEventListener('resize', closeUserMenus);
        document.addEventListener('scroll', event => {
            if (!event.target.closest?.('.admin-actions')) {
                document.querySelectorAll('.admin-action-menu[open]').forEach(menu => {
                    if (getComputedStyle(menu.querySelector('.admin-actions')).position === 'fixed') menu.open = false;
                });
            }
        }, true);
        document.addEventListener('keydown', event => {
            if (event.key === 'Escape') closeUserMenus();
        });
        document.addEventListener('click', event => {
            if (!event.target.closest('.admin-action-menu')) closeUserMenus();
        });
        document.getElementById('adminRefreshUsers')?.addEventListener('click', loadUsers);
        document.getElementById('adminUsersBody')?.addEventListener('click', async (e) => {
            const summary = e.target.closest('.admin-action-menu > summary');
            if (summary) {
                e.preventDefault();
                const selected = summary.parentElement;
                const opening = !selected.open;
                document.querySelectorAll('.admin-action-menu[open]').forEach(menu => {
                    menu.open = false;
                });
                selected.open = opening;
                if (opening) {
                    const actions = selected.querySelector('.admin-actions');
                    const anchor = summary.getBoundingClientRect();
                    const bounds = actions.getBoundingClientRect();
                    actions.style.left = `${Math.max(12, Math.min(anchor.right - bounds.width, innerWidth - bounds.width - 12))}px`;
                    actions.style.top = `${Math.max(12, Math.min(anchor.bottom + 6, innerHeight - bounds.height - 12))}px`;
                }
                return;
            }
            const btn = e.target.closest('button[data-act]');
            if (!btn || btn.disabled) { return; }
            const actionMenu = btn.closest('.admin-action-menu');
            if (actionMenu) { actionMenu.open = false; }
            const tr = btn.closest('tr');
            const userId = tr?.dataset.userId;
            const username = tr?.dataset.username;
            const action = btn.dataset.act;
            if (!userId) { return; }
            if (action === 'recovery' || action === 'oidc-link' || action === 'ldap-link') {
                openSecurityAction(action, userId, username);
                return;
            }
            if (action === 'delete' && !await window.WebSSHConfirm.ask({
                title: window.WebSSHAccountControls.deletionConfirmation(username, t),
                confirmLabel: t('common.delete', 'Delete'),
            })) { return; }
            doUserAction(userId, action);
        });
        document.getElementById('closeSecurityAction')?.addEventListener('click', closeSecurityAction);
        document.getElementById('securityActionModal')?.addEventListener('click', e => {
            if (e.target.id === 'securityActionModal' && !showingRecoveryCodes()) { closeSecurityAction(); }
        });
        document.getElementById('securityActionCodesSaved')?.addEventListener('click', closeSecurityAction);
        document.getElementById('submitSecurityAction')?.addEventListener('click', submitSecurityAction);
        document.getElementById('securityActionOidcList')?.addEventListener('click', e => {
            const button = e.target.closest('button[data-oidc-identity-id]');
            if (button) { unlinkOidcIdentity(button.dataset.oidcIdentityId); }
        });

        // Add-user modal
        const modal = document.getElementById('addUserModal');
        const open = () => {
            if (!modal) { return; }
            modal.classList.add('show');
            modal.setAttribute('aria-hidden', 'false');
            document.getElementById('newUsername')?.focus();
        };
        const close = () => {
            if (!modal) { return; }
            modal.classList.remove('show');
            modal.setAttribute('aria-hidden', 'true');
            document.getElementById('adminAddUserBtn')?.focus();
        };
        document.getElementById('adminAddUserBtn')?.addEventListener('click', open);
        document.getElementById('closeAddUser')?.addEventListener('click', close);
        // Escape closes the open administrator dialog like its Cancel button.
        // The step-up prompt handles its own Escape first and marks the event.
        document.addEventListener('keydown', event => {
            // Tab stays inside the open Add User dialog, as in the step-up
            // prompt, which handles Tab itself while it is open on top.
            if (event.key === 'Tab' && modal?.classList.contains('show') && !activeStepUpPrompt) {
                const fields = Array.from(modal.querySelectorAll('button, input'))
                    .filter(field => !field.disabled && field.getClientRects().length);
                const index = fields.indexOf(document.activeElement);
                if (index < 0 || (event.shiftKey && index === 0)
                    || (!event.shiftKey && index === fields.length - 1)) {
                    event.preventDefault();
                    (event.shiftKey ? fields.at(-1) : fields[0])?.focus();
                }
                return;
            }
            if (event.key !== 'Escape' || event.isComposing || event.defaultPrevented) { return; }
            const isOpen = id => document.getElementById(id)?.classList.contains('show');
            const enabled = id => !document.getElementById(id)?.disabled;
            if (isOpen('restoreSecondConfirmModal') || isOpen('restoreFirstConfirmModal')) {
                const cancel = isOpen('restoreSecondConfirmModal')
                    ? 'restoreSecondCancelButton' : 'restoreFirstCancelButton';
                if (!enabled(cancel)) { return; }
                event.preventDefault();
                closeRestoreModals();
            } else if (isOpen('securityActionModal')) {
                event.preventDefault();
                // The codes cannot be shown again.
                if (!showingRecoveryCodes()) { closeSecurityAction(); }
            } else if (isOpen('addUserModal')) {
                event.preventDefault();
                close();
            }
        });
        modal?.addEventListener('click', (e) => { if (e.target === modal) { close(); } });
        document.getElementById('submitNewUser')?.addEventListener('click', async () => {
            const username = document.getElementById('newUsername').value.trim();
            const password = document.getElementById('newPassword').value;
            const isAdmin = document.getElementById('newIsAdmin').checked;
            const refused = !/^[A-Za-z0-9_]{3,32}$/.test(username)
                ? ['newUsername', t('auth.usernameRules', '3-32 characters: letters, numbers, and underscore only')]
                : Array.from(password).length < 8 ? ['newPassword', t('auth.passwordHint', 'Minimum 8 characters')] : null;
            if (refused) {
                notify(refused[1], 'error');
                document.getElementById(refused[0]).focus();
                return;
            }
            try {
                await stepUpApi('user.create', username, '/admin/api/users', {
                    method: 'POST', body: { username, password, is_admin: isAdmin }
                });
                close();
                document.getElementById('newUsername').value = '';
                document.getElementById('newPassword').value = '';
                document.getElementById('newIsAdmin').checked = false;
                await loadUsers();
                notify(t('admin.userCreated', 'User created'), 'success');
            } catch (e) {
                notify(e.message, 'error');
            }
        });
    }

    // ---- Audit logs ----
    const audit = { offset: 0, limit: 100, total: 0 };
    let auditRequestGeneration = 0;

    function auditMessageHtml(message) {
        const text = value => escapeHtml(window.VisibleText.mark(value));
        const entry = window.AuditMessage.parse(message);
        if (!entry) { return `<span class="audit-raw">${text(message)}</span>`; }
        const who = window.AuditMessage.summary(entry.fields);
        const rows = [['event', entry.event], ...entry.fields].map(([key, value]) => `<dt>${text(key)}</dt><dd>${text(value)}</dd>`).join('');
        return '<details class="audit-entry"><summary>'
            + `<strong>${text(window.AuditMessage.title(entry.event, t))}</strong>`
            + (who.length ? `<span class="audit-who">${who.map(text).join(' · ')}</span>` : '')
            + `</summary><dl>${rows}</dl></details>`;
    }

    function renderAudit(items) {
        const body = document.getElementById('adminAuditBody');
        body.replaceChildren();
        if (!items.length) {
            body.innerHTML = trustedHTML(`<tr><td colspan="4" class="admin-muted ui-empty-table">${escapeHtml(t('admin.noLogs', 'No log entries'))}</td></tr>`);
            return;
        }
        items.forEach(e => {
            const tr = document.createElement('tr');
            const level = e.level || '';
            tr.innerHTML =
                trustedHTML(`<td>${escapeHtml(fmtDate(e.timestamp))}</td>` +
                `<td><span class="admin-badge level-${escapeHtml(level)}">${escapeHtml(level)}</span></td>` +
                `<td>${escapeHtml(e.logger || '')}</td>` +
                `<td class="admin-message">${auditMessageHtml(e.message || '')}</td>`);
            body.appendChild(tr);
        });
        labelResponsiveTableRows(document.getElementById('adminAuditTable'));
    }

    function updateAuditPageInfo() {
        const info = document.getElementById('auditPageInfo');
        const from = audit.total === 0 ? 0 : audit.offset + 1;
        const to = Math.min(audit.offset + audit.limit, audit.total);
        info.textContent = `${from}–${to} / ${audit.total}`;
        document.getElementById('auditPrev').disabled = audit.offset <= 0;
        document.getElementById('auditNext').disabled = audit.offset + audit.limit >= audit.total;
    }

    async function loadAudit(offset = audit.offset) {
        const generation = ++auditRequestGeneration;
        const level = document.getElementById('auditLevel').value;
        const q = document.getElementById('auditSearch').value.trim();
        const params = new URLSearchParams({ offset, limit: audit.limit });
        document.getElementById('auditPrev').disabled = true;
        document.getElementById('auditNext').disabled = true;
        if (level) { params.set('level', level); }
        if (q) { params.set('q', q); }
        try {
            const data = await api('/admin/api/audit?' + params.toString());
            if (generation !== auditRequestGeneration) { return; }
            audit.total = data.total || 0;
            const retention = document.getElementById('auditRetention');
            if (data.backup_count && retention.dataset.draft !== 'true') { retention.value = data.backup_count; }
            audit.offset = data.offset || 0;
            renderAudit(data.items || []);
            updateAuditPageInfo();
        } catch (e) {
            if (generation !== auditRequestGeneration) { return; }
            notify(e.message, 'error');
        } finally {
            if (generation === auditRequestGeneration) { updateAuditPageInfo(); }
        }
    }

    function initAudit() {
        document.getElementById('auditRefresh')?.addEventListener('click', () => { loadAudit(0); });
        document.getElementById('auditLevel')?.addEventListener('change', () => { loadAudit(0); });
        let searchTimer = null;
        document.getElementById('auditSearch')?.addEventListener('input', () => {
            auditRequestGeneration += 1;
            clearTimeout(searchTimer);
            searchTimer = setTimeout(() => { loadAudit(0); }, 300);
        });
        document.getElementById('auditPrev')?.addEventListener('click', () => {
            loadAudit(Math.max(0, audit.offset - audit.limit));
        });
        document.getElementById('auditNext')?.addEventListener('click', () => {
            loadAudit(audit.offset + audit.limit);
        });
        document.getElementById('auditExportBtn')?.addEventListener('click', async () => {
            const params = new URLSearchParams();
            const level = document.getElementById('auditLevel').value;
            const q = document.getElementById('auditSearch').value.trim();
            if (level) { params.set('level', level); }
            if (q) { params.set('q', q); }
            try {
                const result = await window.WebSSHSecurityUI.downloadAuditExport(
                    APP_ROOT + '/admin/api/audit/export?' + params.toString(),
                    { translate: t }
                );
                if (result.truncated) {
                    notify(
                        t(
                            'admin.auditExportTruncated',
                            'Audit export contains only the newest {count} retained records because the scan limit was reached.'
                        ).replace('{count}', result.scanned),
                        'warning'
                    );
                }
            } catch (err) {
                notify(err.message, 'error');
            }
        });
    }

    // ---- Settings ----
    const SECURITY_FEATURE_LABELS = Object.freeze({
        passkey: ['admin.featurePasskeys', 'Passkeys'],
        totp: ['admin.featureTotp', 'Authenticator apps (TOTP)'],
        oidc: ['admin.featureOidc', 'OpenID Connect (OIDC)'],
        ldap: ['admin.featureLdap', 'LDAP directory login'],
        recovery: ['admin.featureRecovery', 'Recovery codes']
    });
    let securityFeatureSnapshot = [];
    const securityFeatureWrites = new Set();
    let securityFeatureReadGeneration = 0;

    function securityFeatureLabel(name) {
        const definition = SECURITY_FEATURE_LABELS[name];
        return definition ? t(...definition) : name;
    }

    // Why passkeys cannot be switched on here, for the address this page is
    // open on: an IP address or plain HTTP cannot carry them at all; a host
    // name over HTTPS gets the three lines to set before a restart.
    function passkeyAddressAdvice() {
        const advice = window.WebSSHSecurityUI.passkeyAddress(window.location);
        const box = document.createElement('div');
        box.className = 'admin-passkey-advice';
        const text = document.createElement('p');
        text.className = 'admin-muted';
        if (!advice.usable) {
            text.textContent = t('admin.passkeyAddressUnusable',
                'Passkeys need a host name and HTTPS. The address this page is open on cannot use them; open WebSSH through its HTTPS host name first.');
            box.appendChild(text);
            return box;
        }
        text.textContent = t('admin.passkeyAddressLines',
            'For this address, set these lines in the environment and restart WebSSH. Everyone then signs in with passkeys through this address only.');
        const lines = document.createElement('pre');
        lines.className = 'admin-passkey-lines';
        lines.textContent = advice.lines.join('\n');
        box.append(text, lines);
        return box;
    }

    function renderSecurityFeatures(features) {
        const list = document.getElementById('securityFeatureList');
        const status = document.getElementById('securityFeatureStatus');
        if (!list || !status) { return; }
        securityFeatureSnapshot = Array.isArray(features) ? features : [];
        list.textContent = '';
        for (const feature of securityFeatureSnapshot) {
            const state = window.WebSSHSecurityUI.featureToggleState(feature);
            const row = document.createElement('div');
            row.className = 'admin-auth-feature-row';

            const label = document.createElement('label');
            label.className = 'admin-auth-feature-label';
            const input = document.createElement('input');
            input.type = 'checkbox';
            input.dataset.securityFeature = state.name;
            input.checked = state.checked;
            input.disabled = state.disabled || securityFeatureWrites.has(state.name);
            const title = document.createElement('strong');
            const labelText = securityFeatureLabel(state.name);
            title.textContent = labelText;
            label.append(input, title);

            const reason = document.createElement('p');
            reason.className = 'admin-muted';
            reason.textContent = window.WebSSHSecurityUI.featureStatusReason(
                feature,
                labelText,
                t
            );
            row.append(label, reason);
            if (state.disabled) { label.tabIndex = 0; label.title = reason.textContent + ' ' + (feature.configuration_keys || []).join(', '); label.setAttribute('aria-label', label.title); }
            if (feature.configuration_keys?.length) {
                const configuration = document.createElement('details');
                configuration.className = 'admin-feature-config';
                const summary = document.createElement('summary');
                summary.textContent = t(
                    'admin.deploymentConfiguration',
                    'Deployment configuration'
                );
                const configurationBody = document.createElement('p');
                configurationBody.className = 'admin-muted';
                const keys = document.createElement('code');
                keys.textContent = (feature.configuration_keys || []).join(', ');
                configurationBody.append(keys, ' · ');
                const guide = document.createElement('a');
                guide.href = feature.documentation_url;
                guide.target = '_blank';
                guide.rel = 'noopener noreferrer';
                guide.textContent = t('admin.openSetupGuide', 'Open setup guide');
                configurationBody.appendChild(guide);
                configuration.append(summary, configurationBody);
                if (state.name === 'passkey' && !feature.deployment_allowed) {
                    configuration.appendChild(passkeyAddressAdvice());
                }
                row.appendChild(configuration);
            }
            list.appendChild(row);
        }
        status.textContent = securityFeatureSnapshot.length
            ? t('admin.featureStatusLoaded', 'Feature status loaded')
            : t('admin.noAuthenticationFeatures', 'No authentication features reported');
    }

    async function loadSecurityFeatures() {
        const status = document.getElementById('securityFeatureStatus');
        if (!status) { return; }
        if (securityFeatureWrites.size) { return; }
        const generation = ++securityFeatureReadGeneration;
        status.textContent = t('admin.featureStatusLoading', 'Loading feature status…');
        try {
            const data = await api('/admin/api/security-features');
            if (generation !== securityFeatureReadGeneration) { return; }
            renderSecurityFeatures(data.features || []);
        } catch (e) {
            if (generation !== securityFeatureReadGeneration) { return; }
            status.textContent = e.message;
            notify(e.message, 'error');
        }
    }

    let settingsReadGeneration = 0;
    const settingsWrites = new Set();
    const SETTING_TOGGLES = [
        ['settingCredentials', 'credentials_enabled'],
        ['settingAutomation', 'automation_enabled'],
        ['settingHerdr', 'herdr_enabled'],
        ['settingSupportLinks', 'support_links_enabled'],
        ['settingTailnetRestriction', 'tailscale_ssh_restrict_tailnet_routes'],
        // Only servers that know the role permissions send these.
        ['settingDiscoveryUsers', 'host_discovery_users'],
        ['settingReachabilityUsers', 'host_reachability_users'],
        ['settingRequirePostQuantum', 'ssh_require_post_quantum'],
        ['settingHostSharing', 'host_sharing_enabled'],
        ['settingServiceMap', 'service_map_enabled'],
    ];
    const SIGN_IN_PROTECTION_FIELDS = [
        ['signInUsernameLimit', 'login_username_limit'],
        ['signInUsernameGlobalLimit', 'login_username_global_limit'],
        ['signInIpv6Prefix', 'ratelimit_ipv6_prefix'],
    ];

    function setSignInFieldError(input, message) {
        const error = document.getElementById(input.id + 'Error');
        if (message) {
            input.setAttribute('aria-invalid', 'true');
        } else {
            input.removeAttribute('aria-invalid');
        }
        if (error) {
            error.textContent = message || '';
            error.classList.toggle('hidden', !message);
        }
    }

    // A settings reload (tab switch, another switch saved) refreshes only
    // fields the administrator has not edited since the last save, so an
    // unsaved draft and its error state survive.
    function renderSignInProtection(data, { replaceDraft = false } = {}) {
        const form = document.getElementById('signInProtection');
        if (!form) { return; }
        for (const [id, key] of SIGN_IN_PROTECTION_FIELDS) {
            const input = document.getElementById(id);
            if (!input) { continue; }
            input.disabled = false;
            if (input.dataset.draft === 'true' && !replaceDraft) { continue; }
            delete input.dataset.draft;
            if (Number.isInteger(data[key])) { input.value = String(data[key]); }
            setSignInFieldError(input, '');
        }
        document.getElementById('signInProtectionSave').disabled = false;
    }

    function renderTailnetRestrictionState(data) {
        const state = document.getElementById('tailnetRestrictionState');
        if (!state || typeof data.tailscale_ssh_enabled !== 'boolean') { return; }
        state.textContent = data.tailscale_ssh_enabled
            ? t('admin.tailnetRestrictionActive', 'Tailscale SSH is enabled on this server, so this setting is in effect.')
            : t('admin.tailnetRestrictionInactive', 'Tailscale SSH is not enabled on this server, so this setting currently has no effect.');
        state.classList.remove('hidden');
    }

    function signInRangeMessage(input) {
        return t('admin.signInValueRange', 'Enter a whole number from {min} to {max}.')
            .replace('{min}', String(input.min)).replace('{max}', String(input.max));
    }

    function signInGlobalBelowSourceMessage() {
        return t('admin.signInGlobalBelowSource', 'Attempts from all sources must be at least the attempts per source.');
    }

    function readSignInProtection() {
        const values = {};
        let firstInvalid = null;
        for (const [id, key] of SIGN_IN_PROTECTION_FIELDS) {
            const input = document.getElementById(id);
            const raw = input.value.trim();
            const value = Number(raw);
            if (!/^\d+$/.test(raw) || value < Number(input.min) || value > Number(input.max)) {
                setSignInFieldError(input, signInRangeMessage(input));
                firstInvalid = firstInvalid || input;
                continue;
            }
            setSignInFieldError(input, '');
            values[key] = value;
        }
        const ceiling = document.getElementById('signInUsernameGlobalLimit');
        if (!firstInvalid && values.login_username_global_limit < values.login_username_limit) {
            setSignInFieldError(ceiling, signInGlobalBelowSourceMessage());
            firstInvalid = ceiling;
        }
        if (firstInvalid) {
            // The per-field messages are not live regions; one status line
            // announces the first problem instead of several alerts at once.
            document.getElementById('signInProtectionStatus').textContent =
                document.getElementById(firstInvalid.id + 'Error')?.textContent || '';
            firstInvalid.focus();
            return null;
        }
        return values;
    }

    function signInServerErrorMessage(error, input) {
        if (error.code === 'global_limit_below_source_limit') { return signInGlobalBelowSourceMessage(); }
        if (error.code === 'out_of_range' && input) { return signInRangeMessage(input); }
        return error.message;
    }

    async function saveSignInProtection(event) {
        event.preventDefault();
        const status = document.getElementById('signInProtectionStatus');
        const save = document.getElementById('signInProtectionSave');
        status.textContent = '';
        const values = readSignInProtection();
        if (!values) { return; }
        save.disabled = true;
        settingsWrites.add('sign_in_protection');
        settingsReadGeneration += 1;
        try {
            const data = await stepUpApi('settings.update', 'global', '/admin/api/settings', {
                method: 'POST', body: values
            });
            renderSignInProtection(data, { replaceDraft: true });
            status.textContent = t('admin.settingsSaved', 'Settings saved');
            notify(t('admin.settingsSaved', 'Settings saved'), 'success');
        } catch (error) {
            const field = SIGN_IN_PROTECTION_FIELDS.find(([, key]) => key === error.setting);
            const input = field ? document.getElementById(field[0]) : null;
            const message = signInServerErrorMessage(error, input);
            if (input) { setSignInFieldError(input, message); }
            status.textContent = message;
            notify(message, 'error');
        } finally {
            settingsWrites.delete('sign_in_protection');
            save.disabled = false;
        }
    }

    let runtimeFeatureSnapshot = null;

    function renderRuntimeFeatures(policies) {
        runtimeFeatureSnapshot = policies || null;
        const fill = (text, values) => Object.entries(values).reduce((out, [name, value]) => out.replaceAll(`{${name}}`, String(value)), text);
        const features = {
            sftp_chmod_enabled: ['admin.runtimeChmod', 'Change file permissions', 'admin.runtimeChmodHint', 'Change Unix permissions over SFTP. Safe server support and SSH account permissions remain required.'],
            server_operations_enabled: ['admin.runtimeServerOperations', 'Server operations', 'admin.runtimeServerOperationsHint', 'Manage services, containers and processes or reboot servers. Target review, confirmation and reauthentication remain required.'],
            tmux_enabled: ['admin.runtimeTmux', 'Persistent terminals (tmux)', 'admin.runtimeTmuxHint', 'Keep sessions on the destination server. Applies to new connections; existing sessions stay open.'],
            tmux_default: ['admin.runtimeTmuxDefault', 'Preselect tmux for new connections', 'admin.runtimeTmuxDefaultHint', 'Users can change this per connection. Only applies when tmux is enabled.'],
        };
        for (const [name, [labelKey, label, hintKey, hintText]] of Object.entries(features)) {
            const row = document.querySelector(`[data-runtime-feature="${name}"]`);
            const policy = policies?.[name];
            if (!row) continue;
            row.hidden = !policy;
            if (!policy) continue;
            const copy = document.createElement('div');
            const title = document.createElement('label'); title.htmlFor = 'runtime-' + name;
            const strong = document.createElement('strong'); strong.textContent = t(labelKey, label); title.append(strong);
            const hint = document.createElement('p'); hint.className = 'admin-muted'; hint.textContent = t(hintKey, hintText);
            const source = document.createElement('p'); source.className = 'admin-policy-source';
            const setting = { setting: policy.environment_key + '=' + policy.enabled };
            source.textContent = policy.locked
                ? fill(t('admin.runtimeLocked', 'Controlled by Compose/environment: {setting}'), setting)
                : policy.migrated ? t('admin.runtimeMigrated', 'Preserved value from the previous installation · editable here.')
                : policy.source === 'admin' ? t('admin.runtimeSourceAdmin', 'Source: admin setting') : t('admin.runtimeSourceDefault', 'Source: product default');
            if (policy.locked && policy.migrated) source.append(' · ' + t('admin.runtimeLockedMigrated', 'WebSSH saved this value from the environment.'));
            const link = document.createElement('a'); link.href = 'https://github.com/bifrost0x/webssh/wiki/Configuration-Reference'; link.target = '_blank'; link.rel = 'noopener noreferrer'; link.textContent = 'Wiki';
            if (policy.locked && policy.saved_value !== null) source.append(' · ' + fill(t('admin.runtimeSavedValue', 'Saved admin value: {value}. Review before removing the Compose override: this saved value will then apply.'), { value: policy.saved_value }));
            source.append(' · ', link); copy.append(title, hint, source);
            const control = document.createElement('label'); control.className = 'admin-switch';
            const input = document.createElement('input'); input.type = 'checkbox'; input.id = 'runtime-' + name; input.checked = policy.enabled; input.disabled = policy.locked;
            if (policy.locked) { control.tabIndex = 0; control.title = fill(t('admin.runtimeLockedTitle', 'To change, remove or update {key} in Compose/environment and recreate the container. The saved admin value is retained.'), { key: policy.environment_key }); control.setAttribute('aria-label', control.title); }
            input.addEventListener('change', async () => {
                input.disabled = true;
                try {
                    await stepUpApi('settings.update', 'global', '/admin/api/settings', {method:'POST', body:{[name]:input.checked}});
                    notify(t('admin.settingsSaved', 'Settings saved'), 'success');
                }
                catch (error) { notify(error.message, 'error'); }
                finally { await loadSettings(); }
            });
            // The label states what the switch currently does (admin.css).
            const on = document.createElement('span'); on.className = 'admin-switch-on'; on.textContent = t('common.enabled', 'Enabled');
            const off = document.createElement('span'); off.className = 'admin-switch-off'; off.textContent = t('common.disabled', 'Disabled');
            control.append(input, on, off); row.replaceChildren(copy, control);
        }
    }

    async function loadSettings() {
        const generation = ++settingsReadGeneration;
        try {
            const data = await api('/admin/api/settings');
            if (generation !== settingsReadGeneration) { return; }
            renderRuntimeFeatures(data.runtime_features);
            for (const [id, name] of [['settingAutomation','automation_enabled'],['settingRegistration','registration_enabled']]) {
                const input = document.getElementById(id); if (!input) continue;
                const policy = data.setting_sources?.[name]; input.dataset.deploymentLocked = String(!!policy?.locked);
                const control = input.closest('label');
                if (control && policy?.locked) { control.tabIndex = 0; control.title = policy.source === 'production' ? 'DEPLOYMENT_PROFILE=production' : policy.environment_key + ': Compose / environment'; }
            }
            const registration = document.getElementById('settingRegistration');
            if (registration && !settingsWrites.has('registration')) {
                registration.checked = !!data.registration_enabled;
                registration.disabled = registration.dataset.deploymentLocked === 'true';
            }
            const gateway = document.getElementById('settingSshGateway');
            if (gateway && !settingsWrites.has('gateway')) {
                gateway.checked = data.ssh_gateway_enabled === true;
                gateway.disabled = false;
            }
            document.querySelectorAll('[data-setting-optional]').forEach(row => {
                row.classList.toggle('hidden', typeof data[row.dataset.settingOptional] !== 'boolean');
            });
            for (const [id, key] of SETTING_TOGGLES) {
                const input = document.getElementById(id);
                if (input && !settingsWrites.has(key)) {
                    input.checked = data[key] === true;
                    input.disabled = input.dataset.deploymentLocked === 'true';
                }
            }
            if (!settingsWrites.has('sign_in_protection')) {
                renderSignInProtection(data);
            }
            renderTailnetRestrictionState(data);
        } catch (e) {
            if (generation !== settingsReadGeneration) { return; }
            notify(e.message, 'error');
        }
        await loadSecurityFeatures();
        await loadGitHubConfig();
    }

    let githubDraftRevision = 0;
    let githubSavedRevision = 0;
    let githubReadGeneration = 0;
    let githubWritePending = false;
    let githubSecretStored = false;

    async function loadGitHubConfig() {
        const status = document.getElementById('githubAuthStatus');
        if (!status) { return; }
        if (githubDraftRevision !== githubSavedRevision) { return; }
        const revision = githubDraftRevision;
        const generation = ++githubReadGeneration;
        try {
            const data = await api('/admin/api/github-auth/config');
            if (generation !== githubReadGeneration || revision !== githubDraftRevision) { return; }
            const item = data.configuration || {};
            document.getElementById('githubAuthEnabled').checked = !!item.enabled;
            document.getElementById('githubAuthClientId').value = item.client_id || '';
            document.getElementById('githubAuthClientSecret').value = '';
            githubSecretStored = item.client_secret_configured === true;
            document.getElementById('githubAuthRedirectUri').value = item.redirect_uri || '';
            document.getElementById('githubAuthAllowedOrgs').value = (item.allowed_orgs || []).join(', ');
            document.getElementById('githubAuthAutoProvision').checked = !!item.auto_provision;
            document.getElementById('githubAuthSecretState').textContent = item.client_secret_configured
                ? t(
                    'admin.githubSecretStored',
                    'A client secret is stored. Enter a value only to replace it.'
                )
                : t('admin.githubNoSecret', 'No client secret stored');
            status.textContent = item.active
                ? t('admin.githubSignInActive', 'GitHub sign-in is active')
                : (item.error || t('admin.githubSignInDisabled', 'GitHub sign-in is disabled'));
        } catch (error) {
            if (generation !== githubReadGeneration || revision !== githubDraftRevision) { return; }
            status.textContent = error.message;
        }
    }

    async function writeGitHubConfig(body, messageKey, fallback) {
        if (githubWritePending) { return; }
        githubWritePending = true;
        githubReadGeneration += 1;
        const revision = githubDraftRevision;
        const buttons = ['githubAuthSave', 'githubAuthClearSecret']
            .map(id => document.getElementById(id)).filter(Boolean);
        buttons.forEach(button => { button.disabled = true; });
        try {
            await stepUpApi('github.config', 'global', '/admin/api/github-auth/config', {
                method: 'POST', body
            });
            if (revision === githubDraftRevision) { githubSavedRevision = revision; }
            await loadGitHubConfig();
            notify(t(messageKey, fallback), 'success');
        } finally {
            githubWritePending = false;
            buttons.forEach(button => { button.disabled = false; });
        }
    }

    async function saveGitHubConfig() {
        const secret = document.getElementById('githubAuthClientSecret').value;
        const body = {
            enabled: document.getElementById('githubAuthEnabled').checked,
            client_id: document.getElementById('githubAuthClientId').value.trim(),
            redirect_uri: document.getElementById('githubAuthRedirectUri').value.trim(),
            allowed_orgs: document.getElementById('githubAuthAllowedOrgs').value
                .split(',').map(value => value.trim()).filter(Boolean),
            auto_provision: document.getElementById('githubAuthAutoProvision').checked
        };
        if (secret) { body.client_secret = secret; }
        if (body.enabled && (!body.client_id || !body.redirect_uri || !(secret || githubSecretStored))) {
            throw new Error(t('admin.githubIncomplete', 'To enable GitHub sign-in, enter the client ID, the client secret and the callback URL.'));
        }
        await writeGitHubConfig(body, 'admin.settingsSaved', 'Settings saved');
    }

    async function clearGitHubSecret() {
        if (!await window.WebSSHConfirm.ask({title: t(
            'admin.githubClearSecretConfirm',
            'Disable GitHub sign-in and permanently remove the stored client secret?'
        ), confirmLabel: t('common.confirm', 'Confirm')})) { return; }
        await writeGitHubConfig(
            { enabled: false, clear_client_secret: true },
            'admin.githubSecretRemoved', 'GitHub client secret removed'
        );
    }

    function initSettings() {
        ['githubAuthEnabled', 'githubAuthClientId', 'githubAuthClientSecret',
            'githubAuthRedirectUri', 'githubAuthAllowedOrgs', 'githubAuthAutoProvision']
            .forEach(id => {
                const input = document.getElementById(id);
                input?.addEventListener('input', () => { githubDraftRevision += 1; });
                input?.addEventListener('change', () => { githubDraftRevision += 1; });
            });
        document.getElementById('ldapStatusCheck')?.addEventListener('click', checkLdapStatus);
        document.getElementById('localSourcesRefresh')?.addEventListener('click', loadLocalSources);
        document.getElementById('githubAuthSave')?.addEventListener('click', () => {
            saveGitHubConfig().catch(error => notify(error.message, 'error'));
        });
        document.getElementById('githubAuthClearSecret')?.addEventListener('click', () => {
            clearGitHubSecret().catch(error => notify(error.message, 'error'));
        });
        document.getElementById('securityFeatureList')?.addEventListener('change', async (event) => {
            const target = event.target;
            if (!target.matches('input[data-security-feature]')) { return; }
            const featureName = target.dataset.securityFeature;
            if (securityFeatureWrites.has(featureName)) { return; }
            const enabling = target.checked;
            target.disabled = true;
            securityFeatureWrites.add(featureName);
            securityFeatureReadGeneration += 1;
            try {
                let impactApproval;
                if (!enabling) {
                    const preview = await api(`/admin/api/security-features/${encodeURIComponent(featureName)}/impact`);
                    if (!await window.WebSSHAccountControls.confirmFeatureImpact(preview, securityFeatureLabel(featureName), t)) return;
                    impactApproval = preview.approval;
                }
                const data = await stepUpApi('security_feature.update', featureName, `/admin/api/security-features/${encodeURIComponent(featureName)}`, {
                    method: 'POST',
                    body: {
                        enabled: enabling,
                        confirm_session_fallback: !enabling,
                        impact_approval: impactApproval
                    }
                });
                if (data.feature?.name === featureName) {
                    securityFeatureSnapshot = securityFeatureSnapshot.map(feature => (
                        feature.name === featureName ? data.feature : feature
                    ));
                }
                notify(t('admin.settingsSaved', 'Settings saved'), 'success');
            } catch (err) {
                notify(err.message, 'error');
            } finally {
                securityFeatureWrites.delete(featureName);
                renderSecurityFeatures(securityFeatureSnapshot);
                await loadSecurityFeatures();
                Array.from(document.querySelectorAll('input[data-security-feature]'))
                    .find(input => input.dataset.securityFeature === featureName)?.focus();
            }
        });
        document.getElementById('settingSshGateway')?.addEventListener('change', async (e) => {
            const target = e.target;
            const enabled = target.checked;
            target.disabled = true;
            settingsWrites.add('gateway');
            settingsReadGeneration += 1;
            try {
                const data = await stepUpApi('settings.update', 'global', '/admin/api/settings', {
                    method: 'POST', body: { ssh_gateway_enabled: enabled }
                });
                target.checked = data.ssh_gateway_enabled === true;
                notify(t('admin.settingsSaved', 'Settings saved'), 'success');
            } catch (err) {
                target.checked = !enabled;
                notify(err.message, 'error');
            } finally {
                settingsWrites.delete('gateway');
                target.disabled = false;
            }
        });
        document.getElementById('signInProtection')?.addEventListener('submit', saveSignInProtection);
        document.getElementById('signInProtection')?.addEventListener('input', event => {
            if (event.target.matches('input')) { event.target.dataset.draft = 'true'; }
        });
        for (const [id, key] of SETTING_TOGGLES) {
            document.getElementById(id)?.addEventListener('change', async (event) => {
                const input = event.target;
                const enabled = input.checked;
                input.disabled = true;
                settingsWrites.add(key);
                settingsReadGeneration += 1;
                try {
                    const data = await stepUpApi('settings.update', 'global', '/admin/api/settings', {
                        method: 'POST', body: { [key]: enabled }
                    });
                    input.checked = data[key] === true;
                    notify(t('admin.settingsSaved', 'Settings saved'), 'success');
                } catch (error) {
                    input.checked = !enabled;
                    notify(error.message, 'error');
                } finally {
                    settingsWrites.delete(key);
                    await loadSettings();
                }
            });
        }
        document.getElementById('settingRegistration')?.addEventListener('change', async (e) => {
            const target = e.target;
            const requested = target.checked;
            target.disabled = true;
            settingsWrites.add('registration');
            settingsReadGeneration += 1;
            try {
                const data = await stepUpApi('settings.update', 'global', '/admin/api/settings', {
                    method: 'POST',
                    body: { registration_enabled: requested }
                });
                target.checked = !!data.registration_enabled;
                notify(t('admin.settingsSaved', 'Settings saved'), 'success');
            } catch (err) {
                target.checked = !requested;
                notify(err.message, 'error');
            } finally {
                settingsWrites.delete('registration');
                await loadSettings();
            }
        });
        document.getElementById('auditRetention')?.addEventListener('input', event => { event.target.dataset.draft = 'true'; });
        document.getElementById('auditRetentionSave')?.addEventListener('click', async () => {
            const value = Number(document.getElementById('auditRetention').value);
            if (!Number.isInteger(value) || value < 1 || value > 90) {
                notify(t('admin.auditRetentionRange', 'Enter a whole number from 1 to 90.'), 'error');
                document.getElementById('auditRetention').focus();
                return;
            }
            try {
                const data = await stepUpApi('audit.retention', 'global', '/admin/api/audit/retention', {
                    method: 'POST',
                    body: { backup_count: value }
                });
                const input = document.getElementById('auditRetention');
                input.value = data.backup_count;
                delete input.dataset.draft;
                notify(t('admin.auditRetentionSaved', 'Audit retention saved'), 'success');
            } catch (err) {
                notify(err.message, 'error');
            }
        });
        document.getElementById('globalHostKeyRefresh')?.addEventListener('click', loadGlobalHostKeys);
    }

    // ---- Backup and restore ----
    const backupState = {
        createdOperationId: null,
        uploadedOperationId: null,
        confirmationToken: null,
        createPollGeneration: 0,
        uploadPollGeneration: 0
    };
    const restoreStatusFlow = window.WebSSHRestoreStatus.createRestoreStatusFlow({
        storage: window.sessionStorage,
        fetchStatus: () => api('/admin/api/backups/restore/status'),
        checkReady: async () => {
            const response = await fetch(`${APP_ROOT}/ready`, {
                cache: 'no-store',
                credentials: 'same-origin'
            });
            return response.ok;
        },
        present: status => {
            const failed = ['failed', 'rollback_failed'].includes(status.state);
            const message = window.WebSSHServerText.message(status) || status.state;
            setBackupStatus('restoreGlobalStatus', message, failed);
            if (status.state === 'succeeded') {
                notify(message, 'success');
            } else if (failed) {
                notify(message, 'error');
            }
        },
        presentRestarting: () => setBackupStatus(
            'restoreGlobalStatus',
            t('backup.restarting', 'WebSSH is restarting. Sign in again when the service is ready.')
        ),
        reload: () => window.location.reload()
    });

    function setBackupStatus(id, message, error) {
        const target = document.getElementById(id);
        if (!target) { return; }
        target.textContent = message;
        target.classList.toggle('error', !!error);
    }

    async function pollBackupOperation(operationId, generation, generationKey, onComplete) {
        if (!operationId || generation !== backupState[generationKey]) { return; }
        try {
            const record = await api(`/admin/api/backups/${operationId}`);
            if (generation !== backupState[generationKey]) { return; }
            if (['ready', 'verified', 'failed'].includes(record.status)) {
                onComplete(record);
                return;
            }
            onComplete(record, true);
            setTimeout(() => pollBackupOperation(
                operationId, generation, generationKey, onComplete
            ), 900);
        } catch (error) {
            onComplete({ status: 'failed', error: error.message });
        }
    }

    async function createBackup() {
        const button = document.getElementById('backupCreateBtn');
        const download = document.getElementById('backupDownloadBtn');
        button.disabled = true;
        download.disabled = true;
        backupState.createdOperationId = null;
        setBackupStatus('backupCreateStatus', t('backup.creating', 'Creating and verifying backup...'));
        try {
            const record = await stepUpApi('backup.create', 'new', '/admin/api/backups', { method: 'POST' });
            backupState.createdOperationId = record.operation_id;
            const generation = ++backupState.createPollGeneration;
            pollBackupOperation(record.operation_id, generation, 'createPollGeneration', (update, pending) => {
                if (pending) {
                    setBackupStatus('backupCreateStatus', t('backup.creating', 'Creating and verifying backup...'));
                    return;
                }
                button.disabled = false;
                if (update.status === 'ready') {
                    download.disabled = false;
                    setBackupStatus(
                        'backupCreateStatus',
                        t('backup.ready', 'Backup verified and ready for one-time download.')
                    );
                    notify(t('backup.ready', 'Backup verified and ready for one-time download.'), 'success');
                } else {
                    setBackupStatus('backupCreateStatus', window.WebSSHServerText.message(update) || t('backup.failed', 'Backup operation failed.'), true);
                }
            });
        } catch (error) {
            button.disabled = false;
            setBackupStatus('backupCreateStatus', error.message, true);
            notify(error.message, 'error');
        }
    }

    // The server names the archive (webssh-backup-<UTC>.tar); only a plain
    // file name is taken over.
    function backupFilename(disposition) {
        const match = /filename="(webssh-backup-[0-9A-Za-z]+\.(?:tar|zip))"/.exec(disposition || '');
        return match ? match[1] : 'webssh-backup.tar';
    }

    async function downloadBackup() {
        const operationId = backupState.createdOperationId;
        const button = document.getElementById('backupDownloadBtn');
        if (!operationId) { return; }
        button.disabled = true;
        try {
            const grant = await acquireStepUp('backup.download', operationId);
            const response = await window.WebSSHHttp.send(`/admin/api/backups/${operationId}/download`, {
                method: 'POST',
                headers: {
                    'Accept': 'application/x-tar',
                    'X-WebSSH-Step-Up': grant
                }
            });
            if (!response.ok) {
                const payload = await response.json().catch(() => ({}));
                throw new Error(payload.error || `Download failed (${response.status})`);
            }
            const url = URL.createObjectURL(await response.blob());
            const link = document.createElement('a');
            link.href = url;
            link.download = backupFilename(response.headers.get('Content-Disposition'));
            link.click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
            backupState.createdOperationId = null;
            setBackupStatus('backupCreateStatus', t('backup.downloaded', 'Download started; the server copy is one-time use.'));
        } catch (error) {
            button.disabled = false;
            notify(error.message, 'error');
        }
    }

    function renderBackupSummary(summary) {
        const panel = document.getElementById('backupValidationPanel');
        panel.hidden = false;
        document.getElementById('backupFormatVersion').textContent = summary.format_version;
        document.getElementById('backupDataSchemaVersion').textContent = summary.data_schema_version;
        document.getElementById('backupCurrentDataSchemaVersion').textContent = summary.current_data_schema_version;
        document.getElementById('backupCreatedAt').textContent = summary.created_at
            ? fmtDate(summary.created_at)
            : t('backup.notRecorded', 'Not recorded');
        document.getElementById('backupLegacy').textContent = summary.legacy
            ? t('common.yes', 'Yes')
            : t('common.no', 'No');
        document.getElementById('backupFileCount').textContent = summary.file_count;
        document.getElementById('backupTotalSize').textContent = window.ByteSize.formatBytes(summary.total_uncompressed_size);
        document.getElementById('backupCompatible').textContent = summary.compatible
            ? t('common.yes', 'Yes')
            : t('common.no', 'No');
        const reasonKeys = {
            'backup data schema is current': 'backup.compatibilityCurrent',
            'legacy archive can be migrated': 'backup.compatibilityLegacy',
            'backup data schema can be migrated': 'backup.compatibilityMigratable',
            'backup data schema is newer than this WebSSH version': 'backup.compatibilityFuture',
            'no complete migration path for backup data schema': 'backup.compatibilityNoMigration'
        };
        const reasonKey = reasonKeys[summary.compatibility_reason];
        document.getElementById('backupCompatibilityReason').textContent = reasonKey
            ? t(reasonKey, summary.compatibility_reason)
            : summary.compatibility_reason;
        document.getElementById('backupRestoreBtn').disabled = summary.compatible !== true;
    }

    async function uploadBackup() {
        const input = document.getElementById('backupUploadFile');
        const button = document.getElementById('backupUploadBtn');
        const file = input.files?.[0];
        if (!file) {
            notify(t('backup.selectFile', 'Select a backup file first.'), 'error');
            return;
        }
        button.disabled = true;
        document.getElementById('backupValidationPanel').hidden = true;
        document.getElementById('backupRestoreBtn').disabled = true;
        setBackupStatus('backupUploadStatus', t('backup.verifying', 'Uploading and verifying backup...'));
        try {
            const grant = await acquireStepUp('backup.upload', 'upload');
            const response = await window.WebSSHHttp.send('/admin/api/backups/upload', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/zip',
                    'X-WebSSH-Step-Up': grant
                },
                body: file
            });
            const record = await response.json().catch(() => ({}));
            if (!response.ok) {
                throw new Error(record.error || `Upload failed (${response.status})`);
            }
            backupState.uploadedOperationId = record.operation_id;
            const generation = ++backupState.uploadPollGeneration;
            pollBackupOperation(record.operation_id, generation, 'uploadPollGeneration', (update, pending) => {
                if (pending) {
                    setBackupStatus('backupUploadStatus', t('backup.verifying', 'Uploading and verifying backup...'));
                    return;
                }
                button.disabled = false;
                input.value = '';
                if (update.status === 'verified') {
                    renderBackupSummary(update.summary);
                    setBackupStatus('backupUploadStatus', t('backup.verified', 'Backup verified successfully.'));
                    notify(t('backup.verified', 'Backup verified successfully.'), 'success');
                } else {
                    backupState.uploadedOperationId = null;
                    setBackupStatus('backupUploadStatus', window.WebSSHServerText.message(update) || t('backup.failed', 'Backup operation failed.'), true);
                }
            });
        } catch (error) {
            button.disabled = false;
            setBackupStatus('backupUploadStatus', error.message, true);
            notify(error.message, 'error');
        }
    }

    function showModal(id, show) {
        const modal = document.getElementById(id);
        modal?.classList.toggle('show', show);
        modal?.setAttribute('aria-hidden', show ? 'false' : 'true');
    }

    function closeRestoreModals() {
        showModal('restoreFirstConfirmModal', false);
        showModal('restoreSecondConfirmModal', false);
        document.getElementById('restoreFirstAcknowledge').checked = false;
        document.getElementById('restoreFinalAcknowledge').checked = false;
        document.getElementById('restorePhrase').value = '';
        cancelPendingStepUp();
        backupState.confirmationToken = null;
    }

    async function continueRestoreConfirmation() {
        if (!document.getElementById('restoreFirstAcknowledge').checked) {
            notify(t('backup.ackRequired', 'Acknowledge the restore impact first.'), 'error');
            return;
        }
        try {
            const result = await stepUpApi(
                'backup.restore_prepare',
                backupState.uploadedOperationId,
                `/admin/api/backups/${backupState.uploadedOperationId}/restore/prepare`,
                {
                    method: 'POST',
                    body: { acknowledge_sensitive_restore: true }
                }
            );
            backupState.confirmationToken = result.confirmation_token;
            showModal('restoreFirstConfirmModal', false);
            showModal('restoreSecondConfirmModal', true);
            document.getElementById('restorePhrase').focus();
        } catch (error) {
            notify(error.message, 'error');
        }
    }

    async function startRestore() {
        const body = {
            confirmation_token: backupState.confirmationToken,
            confirmation_phrase: document.getElementById('restorePhrase').value,
            confirm_destructive_restore: document.getElementById('restoreFinalAcknowledge').checked
        };
        if (body.confirmation_phrase !== 'RESTORE' || !body.confirm_destructive_restore) {
            notify(t('backup.phraseRequired', 'Type RESTORE and confirm the final acknowledgement.'), 'error');
            return;
        }
        try {
            await stepUpApi(
                'backup.restore',
                backupState.uploadedOperationId,
                `/admin/api/backups/${backupState.uploadedOperationId}/restore`,
                { method: 'POST', body }
            );
            restoreStatusFlow.markPending();
            closeRestoreModals();
            document.getElementById('backupRestoreBtn').disabled = true;
            setBackupStatus(
                'restoreGlobalStatus',
                t('backup.restoreStarted', 'Restore started. WebSSH is entering maintenance mode and will restart.')
            );
            restoreStatusFlow.poll();
        } catch (error) {
            notify(error.message, 'error');
        }
    }

    async function loadRestoreStatus() {
        try {
            const status = await api('/admin/api/backups/restore/status');
            if (status.state !== 'idle') {
                setBackupStatus('restoreGlobalStatus', window.WebSSHServerText.message(status) || status.state,
                    ['failed', 'rollback_failed'].includes(status.state));
            }
        } catch (error) {
            if (!/401|log in/i.test(error.message)) {
                setBackupStatus('restoreGlobalStatus', error.message, true);
            }
        }
    }

    function initBackupRestore() {
        document.getElementById('backupCreateBtn')?.addEventListener('click', createBackup);
        document.getElementById('backupDownloadBtn')?.addEventListener('click', downloadBackup);
        document.getElementById('backupUploadBtn')?.addEventListener('click', uploadBackup);
        document.getElementById('backupRestoreBtn')?.addEventListener('click', () => {
            if (backupState.uploadedOperationId) {
                showModal('restoreFirstConfirmModal', true);
                document.getElementById('restoreFirstAcknowledge').focus();
            }
        });
        document.getElementById('restoreFirstContinue')?.addEventListener('click', continueRestoreConfirmation);
        document.getElementById('restoreStartBtn')?.addEventListener('click', startRestore);
        ['restoreFirstCancel', 'restoreFirstCancelButton', 'restoreSecondCancel', 'restoreSecondCancelButton']
            .forEach(id => document.getElementById(id)?.addEventListener('click', closeRestoreModals));
        if (restoreStatusFlow.isPending()) {
            restoreStatusFlow.resume();
        } else {
            loadRestoreStatus();
        }
    }

    async function loadGlobalHostKeys() {
        const body = document.getElementById('globalHostKeyList');
        if (!body) { return; }
        try {
            const data = await api('/admin/api/host-keys');
            body.replaceChildren();
            const entries = data.entries || [];
            if (entries.length === 0) {
                const row = document.createElement('tr');
                row.innerHTML = trustedHTML(`<td colspan="5" class="admin-muted ui-empty-table">${escapeHtml(
                    t('admin.noHostKeys', 'No global host keys stored.')
                )}</td>`);
                body.appendChild(row);
                return;
            }
            entries.forEach(entry => {
                const row = document.createElement('tr');
                const hostLabel = (entry.hosts || [{ host: entry.host, port: entry.port }])
                    .map(item => `${item.host}:${item.port || ''}`).join(', ');
                const presentation = window.WebSSHSecurityUI.describeHostKey(entry, t);
                row.innerHTML =
                    trustedHTML(`<td>${escapeHtml(hostLabel)}</td>` +
                    `<td>${escapeHtml(presentation.status)}</td>` +
                    `<td>${escapeHtml(entry.algorithm)}</td>` +
                    `<td>${escapeHtml(entry.fingerprint)}</td>` +
                    '<td></td>');
                const button = document.createElement('button');
                button.className = 'btn btn-danger';
                button.textContent = presentation.action;
                button.addEventListener('click', async () => {
                    if (!await window.WebSSHConfirm.ask({
                        title: window.WebSSHSecurityUI.hostKeyConfirmation(entry, hostLabel, t),
                        confirmLabel: presentation.action,
                    })) { return; }
                    await stepUpApi('host_key.global_delete', entry.id, `/admin/api/host-keys/${entry.id}`, { method: 'DELETE' });
                    await loadGlobalHostKeys();
                });
                row.lastElementChild.appendChild(button);
                body.appendChild(row);
            });
            labelResponsiveTableRows(body.closest('table'));
        } catch (err) {
            notify(err.message, 'error');
        }
    }

    // ---- Shares of saved hosts between accounts ----
    let hostShares = null;

    async function loadHostShares() {
        try {
            hostShares = (await api('/admin/api/host-shares')).shares || [];
        } catch (error) {
            notify(error.message, 'error');
            return;
        }
        renderHostShares();
    }

    function renderHostShares() {
        const body = document.getElementById('hostShareList');
        if (!body || !hostShares) { return; }
        const translate = (key, fallback, values) => window.i18n?.t(key, fallback, values) ?? fallback;
        const states = {
            active: t('hostSharing.stateActive', 'Active'),
            expired: t('hostSharing.stateExpired', 'Expired'),
            changed: t('hostSharing.statePaused', 'Paused, host changed'),
            missing: t('hostSharing.stateGone', 'Host or account unavailable'),
        };
        const rows = hostShares.map(share => {
            const row = document.createElement('tr');
            const ends = share.expires_at ? new Date(share.expires_at * 1000).toLocaleString(window.i18n?.getLanguage?.() || undefined, { dateStyle: 'medium', timeStyle: 'short' })
                : t('hostSharing.noEnd', 'No end date');
            const host = share.host ? `${share.name} (${share.username}@${share.host}:${share.port})` : share.name;
            for (const text of [host || '–', share.owner || '–', share.recipient || '–', ends, states[share.state] || share.state]) {
                const cell = document.createElement('td');
                cell.textContent = text;
                row.appendChild(cell);
            }
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'btn btn-danger';
            button.textContent = t('hostSharing.endAction', 'Stop sharing');
            button.addEventListener('click', async () => {
                if (!await window.WebSSHConfirm.ask({
                    title: translate('hostSharing.endTitle', 'Stop sharing {host} with {name}?', { host: share.name || '–', name: share.recipient || '–' }),
                    message: t('hostSharing.endHint', 'Sessions this account has open on the host close at once.'),
                    confirmLabel: button.textContent,
                })) { return; }
                try {
                    await api(`/admin/api/host-shares/${encodeURIComponent(share.id)}`, { method: 'DELETE' });
                } catch (error) {
                    notify(error.message, 'error');
                }
                await loadHostShares();
            });
            const action = document.createElement('td');
            action.appendChild(button);
            row.appendChild(action);
            return row;
        });
        if (!rows.length) {
            const row = document.createElement('tr');
            const cell = document.createElement('td');
            cell.colSpan = 6;
            cell.className = 'admin-muted ui-empty-table';
            cell.textContent = t('hostSharing.none', 'No host is shared.');
            row.appendChild(cell);
            rows.push(row);
        }
        body.replaceChildren(...rows);
        labelResponsiveTableRows(body.closest('table'));
    }

    // ---- Key exchange report (read-only) ----
    // null until an answer arrived, false after a failed load.
    let keyExchangeSnapshot = null;
    let keyExchangeRequest = 0;

    async function loadKeyExchanges() {
        if (!document.getElementById('keyExchangeList')) { return; }
        const request = ++keyExchangeRequest;
        let snapshot = false;
        try {
            snapshot = await api('/admin/api/key-exchanges');
        } catch {
            snapshot = false;
        }
        if (request !== keyExchangeRequest) { return; } // a newer load answers
        keyExchangeSnapshot = snapshot;
        renderKeyExchanges();
    }

    function renderKeyExchanges() {
        const body = document.getElementById('keyExchangeList');
        const status = document.getElementById('keyExchangeStatus');
        const report = window.KeyExchangeReport;
        if (body && keyExchangeSnapshot === false) {
            body.replaceChildren();
            if (status) { status.textContent = t('admin.kexLoadFailed', 'The key exchange report could not be loaded.'); }
            return;
        }
        if (!body || !keyExchangeSnapshot || !report) { return; }
        const translate = (key, fallback, values) => window.i18n?.t(key, fallback, values) ?? fallback;
        if (status) { status.textContent = report.summary(keyExchangeSnapshot, translate); }
        body.replaceChildren();
        const rows = report.rows(keyExchangeSnapshot, translate);
        if (rows.length === 0) {
            const row = document.createElement('tr');
            const cell = document.createElement('td');
            cell.colSpan = 5;
            cell.className = 'admin-muted ui-empty-table';
            cell.textContent = t('admin.kexNone', 'No saved host used a classical key exchange at its last connection.');
            row.appendChild(cell);
            body.appendChild(row);
            return;
        }
        rows.forEach(item => {
            const row = document.createElement('tr');
            [item.hosts, item.keyExchange, item.serverVersion, item.cause, item.checkedAt].forEach(text => {
                const cell = document.createElement('td');
                cell.textContent = text;
                row.appendChild(cell);
            });
            body.appendChild(row);
        });
        labelResponsiveTableRows(body.closest('table'));
    }

    async function addGlobalHostKey() {
        const input = document.getElementById('globalHostKeyEntry');
        const button = document.getElementById('globalHostKeyAdd');
        const entry = input?.value.trim() || '';
        const fields = entry.split(/\s+/);
        if (/[\r\n]/.test(entry) || fields.length < (fields[0].startsWith('@') ? 4 : 3)) {
            notify(t('admin.globalHostKeyRequired', 'Paste one verified known_hosts entry.'), 'error');
            input?.focus();
            return;
        }
        if (!await window.WebSSHConfirm.ask({title: t(
            'admin.confirmGlobalHostKeyImport',
            'Trust this verified SSH host key for every WebSSH user?'
        ), confirmLabel: t('common.confirm', 'Confirm'), danger: false})) { return; }
        if (button) button.disabled = true;
        try {
            await stepUpApi(
                'host_key.global_add',
                'global',
                '/admin/api/host-keys',
                {method: 'POST', body: {entry}},
            );
            input.value = '';
            await loadGlobalHostKeys();
            notify(t('admin.globalHostKeyAdded', 'Global SSH host key imported'), 'success');
        } catch (error) {
            notify(error.message, 'error');
        } finally {
            if (button) button.disabled = false;
        }
    }

    document.addEventListener('DOMContentLoaded', () => {
        if (window.i18n && i18n.updatePageText) { i18n.updatePageText(); }
        initStepUpDialog();
        initTabs();
        initUsers();
        initAudit();
        initSettings();
        initBackupRestore();
        document.getElementById('operationsRefresh')?.addEventListener('click', loadOperations);
        document.querySelectorAll('[data-operation-view]').forEach(button => {
            button.addEventListener('click', () => {
                operationsView = button.dataset.operationView;
                document.getElementById('operationsActionStatus').textContent = '';
                renderOperationDetails();
                document.getElementById('operationsDetailsTitle').focus({ preventScroll: true });
                document.getElementById('operationsDetails').scrollIntoView({ block: 'nearest' });
            });
        });
        document.getElementById('adminUserSearch')?.addEventListener('input', filterUsers);
        document.getElementById('adminUserFilter')?.addEventListener('change', filterUsers);
        document.getElementById('globalHostKeyAdd')?.addEventListener(
            'click', addGlobalHostKey
        );
        document.getElementById('keyExchangeRefresh')?.addEventListener('click', loadKeyExchanges);
        document.getElementById('hostShareRefresh')?.addEventListener('click', loadHostShares);
        loadUsers();
        loadGlobalHostKeys();
        window.addEventListener('languageChanged', () => {
            renderKeyExchanges();
            renderHostShares();
            renderSecurityCheck();
            renderOperations();
            renderOperationDetails();
            renderSecurityFeatures(securityFeatureSnapshot);
            if (runtimeFeatureSnapshot) renderRuntimeFeatures(runtimeFeatureSnapshot);
            if (renderedUsers) renderUsers(renderedUsers);
            filterUsers();
            loadGitHubConfig();
        });
    });
})();
