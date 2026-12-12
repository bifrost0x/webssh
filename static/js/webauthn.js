(function () {
    'use strict';

    const root = (document.querySelector('meta[name="app-root"]')?.content || '').replace(/\/$/, '');
    const recoveryMode = document.body?.dataset.recoveryMode === 'true';
    let accountMfaEnabled = document.body?.dataset.accountMfaEnabled === 'true';
    let accountSecurityState = null;
    const t = (key, fallback) => window.i18n?.t(key, fallback) ?? fallback ?? key;

    async function api(path, options) {
        const response = await window.WebSSHHttp.send(path, options);
        const data = await window.WebSSHHttp.json(response) || {};
        if (!response.ok) {
            const described = window.WebSSHSecurityUI
                ?.describeAuthenticationError?.(data, t);
            const failure = new Error(
                described || window.WebSSHServerText?.message(data) || data.error || t('common.requestFailed', 'Request failed ({status})')
                    .replace('{status}', response.status)
            );
            failure.status = response.status;
            failure.code = data.code;
            failure.reason = data.reason;
            throw failure;
        }
        return data;
    }

    const {
        base64urlToBytes,
        bytesToBase64url,
        decodeAssertionOptions,
        serializeAssertion
    } = window.WebSSHSecurityUI;

    function decodeCreationOptions(options) {
        options.challenge = base64urlToBytes(options.challenge);
        options.user.id = base64urlToBytes(options.user.id);
        (options.excludeCredentials || []).forEach(item => { item.id = base64urlToBytes(item.id); });
        return options;
    }

    function serializeRegistration(credential) {
        const response = credential.response;
        return {
            id: credential.id,
            rawId: bytesToBase64url(credential.rawId),
            type: credential.type,
            authenticatorAttachment: credential.authenticatorAttachment,
            clientExtensionResults: credential.getClientExtensionResults(),
            response: {
                clientDataJSON: bytesToBase64url(response.clientDataJSON),
                attestationObject: bytesToBase64url(response.attestationObject),
                transports: response.getTransports ? response.getTransports() : []
            }
        };
    }

    function notify(message, type, action) {
        const presentation = typeof message === 'object' && message !== null
            ? message
            : { message, type, action };
        const container = document.getElementById('authNotificationContainer')
            || document.getElementById('notificationContainer');
        if (!container) {
            console.warn(String(presentation.message || 'Authentication notice'));
            return;
        }
        const item = document.createElement('div');
        item.className = `notification notification-${presentation.type || 'info'}`;
        // The containers of the sign-in and security pages are polite live
        // regions already; a status inside them is announced twice.
        if (presentation.type === 'error') {
            item.setAttribute('role', 'alert');
        } else if (!container.hasAttribute('aria-live')) {
            item.setAttribute('role', 'status');
        }
        const copy = document.createElement('span');
        copy.textContent = String(presentation.message || '');
        item.appendChild(copy);
        if (presentation.action?.url && presentation.action?.label) {
            const link = document.createElement('a');
            link.className = 'auth-notification-action';
            link.href = presentation.action.url;
            link.textContent = presentation.action.label;
            item.appendChild(link);
        }
        container.appendChild(item);
        setTimeout(() => item.remove(), 4000);
    }

    let confirmationRequest = null;

    function closeConfirmation(result) {
        const modal = document.getElementById('securityConfirmationModal');
        if (!modal || !confirmationRequest) { return; }
        const resolve = confirmationRequest.resolve;
        confirmationRequest = null;
        modal.classList.remove('show');
        modal.setAttribute('aria-hidden', 'true');
        document.getElementById('securityConfirmationForm')?.reset();
        document.getElementById('securityConfirmationError')?.classList.add('hidden');
        resolve(result);
    }

    function requestConfirmation(options) {
        const modal = document.getElementById('securityConfirmationModal');
        if (!modal) { return Promise.resolve(null); }
        if (confirmationRequest) { closeConfirmation(null); }
        const settings = Object.assign({
            authentication: null,
            methodChoices: null,
            preferredMethod: null,
            label: false,
            account: false,
            labelText: 'Name',
            labelDefault: '',
            hint: 'Confirm this account security change.',
            error: ''
        }, options || {});
        const passwordAuthentication = ['password', 'ldap', 'bootstrap'].includes(
            settings.authentication
        );
        document.getElementById('securityConfirmationHint').textContent = settings.hint;
        document.getElementById('securityConfirmationLabelText').textContent = settings.labelText;
        document.getElementById('securityConfirmationPasswordGroup').classList.toggle('hidden', !passwordAuthentication);
        document.getElementById('securityConfirmationTotpGroup').classList.toggle('hidden', settings.authentication !== 'totp');
        const methodGroup = document.getElementById('securityConfirmationMethodGroup');
        const methodSelect = document.getElementById('securityConfirmationMethod');
        const methodChoices = Array.isArray(settings.methodChoices)
            ? settings.methodChoices
            : [];
        methodGroup.classList.toggle('hidden', methodChoices.length === 0);
        methodSelect.replaceChildren();
        const methodLabels = {
            oidc: t('security.methodOidc', 'Identity provider'),
            github: t('security.methodGithub', 'GitHub'),
            passkey: t('security.methodPasskey', 'Passkey'),
            totp: t('security.methodTotp', 'Authenticator app'),
            ldap: t('security.methodLdap', 'Directory password'),
            password: t('security.methodPassword', 'WebSSH password'),
            bootstrap: t('security.methodBootstrap', 'Enrollment code')
        };
        for (const method of methodChoices) {
            const option = document.createElement('option');
            option.value = method;
            option.textContent = methodLabels[method] || method;
            option.selected = method === settings.preferredMethod;
            methodSelect.appendChild(option);
        }
        const passwordInput = document.getElementById('securityConfirmationPassword');
        passwordInput.autocomplete = settings.authentication === 'bootstrap'
            ? 'one-time-code'
            : 'current-password';
        document.getElementById('securityConfirmationPasswordText').textContent = settings.authentication === 'ldap'
            ? t('security.directoryPassword', 'Directory password')
            : settings.authentication === 'bootstrap'
                ? t('security.bootstrapCode', 'Enrollment code')
                : t('auth.currentPassword', 'Current password');
        document.getElementById('securityConfirmationLabelGroup').classList.toggle('hidden', !settings.label);
        document.getElementById('securityConfirmationAccountGroup').classList.toggle('hidden', !settings.account);
        document.getElementById('securityConfirmationLabel').value = settings.labelDefault;
        const confirmationError = document.getElementById('securityConfirmationError');
        confirmationError.textContent = settings.error;
        confirmationError.classList.toggle('hidden', !settings.error);
        modal.classList.add('show');
        modal.setAttribute('aria-hidden', 'false');
        const firstField = methodChoices.length
            ? methodSelect
            : passwordAuthentication
            ? passwordInput
            : settings.authentication === 'totp'
                ? document.getElementById('securityConfirmationTotp')
            : settings.label
                ? document.getElementById('securityConfirmationLabel')
                : document.getElementById('securityConfirmationAccount');
        queueMicrotask(() => firstField?.focus());
        return new Promise(resolve => {
            confirmationRequest = { resolve, settings };
        });
    }

    function submitConfirmation() {
        if (!confirmationRequest) { return; }
        const settings = confirmationRequest.settings;
        const result = {};
        if (Array.isArray(settings.methodChoices) && settings.methodChoices.length) {
            result.method = document.getElementById('securityConfirmationMethod').value;
        }
        if (['password', 'ldap', 'bootstrap'].includes(settings.authentication)) {
            result.secret = document.getElementById('securityConfirmationPassword').value;
            if (!result.secret) {
                const error = document.getElementById('securityConfirmationError');
                error.textContent = settings.authentication === 'bootstrap'
                    ? t('security.bootstrapCodeRequired', 'Enrollment code is required.')
                    : t('auth.currentPasswordRequired', 'Current password is required.');
                error.classList.remove('hidden');
                return;
            }
        }
        if (settings.authentication === 'totp') {
            result.secret = document.getElementById('securityConfirmationTotp').value
                .replace(/\s+/g, '');
            if (!/^[0-9]{6}$/.test(result.secret)) {
                const error = document.getElementById('securityConfirmationError');
                error.textContent = t('security.invalidTotpCode', 'Enter a valid six-digit code.');
                error.classList.remove('hidden');
                return;
            }
        }
        if (settings.label) {
            result.label = document.getElementById('securityConfirmationLabel').value.trim();
            if (!result.label) {
                const error = document.getElementById('securityConfirmationError');
                error.textContent = settings.labelText + ' is required.';
                error.classList.remove('hidden');
                return;
            }
        }
        if (settings.account) {
            result.account = document.getElementById('securityConfirmationAccount').value.trim();
            if (!result.account) {
                const error = document.getElementById('securityConfirmationError');
                error.textContent = t('security.confirmAccountName', 'Type your account name to confirm.');
                error.classList.remove('hidden');
                return;
            }
        }
        closeConfirmation(result);
    }

    async function requestStepUpSecret(method, error) {
        const result = await requestConfirmation({
            authentication: method,
            error,
            hint: method === 'ldap'
                ? t('security.confirmWithDirectory', 'Confirm with the password you use for directory sign-in.')
                : method === 'totp'
                    ? t('security.confirmWithTotp', 'Enter a current code from your authenticator app.')
                    : method === 'bootstrap'
                        ? t('security.confirmWithBootstrap', 'Enter the one-time enrollment code issued by the WebSSH operator.')
                        : t('security.confirmFactorChange', 'Confirm this account security change.')
        });
        return result === null ? null : result.secret;
    }

    async function chooseStepUpMethod(methods, preferredMethod) {
        const result = await requestConfirmation({
            methodChoices: methods,
            preferredMethod,
            hint: t(
                'security.chooseConfirmationMethod',
                'Choose how you want to confirm this security change.'
            )
        });
        return result === null ? null : result.method;
    }

    const accountStepUp = window.WebSSHSecurityUI.createAccountStepUpClient({
        api,
        chooseMethod: chooseStepUpMethod,
        requestSecret: requestStepUpSecret,
        getPasskeyAssertion: async publicKey => navigator.credentials.get({
            publicKey: decodeAssertionOptions(publicKey)
        }),
        openAuthorization: url => window.WebSSHSecurityUI.openAuthorizationWindow(url, 'webssh-account-step-up')
    });

    async function stepUpHeaders(action, target) {
        if (recoveryMode) { return {}; }
        const grant = await accountStepUp.authorize(action, target);
        return grant ? accountStepUp.header(grant) : null;
    }

    async function loadHostKeys() {
        const body = document.getElementById('hostKeyList');
        if (!body) { return; }
        const data = await api('/api/host-keys');
        window.EffectiveHostTrust?.load(api);
        body.replaceChildren();
        for (const entry of data.entries || []) {
            const row = document.createElement('tr');
            const hostLabel = (entry.hosts || [{ host: entry.host, port: entry.port }])
                .map(item => `${item.host}:${item.port || ''}`).join(', ');
            const presentation = window.WebSSHSecurityUI.describeHostKey(entry, t);
            for (const value of [
                hostLabel,
                presentation.status,
                entry.algorithm,
                entry.fingerprint
            ]) {
                const cell = document.createElement('td');
                cell.textContent = value;
                row.appendChild(cell);
            }
            const action = document.createElement('td');
            const button = document.createElement('button');
            button.className = 'btn btn-danger';
            button.textContent = presentation.action;
            button.addEventListener('click', async () => {
                button.disabled = true;
                try {
                    const impact = await api(`/api/host-keys/${entry.id}/deletion-impact`);
                    if (!window.EffectiveHostTrust || !impact.revision) throw new Error(t('trustFiles.loadFailed', 'Effective trust could not be loaded. Refresh to try again.'));
                    if (!await window.EffectiveHostTrust.confirmDeletion(entry, hostLabel, impact)) return;
                    const removed = await window.WebSSHSecurityUI.withStepUpRetry(
                        headers => api(`/api/host-keys/${entry.id}`, {
                            method: 'DELETE',
                            headers: Object.assign({'If-Match': impact.revision}, headers)
                        }),
                        () => stepUpHeaders('host_key.delete', entry.id)
                    );
                    if (removed === null) return;
                    await loadHostKeys();
                } catch (error) {
                    notify(error.message, 'error');
                } finally {
                    button.disabled = false;
                    if (button.isConnected) button.focus();
                }
            });
            action.appendChild(button);
            row.appendChild(action);
            body.appendChild(row);
        }
    }

    // Dates follow the interface language, not the browser's.
    function formatCreated(value) {
        const date = window.WebSSHSecurityUI.parseServerTime(value);
        return Number.isNaN(date.getTime()) ? String(value || '') : date.toLocaleString(window.i18n?.getLanguage?.() || undefined);
    }

    function factorRow(labelText, createdAt, deleteLabel, onDelete) {
        const row = document.createElement('div');
        row.className = 'security-factor-row';
        const details = document.createElement('div');
        details.className = 'security-factor-details';
        const label = document.createElement('strong');
        label.textContent = labelText;
        const created = document.createElement('time');
        created.dateTime = createdAt;
        created.textContent = formatCreated(createdAt);
        details.append(label, created);
        const button = document.createElement('button');
        button.className = 'btn btn-danger';
        button.textContent = t('common.delete', 'Delete');
        button.setAttribute(
            'aria-label',
            `${t('common.delete', 'Delete')} ${deleteLabel}`
        );
        button.addEventListener('click', onDelete);
        row.append(details, button);
        return row;
    }

    async function loadAccountSecurityState() {
        const badge = document.getElementById('securityMfaStatus');
        if (!badge) { return null; }
        const state = await api('/api/account/security-state');
        accountSecurityState = state;
        accountMfaEnabled = Boolean(state.mfa_enabled);
        document.body.dataset.accountMfaEnabled = String(accountMfaEnabled);
        badge.classList.toggle('active', accountMfaEnabled);
        badge.dataset.i18n = accountMfaEnabled
            ? 'security.mfaEnabled'
            : 'security.mfaOptional';
        badge.textContent = accountMfaEnabled
            ? t('security.mfaEnabled', 'MFA enabled')
            : t('security.mfaOptional', 'MFA optional');

        const extraProtection = document.getElementById(
            'securityExtraProtectionState'
        );
        if (extraProtection) {
            extraProtection.dataset.i18n = accountMfaEnabled
                ? 'security.extraProtectionEnabled'
                : 'security.extraProtectionOptional';
            extraProtection.textContent = accountMfaEnabled
                ? t(
                    'security.extraProtectionEnabled',
                    'A registered strong factor is required for protected changes.'
                )
                : t(
                    'security.extraProtectionOptional',
                    'Passkeys and authenticator apps are optional for this account.'
                );
        }
        // A password or directory sign-in confirms changes differently
        // once MFA is switched on or off.
        const confirmation = document.querySelector('[data-confirmation-source]');
        if (confirmation) {
            const source = confirmation.dataset.confirmationSource === 'ldap' ? 'Ldap' : 'Password';
            confirmation.dataset.i18n = `security.confirmation${accountMfaEnabled ? 'Factor' : source}`;
            confirmation.textContent = t(confirmation.dataset.i18n);
        }
        document.getElementById('recoveryCodesMfaOff')?.classList.toggle('hidden', accountMfaEnabled);
        document.getElementById('passkeyEnableMfaBtn')?.classList.toggle(
            'hidden',
            !state.can_enable_mfa
        );
        document.getElementById('accountDisableMfaBtn')?.classList.toggle(
            'hidden',
            !state.can_disable_mfa
        );
        return state;
    }

    async function refreshSecuritySurface() {
        await Promise.all([
            loadAccountSecurityState(),
            loadPasskeys(),
            loadTotpAuthenticators()
        ]);
    }

    async function loadPasskeys() {
        const container = document.getElementById('passkeyList');
        if (!container || !document.getElementById('passkeyAddBtn')) { return; }
        const data = await api('/api/webauthn/credentials');
        const credentials = data.credentials || [];
        // Only an existing passkey can be a legacy one to replace.
        document.getElementById('passkeyUpgradeBtn')?.classList.toggle('hidden', credentials.length === 0);
        container.replaceChildren();
        if (credentials.length === 0) {
            const empty = document.createElement('p');
            empty.className = 'admin-muted security-factor-empty';
            empty.textContent = t(
                'security.noPasskeys',
                'No passkey is registered.'
            );
            container.appendChild(empty);
            return;
        }
        for (const credential of credentials) {
            container.appendChild(factorRow(
                credential.name,
                credential.created_at,
                credential.name,
                async () => {
                    try {
                        if (window.WebSSHSecurityUI.removesLastPasskeyFactor(accountSecurityState)) {
                            notify(t(
                                'security.lastFactorRequired',
                                'Add a replacement factor or disable MFA first.'
                            ), 'error');
                            return;
                        }
                        if (!await window.WebSSHConfirm.ask({title: t(
                            'security.confirmDeletePasskey',
                            'Delete this passkey? Make sure another sign-in method remains available.'
                        ), confirmLabel: t('common.delete', 'Delete')})) { return; }
                        const headers = await stepUpHeaders(
                            'passkey.delete',
                            credential.id
                        );
                        if (headers === null) { return; }
                        await api(`/api/webauthn/credentials/${credential.id}`, {
                            method: 'DELETE',
                            headers
                        });
                        await refreshSecuritySurface();
                    } catch (error) {
                        notify(error.message, 'error');
                    }
                }
            ));
        }
    }

    function showRecoveryCodes(id, codes) {
        const list = document.getElementById(id);
        list.textContent = [
            t(
                'security.storeRecoveryCodes',
                'Store these codes now. They will not be shown again.'
            ),
            '',
            ...codes
        ].join('\n');
        if (list.nextElementSibling?.matches('.recovery-code-actions')) { list.nextElementSibling.remove(); }
        list.after(window.WebSSHAccountControls.recoveryCodeActions(codes, notify));
    }

    async function enablePasskeyMfa() {
        if (!await window.WebSSHConfirm.ask({title: t(
            'security.confirmEnablePasskeyMfa',
            'Require a Passkey, authenticator app, or recovery code after every password or directory sign-in?'
        ), confirmLabel: t('common.confirm', 'Confirm'), danger: false})) { return; }
        const headers = await stepUpHeaders('mfa.enable');
        if (headers === null) { return; }
        const data = await api('/api/webauthn/mfa', {
            method: 'POST',
            headers,
            body: {confirm_enable_mfa: true}
        });
        const codes = data.recovery_codes || [];
        if (codes.length) {
            showRecoveryCodes('passkeyMfaRecoveryCodes', codes);
        }
        await refreshSecuritySurface();
        notify(t('security.mfaEnabled', 'MFA enabled'), 'success');
    }

    async function registerPasskey(legacyUpgrade) {
        try {
            if (!window.PublicKeyCredential) {
                throw new Error(t(
                    'security.passkeysUnsupported',
                    'This browser does not support passkeys'
                ));
            }
            if (legacyUpgrade && !await window.WebSSHConfirm.ask({
                title: t(
                    'security.legacyPasskeyConfirm',
                    'Create a discoverable replacement without excluding older credentials?'
                ),
                confirmLabel: t('common.continue', 'Continue'),
                danger: false,
            })) {
                return;
            }
            const defaultName = legacyUpgrade
                ? t('security.replacementPasskey', 'Replacement passkey')
                : t('security.passkeyDefaultName', 'Passkey');
            const details = await requestConfirmation({
                label: true,
                labelText: t('security.passkeyName', 'Passkey name'),
                labelDefault: defaultName,
                hint: t('security.confirmFactorChange', 'Confirm the passkey enrollment for this account.')
            });
            if (details === null) { return; }
            const headers = await stepUpHeaders('passkey.enroll');
            if (headers === null) { return; }
            const name = details.label;
            const body = {};
            if (legacyUpgrade) { body.legacy_upgrade = true; }
            const optionsPayload = await api(
                '/api/webauthn/register/options',
                { method: 'POST', body, headers }
            );
            const ceremony = optionsPayload.ceremony;
            delete optionsPayload.ceremony;
            const options = decodeCreationOptions(optionsPayload);
            const credential = await navigator.credentials.create({
                publicKey: options
            });
            await api('/api/webauthn/register/verify', {
                method: 'POST',
                body: {
                    ceremony,
                    name,
                    credential: serializeRegistration(credential)
                }
            });
            await refreshSecuritySurface();
            notify(t('security.passkeyAdded', 'Passkey added'), 'success');
        } catch (error) {
            notify(error.message, 'error');
        }
    }

    let activeTotpEnrollment = null;

    async function loadTotpAuthenticators() {
        const container = document.getElementById('totpList');
        if (!container) { return; }
        const data = await api('/api/totp/authenticators');
        const authenticators = data.authenticators || [];
        container.replaceChildren();
        for (const authenticator of authenticators) {
            container.appendChild(factorRow(
                authenticator.label,
                authenticator.created_at,
                authenticator.label,
                async () => {
                    try {
                        if (!await window.WebSSHConfirm.ask({title: t(
                            'security.confirmDeleteAuthenticator',
                            'Delete this authenticator app?'
                        ), confirmLabel: t('common.delete', 'Delete')})) { return; }
                        const headers = await stepUpHeaders(
                            'totp.delete',
                            authenticator.id
                        );
                        if (headers === null) { return; }
                        await api(
                            `/api/totp/authenticators/${authenticator.id}`,
                            { method: 'DELETE', headers }
                        );
                        await refreshSecuritySurface();
                        notify(t(
                            'security.authenticatorDeleted',
                            'Authenticator app deleted'
                        ), 'success');
                    } catch (error) {
                        notify(error.message, 'error');
                    }
                }
            ));
        }
        if (authenticators.length === 0) {
            const empty = document.createElement('p');
            empty.className = 'admin-muted security-factor-empty';
            empty.textContent = t(
                'security.noTotpAuthenticators',
                'No authenticator app is enrolled.'
            );
            container.appendChild(empty);
        }
    }

    async function beginTotpEnrollment() {
        const details = await requestConfirmation({
            label: true,
            labelText: t('security.authenticatorName', 'Authenticator name'),
            labelDefault: t('security.authenticatorDefaultName', 'Authenticator'),
            hint: t('security.confirmFactorChange', 'Confirm the authenticator enrollment for this account.')
        });
        if (details === null) { return; }
        const headers = await stepUpHeaders('totp.enroll');
        if (headers === null) { return; }
        const data = await api('/api/totp/enroll', {
            method: 'POST',
            headers,
            body: { label: details.label }
        });
        activeTotpEnrollment = data;
        const image = document.getElementById('totpQr');
        image.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(data.qr_svg);
        document.getElementById('totpSecret').textContent = data.secret;
        document.getElementById('totpEnrollment').classList.remove('hidden');
        document.getElementById('totpActivationCode').focus();
    }

    async function activateTotpEnrollment() {
        if (!activeTotpEnrollment) { return; }
        const code = document.getElementById('totpActivationCode').value
            .replace(/\s+/g, '');
        if (!/^[0-9]{6}$/.test(code)) {
            throw new Error(t(
                'security.invalidTotpCode',
                'Enter a valid six-digit code.'
            ));
        }
        const data = await api('/api/totp/enroll/verify', {
            method: 'POST',
            body: {
                token: activeTotpEnrollment.token,
                code,
                confirm_enable_mfa: true
            }
        });
        activeTotpEnrollment = null;
        document.getElementById('totpEnrollment').classList.add('hidden');
        document.getElementById('totpQr').removeAttribute('src');
        document.getElementById('totpSecret').textContent = '';
        document.getElementById('totpActivationCode').value = '';
        const codes = data.recovery_codes || [];
        if (codes.length) {
            showRecoveryCodes('totpRecoveryCodes', codes);
        }
        await refreshSecuritySurface();
        notify(t('security.mfaEnabled', 'MFA enabled'), 'success');
    }

    async function disableAccountMfa() {
        if (!await window.WebSSHConfirm.ask({title: t(
            'security.confirmDisableMfaAndRemoveTotp',
            'Disable MFA and remove all authenticator apps? This cannot be undone.'
        ), confirmLabel: t('common.confirm', 'Confirm')})) { return; }
        const headers = await stepUpHeaders('mfa.disable');
        if (headers === null) { return; }
        await api('/api/account/mfa/disable', {
            method: 'POST',
            headers,
            body: { confirm_disable_mfa: true }
        });
        await refreshSecuritySurface();
        notify(t('security.mfaDisabled', 'MFA requirement disabled'), 'success');
    }

    function renderGitHubIdentity() {
        const button = document.getElementById('githubIdentityAction');
        const status = document.getElementById('githubIdentityStatus');
        if (!button || !status) { return; }
        const connected = button.dataset.connected === 'true';
        const actionLabel = button.querySelector('.github-identity-action-label');
        const label = connected
            ? t('security.disconnectGithub', 'Disconnect GitHub')
            : t('security.connectGithub', 'Connect GitHub');
        if (actionLabel) {
            actionLabel.textContent = label;
        } else {
            button.textContent = label;
        }
        status.textContent = connected
            ? t('security.githubConnectedAs', 'Connected as {login}')
                .replace('{login}', () => button.dataset.githubLogin || '')
            : t('security.githubNotConnected', 'Not connected');
    }

    async function loadGitHubIdentity() {
        const button = document.getElementById('githubIdentityAction');
        const status = document.getElementById('githubIdentityStatus');
        if (!button || !status) { return; }
        const data = await api('/api/account/github');
        const identity = data.identity;
        button.dataset.connected = identity ? 'true' : 'false';
        button.dataset.githubLogin = identity?.login || '';
        renderGitHubIdentity();
    }

    async function changeGitHubIdentity() {
        const button = document.getElementById('githubIdentityAction');
        if (!button) { return; }
        const userId = Number.parseInt(
            document.querySelector('meta[name="current-user-id"]')?.content || '',
            10
        );
        if (!Number.isInteger(userId)) {
            throw new Error(t(
                'security.accountIdentityUnavailable',
                'Account identity is unavailable'
            ));
        }
        if (button.dataset.connected === 'true') {
            if (!await window.WebSSHConfirm.ask({title: t(
                'security.disconnectGithubConfirm',
                'Disconnect this GitHub identity from your WebSSH account?'
            ), confirmLabel: t('common.confirm', 'Confirm')})) { return; }
            const headers = await stepUpHeaders('github.unlink', userId);
            if (headers === null) { return; }
            await api('/api/account/github', { method: 'DELETE', headers });
            await loadGitHubIdentity();
            notify(t('security.githubDisconnected', 'GitHub disconnected'), 'success');
            return;
        }
        const headers = await stepUpHeaders('github.link', userId);
        if (headers === null) { return; }
        const started = await api('/api/account/github/link/start', {
            method: 'POST', headers, body: {}
        });
        window.location.assign(started.authorization_url);
    }

    function renderOidcIdentity() {
        const button = document.getElementById('oidcIdentityAction');
        const status = document.getElementById('oidcIdentityStatus');
        if (!button || !status) { return; }
        const identityCount = Number.parseInt(
            button.dataset.identityCount || '0', 10
        );
        button.dataset.connected = String(identityCount > 0);
        const actionLabel = button.querySelector('.oidc-identity-action-label');
        const action = identityCount > 0
            ? t('security.addOidcIdentity', 'Link another identity')
            : t('security.connectOidc', 'Connect identity provider');
        if (actionLabel) {
            actionLabel.textContent = action;
        } else {
            button.textContent = action;
        }
        if (identityCount === 1) {
            status.textContent = t(
                'security.oidcConnectedOne',
                '1 OIDC identity linked'
            );
        } else if (identityCount > 1) {
            status.textContent = t(
                'security.oidcConnectedMany',
                '{count} OIDC identities linked'
            ).replace('{count}', String(identityCount));
        } else {
            status.textContent = t(
                'security.oidcNotConnected',
                'Not connected'
            );
        }
    }

    async function loadOidcIdentity() {
        const button = document.getElementById('oidcIdentityAction');
        const status = document.getElementById('oidcIdentityStatus');
        if (!button || !status) { return; }
        const data = await api('/api/account/oidc');
        button.dataset.identityCount = String(data.identities?.length || 0);
        renderOidcIdentity();
    }

    async function linkOidcIdentity() {
        const button = document.getElementById('oidcIdentityAction');
        if (!button) { return; }
        const userId = Number.parseInt(
            document.querySelector('meta[name="current-user-id"]')?.content || '',
            10
        );
        if (!Number.isInteger(userId)) {
            throw new Error(t(
                'security.accountIdentityUnavailable',
                'Account identity is unavailable'
            ));
        }
        const headers = await stepUpHeaders('oidc.self_link', userId);
        if (headers === null) { return; }
        const started = await api('/api/account/oidc/link/start', {
            method: 'POST', headers, body: {}
        });
        window.location.assign(started.authorization_url);
    }

    document.addEventListener('DOMContentLoaded', () => {
        document.getElementById('securityConfirmationForm')?.addEventListener('submit', event => {
            event.preventDefault();
            submitConfirmation();
        });
        document.getElementById('securityConfirmationClose')?.addEventListener('click', () => closeConfirmation(null));
        document.getElementById('securityConfirmationCancel')?.addEventListener('click', () => closeConfirmation(null));
        document.getElementById('securityConfirmationModal')?.addEventListener('click', event => {
            if (event.target.id === 'securityConfirmationModal') { closeConfirmation(null); }
        });
        document.addEventListener('keydown', event => {
            if (event.key === 'Escape' && confirmationRequest) { closeConfirmation(null); }
        });
        document.getElementById('hostKeyRefresh')?.addEventListener('click', () => {
            loadHostKeys().catch(error => notify(error.message, 'error'));
        });
        if (document.getElementById('hostKeyList')) {
            loadHostKeys().catch(error => notify(error.message, 'error'));
        }
        document.getElementById('githubIdentityAction')?.addEventListener('click', () => {
            changeGitHubIdentity().catch(error => notify(error.message, 'error'));
        });
        window.addEventListener('languageChanged', renderGitHubIdentity);
        window.addEventListener('languageChanged', () => {
            document.querySelectorAll('.security-factor-details time[datetime]').forEach(element => {
                element.textContent = formatCreated(element.dateTime);
            });
        });
        loadGitHubIdentity().catch(error => notify(error.message, 'error'));
        document.getElementById('oidcIdentityAction')?.addEventListener('click', () => {
            linkOidcIdentity().catch(error => notify(error.message, 'error'));
        });
        window.addEventListener('languageChanged', renderOidcIdentity);
        loadOidcIdentity().catch(error => notify(error.message, 'error'));
        document.getElementById('recoveryGenerateBtn')?.addEventListener('click', async () => {
            try {
                const headers = await stepUpHeaders('recovery.rotate');
                if (headers === null) { return; }
                const data = await api('/api/recovery-codes', {
                    method: 'POST',
                    headers,
                    body: {}
                });
                showRecoveryCodes('recoveryCodes', data.codes);
            } catch (error) {
                notify(error.message, 'error');
            }
        });
        document.getElementById('passkeyAddBtn')?.addEventListener('click', () => {
            registerPasskey(false);
        });
        document.getElementById('passkeyUpgradeBtn')?.addEventListener('click', () => {
            registerPasskey(true);
        });
        document.getElementById('passkeyEnableMfaBtn')?.addEventListener('click', () => {
            enablePasskeyMfa().catch(error => notify(error.message, 'error'));
        });
        document.getElementById('accountDisableMfaBtn')?.addEventListener('click', () => {
            disableAccountMfa().catch(error => notify(error.message, 'error'));
        });
        document.getElementById('totpAddBtn')?.addEventListener('click', () => {
            beginTotpEnrollment().catch(error => notify(error.message, 'error'));
        });
        document.getElementById('totpActivateBtn')?.addEventListener('click', () => {
            activateTotpEnrollment().catch(error => notify(error.message, 'error'));
        });
        document.getElementById('recoveryDisableMfaBtn')?.addEventListener('click', async () => {
            try {
                const body = await requestConfirmation({
                    account: true,
                    hint: t('security.confirmDisableMfa', 'Disable every MFA factor?')
                });
                if (body === null) { return; }
                await api('/api/auth/mfa/disable', {
                    method: 'POST',
                    body: { confirm_username: body.account }
                });
                window.location.assign(root + '/');
            } catch (error) {
                notify(error.message, 'error');
            }
        });
        refreshSecuritySurface().catch(error => notify(error.message, 'error'));
        document.getElementById('passkeyLoginBtn')?.addEventListener('click', async () => {
            const operation = async () => {
                const options = decodeAssertionOptions(await api('/api/webauthn/auth/options', {
                    method: 'POST',
                    body: {}
                }));
                const credential = await navigator.credentials.get({ publicKey: options });
                const result = await api('/api/webauthn/auth/verify', {
                    method: 'POST',
                    body: { credential: serializeAssertion(credential) }
                });
                // A direct sign-in has no stored continuation; the page carries the
                // checked next= of its address.
                window.location.assign(result.continuation || document.body.dataset.loginContinuation || root + '/');
                return true;
            };
            const configuredOrigin = document.querySelector(
                'meta[name="webauthn-configured-origin"]'
            )?.content || '';
            const runner = window.WebSSHAuthUI?.createPasskeyOperationRunner?.({
                configuredOrigin,
                notify,
                translate: t,
            });
            if (runner) {
                await runner(operation);
                return;
            }
            try {
                await operation();
            } catch {
                notify(t(
                    'auth.passkeyFailed',
                    'Passkey sign-in could not be completed. Try again or use another sign-in method.',
                ), 'error');
            }
        });
    });
})();
