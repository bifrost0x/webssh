(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    }
    if (root) {
        root.WebSSHSecurityUI = api;
    }
})(typeof window !== 'undefined' ? window : globalThis, function () {
    'use strict';

    function describeHostKey(entry, translate) {
        const t = typeof translate === 'function'
            ? translate
            : (_key, fallback) => fallback;
        if (entry && entry.marker === '@revoked') {
            return {
                status: t('security.hostKeyRevoked', 'Revoked key'),
                action: t('security.removeRevocation', 'Remove revocation')
            };
        }
        if (entry && entry.marker === '@cert-authority') {
            return {
                status: t(
                    'security.certificateAuthority',
                    'Certificate authority'
                ),
                action: t('security.deleteAuthority', 'Delete authority')
            };
        }
        return {
            status: t('security.hostKeyTrusted', 'Trusted key'),
            action: t('security.deleteTrust', 'Delete trust')
        };
    }

    function hostKeyConfirmation(entry, host, translate) {
        const t = typeof translate === 'function'
            ? translate
            : (_key, fallback) => fallback;
        let key = 'security.confirmDeleteTrust';
        let fallback = 'Really delete trust for {host}?';
        if (entry && entry.marker === '@revoked') {
            key = 'security.confirmRemoveRevocation';
            fallback = 'Really remove the revocation for {host}?';
        } else if (entry && entry.marker === '@cert-authority') {
            key = 'security.confirmDeleteAuthority';
            fallback = 'Really delete the certificate authority for {host}?';
        }
        return t(key, fallback).replace('{host}', () => host);
    }

    function integerHeader(headers, name) {
        const value = Number.parseInt(headers.get(name) || '', 10);
        return Number.isFinite(value) ? value : null;
    }

    // Whether deleting a passkey would leave an account that requires MFA
    // without a usable factor, read from GET /api/account/security-state.
    // The server refuses that deletion (last_factor_required) only after
    // the step-up, so the page says so before asking for one.
    function removesLastPasskeyFactor(state) {
        if (!state || state.mfa_enabled !== true) { return false; }
        const total = Number(state.total);
        const passkeys = Number(state.passkey_count);
        if (!Number.isInteger(total) || !Number.isInteger(passkeys)) { return false; }
        return total - (passkeys > 0 ? 1 : 0) <= 0;
    }

    function featureToggleState(feature) {
        const item = feature || {};
        return {
            name: String(item.name || ''),
            checked: Boolean(item.active),
            disabled: !Boolean(item.deployment_allowed) || !Boolean(item.ready),
            reason: String(item.reason || '')
        };
    }

    // passkeyAddress tells whether the address the page is open on could
    // carry passkeys: a host name over HTTPS (or localhost) can, an IP
    // address or plain HTTP cannot. For a usable address it returns the
    // configuration lines for exactly that address. Nothing is sent; the
    // values come from the administrator's own address bar.
    function passkeyAddress(location) {
        const protocol = String(location?.protocol || '');
        const hostname = String(location?.hostname || '').toLowerCase();
        const origin = String(location?.origin || '');
        const local = hostname === 'localhost';
        const ip = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':') || hostname.startsWith('[');
        if (!hostname || ip || (protocol !== 'https:' && !(local && protocol === 'http:'))) {
            return {usable: false};
        }
        if (!/^[a-z0-9.-]{1,253}$/.test(hostname) || !/^https?:\/\/[a-z0-9.-]+(:\d{1,5})?$/.test(origin)) {
            return {usable: false};
        }
        return {usable: true, lines: ['WEBAUTHN_ENABLED=true', `WEBAUTHN_RP_ID=${hostname}`, `WEBAUTHN_ORIGIN=${origin}`]};
    }

    function featureStatusReason(feature, label, translate) {
        const item = feature || {};
        const name = String(label || item.name || 'Authentication feature');
        const t = typeof translate === 'function'
            ? translate
            : (_key, fallback) => fallback;
        let key = 'admin.featureActive';
        let fallback = '{feature}: active.';
        if (!item.deployment_allowed) {
            key = 'admin.featureDeploymentDisabled';
            fallback = '{feature}: disabled by deployment configuration.';
        } else if (!item.ready) {
            key = 'admin.featureNotReady';
            fallback = '{feature}: configured but not ready.';
        } else if (!item.admin_enabled) {
            key = 'admin.featureAdminDisabled';
            fallback = '{feature}: available but not activated in the admin panel.';
        }
        return t(key, fallback).replace('{feature}', name);
    }

    function featureDisableWarning(_feature, label, translate) {
        const name = String(label || 'this authentication feature');
        const fallback = `Disable ${name}? If this is your current sign-in method, `
            + 'you may not be able to sign in again. Existing browser, SSH, '
            + 'and tmux sessions remain available until their normal timeout; '
            + 'this change does not terminate them. New logins and factor '
            + 'setup use the new rule immediately.';
        const t = typeof translate === 'function'
            ? translate
            : (_key, value) => value;
        return t('admin.disableFeatureWarning', fallback)
            .replace('{feature}', name);
    }

    function base64urlToBytes(value) {
        const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
        const raw = atob(normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '='));
        return Uint8Array.from(raw, character => character.charCodeAt(0));
    }

    function bytesToBase64url(value) {
        let raw = '';
        for (const byte of new Uint8Array(value)) {
            raw += String.fromCharCode(byte);
        }
        return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function decodeAssertionOptions(options) {
        return {
            ...options,
            challenge: base64urlToBytes(options.challenge),
            allowCredentials: (options.allowCredentials || []).map(item => ({
                ...item,
                id: base64urlToBytes(item.id)
            }))
        };
    }

    function serializeAssertion(credential) {
        const response = credential.response;
        return {
            id: credential.id,
            rawId: bytesToBase64url(credential.rawId),
            type: credential.type,
            authenticatorAttachment: credential.authenticatorAttachment,
            clientExtensionResults: credential.getClientExtensionResults(),
            response: {
                clientDataJSON: bytesToBase64url(response.clientDataJSON),
                authenticatorData: bytesToBase64url(response.authenticatorData),
                signature: bytesToBase64url(response.signature),
                userHandle: response.userHandle
                    ? bytesToBase64url(response.userHandle)
                    : null
            }
        };
    }

    // Account times arrive in UTC, some without a zone; a date without a
    // zone would be read as the browser's local time.
    function parseServerTime(value) {
        const text = String(value || '');
        return new Date(/T[\d:.]+$/.test(text) ? text + 'Z' : text);
    }

    function createAccountStepUpClient(dependencies) {
        const options = dependencies || {};
        const api = options.api;
        const requestSecret = options.requestSecret;
        const chooseMethod = options.chooseMethod;
        const getPasskeyAssertion = options.getPasskeyAssertion;
        const serializeCredential = options.serializeCredential || serializeAssertion;
        const openAuthorization = options.openAuthorization || (url => {
            openAuthorizationWindow(url, 'webssh-account-step-up');
        });
        const wait = options.wait || (milliseconds => new Promise(resolve => {
            setTimeout(resolve, milliseconds);
        }));

        if (typeof api !== 'function') {
            throw new TypeError('account step-up requires an API client');
        }

        // A wrong password or code leaves the confirmation open on the
        // server, so the page asks for it again and says why.
        async function proveSecret(intent, method, field) {
            let message = '';
            for (;;) {
                const secret = await requestSecret(method, message);
                if (secret === null || secret === undefined) { return null; }
                try {
                    const completed = await api(`/api/account/step-up/${method}`, {
                        method: 'POST',
                        body: { intent, [field]: secret }
                    });
                    return completed.grant;
                } catch (error) {
                    if (error?.reason !== 'wrong_secret') { throw error; }
                    message = globalThis.WebSSHServerText?.wrongSecret(method) || error.message;
                }
            }
        }

        async function authorize(action, target) {
            const created = await api('/api/account/step-up/intents', {
                method: 'POST',
                body: { action, target }
            });
            if (created.grant) { return created.grant; }
            if (!created.intent || !Array.isArray(created.methods)
                    || !created.methods.includes(created.preferred_method)) {
                throw new Error('No supported authentication method is available.');
            }
            const method = created.methods.length > 1
                && typeof chooseMethod === 'function'
                ? await chooseMethod(created.methods, created.preferred_method)
                : created.preferred_method;
            if (method === null || method === undefined) { return null; }
            if (!created.methods.includes(method)) {
                throw new Error('No supported authentication method is available.');
            }
            if (method === 'password' || method === 'ldap') {
                return proveSecret(created.intent, method, 'password');
            }
            if (method === 'totp' || method === 'bootstrap') {
                return proveSecret(created.intent, method, 'code');
            }
            if (method === 'passkey') {
                if (typeof getPasskeyAssertion !== 'function') {
                    throw new Error('Passkey authentication is unavailable.');
                }
                const publicKey = await api(
                    '/api/account/step-up/passkey/options',
                    { method: 'POST', body: { intent: created.intent } }
                );
                const assertion = await getPasskeyAssertion(publicKey);
                const completed = await api(
                    '/api/account/step-up/passkey/verify',
                    {
                        method: 'POST',
                        body: {
                            intent: created.intent,
                            credential: serializeCredential(assertion)
                        }
                    }
                );
                return completed.grant;
            }
            if (method === 'oidc' || method === 'github') {
                const started = await api(`/api/account/step-up/${method}/start`, {
                    method: 'POST',
                    body: { intent: created.intent }
                });
                openAuthorization(started.authorization_url);
                for (let attempt = 0; attempt < 120; attempt += 1) {
                    await wait(1000);
                    const status = await api('/api/account/step-up/status', {
                        method: 'POST',
                        body: { intent: created.intent }
                    });
                    if (status.status === 'completed' && status.grant) {
                        return status.grant;
                    }
                }
                throw new Error('Authentication confirmation timed out.');
            }
            throw new Error('No supported authentication method is available.');
        }

        return Object.freeze({
            authorize,
            header: grant => ({ 'X-WebSSH-Step-Up': grant })
        });
    }

    // Runs request once without a step-up grant and, only if the server
    // answers step_up_required, once more with the headers acquireHeaders
    // returns. A cancelled prompt (null headers) resolves to null. Servers
    // that never ask for a grant on the route are unaffected.
    async function withStepUpRetry(request, acquireHeaders) {
        try {
            return await request({});
        } catch (error) {
            if (!error || error.code !== 'step_up_required') { throw error; }
            const headers = await acquireHeaders();
            if (!headers) { return null; }
            return request(headers);
        }
    }

    function createRequestCoordinator(options) {
        let generation = 0;
        let sequence = 0;
        let context = null;
        const active = new Map();
        const persistentChannels = new Set(options?.persistentChannels || []);

        function clearTransientRequests() {
            for (const channel of active.keys()) {
                if (!persistentChannels.has(channel)) {
                    active.delete(channel);
                }
            }
        }

        function open(nextContext) {
            generation += 1;
            clearTransientRequests();
            context = Object.freeze({ ...(nextContext || {}) });
            return context;
        }

        function close() {
            generation += 1;
            clearTransientRequests();
            context = null;
        }

        function begin(channel, options) {
            const replace = Boolean(options?.replace);
            if (!context || !channel || (active.has(channel) && !replace)) {
                return null;
            }
            const request = Object.freeze({
                id: ++sequence,
                generation,
                channel,
                context
            });
            active.set(channel, request.id);
            return request;
        }

        function isCurrent(request) {
            return Boolean(
                request
                && context
                && request.generation === generation
                && request.context === context
                && active.get(request.channel) === request.id
            );
        }

        function finish(request) {
            if (request && active.get(request.channel) === request.id) {
                active.delete(request.channel);
            }
        }

        function isPending(channel) {
            return active.has(channel);
        }

        function current() {
            return context;
        }

        return Object.freeze({
            begin,
            close,
            current,
            finish,
            isCurrent,
            isPending,
            open
        });
    }

    async function downloadAuditExport(url, dependencies) {
        const options = dependencies || {};
        const fetchImpl = options.fetchImpl || fetch;
        const locationRef = options.locationRef || window.location;
        const t = typeof options.translate === 'function'
            ? options.translate
            : (_key, fallback) => fallback;
        const response = await fetchImpl(url, {
            method: 'HEAD',
            credentials: 'same-origin',
            headers: { 'Accept': 'application/x-ndjson' }
        });
        if (!response.ok) {
            throw new Error(
                t('admin.auditExportFailed', 'Audit export failed ({status})')
                    .replace('{status}', response.status)
            );
        }
        const metadata = {
            truncated: (
                response.headers.get('X-WebSSH-Audit-Truncated') === 'true'
            ),
            scanned: integerHeader(
                response.headers,
                'X-WebSSH-Audit-Scanned'
            ),
            scanLimit: integerHeader(
                response.headers,
                'X-WebSSH-Audit-Scan-Limit'
            )
        };
        locationRef.assign(url);
        return metadata;
    }

    // Translate the code-check answers that carry structured details. Returns
    // null for anything else so callers keep their existing message.
    function describeAuthenticationError(data, translate) {
        const t = typeof translate === 'function'
            ? translate
            : (_key, fallback) => fallback;
        if (!data || typeof data !== 'object') { return null; }
        if (data.code === 'mfa_restart') {
            return t(
                'auth.mfaRestart',
                'Too many invalid codes. Sign in again.'
            );
        }
        const seconds = Number(data.retry_after);
        if (data.code !== 'rate_limited' || !Number.isFinite(seconds) || seconds <= 0) {
            return null;
        }
        if (seconds >= 60) {
            return t(
                'auth.retryAfterMinutes',
                'Too many attempts. Try again in {minutes} min.'
            ).replace('{minutes}', String(Math.ceil(seconds / 60)));
        }
        return t(
            'auth.retryAfterSeconds',
            'Too many attempts. Try again in {seconds} s.'
        ).replace('{seconds}', String(Math.ceil(seconds)));
    }

    // An identity provider opens in a window that cannot reach this page:
    // it starts blank, loses its opener, then loads the provider. The
    // step-up flows poll the server and never use the opener. A window of
    // an earlier flow that is already elsewhere keeps its opener.
    function openAuthorizationWindow(url, name, open) {
        const popup = (open || window.open.bind(window))('', name, 'popup,width=720,height=760');
        if (!popup) {
            return null;
        }
        try {
            popup.opener = null;
        } catch {
            // Cross-origin: the window was reused.
        }
        popup.location.replace(url);
        return popup;
    }

    return {
        base64urlToBytes,
        openAuthorizationWindow,
        bytesToBase64url,
        createAccountStepUpClient,
        createRequestCoordinator,
        decodeAssertionOptions,
        describeAuthenticationError,
        describeHostKey,
        downloadAuditExport,
        removesLastPasskeyFactor,
        featureDisableWarning,
        featureStatusReason,
        featureToggleState,
        hostKeyConfirmation,
        passkeyAddress,
        parseServerTime,
        serializeAssertion,
        withStepUpRetry
    };
});
