const test = require('node:test');
const assert = require('node:assert/strict');

const {
    createAccountStepUpClient,
    createRequestCoordinator,
    describeAuthenticationError,
    describeHostKey,
    downloadAuditExport,
    featureToggleState,
    featureDisableWarning,
    featureStatusReason,
    hostKeyConfirmation,
    removesLastPasskeyFactor
} = require('../../static/js/security-ui.js');
globalThis.WebSSHServerText = require('../../static/js/server-text.js');
const securityUi = require('../../static/js/security-ui.js');

test('feature disable warning explains self-lockout and session fallback', () => {
    const warning = featureDisableWarning({ name: 'oidc' }, 'OpenID Connect');

    assert.match(warning, /may not be able to sign in again/i);
    assert.match(warning, /remain available until their normal timeout/i);
    assert.match(warning, /New logins and factor setup/i);
});

test('feature status and disable warning use the active locale', () => {
    const translate = (key, fallback) => ({
        'admin.featureDeploymentDisabled': '{feature} ist in Docker deaktiviert.',
        'admin.disableFeatureWarning': '{feature} deaktivieren? Bestehende Sitzungen laufen regulär aus.'
    }[key] || fallback);

    assert.equal(featureStatusReason({
        name: 'oidc',
        deployment_allowed: false,
        ready: false,
        admin_enabled: false,
        active: false
    }, 'OpenID Connect', translate), 'OpenID Connect ist in Docker deaktiviert.');
    assert.equal(
        featureDisableWarning({ name: 'oidc' }, 'OpenID Connect', translate),
        'OpenID Connect deaktivieren? Bestehende Sitzungen laufen regulär aus.'
    );
});

test('account step-up follows the authentication source selected by the server', async () => {
    const calls = [];
    const client = createAccountStepUpClient({
        api: async (path, options) => {
            calls.push([path, options]);
            if (path.endsWith('/intents')) {
                return {
                    intent: 'intent-ldap',
                    preferred_method: 'ldap',
                    methods: ['ldap']
                };
            }
            return { grant: 'grant-ldap' };
        },
        requestSecret: async method => {
            assert.equal(method, 'ldap');
            return 'directory-password';
        }
    });

    const grant = await client.authorize('passkey.enroll', 17);

    assert.equal(grant, 'grant-ldap');
    assert.deepEqual(calls.map(item => item[0]), [
        '/api/account/step-up/intents',
        '/api/account/step-up/ldap'
    ]);
    assert.deepEqual(calls[1][1].body, {
        intent: 'intent-ldap',
        password: 'directory-password'
    });
});

for (const [method, field, text] of [['password', 'password', /Wrong password/], ['totp', 'code', /works once/]]) {
    test(`a wrong ${method} is asked for again within the same confirmation`, async () => {
        const proofs = [];
        const prompts = [];
        const client = createAccountStepUpClient({
            api: async (path, options) => {
                if (path.endsWith('/intents')) { return { intent: 'one', preferred_method: method, methods: [method] }; }
                proofs.push(options.body);
                if (proofs.length === 1) {
                    throw Object.assign(new Error('Step-up authentication failed'), { code: 'step_up_failed', reason: 'wrong_secret' });
                }
                return { grant: 'granted' };
            },
            requestSecret: async (_method, message) => { prompts.push(message); return `secret ${prompts.length}`; }
        });

        assert.equal(await client.authorize('passkey.enroll', 17), 'granted');
        assert.deepEqual(proofs, [{ intent: 'one', [field]: 'secret 1' }, { intent: 'one', [field]: 'secret 2' }]);
        assert.equal(prompts[0], '');
        assert.match(prompts[1], text);
    });
}

test('a confirmation the server has ended is not asked for again', async () => {
    let prompts = 0;
    const client = createAccountStepUpClient({
        api: async path => {
            if (path.endsWith('/intents')) { return { intent: 'one', preferred_method: 'password', methods: ['password'] }; }
            throw Object.assign(new Error('Step-up authentication failed'), { code: 'step_up_failed' });
        },
        requestSecret: async () => { prompts += 1; return 'secret'; }
    });

    await assert.rejects(client.authorize('passkey.enroll', 17), /Step-up authentication failed/);
    assert.equal(prompts, 1);
});

test('OIDC account step-up never asks for a local password', async () => {
    let secretRequests = 0;
    const opened = [];
    let polls = 0;
    let startOptions;
    const client = createAccountStepUpClient({
        api: async (path, options) => {
            if (path.endsWith('/intents')) {
                return {
                    intent: 'intent-oidc',
                    preferred_method: 'oidc',
                    methods: ['oidc']
                };
            }
            if (path.endsWith('/oidc/start')) {
                startOptions = options;
                return { authorization_url: 'https://idp.example/authorize' };
            }
            polls += 1;
            return polls === 1
                ? { status: 'pending' }
                : { status: 'completed', grant: 'grant-oidc' };
        },
        requestSecret: async () => {
            secretRequests += 1;
            return 'must-not-be-used';
        },
        openAuthorization: url => opened.push(url),
        wait: async () => {}
    });

    assert.equal(await client.authorize('recovery.rotate', 17), 'grant-oidc');
    assert.equal(secretRequests, 0);
    assert.deepEqual(opened, ['https://idp.example/authorize']);
    assert.deepEqual(startOptions.body, { intent: 'intent-oidc' });
    assert.equal(polls, 2);
});

test('GitHub account step-up uses the dedicated authorization endpoint', async () => {
    const calls = [];
    let polls = 0;
    const client = createAccountStepUpClient({
        api: async (path, options) => {
            calls.push([path, options]);
            if (path.endsWith('/intents')) {
                return {
                    intent: 'intent-github',
                    preferred_method: 'github',
                    methods: ['github']
                };
            }
            if (path.endsWith('/github/start')) {
                return { authorization_url: 'https://github.com/login/oauth/authorize' };
            }
            polls += 1;
            return polls === 1
                ? { status: 'pending' }
                : { status: 'completed', grant: 'grant-github' };
        },
        openAuthorization: () => {},
        wait: async () => {}
    });

    assert.equal(await client.authorize('github.unlink', 17), 'grant-github');
    assert.equal(calls[1][0], '/api/account/step-up/github/start');
    assert.equal(polls, 2);
});

test('passkey step-up serializes the assertion and returns an exact grant header', async () => {
    const calls = [];
    const client = createAccountStepUpClient({
        api: async (path, options) => {
            calls.push([path, options]);
            if (path.endsWith('/intents')) {
                return {
                    intent: 'intent-passkey',
                    preferred_method: 'passkey',
                    methods: ['passkey']
                };
            }
            if (path.endsWith('/passkey/options')) {
                return { challenge: 'challenge' };
            }
            return { grant: 'grant-passkey' };
        },
        getPasskeyAssertion: async options => ({ options }),
        serializeCredential: assertion => ({ serialized: assertion })
    });

    const grant = await client.authorize('passkey.delete', 42);

    assert.equal(grant, 'grant-passkey');
    assert.deepEqual(calls[2][1].body, {
        intent: 'intent-passkey',
        credential: {
            serialized: { options: { challenge: 'challenge' } }
        }
    });
    assert.deepEqual(client.header(grant), {
        'X-WebSSH-Step-Up': 'grant-passkey'
    });
});

test('initial-factor bootstrap submits only the action-bound enrollment code', async () => {
    const calls = [];
    const client = createAccountStepUpClient({
        api: async (path, options) => {
            calls.push([path, options]);
            if (path.endsWith('/intents')) {
                return {
                    intent: 'intent-bootstrap',
                    preferred_method: 'bootstrap',
                    methods: ['bootstrap']
                };
            }
            return { grant: 'grant-bootstrap' };
        },
        requestSecret: async method => {
            assert.equal(method, 'bootstrap');
            return 'operator-issued-code';
        }
    });

    assert.equal(
        await client.authorize('passkey.enroll', 17),
        'grant-bootstrap'
    );
    assert.equal(calls[1][0], '/api/account/step-up/bootstrap');
    assert.deepEqual(calls[1][1].body, {
        intent: 'intent-bootstrap',
        code: 'operator-issued-code'
    });
});

test('account step-up lets the user choose an available strong method', async () => {
    const calls = [];
    const client = createAccountStepUpClient({
        api: async (path, options) => {
            calls.push([path, options]);
            if (path.endsWith('/intents')) {
                return {
                    intent: 'intent-mfa',
                    preferred_method: 'oidc',
                    methods: ['oidc', 'passkey', 'totp']
                };
            }
            return { grant: 'grant-totp' };
        },
        chooseMethod: async (methods, preferred) => {
            assert.deepEqual(methods, ['oidc', 'passkey', 'totp']);
            assert.equal(preferred, 'oidc');
            return 'totp';
        },
        requestSecret: async method => {
            assert.equal(method, 'totp');
            return '123456';
        }
    });

    assert.equal(await client.authorize('recovery.rotate', 17), 'grant-totp');
    assert.equal(calls[1][0], '/api/account/step-up/totp');
});

test('feature toggles lock deployment-disabled and unready features', () => {
    assert.deepEqual(featureToggleState({
        name: 'oidc',
        deployment_allowed: false,
        ready: true,
        admin_enabled: true,
        active: false,
        reason: 'OIDC is disabled by deployment configuration.'
    }), {
        name: 'oidc',
        checked: false,
        disabled: true,
        reason: 'OIDC is disabled by deployment configuration.'
    });
    assert.deepEqual(featureToggleState({
        name: 'ldap',
        deployment_allowed: true,
        ready: false,
        admin_enabled: true,
        active: false,
        reason: 'LDAP is not ready.'
    }), {
        name: 'ldap',
        checked: false,
        disabled: true,
        reason: 'LDAP is not ready.'
    });
});

test('ready feature toggles remain editable when admin-disabled', () => {
    assert.deepEqual(featureToggleState({
        name: 'totp',
        deployment_allowed: true,
        ready: true,
        admin_enabled: false,
        active: false,
        reason: 'TOTP is not activated in the admin panel.'
    }), {
        name: 'totp',
        checked: false,
        disabled: false,
        reason: 'TOTP is not activated in the admin panel.'
    });
});

test('request snapshots become stale when the security modal context changes', () => {
    const coordinator = createRequestCoordinator();
    coordinator.open({ mode: 'recovery', userId: '11' });
    const first = coordinator.begin('action');

    assert.deepEqual(first.context, { mode: 'recovery', userId: '11' });
    assert.equal(Object.isFrozen(first), true);
    assert.equal(Object.isFrozen(first.context), true);
    assert.equal(coordinator.isCurrent(first), true);

    coordinator.close();
    coordinator.open({ mode: 'recovery', userId: '22' });
    const second = coordinator.begin('action');

    assert.equal(coordinator.isCurrent(first), false);
    assert.equal(coordinator.isCurrent(second), true);
    coordinator.finish(first);
    assert.equal(coordinator.isPending('action'), true);
    coordinator.finish(second);
    assert.equal(coordinator.isPending('action'), false);
});

test('request coordinator rejects duplicate actions but keeps list loading independent', () => {
    const coordinator = createRequestCoordinator();
    coordinator.open({ mode: 'oidc-link', userId: '7' });

    const action = coordinator.begin('action');
    const duplicate = coordinator.begin('action');
    const list = coordinator.begin('list');

    assert.ok(action);
    assert.equal(duplicate, null);
    assert.ok(list);
    assert.equal(coordinator.isPending('action'), true);
    assert.equal(coordinator.isPending('list'), true);
});

test('a pending sensitive action survives modal generations until it finishes', () => {
    const coordinator = createRequestCoordinator({
        persistentChannels: ['action']
    });
    coordinator.open({ mode: 'recovery', userId: '11' });
    const first = coordinator.begin('action');

    coordinator.close();
    coordinator.open({ mode: 'recovery', userId: '11' });

    assert.equal(coordinator.isCurrent(first), false);
    assert.equal(coordinator.isPending('action'), true);
    assert.equal(coordinator.begin('action'), null);
    coordinator.finish(first);
    assert.equal(coordinator.isPending('action'), false);
    assert.ok(coordinator.begin('action'));
});

test('revoked host keys are presented as revocations, not trust records', () => {
    assert.deepEqual(describeHostKey({ marker: '@revoked' }), {
        status: 'Revoked key',
        action: 'Remove revocation'
    });
    assert.deepEqual(describeHostKey({ marker: null }), {
        status: 'Trusted key',
        action: 'Delete trust'
    });
    assert.equal(
        hostKeyConfirmation({ marker: '@revoked' }, 'example.com:22'),
        'Really remove the revocation for example.com:22?'
    );
    assert.equal(
        hostKeyConfirmation({ marker: null }, 'example.com:22'),
        'Really delete trust for example.com:22?'
    );
});

test('audit export checks metadata before starting a native download', async () => {
    const navigated = [];
    const headers = new Map([
        ['X-WebSSH-Audit-Truncated', 'true'],
        ['X-WebSSH-Audit-Scanned', '50000'],
        ['X-WebSSH-Audit-Scan-Limit', '50000']
    ]);
    const response = {
        ok: true,
        headers: { get: name => headers.get(name) || null }
    };
    const result = await downloadAuditExport('/export', {
        fetchImpl: async (url, options) => {
            assert.equal(url, '/export');
            assert.equal(options.method, 'HEAD');
            assert.equal(options.credentials, 'same-origin');
            return response;
        },
        locationRef: {
            assign: url => navigated.push(url)
        }
    });

    assert.deepEqual(navigated, ['/export']);
    assert.deepEqual(result, {
        truncated: true,
        scanned: 50000,
        scanLimit: 50000
    });
});

test('code-check backoff answers are translated with their wait time', () => {
    const translate = (key, fallback) => ({
        'auth.retryAfterSeconds': 'Erneut versuchen in {seconds} s.',
        'auth.retryAfterMinutes': 'Erneut versuchen in {minutes} Min.',
        'auth.mfaRestart': 'Bitte erneut anmelden.'
    }[key] || fallback);

    assert.equal(
        describeAuthenticationError({ code: 'rate_limited', retry_after: 30 }, translate),
        'Erneut versuchen in 30 s.'
    );
    assert.equal(
        describeAuthenticationError({ code: 'rate_limited', retry_after: 61 }, translate),
        'Erneut versuchen in 2 Min.'
    );
    assert.equal(
        describeAuthenticationError({ code: 'mfa_restart' }, translate),
        'Bitte erneut anmelden.'
    );
    assert.equal(
        describeAuthenticationError({ code: 'rate_limited', retry_after: 30 }),
        'Too many attempts. Try again in 30 s.'
    );
});

test('other error answers keep their existing message', () => {
    assert.equal(describeAuthenticationError({ code: 'rate_limited' }), null);
    assert.equal(describeAuthenticationError({ code: 'step_up_failed', retry_after: 5 }), null);
    assert.equal(describeAuthenticationError({ error: 'TOTP code is invalid' }), null);
    assert.equal(describeAuthenticationError(null), null);
});

test('deleting the last usable factor of an MFA account is recognised before the step-up', () => {
    const state = (mfa, passkeys, totp) => ({
        mfa_enabled: mfa, passkey_count: passkeys, totp_count: totp, total: passkeys + totp,
    });
    assert.equal(removesLastPasskeyFactor(state(true, 1, 0)), true);
    assert.equal(removesLastPasskeyFactor(state(true, 2, 0)), false);
    assert.equal(removesLastPasskeyFactor(state(true, 1, 1)), false);
    assert.equal(removesLastPasskeyFactor(state(false, 1, 0)), false, 'without MFA any factor can go');
    // Passkeys of an inactive feature do not count; the server decides.
    assert.equal(removesLastPasskeyFactor(state(true, 0, 1)), false);
    assert.equal(removesLastPasskeyFactor(null), false);
    assert.equal(removesLastPasskeyFactor({mfa_enabled: true}), false, 'an incomplete state leaves it to the server');
});

test('authorization windows start blank, lose their opener, then load the provider', () => {
    const calls = [];
    const popup = {opener: {}, location: {replace: url => calls.push(['replace', url])}};
    const open = (...args) => { calls.push(['open', ...args]); return popup; };
    assert.equal(securityUi.openAuthorizationWindow('https://idp.example/auth?x=1', 'webssh-test', open), popup);
    assert.equal(popup.opener, null);
    assert.deepEqual(calls, [
        ['open', '', 'webssh-test', 'popup,width=720,height=760'],
        ['replace', 'https://idp.example/auth?x=1'],
    ]);
    assert.equal(securityUi.openAuthorizationWindow('https://idp.example/', 'webssh-test', () => null), null);
    const reused = {location: {replace: url => calls.push(['reused', url]) }};
    Object.defineProperty(reused, 'opener', {get: () => ({}), set: () => { throw new Error('SecurityError'); }});
    assert.equal(securityUi.openAuthorizationWindow('https://idp.example/2', 'webssh-test', () => reused), reused);
    assert.deepEqual(calls.at(-1), ['reused', 'https://idp.example/2']);
});

test('the passkey row tells whether the address in use can carry passkeys', () => {
    const { passkeyAddress } = require('../../static/js/security-ui.js');
    const at = url => { const u = new URL(url); return { protocol: u.protocol, hostname: u.hostname, origin: u.origin }; };
    for (const url of ['http://192.168.1.10:5000/admin', 'https://192.168.1.10/admin', 'http://nas.lan:5000/', 'https://[fd00::1]/', 'http://[::1]:5000/']) {
        assert.deepEqual(passkeyAddress(at(url)), { usable: false }, url);
    }
    assert.deepEqual(passkeyAddress(at('https://ssh.example.com/admin')), {
        usable: true,
        lines: ['WEBAUTHN_ENABLED=true', 'WEBAUTHN_RP_ID=ssh.example.com', 'WEBAUTHN_ORIGIN=https://ssh.example.com'],
    });
    assert.deepEqual(passkeyAddress(at('https://SSH.Example.com:8443/x')).lines[2], 'WEBAUTHN_ORIGIN=https://ssh.example.com:8443');
    assert.equal(passkeyAddress(at('http://localhost:5000/')).usable, true);
    assert.deepEqual(passkeyAddress(undefined), { usable: false });
});
