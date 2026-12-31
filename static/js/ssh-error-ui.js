(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    }
    if (root) {
        root.SSHErrorUI = api;
    }
}(typeof window !== 'undefined' ? window : globalThis, function () {
    'use strict';

    function translated(translate, key, fallback, replacements = {}) {
        const candidate = typeof translate === 'function' ? translate(key) : null;
        const source = candidate && candidate !== key ? candidate : fallback;
        return Object.entries(replacements).reduce(
            (value, [name, replacement]) => value.replaceAll(`{${name}}`, String(replacement)),
            source,
        );
    }

    function safeAppRoot(value) {
        const candidate = String(value || '').replace(/\/$/, '');
        return candidate === '' || (/^\/[A-Za-z0-9/_-]*$/.test(candidate))
            ? candidate
            : '';
    }

    // The key a host_key_changed refusal names, shown like the first-use
    // prompt. Anything not shaped like a key type and SHA256 fingerprint is
    // left out, so the message never carries other text.
    function presentedKey(details) {
        const keyType = details?.key_type;
        const fingerprint = details?.fingerprint;
        if (typeof keyType !== 'string' || !/^[A-Za-z0-9@._-]{1,64}$/.test(keyType)
            || typeof fingerprint !== 'string' || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint)) {
            return null;
        }
        return { keyType, fingerprint, hop: details.hop };
    }

    // The keys trusted for the host, which a host_key_changed refusal lists
    // so the user can compare them with the presented key. Entries of
    // another shape are dropped.
    function pinnedKeys(details) {
        const list = Array.isArray(details?.pinned) ? details.pinned.slice(0, 8) : [];
        return list.map(entry => presentedKey(entry)).filter(Boolean);
    }

    // describeKeyRefusal builds the message of a changed or revoked key:
    // the reason, the presented key and, for a changed key, the trusted ones.
    function describeKeyRefusal(data, translate, appRoot, message) {
        const presented = presentedKey(data.details);
        const parts = [message];
        if (presented) {
            parts.push(presented.hop === 'jump_host'
                ? translated(translate, 'sshErrors.hostKeyChangedPresentedJump',
                    'Key presented by the jump host: {keyType} {fingerprint}', presented)
                : translated(translate, 'sshErrors.hostKeyChangedPresented',
                    'Key presented by the server: {keyType} {fingerprint}', presented));
        }
        for (const pinned of pinnedKeys(data.details)) {
            parts.push(translated(translate, 'sshErrors.hostKeyPinned',
                'Saved key: {keyType} {fingerprint}', pinned));
        }
        // One key per line, so the presented and the saved ones can be
        // compared; the notice stays longer, as it is read slowly, and
        // pauses while it has focus or the pointer.
        return {
            message: parts.join('\n'),
            type: 'error',
            multiline: true,
            duration: 30000,
            action: {
                label: translated(translate, 'sshErrors.reviewTrust', 'Review SSH host trust'),
                url: `${safeAppRoot(appRoot)}/security#ssh-host-trust`,
            },
        };
    }

    // The software version a post_quantum_unavailable refusal names, in the
    // form the server checks it ("OpenSSH_9.6p1"); anything else is left out.
    function serverVersion(details) {
        const version = details?.server_version;
        return typeof version === 'string' && /^[A-Za-z0-9._+-]{1,64}$/.test(version) ? version : '';
    }

    // A UI hint only; the server enforces every admin permission.
    function currentUserIsAdmin() {
        if (typeof document === 'undefined') { return false; }
        return document.querySelector('meta[name="current-user-admin"]')?.content === 'true';
    }

    // jumpHostName names the jump host of the attempt where the page knows
    // it; the jump host's own failures then name it. data.route says where
    // a terminal attempt went, details.hop which host refused the sign-in.
    function describeSSHError(data, translate, appRoot = '', { isAdmin = currentUserIsAdmin(), jumpHostName = '' } = {}) {
        // A host of another account: its owner has to act, not this user.
        // A container: what kept it from opening is known, too.
        if (/^(host_share|container)_/.test(String(data?.reason || ''))) {
            return { message: translated(translate, `serverText.${data.reason}`, String(data.error || '')), type: 'error', duration: 12000 };
        }
        const refusedBy = data?.code === 'auth_failed' ? data.details?.hop ?? data.hop : null;
        if (refusedBy === 'jump_host') {
            const name = String(jumpHostName || '');
            return {
                message: name
                    ? translated(translate, 'sshErrors.jumpAuthFailedNamed',
                        'Jump host {name} refused the sign-in. Check its password or key.', { name })
                    : translated(translate, 'sshErrors.jumpAuthFailed',
                        'The jump host refused the sign-in. Check its password or key.'),
                type: 'error',
                duration: 12000,
            };
        }
        if (refusedBy === 'target' && data.route?.jump_host_id && data.route.host) {
            return {
                message: translated(translate, 'sshErrors.targetAuthFailed',
                    'The jump host accepted the sign-in, but the target host {name} refused it. Check the password or key of the target host.',
                    { name: data.route.host }),
                type: 'error',
                duration: 12000,
            };
        }
        if (refusedBy === 'target' && data.route?.host) {
            return {
                message: translated(translate, 'sshErrors.authFailed',
                    '{name} refused the sign-in. The password or key may be wrong, expired or no longer allowed there.',
                    { name: data.route.host }),
                type: 'error',
                duration: 12000,
            };
        }
        const socksErrors = {
            socks_proxy_failure: ['socksProxyFailure', 'The SOCKS5 proxy reported a general failure.'],
            socks_not_allowed: ['socksNotAllowed', 'The SOCKS5 proxy does not allow this connection.'],
            socks_network_unreachable: ['socksNetworkUnreachable', 'The SOCKS5 proxy cannot reach the target network.'],
            socks_host_unreachable: ['socksHostUnreachable', 'The SOCKS5 proxy cannot reach the target host.'],
            socks_connection_refused: ['socksConnectionRefused', 'The target refused the connection through the SOCKS5 proxy.'],
            socks_ttl_expired: ['socksTtlExpired', 'The connection through the SOCKS5 proxy timed out.'],
            socks_unsupported: ['socksUnsupported', 'The SOCKS5 proxy does not support this request.'],
            socks_protocol_error: ['socksProtocolError', 'The SOCKS5 proxy sent an invalid response.'],
            socks_proxy_unreachable: ['socksProxyUnreachable', 'The SOCKS5 proxy could not be reached.'],
            socks_timeout: ['socksTimeout', 'The SOCKS5 proxy did not respond in time.'],
            socks_auth_required: ['socksAuthRequired', 'The SOCKS5 proxy requires a username and password.'],
            socks_auth_rejected: ['socksAuthRejected', 'The SOCKS5 proxy does not accept username and password login.'],
            socks_auth_failed: ['socksAuthFailed', 'SOCKS5 proxy login failed. Check the username and password.'],
        };
        if (Object.hasOwn(socksErrors, data?.code)) {
            const [key, fallback] = socksErrors[data.code];
            return {message: translated(translate, `sshErrors.${key}`, fallback), type: 'error', duration: 12000,
                action: {label: translated(translate, 'sshErrors.socksReview', 'Review SOCKS5 proxy'), asset: 'socks-proxies'}};
        }
        if (data?.code === 'tailscale_route_restricted' && isAdmin) {
            return {
                message: translated(
                    translate,
                    'sshErrors.tailscaleRouteRestrictedAdmin',
                    'This host is a Tailscale device and can only be reached with Tailscale SSH. To allow ordinary SSH to it, turn off "Block ordinary SSH to tailnet nodes" in the admin settings under SSH security.',
                ),
                type: 'error',
                duration: 12000,
                action: {
                    label: translated(translate, 'sshErrors.openTailnetSetting', 'Open admin setting'),
                    url: `${safeAppRoot(appRoot)}/settings#ssh-rules`,
                },
            };
        }
        if (data?.code === 'tailscale_route_restricted') {
            return {
                message: translated(
                    translate,
                    'sshErrors.tailscaleRouteRestricted',
                    'This host is a Tailscale node and can only be reached with Tailscale SSH. Connect with Tailscale SSH, or ask your administrator to allow ordinary SSH to tailnet nodes.',
                ),
                type: 'error',
                duration: 12000,
            };
        }
        if (data?.code === 'host_key_changed') {
            return describeKeyRefusal(data, translate, appRoot, translated(
                translate,
                'sshErrors.hostKeyChanged',
                'The server presented a different SSH host key. WebSSH blocked the connection. Verify the change before removing the stored trust entry.',
            ));
        }
        if (data?.code === 'host_key_revoked') {
            return describeKeyRefusal(data, translate, appRoot, translated(
                translate,
                'sshErrors.hostKeyRevoked',
                'The server presented a host key that is revoked for this host. WebSSH blocked the connection.',
            ));
        }
        if (data?.code === 'jump_forwarding_refused') {
            const name = String(jumpHostName || '');
            return {
                message: name
                    ? translated(translate, 'sshErrors.jumpForwardingRefusedNamed',
                        'Jump host {name} does not forward connections to this host. Allow TCP forwarding on the jump host (AllowTcpForwarding in its sshd_config) or choose another jump host.',
                        { name })
                    : translated(translate, 'sshErrors.jumpForwardingRefused',
                        'The jump host does not forward connections to this host. Allow TCP forwarding on the jump host (AllowTcpForwarding in its sshd_config) or choose another jump host.'),
                type: 'error',
                duration: 12000,
            };
        }
        if (data?.code === 'host_key_not_accepted') {
            return {
                message: translated(
                    translate,
                    'sshErrors.hostKeyNotAccepted',
                    'The host key was not confirmed, so WebSSH did not connect. Connect again and compare the fingerprint before you trust the key.',
                ),
                type: 'error',
                duration: 12000,
            };
        }
        if (data?.code === 'post_quantum_unavailable') {
            const jump = data.details?.hop === 'jump_host';
            const parts = [jump
                ? translated(translate, 'sshErrors.postQuantumUnavailableJump',
                    'The jump host does not support the post-quantum key exchange mlkem768x25519-sha256 that this connection requires, so WebSSH did not connect.')
                : translated(translate, 'sshErrors.postQuantumUnavailable',
                    'The host does not support the post-quantum key exchange mlkem768x25519-sha256 that this connection requires, so WebSSH did not connect.')];
            const version = serverVersion(data.details);
            if (version) {
                parts.push(translated(translate, 'sshErrors.postQuantumServerVersion', 'The server reports {version}.', { version }));
            }
            parts.push(translated(translate, 'sshErrors.postQuantumHint',
                'For OpenSSH servers it needs 9.9 or later with mlkem768x25519-sha256 allowed in KexAlgorithms. OpenSSH 8.5 to 9.8 offer only sntrup761x25519-sha512@openssh.com, which WebSSH does not support. To connect anyway, turn off "Require post-quantum key exchange" for this host, or ask your administrator if it is required for all hosts.'));
            return { message: parts.join(' '), type: 'error', duration: 12000 };
        }
        if (data?.code === 'no_common_algorithm') {
            return {
                message: translated(
                    translate,
                    'sshErrors.noCommonAlgorithm',
                    'The host and WebSSH have no SSH algorithm in common. For an older device, turn on "Allow legacy SSH algorithms" in the connection or host settings.',
                ),
                type: 'error',
                duration: 12000,
            };
        }
        if (data?.code === 'busy' && data.details?.quota_kind === 'quick_connection') {
            const message = data.details.quota_scope === 'per_user'
                ? translated(translate, 'sshErrors.fileLimitUser',
                    'You have reached your limit of open file connections ({limit}). Close a file tab you no longer need; other tabs and browsers count too.',
                    { limit: data.details.quota_limit })
                : translated(translate, 'sshErrors.fileLimitServer',
                    'The server has reached its limit of open file connections. Close a file tab you no longer need or try again later.');
            return { message, type: 'error', duration: 12000 };
        }
        if (data?.code === 'busy' && data.details?.quota_scope) {
            const message = data.details.quota_scope === 'per_user'
                ? translated(translate, 'sshErrors.sessionLimitUser',
                    'You have reached your limit of SSH sessions ({limit}). Close a session you no longer need; sessions from other tabs and browsers count too.',
                    { limit: data.details.quota_limit })
                : translated(translate, 'sshErrors.sessionLimitServer',
                    'The server has reached its limit of SSH sessions. Close a session you no longer need or try again later.');
            return { message, type: 'error', duration: 12000 };
        }
        const safeMessage = String(data?.error || 'Connection failed');
        return {
            message: translated(
                translate,
                'sshErrors.generic',
                `SSH error: ${safeMessage}`,
                { message: safeMessage },
            ),
            type: 'error',
            duration: undefined,
        };
    }

    const PASSWORD_INPUTS = {
        target: 'passwordInput', jump_host: 'jumpHostPasswordInput', socks_proxy: 'socksProxyPasswordInput',
    };

    // The failed attempt inside the connection dialog: the reason stays
    // until the next change, and only the refused password is asked again.
    // Typed passwords are kept for the running attempt only.
    function createFormFailure(doc) {
        let typed = null; // {id, values}
        const restored = new Map(); // input -> value
        const input = role => doc.getElementById(PASSWORD_INPUTS[role]);
        const line = () => doc.getElementById('connectionError');

        function hide() {
            const error = line();
            if (!error) return;
            error.hidden = true;
            error.replaceChildren();
            for (const role of Object.keys(PASSWORD_INPUTS)) {
                const field = input(role);
                if (!field?.dataset.refused) continue;
                delete field.dataset.refused;
                field.classList.remove('is-invalid');
                field.removeAttribute('aria-invalid');
            }
        }

        function reset() {
            typed = null;
            hide();
            for (const [field, value] of restored) if (field.value === value) field.value = '';
            restored.clear();
        }

        // A changed form no longer belongs to the running attempt.
        doc.getElementById('connectionForm')?.addEventListener('input', () => {
            typed = null;
            hide();
        });

        return {
            // Called with the passwords the form just sent.
            started(id, values) {
                hide();
                restored.clear();
                typed = { id, values };
            },
            forget() { typed = null; },
            reset,
            show(id, data, presentation, focus) {
                const error = line();
                if (!error) return false;
                const values = typed?.id === id ? typed.values : {};
                typed = null;
                hide();
                error.hidden = false;
                const text = doc.createElement('span');
                text.textContent = presentation.message;
                error.append(text);
                if (presentation.action) {
                    const { label, url, onClick } = presentation.action;
                    const action = doc.createElement(onClick ? 'button' : 'a');
                    action.className = 'connection-error-action';
                    action.textContent = label;
                    if (onClick) {
                        action.type = 'button';
                        action.addEventListener('click', onClick);
                    } else action.href = url;
                    error.append(action);
                }
                const refused = data?.code === 'auth_failed' ? data.details?.hop
                    : (data?.code === 'socks_auth_failed' ? 'socks_proxy' : null);
                if (!Object.hasOwn(PASSWORD_INPUTS, refused || '')) return true;
                for (const [role, value] of Object.entries(values)) {
                    const field = input(role);
                    if (!value || !field) continue;
                    if (role === refused) {
                        field.dataset.refused = 'true';
                        field.classList.remove('is-valid');
                        field.classList.add('is-invalid');
                        field.setAttribute('aria-invalid', 'true');
                        focus(field);
                    } else if (!field.value) {
                        field.value = value;
                        restored.set(field, value);
                    }
                }
                return true;
            },
        };
    }

    return Object.freeze({ describeSSHError, safeAppRoot, createFormFailure });
}));
