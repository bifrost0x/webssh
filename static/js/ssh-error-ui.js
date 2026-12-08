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

    // A UI hint only; the server enforces every admin permission.
    function currentUserIsAdmin() {
        if (typeof document === 'undefined') { return false; }
        return document.querySelector('meta[name="current-user-admin"]')?.content === 'true';
    }

    // jumpHostName names the jump host of the attempt where the page knows
    // it; the jump host's own failures then name it.
    function describeSSHError(data, translate, appRoot = '', { isAdmin = currentUserIsAdmin(), jumpHostName = '' } = {}) {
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
                    'This host is a Tailscale device and can only be reached with Tailscale SSH. To allow ordinary SSH to it, turn off "Block ordinary SSH to tailnet nodes" in the admin settings under Integrations.',
                ),
                type: 'error',
                duration: 12000,
                action: {
                    label: translated(translate, 'sshErrors.openTailnetSetting', 'Open admin setting'),
                    url: `${safeAppRoot(appRoot)}/settings#integrations`,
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
            return {
                message: translated(
                    translate,
                    'sshErrors.hostKeyChanged',
                    'The server presented a different SSH host key. WebSSH blocked the connection. Verify the change before removing the stored trust entry.',
                ),
                type: 'error',
                duration: 12000,
                action: {
                    label: translated(
                        translate,
                        'sshErrors.reviewTrust',
                        'Review SSH host trust',
                    ),
                    url: `${safeAppRoot(appRoot)}/security#ssh-host-trust`,
                },
            };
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

    return Object.freeze({ describeSSHError, safeAppRoot });
}));
