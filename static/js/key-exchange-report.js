// Texts of the administrators' key exchange report: the saved hosts whose
// last connection used a classical key exchange, with the cause derived
// from the server's version (internal/hosts/key_exchange.go).
(function(root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root) root.KeyExchangeReport = api;
}(typeof window !== 'undefined' ? window : null, function() {
    'use strict';

    const CAUSES = Object.freeze({
        jump_host: 'The target uses mlkem768x25519-sha256, but a jump host uses a classical key exchange.',
        sntrup_only: 'OpenSSH 8.5 to 9.8 only offers sntrup761x25519-sha512@openssh.com, which WebSSH does not implement. OpenSSH 9.9 or later adds mlkem768x25519-sha256.',
        openssh_old: 'OpenSSH before 8.5 has no post-quantum key exchange. OpenSSH 9.9 or later adds mlkem768x25519-sha256.',
        server_config: 'This OpenSSH supports mlkem768x25519-sha256; the server\'s KexAlgorithms setting leaves it out.',
        other: 'The server does not offer mlkem768x25519-sha256.',
    });

    // causeText is the translated explanation of a cause code; an unknown
    // code reads like "other".
    function causeText(cause, t) {
        const key = Object.hasOwn(CAUSES, cause) ? cause : 'other';
        return t(`admin.kexCause.${key}`, CAUSES[key]);
    }

    // rows turns a report into table rows of plain text, in report order.
    function rows(report, t, formatTime) {
        const hosts = Array.isArray(report?.hosts) ? report.hosts : [];
        return hosts.map(host => {
            const address = `${host.host || ''}:${host.port || 22}`;
            return {
                user: host.user || `#${host.user_id}`,
                host: host.name ? `${host.name} (${address})` : address,
                keyExchange: host.key_exchange || '',
                serverVersion: host.server_version || '',
                cause: causeText(host.cause, t),
                checkedAt: host.checked_at ? formatTime(host.checked_at) : '',
            };
        });
    }

    // summary counts the hosts of a report.
    function summary(report, t) {
        const classical = Array.isArray(report?.hosts) ? report.hosts.length : 0;
        const postQuantum = Number(report?.post_quantum_hosts) || 0;
        let text = t('admin.kexSummary', '{classical} saved hosts used a classical key exchange at their last connection, {postQuantum} a post-quantum one.',
            {classical, postQuantum});
        if (report?.truncated) {
            text += ' ' + t('admin.kexTruncated', 'Only the first {classical} classical hosts are listed.', {classical});
        }
        return text;
    }

    return Object.freeze({CAUSES, causeText, rows, summary});
}));
