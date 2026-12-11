// Texts of the administrators' key exchange report: how many saved hosts
// last used a classical key exchange, grouped by method and server version,
// with the cause derived from that version (internal/hosts/key_exchange.go).
// The report names no user or host.
(function(root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root) root.KeyExchangeReport = api;
}(typeof window !== 'undefined' ? window : null, function() {
    'use strict';

    const CAUSES = Object.freeze({
        jump_host: 'The target uses mlkem768x25519-sha256, but a jump host uses a classical key exchange.',
        sntrup_only: 'OpenSSH 8.5 to 9.8 offer only sntrup761x25519-sha512@openssh.com, which WebSSH does not implement. OpenSSH 9.9 or later adds mlkem768x25519-sha256.',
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
    // The last connection is a UTC date and shown as sent.
    function rows(report, t) {
        const groups = Array.isArray(report?.groups) ? report.groups : [];
        return groups.map(group => ({
            hosts: String(Number(group.hosts) || 0),
            keyExchange: group.key_exchange || '',
            serverVersion: group.server_version || '',
            cause: causeText(group.cause, t),
            checkedAt: typeof group.last_checked_on === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(group.last_checked_on) ? group.last_checked_on : '',
        }));
    }

    // summary counts the hosts of a report.
    function summary(report, t) {
        const classical = Number(report?.classical_hosts) || 0;
        const postQuantum = Number(report?.post_quantum_hosts) || 0;
        let text = t('admin.kexSummary', 'Saved hosts whose last connection used a classical key exchange: {classical}. With a post-quantum key exchange: {postQuantum}.',
            {classical, postQuantum});
        if (report?.truncated) {
            const groups = Array.isArray(report?.groups) ? report.groups.length : 0;
            text += ' ' + t('admin.kexTruncated', 'Only the first {groups} groups are listed.', {groups});
        }
        return text;
    }

    return Object.freeze({CAUSES, causeText, rows, summary});
}));
