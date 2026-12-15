/* Reads an audit log message ("EVENT | key=value | ...") into a title, a short
   line of who and where, and all of its fields. The server escapes "|" and line
   breaks inside values, so the separator cannot come from a value. */
(function (root, factory) {
    const api = Object.freeze(factory());
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root) root.AuditMessage = api;
})(typeof window !== 'undefined' ? window : globalThis, function () {
    'use strict';

    // The entries an administrator meets most. Any other event shows its own
    // name in plain letters.
    const TITLES = Object.freeze({
        LOGIN_SUCCESS: ['auditEvent.passwordAccepted', 'Password accepted'],
        LOGIN_FAILED: ['auditEvent.passwordRejected', 'Sign-in failed'],
        AUTHENTICATION_SUCCESS: ['auditEvent.signedIn', 'Signed in'],
        LOGOUT: ['auditEvent.signedOut', 'Signed out'],
        SESSION_EXTENDED: ['auditEvent.signInExtended', 'Sign-in extended'],
        BROWSER_LOGINS_REVOKED: ['auditEvent.signInsRevoked', 'Other sign-ins ended'],
        REGISTRATION_SUCCESS: ['auditEvent.registered', 'Account registered'],
        INITIAL_ADMIN_REGISTERED: ['auditEvent.firstAdmin', 'First administrator created'],
        ADMIN_USER_CREATED: ['auditEvent.userCreated', 'User created by an administrator'],
        PASSWORD_CHANGE_SUCCESS: ['auditEvent.passwordChanged', 'Password changed'],
        PASSWORD_CHANGE_FAILED: ['auditEvent.passwordChangeFailed', 'Password change failed'],
        MFA_ENABLED: ['auditEvent.mfaEnabled', 'Second factor turned on'],
        ACCOUNT_STEP_UP_CONSUMED: ['auditEvent.stepUpUsed', 'Protected action confirmed'],
        ACCOUNT_STEP_UP_REJECTED: ['auditEvent.stepUpRejected', 'Confirmation of a protected action rejected'],
        RATE_LIMIT_EXCEEDED: ['auditEvent.rateLimited', 'Too many attempts, request refused'],
        SSH_SESSION_OPENED: ['auditEvent.sshOpened', 'SSH session opened'],
        SSH_SESSION_CLOSED: ['auditEvent.sshClosed', 'SSH session ended'],
        SSH_CONNECT_FAILED: ['auditEvent.sshFailed', 'SSH connection failed'],
        SSH_HOST_KEY_TRUSTED: ['auditEvent.hostKeyTrusted', 'Host key trusted'],
        SSH_HOST_KEY_MISMATCH: ['auditEvent.hostKeyChanged', 'Host key changed, connection refused'],
        SSH_HOST_KEY_REVOKED_PRESENTED: ['auditEvent.hostKeyRevoked', 'Revoked host key presented, connection refused'],
        SSH_HOST_KEY_DELETED: ['auditEvent.hostKeyDeleted', 'Host key removed'],
        KEY_UPLOAD_SUCCESS: ['auditEvent.keyAdded', 'SSH key added'],
        KEY_DELETE: ['auditEvent.keyDeleted', 'SSH key deleted'],
        REALTIME_CALL: ['auditEvent.change', 'Change requested'],
        FILE_SOURCE_OPERATION: ['auditEvent.fileOperation', 'File operation'],
        AUTOMATION_RUN_STARTED: ['auditEvent.runStarted', 'Automation run started'],
        AUTOMATION_RUN_FINISHED: ['auditEvent.runFinished', 'Automation run finished'],
        BACKUP_CREATION_SUCCEEDED: ['auditEvent.backupCreated', 'Backup created'],
        AUDIT_EXPORT: ['auditEvent.exported', 'Audit log exported'],
    });

    /** {event, fields: [[key, value], ...]}, or null for a message of another form. */
    function parse(message) {
        const [event, ...parts] = String(message ?? '').split(' | ');
        if (!/^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*$/.test(event)) return null;
        const fields = [];
        for (const part of parts) {
            const at = part.indexOf('=');
            if (at < 1) return null;
            fields.push([part.slice(0, at), part.slice(at + 1)]);
        }
        return {event, fields};
    }

    function title(event, translate) {
        if (Object.hasOwn(TITLES, event)) return translate(...TITLES[event]);
        const words = event.toLowerCase().replaceAll('_', ' ')
            .replace(/\b(ssh|sftp|smb|mfa|totp|oidc|ldap|cli|id)\b/g, word => word.toUpperCase()).replace(/\bgithub\b/g, 'GitHub');
        return words.charAt(0).toUpperCase() + words.slice(1);
    }

    /** Who, where and with what outcome, for the line below the title. */
    function summary(fields) {
        const value = Object.fromEntries(fields);
        const host = value.host && value.port ? `${value.host}:${value.port}` : value.host;
        const target = value.target || (host && value.ssh_user ? `${value.ssh_user}@${host}` : host);
        return [value.user, target, value.type || value.operation, value.error || value.reason || value.result, value.ip || value.ip_address]
            .filter(Boolean);
    }

    return {TITLES, parse, title, summary};
});
