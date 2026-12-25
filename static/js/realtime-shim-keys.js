/* Realtime shim, area "keys": SSH keys.
 *
 * Part of the Socket.IO name table of realtime-catalog.js (shape described
 * there). The package that builds the area edits only this file.
 */
(function (root, factory) {
    const area = factory();
    if (typeof module === 'object' && module.exports) module.exports = area;
    if (root) {
        root.WebSSHRealtimeAreas = root.WebSSHRealtimeAreas || {};
        root.WebSSHRealtimeAreas['keys'] = area;
    }
})(typeof window !== 'undefined' ? window : globalThis, function () {
    'use strict';

    const ok = result => ({success: true, ...result});
    const KEYS_REFRESH = 'keys.list';

    return Object.freeze({
        requests: Object.freeze({
            list_keys: {type: 'keys.list', push: [['keys_list', a => ({keys: a.keys || []})]], errorEvent: true},
            // profile-manager.js answers the failures of key changes: with a
            // step-up or a passphrase prompt, at the field, or as a message.
            upload_key: {type: 'keys.upload', push: [['key_uploaded', a => ({key: a.key})]]},
            rename_key: {type: 'keys.rename', push: [['key_renamed', a => a]], refresh: KEYS_REFRESH},
            replace_key: {type: 'keys.replace', push: [['key_replaced', a => a]], refresh: KEYS_REFRESH},
            delete_key: {
                type: 'keys.delete',
                ack: (result, data) => ok({key_id: data.key_id, ...result}),
                push: [['key_deleted', a => ({key_id: a.key_id})]],
                refresh: KEYS_REFRESH,
            },
            // key-setup.js shows the failures itself. The server ends a
            // switch after five minutes.
            start_key_setup: {type: 'hosts.key_setup.run', timeout: 310000},
            cancel_key_setup: {type: 'hosts.key_setup.cancel'},
        }),
        events: Object.freeze({
            'hosts.key_setup.step': p => ['key_setup_step', p],
        }),
        // The pushed list a refresh request produces.
        refresh: Object.freeze({
            [KEYS_REFRESH]: ['keys_list', result => ({keys: result.keys || []})],
        }),
    });
});
