/* Realtime shim, area "notes": the notepad.
 *
 * Part of the Socket.IO name table of realtime-catalog.js (shape described
 * there). The package that builds the area edits only this file.
 */
(function (root, factory) {
    const area = factory();
    if (typeof module === 'object' && module.exports) module.exports = area;
    if (root) {
        root.WebSSHRealtimeAreas = root.WebSSHRealtimeAreas || {};
        root.WebSSHRealtimeAreas['notes'] = area;
    }
})(typeof window !== 'undefined' ? window : globalThis, function () {
    'use strict';

    return Object.freeze({
        requests: Object.freeze({
            get_notepad: {type: 'notes.get', payload: () => ({}), push: [['notepad_data', a => ({notepad: a.text || '', revision: a.revision})]], errorEvent: true},
            // A stale revision and a server that does not know the revision
            // member are answered by the notepad itself (conflict, or a save
            // without revision).
            save_notepad: {type: 'notes.save', payload: data => (data.revision === undefined ? {text: data.text} : {text: data.text, revision: data.revision}),
                ack: r => ({success: true, revision: r.revision}), errorEvent: true,
                answeredByPage: failed => failed.code === 'EDIT_CONFLICT' || failed.code === 'invalid_request'},
        }),
    });
});
