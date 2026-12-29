(function(root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root) root.NotepadController = api;
}(typeof window !== 'undefined' ? window : null, function() {
    'use strict';

    function create(options) {
        const {socket, read, write, status, readFirst = false} = options;
        const schedule = options.setTimeout || setTimeout;
        const cancel = options.clearTimeout || clearTimeout;
        let dirty = false;
        let edited = false;
        let edits = 0;
        // Server revision of the text this page last read or stored; saves
        // carry it so that a newer note from another page is not replaced.
        let base;
        // With readFirst nothing is saved before the stored note is known: a
        // save without a revision replaces it unseen.
        let known = !readFirst;
        let loading = false;
        let loadTimer;
        // Cleared for the rest of a connection when the server refuses the
        // revision member (a release that does not know it).
        let sendRevision = true;
        let conflict = false;
        let reloading = false;
        let timer;
        let pending = null;
        let state = 'saved';

        function show(next) {
            state = next;
            status(state);
        }
        function stored(result) {
            if (Number.isInteger(result?.revision)) base = result.revision;
            else if (result?.success === true) base = undefined;
        }
        function load() {
            if (!known && !loading) {
                loading = true;
                loadTimer = schedule(() => {
                    loading = false;
                    if (dirty) show('failed');
                }, 10000);
            }
            socket.emit('get_notepad');
        }
        function save() {
            cancel(timer);
            if (!dirty || pending) return;
            if (!socket.connected) return show('offline');
            // Autosave pauses until the user discards the draft.
            if (conflict) return show('conflict');
            if (!known) {
                show('saving');
                if (!loading) load();
                return;
            }
            const text = read();
            // Match Python's Unicode character count, including astral characters.
            if (Array.from(text).length > 100000) return show('tooLarge');
            const attempt = {edits, text, base: sendRevision ? base : undefined};
            const payload = attempt.base === undefined ? {text} : {text, revision: attempt.base};
            pending = attempt;
            show('saving');
            attempt.timer = schedule(() => {
                if (pending !== attempt) return;
                pending = null;
                if (edits !== attempt.edits) return save();
                show('failed');
            }, 10000);
            socket.emit('save_notepad', payload, result => {
                if (pending !== attempt) {
                    // A late answer to a timed out save: the stored note is
                    // this page's own text, so a newer revision is still the
                    // base of the next save. A cleared note has no row and
                    // answers revision 0, which is lower than the base.
                    if (result?.success === true && Number.isInteger(result.revision)
                        && (base === undefined || result.revision > base
                            || (attempt.text === '' && result.revision === 0))) base = result.revision;
                    return;
                }
                cancel(attempt.timer);
                pending = null;
                if (result?.success === true) stored(result);
                else if (result?.code === 'EDIT_CONFLICT') {
                    // The late answer of an earlier save of this page moved
                    // the revision on; the conflict is with its own text.
                    if (attempt.base !== base) return save();
                    conflict = true;
                    return show('conflict');
                } else if (result?.code === 'invalid_request' && attempt.base !== undefined) {
                    sendRevision = false;
                    return save();
                }
                if (edits !== attempt.edits) return save();
                if (result?.success !== true) return show('failed');
                dirty = false;
                show('saved');
            });
        }
        socket.on('disconnect', () => {
            cancel(timer);
            cancel(loadTimer);
            loading = false;
            if (pending) cancel(pending.timer);
            pending = null;
            sendRevision = true;
            if (dirty) show('offline');
        });
        return {
            changed() {
                dirty = true;
                edited = true;
                edits += 1;
                cancel(timer);
                if (conflict && socket.connected) return show('conflict');
                show(socket.connected ? 'saving' : 'offline');
                timer = schedule(save, 300);
            },
            receive(text, revision) {
                // A reconnect read must never replace this page's local edits,
                // even if an older read arrives after the save acknowledgement.
                // The revision belongs to the text, so it is taken only with it.
                const first = !known;
                known = true;
                loading = false;
                cancel(loadTimer);
                if (edited && !reloading) {
                    // The stored note is this very text: a save got through
                    // whose answer was lost, by a drop or a new sign-in.
                    if (text === read() && Number.isInteger(revision) && revision > base) {
                        base = revision;
                        if (conflict) {
                            conflict = false;
                            return save();
                        }
                    }
                    if (!first) return;
                    // The draft was written without having seen the stored note.
                    if (Number.isInteger(revision)) {
                        if (text !== '' && text !== read()) {
                            cancel(timer);
                            conflict = true;
                            return show('conflict');
                        }
                        base = revision;
                    }
                    return save();
                }
                write(text);
                base = Number.isInteger(revision) ? revision : undefined;
                if (!reloading) return;
                reloading = false;
                conflict = false;
                dirty = false;
                edited = false;
                show('saved');
            },
            // Replaces the local draft with the stored note once it is read.
            discard() {
                if (!conflict || !socket.connected) return;
                reloading = true;
                socket.emit('get_notepad');
            },
            load,
            // The revision a draft is based on; it survives a new sign-in with the draft.
            revision: () => base,
            resume(revision) {
                if (!Number.isInteger(revision)) return;
                base = revision;
                known = true;
            },
            reconnect: save,
            retry: save,
            hasUnsaved: () => dirty,
            render: () => status(state),
        };
    }
    return {create};
}));
