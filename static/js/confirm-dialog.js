/* In-app confirmation for actions that cannot be undone, in place of the
   browser's confirm(). A modal <dialog> follows the theme and language;
   Cancel has the initial focus, Escape cancels, and the opener gets the
   focus back. ask() resolves true only for the confirming button. */
(function (root, factory) {
    const api = factory(root);
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    }
    if (root && root.document) {
        root.WebSSHConfirm = api;
    }
}(typeof globalThis !== 'undefined' ? globalThis : this, function (root) {
    'use strict';

    let sequence = 0;

    function translate(key, fallback) {
        const value = root.i18n?.t?.(key);
        return value && value !== key ? value : fallback;
    }

    // title is the question; message adds what follows from it. A caller
    // with a single sentence passes it as title.
    function ask({title, message = '', confirmLabel, cancelLabel, danger = true} = {}) {
        const doc = root.document;
        const previousFocus = doc.activeElement;
        const id = `confirmDialog${++sequence}`;
        const dialog = doc.createElement('dialog');
        dialog.className = 'confirm-dialog';
        dialog.setAttribute('aria-labelledby', `${id}Title`);
        const content = doc.createElement('div');
        content.className = 'modal-content';
        const heading = doc.createElement('h3');
        heading.id = `${id}Title`;
        heading.textContent = title || message;
        content.append(heading);
        if (title && message) {
            const body = doc.createElement('p');
            body.id = `${id}Message`;
            body.textContent = message;
            dialog.setAttribute('aria-describedby', body.id);
            content.append(body);
        }
        const footer = doc.createElement('div');
        footer.className = 'modal-footer';
        const cancel = doc.createElement('button');
        cancel.type = 'button';
        cancel.className = 'btn btn-secondary';
        cancel.textContent = cancelLabel || translate('common.cancel', 'Cancel');
        const accept = doc.createElement('button');
        accept.type = 'button';
        accept.className = danger ? 'btn btn-danger' : 'btn btn-primary';
        accept.textContent = confirmLabel || translate('common.confirm', 'Confirm');
        footer.append(cancel, accept);
        content.append(footer);
        dialog.append(content);
        doc.body.append(dialog);
        return new Promise(resolve => {
            let done = false;
            const finish = result => {
                if (done) return;
                done = true;
                dialog.close();
                dialog.remove();
                previousFocus?.focus?.({preventScroll: true});
                resolve(result);
            };
            // An Escape that asked for the dialog (closing an editor, say) would
            // also cancel it at once; only a later close request cancels.
            let armed = false;
            root.setTimeout(() => { armed = true; }, 0);
            cancel.addEventListener('click', () => finish(false));
            accept.addEventListener('click', () => finish(true));
            dialog.addEventListener('cancel', event => {
                event.preventDefault();
                if (armed) finish(false);
            });
            dialog.addEventListener('close', () => finish(false));
            // The dialog owns its keys while the page behind it stays open.
            dialog.addEventListener('keydown', event => event.stopPropagation());
            dialog.showModal();
            cancel.focus();
        });
    }

    return {ask};
}));
