/* On phones the session tools are a sheet above the lower edge. Its handle pulls
   it over the whole terminal or closes it. */
(function(root, factory) {
    const api = factory();
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    if (root) root.CompactSheet = api;
}(typeof window !== 'undefined' ? window : null, function() {
    'use strict';

    const PULL = 60;

    // What a pull of that many pixels (down is positive) leads to.
    function pullResult(distance, expanded) {
        if (distance <= -PULL) return 'expanded';
        if (distance >= PULL) return expanded && distance < PULL * 4 ? 'normal' : 'closed';
        return expanded ? 'expanded' : 'normal';
    }

    function install({document: doc, close}) {
        const sheet = doc.getElementById('contextWorkspace');
        const handle = doc.getElementById('contextSheetHandle');
        if (!sheet || !handle) return;
        const expanded = () => sheet.classList.contains('is-expanded');
        let start = null;
        let moved = 0;

        function settle(result) {
            sheet.style.removeProperty('translate');
            sheet.classList.remove('is-dragged');
            sheet.classList.toggle('is-expanded', result === 'expanded');
            handle.setAttribute('aria-expanded', String(result === 'expanded'));
            if (result === 'closed') close();
        }
        handle.addEventListener('pointerdown', event => {
            start = event.clientY;
            moved = 0;
            handle.setPointerCapture(event.pointerId);
            sheet.classList.add('is-dragged');
        });
        handle.addEventListener('pointermove', event => {
            if (start === null) return;
            moved = event.clientY - start;
            sheet.style.translate = `0 ${Math.max(moved, -24)}px`;
        });
        handle.addEventListener('pointerup', () => {
            if (start === null) return;
            start = null;
            settle(pullResult(moved, expanded()));
        });
        handle.addEventListener('pointercancel', () => {
            start = null;
            settle(expanded() ? 'expanded' : 'normal');
        });
        // A pull also ends in a click; only a click without movement switches the size.
        handle.addEventListener('click', () => {
            if (Math.abs(moved) < 6) settle(expanded() ? 'normal' : 'expanded');
            moved = 0;
        });
    }

    return {pullResult, install};
}));
