/* The open ports in the diagnostics of a session: which way leads from each
   port to its program. It shows the last reading of the X-ray view and reads
   only when asked to. */
(function (root) {
    'use strict';

    const box = root.document.getElementById('sessionDiagnosticsPorts');
    const view = root.ServiceMapView;
    const text = root.ServiceMapText;
    const model = root.ServiceMapModel;
    if (!box || !view || !text) return;
    const {node, button} = root.DetailView;
    const {t} = text;
    const content = box.querySelector('.sm-ports');
    let sessionId = null;
    let available = false;
    let drawn = '';
    let when = null; // the line with the time of the reading
    const busy = new Set();
    const failed = new Map();

    async function read() {
        const id = sessionId;
        const focused = content.contains(root.document.activeElement);
        busy.add(id);
        failed.delete(id);
        render();
        const answer = await root.ServiceMap.read(id);
        busy.delete(id);
        if (!answer.kept) failed.set(id, answer.reason);
        render();
        if (focused && id === sessionId && root.document.activeElement === root.document.body) content.querySelector('button')?.focus({preventScroll: true});
    }

    function render() {
        if (!box.open || box.hidden) return;
        const last = root.ServiceMap?.last?.(sessionId);
        const reading = busy.has(sessionId);
        const reason = reading ? '' : failed.get(sessionId) || '';
        const age = last?.known && last.ms >= 60_000 ? text.ago(last.ms) : '';
        const stamp = last ? `${t('readAt', 'Read: {time}', {time: text.moment(last.at)})}${age ? ` (${age})` : ''}` : '';
        const key = [sessionId, available, reading, reason, last?.at, content.clientWidth].join('/');
        if (!content.clientWidth) return;
        if (key === drawn) {
            // Only its age moved on; the drawing keeps its place and the focus.
            if (when && when.textContent !== stamp) when.textContent = stamp;
            return;
        }
        drawn = key;
        when = null;
        const parts = [];
        if (reading) parts.push(node('p', 'sm-ports-note', t('scanning', 'Reading the server…')));
        else if (reason) parts.push(node('p', 'sm-ports-note is-failed', t(`fail.${reason}`, t('fail.unavailable', 'The server could not be read through this session. Check whether it is still connected.'))));
        if (last) {
            const film = node('div', 'sm-ports-film');
            const pick = ref => root.ServiceMap.open(sessionId, film.querySelector(`[data-ref="${root.CSS.escape(ref)}"]`), {ref, view: 'flow'});
            film.append(view.ports(last.model, {pick, space: content.clientWidth - 2}).element);
            const others = model.loose(last.model);
            if (film.querySelector('.sm-card') || !others.length) parts.push(film);
            if (others.length) {
                const names = others.slice(0, 12).map(port => `${port.port}/${port.protocol}${port.program ? ` (${port.program})` : ''}`);
                if (others.length > names.length) names.push(t('more', '+{count} more', {count: others.length - names.length}));
                parts.push(node('p', 'sm-ports-note', t('portsMore', 'Further open ports: {ports}', {ports: names.join(', ')})));
            }
            if (!reading) parts.push(when = node('p', 'sm-ports-note', stamp));
        } else if (!reading && !reason) {
            parts.push(node('p', 'sm-ports-note', t('portsHint', 'Shows which program answers at each open port. WebSSH only reads for this, with the rights of the SSH user.')));
        }
        const again = button(last ? 'refresh' : 'layers', last || reading || reason ? t('rescan', 'Scan again') : t('portsRead', 'Read open ports'), 'btn btn-secondary', read);
        again.disabled = !available || reading;
        parts.push(again);
        const active = root.document.activeElement;
        const focused = content.contains(active);
        const top = content.querySelector('.sm-ports-film')?.scrollTop || 0;
        content.replaceChildren(...parts);
        const film = content.querySelector('.sm-ports-film');
        if (film) film.scrollTop = top;
        const same = focused && active.dataset.ref && [...content.querySelectorAll('[data-ref]')].find(item => item.dataset.ref === active.dataset.ref);
        if (same) same.focus({preventScroll: true});
        else if (focused && !again.disabled) again.focus({preventScroll: true});
    }

    /** The session the diagnostics show. A session the map cannot read has no ports here either. */
    function show(id) {
        const before = available;
        sessionId = id || null;
        available = Boolean(id) && root.ServiceMap.available(id);
        // With the connection back, an old refusal says nothing any more.
        if (available && !before) failed.delete(id);
        box.hidden = !id || !root.ServiceMap.fits(id);
        if (box.hidden) {
            content.replaceChildren();
            drawn = '';
        }
        render();
    }

    box.addEventListener('toggle', () => { drawn = ''; render(); });
    root.addEventListener('service-map-read', event => {
        failed.delete(event.detail?.sessionId);
        if (event.detail?.sessionId === sessionId) render();
    });
    root.addEventListener('session-removed', event => failed.delete(event.detail?.sessionId));
    root.addEventListener('languageChanged', () => { drawn = ''; render(); });
    if (root.ResizeObserver) new root.ResizeObserver(() => render()).observe(content);
    root.ServiceMapPorts = {show};
}(window));
