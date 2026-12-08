/* Notices a connection that looks open but no longer delivers anything.
 *
 * Every frame from the server is a sign of life. After a quiet period, or
 * soon after input that brought no frame, the page asks for an answer; with
 * no frame at all within the waiting time the connection counts as lost.
 * The waiting time is longer than the 10 s the server allows for its own
 * ping, so a slow link is not given up earlier than before. Only timers of
 * a visible page that fire on time count: a hidden, throttled or sleeping
 * page decides nothing and asks again when it is back.
 */
(function (root, factory) {
    const api = factory(root);
    if (typeof module === 'object' && module.exports) module.exports = api;
    if (root) root.WebSSHRealtimeHeartbeat = api;
})(typeof window !== 'undefined' ? window : globalThis, function (root) {
    'use strict';

    const DEFAULTS = Object.freeze({
        quiet: 25000, // without a frame until the page asks
        afterInput: 3000, // the same after input
        step: 3000, // the waiting time is counted in steps
        steps: 5,
        // One large file answer arrives as a single frame.
        largeAnswerSteps: 15,
        late: 1000, // a step this much over time does not count
    });

    // host: probe() sends the request, lost() gives the connection up,
    // largeAnswer() says whether a large answer may be on its way.
    function create(host, options = {}) {
        const opts = {...DEFAULTS, ...options};
        let running = false;
        let timer = null;
        let due = 0;
        let lastFrame = 0;
        let waited = null; // steps since the question; null: none is open
        let soon = false; // the timer runs for unanswered input
        let unanswered = false;

        const hidden = () => root.document?.visibilityState === 'hidden';

        function schedule(delay) {
            root.clearTimeout(timer);
            due = Date.now() + delay;
            timer = root.setTimeout(check, delay);
        }

        function ask() {
            soon = false;
            waited = 0;
            schedule(opts.step);
            host.probe();
        }

        function pause() {
            root.clearTimeout(timer);
            timer = null;
            waited = null;
            soon = false;
        }

        function check() {
            timer = null;
            if (!running || hidden()) {
                pause();
                return;
            }
            if (waited !== null) {
                if (Date.now() - due > opts.late) {
                    ask();
                    return;
                }
                waited += 1;
                if (waited < (host.largeAnswer() ? opts.largeAnswerSteps : opts.steps)) schedule(opts.step);
                else host.lost();
                return;
            }
            const rest = Math.min(opts.quiet, lastFrame + opts.quiet - Date.now());
            if ((soon && unanswered) || rest <= 0) {
                ask();
                return;
            }
            soon = false;
            schedule(rest);
        }

        // The page is visible again or the device is back online.
        function wake() {
            if (running && !hidden()) ask();
        }

        root.document?.addEventListener?.('visibilitychange', () => {
            if (hidden()) pause();
            else wake();
        });
        root.addEventListener?.('online', wake);

        return {
            start() {
                running = true;
                waited = null;
                soon = false;
                unanswered = false;
                lastFrame = Date.now();
                if (!hidden()) schedule(opts.quiet);
            },
            stop() {
                running = false;
                pause();
            },
            frame() {
                lastFrame = Date.now();
                unanswered = false;
                if (running && waited !== null) {
                    waited = null;
                    schedule(opts.quiet);
                }
            },
            input() {
                unanswered = true;
                if (!running || soon || waited !== null || hidden()) return;
                soon = true;
                schedule(opts.afterInput);
            },
            // Input was sent and no frame has arrived since.
            get unanswered() { return unanswered; },
        };
    }

    return Object.freeze({create, DEFAULTS});
});
