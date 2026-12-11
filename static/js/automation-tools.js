/* Pure helpers for automation: comparing run results across hosts,
 * deciding when to poll and when a section animates.
 * No DOM; exported for tests. */
(function (root) {
    'use strict';

    /**
     * Group the hosts of a run by identical result per step: same status, exit
     * code, standard output and error output (trailing whitespace ignored).
     * Largest group first. Truncated output never counts as proof of sameness.
     */
    function compareRun(run) {
        const targets = Array.isArray(run?.targets) ? run.targets : [];
        const stepCount = Math.max(0, ...targets.map(target => (target.steps || []).length));
        const steps = [];
        for (let index = 0; index < stepCount; index += 1) {
            const groups = new Map();
            let name = '';
            targets.forEach(target => {
                const step = (target.steps || [])[index];
                if (!step) return;
                name = name || step.name || '';
                const captured = typeof step.stdout === 'string';
                const output = captured ? step.stdout.trimEnd() : null;
                const errors = typeof step.stderr === 'string' ? step.stderr.trimEnd() : null;
                const exit = Number.isInteger(step.exit_code) ? step.exit_code : null;
                const key = JSON.stringify([step.status, exit, output, errors]);
                if (!groups.has(key)) groups.set(key, {status: step.status, exitCode: exit, output, errors, truncated: false, hosts: []});
                const group = groups.get(key);
                group.hosts.push(target.name || target.host || '');
                group.truncated = group.truncated || step.output_truncated === true;
            });
            const list = [...groups.values()].sort((a, b) => b.hosts.length - a.hosts.length);
            steps.push({index, name, groups: list, uniform: list.length === 1 && !list[0].truncated});
        }
        return {hostCount: targets.length, steps};
    }

    const POLL = Object.freeze({tick: 3000, activeRuns: 3000, idleRuns: 30000, state: 15000, unavailableState: 60000, startedRunGrace: 30000});

    /**
     * Decide which refreshes are due on one polling tick. Runs are polled fast
     * only while a run is queued or running and someone can see it; otherwise
     * slowly while the overview or the run history is open, and not at all
     * elsewhere. Workflows and targets refresh only while automation is open.
     */
    function pollPlan({now, lastRuns = 0, lastState = 0, automationVisible = false, overviewVisible = false,
        runsTabOpen = false, runActive = false, runExpected = false}) {
        let runsInterval = null;
        // A run just started may not be listed yet; follow it as if active.
        if ((runActive || runExpected) && (automationVisible || overviewVisible)) runsInterval = POLL.activeRuns;
        else if (overviewVisible || (automationVisible && runsTabOpen)) runsInterval = POLL.idleRuns;
        // Timers drift by a few milliseconds; do not let that skip a whole tick.
        const due = (last, interval) => now - last + POLL.tick / 4 >= interval;
        return {
            runs: runsInterval !== null && due(lastRuns, runsInterval),
            state: automationVisible && due(lastState, POLL.state),
        };
    }

    /**
     * While automation is unavailable nothing else asks the server, so an
     * administrator enabling it would only show up after opening its view:
     * the state is asked for when the overview opens and otherwise at a slow
     * interval. A state learned less than a tick ago is current, so opening
     * the overview right then does not ask again; the overview opens while
     * the page loads, just after the page has read the state from its own
     * markup.
     */
    function unavailableStateDue({now, lastState = 0, overviewOpened = false}) {
        const age = now - lastState;
        return (overviewOpened && age >= POLL.tick) || age >= POLL.unavailableState;
    }

    const isRunActive = run => ['queued', 'running'].includes(run?.status);

    /**
     * A section plays its entry animation only when it becomes visible. A
     * section that is already shown (the library after a delete, a repeated
     * tab click) is not animated again: in Chromium, restarting the animation
     * on the section that holds the focus target right after a modal dialog
     * closed can leave its controls unfocusable until the next style change,
     * so the library search lost the focus that deleteBook gives it.
     */
    const animatePanelEntry = ({entering, reducedMotion}) => entering === true && !reducedMotion;
    // How many hosts of a target group a run cannot reach; a group is only
    // selectable as a whole when every member is supported.
    function groupSupport(members) {
        const unsupported = members.filter(profile => profile.supported !== true).length;
        const label = unsupported === 0 ? 'none' : unsupported === members.length ? 'all' : 'some';
        return {total: members.length, unsupported, label};
    }

    // How the server orders the hosts of a review (internal/automation
    // parallel.go): one at a time, in parallel, or with stop on error the
    // first host alone before the others in parallel.
    function hostOrder(review) {
        const count = Number.isInteger(review?.max_parallel_hosts) ? review.max_parallel_hosts : 1;
        if (count <= 1) return {key: 'hostsOneAtATime', count};
        const canary = review?.runbook?.stop_on_error === true && (review?.targets?.length || 0) > 1;
        return {key: canary ? 'hostsCanary' : 'hostsInParallel', count};
    }

    // A run is deleted only once nothing of it runs: not while it is active,
    // not while a step may still run on a host after a restart, and not
    // while the stop of such a step has not reached its host.
    const canDeleteRun = run => !isRunActive(run) && run?.stoppable !== true && run?.stopping !== true;

    // The translation keys of what a host's card says beyond its status: a
    // refused collection, a restart that left later steps out, or the
    // recorded reason. errorCodes are the codes with an error text.
    const resultReasons = new Set(['host_key_required', 'host_key_changed', 'host_key_revoked', 'authentication_failed',
        'connect_timeout', 'connection_failed', 'run_interrupted']);
    const reasonKey = (reason, errorCodes) => resultReasons.has(reason) || !errorCodes?.has(reason) ? 'result.' + reason : 'error.' + reason;
    function targetNotice(target, errorCodes) {
        if (!target) return [];
        if (typeof target.collection_attention === 'string' && /^[a-z_]{1,64}$/.test(target.collection_attention)) {
            return ['collectionAttention', reasonKey(target.collection_attention, errorCodes)];
        }
        if (target.status === 'unknown' && target.reason === 'run_interrupted' && target.steps?.some(step => step.recovered === true)) {
            return ['result.restartInterrupted'];
        }
        return target.reason ? [reasonKey(target.reason, errorCodes)] : [];
    }

    // Whether a draft says the same as the saved workflow.
    function sameWorkflow(stored, draft) {
        const content = book => JSON.stringify([book.name, book.stop_on_error !== false,
            (book.steps || []).map(step => [step.name, step.command, step.timeout, step.sudo === true])]);
        return content(stored) === content(draft);
    }

    const api = Object.freeze({sameWorkflow, compareRun, pollPlan, unavailableStateDue, isRunActive, animatePanelEntry, groupSupport, hostOrder, canDeleteRun, targetNotice, POLL});
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    if (root) root.AutomationTools = api;
})(typeof window !== 'undefined' ? window : globalThis);
