'use strict';

const fs = require('node:fs');
const path = require('node:path');
const YAML = require('yaml');

const ROOT = path.join(__dirname, '../../..');
const WORKFLOWS = path.join(ROOT, '.github/workflows');

function read(relative) {
    return fs.readFileSync(path.join(ROOT, relative), 'utf8').replace(/\r\n/g, '\n');
}

function workflowNames() {
    return fs.readdirSync(WORKFLOWS).filter(name => /\.ya?ml$/.test(name)).sort();
}

function workflowText(name) {
    return read(`.github/workflows/${name}`);
}

function workflow(name) {
    return YAML.parse(workflowText(name));
}

function job(definition, name) {
    const found = definition.jobs[name];
    if (!found) throw new Error(`job ${name} is missing`);
    return found;
}

function steps(definition) {
    return definition.steps || [];
}

function step(definition, name) {
    const found = steps(definition).filter(entry => entry.name === name);
    if (found.length !== 1) throw new Error(`expected exactly one step named ${name}, found ${found.length}`);
    return found[0];
}

// The shell text of a job in step order; steps without a script contribute nothing.
function scripts(definition) {
    return steps(definition).map(entry => entry.run || '').join('\n');
}

function allJobs() {
    return workflowNames().flatMap(file => Object.entries(workflow(file).jobs)
        .map(([name, definition]) => ({file, name, definition})));
}

function allSteps() {
    return allJobs().flatMap(({file, name, definition}) => steps(definition)
        .map(entry => ({file, job: name, step: entry})));
}

function stepsUsing(definition, action) {
    return steps(definition).filter(entry => (entry.uses || '').startsWith(`${action}@`));
}

// Asserts that the fragments occur in this order and returns nothing else.
function inOrder(text, fragments) {
    let position = -1;
    for (const fragment of fragments) {
        const next = text.indexOf(fragment, position + 1);
        if (next === -1) throw new Error(`missing or out of order: ${fragment}`);
        position = next;
    }
}

function needs(definition) {
    return [].concat(definition.needs || []);
}

module.exports = {
    ROOT, YAML, read, workflowNames, workflowText, workflow, job, steps, step, scripts,
    allJobs, allSteps, stepsUsing, inOrder, needs,
};
