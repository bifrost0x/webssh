/* City map of the infrastructure panel: platforms with a house per server and
   streets for the routes. What stands where comes from city-map-model.js, the
   placement from city-map-layout.js. */
(function (root) {
    'use strict';

    const NS = 'http://www.w3.org/2000/svg';
    const Layout = root.CityMapLayout;
    const {C30, UNIT, ground} = Layout;
    const PLINTH = 27;
    const MOVE = 460;
    const PROXMOX = 'M4.928 1.825c-1.09.553-1.09.64-.07 1.78 5.655 6.295 7.004 7.782 7.107 7.782.139.017 7.971-8.542 8.058-8.801.034-.07-.208-.312-.519-.536-.415-.312-.864-.433-1.712-.467-1.59-.104-2.144.242-4.115 2.455-.899 1.003-1.66 1.833-1.66 1.833-.017 0-.76-.813-1.642-1.798S8.473 2.1 8.127 1.91c-.796-.45-2.421-.484-3.2-.086zM1.297 4.367C.45 4.695 0 5.007 0 5.248c0 .121 1.331 1.678 2.94 3.459 1.625 1.78 2.939 3.268 2.939 3.302 0 .035-1.331 1.522-2.94 3.303C1.314 17.11.017 18.683.035 18.822c.086.467 1.504 1.055 2.541 1.055 1.678-.018 2.058-.312 5.603-4.202 1.78-1.954 3.233-3.614 3.233-3.666 0-.069-1.435-1.694-3.199-3.63-2.3-2.508-3.423-3.632-3.96-3.874-.812-.398-2.126-.467-2.956-.138zm18.467.12c-.502.26-1.764 1.505-3.943 3.891-1.763 1.937-3.199 3.562-3.199 3.631 0 .07 1.453 1.712 3.234 3.666 3.544 3.89 3.925 4.184 5.602 4.202 1.038 0 2.455-.588 2.542-1.055.017-.156-1.28-1.712-2.905-3.493-1.608-1.78-2.94-3.285-2.94-3.32 0-.034 1.332-1.539 2.94-3.32C22.72 6.91 24.017 5.352 24 5.214c-.087-.45-1.366-.968-2.473-1.038-.795-.034-1.21.035-1.763.312zM7.954 16.973c-2.144 2.369-3.908 4.374-3.943 4.46-.034.07.208.312.52.537.414.311.864.432 1.711.467 1.574.103 2.161-.26 4.15-2.508.864-.968 1.608-1.78 1.625-1.78s.761.812 1.643 1.798c2.023 2.248 2.559 2.576 4.132 2.49.848-.035 1.297-.156 1.712-.467.311-.225.553-.467.519-.536-.087-.26-7.92-8.819-8.058-8.801-.069 0-1.867 1.954-4.011 4.34z';

    // Points on a platform are given in units around its centre.
    const spot = (x, y, z = 0) => Layout.project(x * UNIT, y * UNIT, z);
    const number = value => value.toFixed(1);
    const text = points => points.map(number).join(' ');
    const line = points => `M${points.map(point => text(spot(...point))).join('L')}`;
    /** A rectangle with round corners as points. */
    function rounded(x, y, wide, deep, radius, steps = 5) {
        return [[x + wide - radius, y + radius, -90], [x + wide - radius, y + deep - radius, 0], [x + radius, y + deep - radius, 90], [x + radius, y + radius, 180]]
            .flatMap(([cx, cy, from]) => Array.from({length: steps + 1}, (_, step) => {
                const angle = (from + 90 * step / steps) * Math.PI / 180;
                return [cx + radius * Math.cos(angle), cy + radius * Math.sin(angle)];
            }));
    }
    const centred = (wide, deep, radius) => rounded(-wide / 2, -deep / 2, wide, deep, radius);
    const face = (points, z) => `M${points.map(point => text(spot(point[0], point[1], z))).join('L')}Z`;
    /** The two visible walls of a body, as one outline from its right to its left corner. */
    function walls(points, from, to) {
        const across = points.map(point => spot(point[0], point[1])[0]);
        const [left, right] = [across.indexOf(Math.min(...across)), across.indexOf(Math.max(...across))];
        const front = [];
        for (let index = right; ; index = (index + 1) % points.length) {
            front.push(points[index]);
            if (index === left) break;
        }
        const edge = (list, z) => list.map(point => text(spot(point[0], point[1], z))).join('L');
        return `M${edge(front, from)}L${edge([...front].reverse(), to)}Z`;
    }
    const onWall = (x, y, z, right) => `matrix(${C30} ${right ? -0.5 : 0.5} 0 1 ${text(spot(x, y, z))})`;
    const clip = (value, size) => (value.length > size ? `${value.slice(0, size - 1)}…` : value);
    /** A name on one or two lines, broken where it has a separator. */
    function nameLines(name) {
        if (name.length <= 11) return [name];
        const cut = [...name.matchAll(/[-_. ]/g)].map(match => match.index + 1).filter(index => index < name.length)
            .sort((a, b) => Math.abs(a - name.length / 2) - Math.abs(b - name.length / 2))[0];
        return (cut ? [name.slice(0, cut).trim(), name.slice(cut)] : [name]).map(part => clip(part, 13));
    }

    /**
     * `actions`: connect(host), openGuest(node, guest), saveGuest(node, guest), guestLive(node, guest),
     * clickConnects() when a click on a reachable server connects instead of selecting it,
     * reset() for a click on empty ground. `tw(key, fallback, values)` translates.
     */
    function create({doc, win, tw, actions, bar, info}) {
        const svg = (tag, attributes = {}, content) => {
            const element = doc.createElementNS(NS, tag);
            Object.entries(attributes).forEach(([name, value]) => element.setAttribute(name, value));
            if (content !== undefined) element.textContent = content;
            return element;
        };
        const node = (tag, className, content) => {
            const element = doc.createElement(tag);
            if (className) element.className = className;
            if (content !== undefined) element.textContent = content;
            return element;
        };
        const still = () => win.matchMedia('(prefers-reduced-motion: reduce)').matches;
        const gateLabel = gate => `${clip(gate.name, 18)} · ${gate.kind === 'socks' ? tw('citySocks', 'SOCKS5 proxy') : tw('cityJump', 'Jump host')}`;
        const districtName = ({platform}) => (platform.node ? platform.node.name
            : platform.kind === 'gate' ? tw('cityBehind', 'Behind {name}', {name: platform.gate.name})
                : platform.kind === 'missing' ? tw('cityMissing', 'Route missing') : tw('cityOwn', 'Direct servers'));
        const labelOf = item => (item.platform ? `${clip(districtName(item), 18)} · ${item.blocks.length}` : gateLabel(item));
        const serverCount = count => (count === 1 ? tw('cityServersOne', '1 server') : tw('cityServers', '{count} servers', {count}));

        // `selected` and `focus` outlive a redraw with new data.
        const view = {holder: null, map: null, drawn: null, now: null, focus: null, selected: null, hover: null, traced: null, frame: 0};

        // ---------- what stands on the map
        function stateOf({host, guest, node: home}) {
            const live = host?.state === 'live' || Boolean(home && guest && actions.guestLive(home, guest));
            if (live) return 'live';
            if (guest && guest.status !== 'running') return 'off';
            if (!host) return 'plain';
            return {broken: 'bad', unreachable: 'bad', action: 'action', ready: 'ready'}[host.state] || 'plain';
        }
        function targetsOf(map, matching, filtered) {
            const targets = new Map();
            const add = target => {
                target.state = stateOf(target);
                target.dim = filtered && !(target.host && matching.has(target.host.id));
                targets.set(target.id, target);
                return target;
            };
            map.districts.forEach(district => {
                const home = district.platform.node;
                if (home) district.target = add({id: `host:${home.id}`, name: home.name, host: home, kind: 'node', district, gate: district.platform.gate});
                district.targets = district.blocks.map(block => add({
                    id: block.isGate ? `gate:${block.isGate.key}` : block.host ? `host:${block.host.id}` : `guest:${block.node.id}:${block.guest.vmid}`,
                    name: block.isGate?.name || block.host?.name || block.guest.name || `${block.guest.type === 'lxc' ? 'CT' : 'VM'} ${block.guest.vmid}`,
                    kind: 'server', host: block.host, guest: block.guest, node: block.node, gate: block.isGate ? null : block.gate, isGate: block.isGate, block, district,
                }));
            });
            map.gates.forEach(gate => add({id: `gate:${gate.key}`, name: gate.name, host: gate.hosts[0] || null, kind: 'gate', isGate: gate, gate: null}));
            return targets;
        }
        const reachable = target => Boolean(target.host) || target.guest?.type === 'lxc' && target.state !== 'off';
        // A server that is reached another way than its platform.
        const detour = target => Boolean(target.block && target.gate && target.gate !== target.district.platform.gate);

        // ---------- streets
        const plateKey = (district, part) => (part ? `${district.key}#${part}` : district.key);
        const partOf = target => view.drawn.plates.find(plate => plate.district === target.district && plate.blocks.includes(target.block));
        /** Keys of the streets to a target, in the order they are travelled. */
        function streetsTo(target) {
            const {map, drawn} = view;
            const toGate = gate => {
                const link = map.links.find(item => item.primary && item.to === gate.key);
                return link ? link.key : `core>${gate.key}`;
            };
            const arch = view.gates.find(item => item.target === target);
            if (arch) return [toGate(arch.gate)];
            let keys = Layout.wayTo(map, target.district, target.block || null);
            if (drawn.mode === 'stack') {
                const last = map.links.find(link => link.key === keys.at(-1));
                keys = last.from === 'core' ? [last.key] : [toGate(last.gate), last.key];
                const part = target.block ? partOf(target)?.part || 0 : 0;
                for (let index = 1; index <= part; index += 1) keys.push(`${plateKey(target.district, index - 1)}>${plateKey(target.district, index)}`);
            }
            return keys;
        }
        const cell = (plate, index) => ({col: index % plate.cols, row: Math.floor(index / plate.cols)});
        const cellOf = (plate, test) => {
            const index = plate.blocks.findIndex(test);
            return index < 0 ? null : cell(plate, index);
        };
        /** Where a street touches a platform: its last point when it arrives, its first when it leaves. */
        function meets(plate, key, arrives) {
            const points = view.drawn.roads[key];
            return points ? Layout.entry(plate, view.drawn.places.get(plate.key), arrives ? points.at(-1) : points[0]) : null;
        }
        const laneOn = (plate, from, to) => (from && to ? line(Layout.lane(plate, from, to)) : '');
        /** The way to a target over every platform it crosses, as {plate key: path}. */
        function waysOver(target) {
            const result = {};
            const keys = streetsTo(target);
            const {drawn} = view;
            const add = (plate, path) => { if (plate && path) result[plate.key] = (result[plate.key] || '') + path; };
            const plateAt = key => drawn.plates.find(plate => plate.key === key);
            // The target platform of a street is the last part of its key.
            const ends = key => key.slice(key.indexOf('>') + 1);
            keys.forEach((key, index) => {
                const plate = plateAt(ends(key));
                if (!plate) return;
                const arrival = meets(plate, key, true);
                const onward = keys[index + 1];
                if (onward) {
                    const gate = cellOf(plate, block => block.isGate && view.map.links.find(link => link.key === onward)?.gate === block.isGate);
                    if (gate) add(plate, laneOn(plate, arrival, gate) + laneOn(plate, gate, meets(plate, onward, false)));
                    else if (onward.startsWith(`${plate.key}>`)) add(plate, laneOn(plate, arrival, meets(plate, onward, false)));
                } else if (target.block) {
                    const goal = cellOf(plate, block => block === target.block);
                    const inside = detour(target) ? cellOf(plate, block => block.isGate === target.gate) : null;
                    if (inside) add(plate, laneOn(plate, arrival, inside) + laneOn(plate, inside, goal));
                    else add(plate, laneOn(plate, arrival, goal));
                }
            });
            return result;
        }

        // ---------- drawing, every body around its own centre
        function body(parent, outline, from, to, name) {
            parent.append(svg('path', {d: walls(outline, from, to), class: `${name}-side`}), svg('path', {d: face(outline, to), class: `${name}-top`}));
        }
        function windows(walk, {size, inset, floors, rows, gap, from, high}) {
            let d = '';
            for (let row = 0; row < floors; row += 1) {
                for (let column = 0; column < rows; column += 1) {
                    const [along, z] = [inset + column * gap, from + row * 9];
                    for (const right of [false, true]) {
                        d += `M${[[along, z], [along + size, z], [along + size, z + high], [along, z + high]].map(([at, up]) => text(walk(right, at, up))).join('L')}Z`;
                    }
                }
            }
            return d;
        }
        function drawHouse(target, plate, index) {
            const {col, row} = cell(plate, index);
            const [x, y] = [col - plate.cols / 2 + 0.1, row - plate.rows / 2 + 0.1];
            const outline = rounded(x, y, 0.8, 0.8, 0.1, 4);
            const high = target.state === 'off' ? 0 : target.guest?.type === 'qemu' ? 36 : 19;
            const group = svg('g', {class: 'od-city-house', 'data-state': target.state, 'data-detour': String(detour(target) || Boolean(target.isGate)),
                'data-dim': String(target.dim), 'data-target': target.id});
            if (target.host) group.dataset.routeHost = target.host.id;
            const top = spot(x + 0.4, y + 0.4, high);
            group.append(svg('title', {}, target.name));
            if (!high) group.append(svg('path', {d: face(outline, 0), class: 'od-city-lot'}));
            else {
                const walk = (right, along, z) => (right ? spot(x + 0.8, y + 0.8 - along, z) : spot(x + along, y + 0.8, z));
                group.append(svg('path', {d: face(outline, 0), class: 'od-city-house-shadow', transform: 'translate(6 7)'}),
                    svg('path', {d: face(rounded(x - 0.07, y - 0.07, 0.94, 0.94, 0.15), 0), class: 'od-city-halo'}));
                body(group, outline, 0, high, 'od-city-house');
                group.lastChild.before(svg('path', {d: windows(walk, {size: 0.11, inset: 0.11, floors: high > 30 ? 3 : 1, rows: 4, gap: 0.155, from: 5, high: 2.6}), class: 'od-city-windows'}));
                const [cx, cy] = spot(x + 0.67, y + 0.67, high);
                group.append(svg('ellipse', {cx: number(cx), cy: number(cy), rx: 4, ry: 2.6, class: 'od-city-led'}));
            }
            const lines = nameLines(target.name);
            const name = svg('g', {class: 'od-city-name'});
            lines.forEach((content, at) => name.append(svg('text', {x: number(top[0]), y: number(top[1]), dy: `${(0.34 + (at - (lines.length - 1) / 2) * 1.05).toFixed(2)}em`}, content)));
            group.append(name);
            return {element: group, target, top};
        }
        function drawPlate(plate) {
            const {district, rows} = plate;
            const {platform} = district;
            const [wide, deep] = [plate.wide, rows + 0.5];
            const outline = centred(wide, deep, 0.22);
            const group = svg('g', {class: 'od-city-plate', 'data-proxmox': String(Boolean(platform.node)), 'data-missing': String(Boolean(platform.missing)),
                'data-dim': String(district.targets.every(target => target.dim) && (district.target?.dim ?? true)), 'data-district': district.key});
            if (platform.node) group.dataset.routeHost = platform.node.id;
            group.append(svg('path', {d: face(outline, -PLINTH - 6), class: 'od-city-plate-shadow', transform: 'translate(10 16)'}));
            body(group, outline, -PLINTH, 0, 'od-city-plate');
            group.lastChild.before(svg('path', {d: walls(outline, -PLINTH, -PLINTH + 2.5), class: 'od-city-plate-edge'}));
            const name = districtName(district);
            const sign = svg('g', {class: 'od-city-sign'});
            const left = svg('g', {transform: onWall(-wide / 2 + 0.25, deep / 2, -PLINTH / 2)});
            let at = 0;
            if (platform.node) {
                sign.dataset.target = district.target.id;
                left.append(svg('path', {d: PROXMOX, transform: 'translate(0 -8.500) scale(.71)', class: 'od-city-logo'}));
                at = 24;
            }
            // The wall under the sign is as long as the platform is wide.
            const room = wide * UNIT - at - 26;
            const size = Math.max(13, Math.min(18, room / (name.length * 0.51)));
            left.append(svg('text', {x: at, dy: '.35em', class: 'od-city-sign-name', 'font-size': number(size)}, clip(name, Math.max(3, Math.floor(room / (size * 0.51))))));
            sign.append(svg('title', {}, name), left);
            if (!plate.part) {
                const running = district.targets.filter(target => target.state !== 'off').length;
                const total = district.blocks.length;
                const count = !platform.node ? serverCount(total) : running === total ? tw('cityRunning', '{count} running', {count: total})
                    : tw('cityRunningOf', '{running} of {count} running', {running, count: total});
                if (count.length * 7.2 < deep * UNIT - 20) {
                    const right = svg('g', {transform: onWall(wide / 2, deep / 2 - 0.25, -PLINTH / 2, true)});
                    right.append(svg('text', {dy: '.35em', class: 'od-city-sign-count'}, count));
                    sign.append(right);
                }
            }
            group.append(sign);
            const detours = svg('g', {class: 'od-city-detours'});
            const way = svg('path', {class: 'od-city-way'});
            group.append(detours, way);
            const houses = plate.blocks.map((block, index) => drawHouse(district.targets.find(target => target.block === block), plate, index));
            houses.map((house, index) => [house, cell(plate, index)]).sort(([, a], [, b]) => a.row + a.col - b.row - b.col).forEach(([house]) => group.append(house.element));
            return {element: group, plate, houses, detours, way, key: plate.key, half: [wide / 2, deep / 2]};
        }
        function drawCore() {
            const group = svg('g', {class: 'od-city-core'});
            const tier = (wide, from, to, name) => body(group, centred(wide, wide, 0.14), from, to, name);
            [2.6, 2.05].forEach(wide => group.append(svg('path', {d: face(centred(wide, wide, 0.3), 0), class: 'od-city-ring'})));
            group.append(svg('path', {d: face(centred(1.6, 1.6, 0.3), 0), class: 'od-city-glow'}));
            tier(1.5, 0, 11, 'od-city-base');
            tier(1.12, 11, 42, 'od-city-tower');
            const walk = (right, along, z) => (right ? spot(0.56, 0.56 - along, z) : spot(-0.56 + along, 0.56, z));
            group.append(svg('path', {d: windows(walk, {size: 0.12, inset: 0.1, floors: 3, rows: 5, gap: 0.19, from: 18, high: 3}), class: 'od-city-tower-windows'}));
            tier(0.84, 42, 53, 'od-city-roof');
            group.append(svg('path', {d: 'M-10 -7L-3 0L-10 7M1 7.500H11', transform: `translate(${text(spot(0, 0, 53))}) scale(1.1)`, class: 'od-city-prompt'}));
            return {element: group, key: 'core', half: [0.7, 0.7]};
        }
        function drawGate(gate) {
            // A jump host on a platform outside this view keeps an arch here.
            const target = view.targets.get(`gate:${gate.key}`) || view.targets.get(`host:${gate.node.id}`);
            const group = svg('g', {class: 'od-city-gate', 'data-state': target.state, 'data-target': target.id});
            if (target.host) group.dataset.routeHost = target.host.id;
            const post = (x, y, wide, deep, from, to) => body(group, rounded(x, y, wide, deep, 0.04, 3), from, to, 'od-city-gate');
            group.append(svg('title', {}, gate.name), svg('path', {d: face(centred(0.9, 1.1, 0.12), 0), class: 'od-city-gate-ground'}));
            post(-0.16, -0.46, 0.32, 0.24, 0, 32);
            group.append(svg('path', {d: line([[-0.45, 0], [0.45, 0]]), class: 'od-city-gate-lane'}));
            post(-0.16, 0.22, 0.32, 0.24, 0, 32);
            post(-0.19, -0.49, 0.38, 0.98, 32, 41);
            return {element: group, key: gate.key, half: [0.5, 0.6], gate, target};
        }
        function tag(parent, name, content, {target = null, district = null} = {}) {
            const group = svg('g', {class: `od-city-tag ${name}`});
            const box = svg('rect', {rx: 8, height: 24, y: -12});
            const label = svg('text', {dy: '.35em', 'text-anchor': 'middle'}, content);
            group.append(box, label);
            if (target) group.dataset.target = target;
            if (district) group.dataset.district = district;
            parent.append(group);
            const wide = (label.getComputedTextLength?.() || content.length * 7.3) + 20;
            box.setAttribute('width', number(wide));
            box.setAttribute('x', number(-wide / 2));
            return {element: group, wide};
        }
        function gradients() {
            const defs = svg('defs');
            const add = (id, from, to, upright) => {
                const gradient = svg('linearGradient', {id: `od-city-${id}`, ...(upright ? {x2: 0, y2: 1} : {})});
                // The walls of a body meet in the middle of its outline.
                gradient.append(svg('stop', {offset: upright ? 0 : 0.46, style: `stop-color: var(--city-${from})`}),
                    svg('stop', {offset: upright ? 1 : 0.54, style: `stop-color: var(--city-${to})`}));
                defs.append(gradient);
            };
            add('plate', 'plate-left', 'plate-right');
            add('ground', 'ground-back', 'ground-front', true);
            add('house', 'house-left', 'house-right');
            add('top', 'top-back', 'top-front', true);
            add('live', 'live-left', 'live-right');
            add('bad', 'bad-left', 'bad-right');
            add('tower', 'tower-left', 'tower-right');
            add('gate', 'gate-left', 'gate-right');
            return defs;
        }

        function build() {
            const {drawn, map} = view;
            const fresh = !view.canvas?.isConnected;
            const canvas = svg('svg', {class: 'od-city', 'aria-hidden': 'true'});
            const layers = {};
            canvas.append(gradients());
            for (const name of ['beds', 'streets', 'lines', 'things', 'tags']) canvas.append(layers[name] = svg('g', {class: `od-city-${name}`}));
            view.holder.replaceChildren(canvas);
            if (!fresh && !still()) canvas.dataset.changed = 'true';
            view.canvas = canvas;
            view.layers = layers;
            view.plates = drawn.plates.map(drawPlate);
            view.core = drawCore();
            view.gates = (drawn.gates || map.gates).map(drawGate);
            view.order = [...view.plates, view.core, ...view.gates];
            layers.things.append(...view.order.map(item => item.element));
            view.streets = Object.keys(drawn.roads).map(key => {
                const link = map.links.find(item => item.key === key);
                const gateway = Boolean(link?.gate) || !link && key.startsWith('core>');
                const missing = Boolean(link && map.districts.find(district => district.key === link.to)?.platform.missing);
                const paths = [['beds', 'od-city-bed'], ['streets', 'od-city-street'], ['lines', 'od-city-line']].map(([layer, name]) => {
                    const path = svg('path', {class: name, 'data-gate': String(gateway), 'data-missing': String(missing)});
                    layers[layer].append(path);
                    return path;
                });
                return {key, paths};
            });
            view.coreTag = tag(layers.tags, 'od-city-tag-core', 'WebSSH');
            view.gates.forEach(item => { item.tag = tag(layers.tags, 'od-city-tag-gate', gateLabel(item.gate), {target: item.target.id}); });
            view.plates.forEach(item => {
                const {district} = item.plate;
                item.pill = tag(layers.tags, 'od-city-pill', labelOf(district), {district: district.key});
                const states = [district.target, ...district.targets].filter(Boolean).map(target => target.state);
                item.pill.element.dataset.state = states.includes('bad') || district.platform.missing ? 'bad' : states.includes('live') ? 'live' : '';
                // While a platform is small, there is room for one name: a server that needs a look.
                item.flags = (flagged(district) ? item.houses : []).filter(house => ['bad', 'live'].includes(house.target.state))
                    .sort((a, b) => Number(b.target.state === 'bad') - Number(a.target.state === 'bad')).slice(0, 1)
                    .map(house => ({house, ...tag(layers.tags, 'od-city-flag', clip(house.target.name, 16), {district: district.key})}));
                item.flags.forEach(flag => { flag.element.dataset.state = flag.house.target.state; });
            });
            view.now = null;
        }
        // ---------- places and movement
        const small = item => view.drawn.zoomable && view.drawn.mode !== 'stack' && item.plate.key !== view.drawn.focus;
        const pad = points => [points[0], points.length > 2 ? points[1] : points.at(-1), points.at(-1)];
        function scene(drawn) {
            return {places: drawn.places, height: drawn.height, roads: Object.fromEntries(Object.entries(drawn.roads).map(([key, points]) => [key, pad(points)]))};
        }
        function mix(from, to, part) {
            const between = (a, b) => ({x: a.x + (b.x - a.x) * part, y: a.y + (b.y - a.y) * part, scale: a.scale === undefined ? undefined : a.scale + (b.scale - a.scale) * part});
            return {height: to.height, places: new Map([...to.places].map(([key, place]) => [key, between(from.places.get(key), place)])),
                roads: Object.fromEntries(Object.entries(to.roads).map(([key, points]) => [key, points.map((point, index) => between(from.roads[key][index], point))]))};
        }
        function show(now) {
            view.now = now;
            const move = (element, {x, y, scale}) => element.setAttribute('transform', `translate(${number(x)} ${number(y)})${scale === undefined ? '' : ` scale(${scale.toFixed(3)})`}`);
            view.order.forEach(item => move(item.element, now.places.get(item.key)));
            view.plates.forEach(item => {
                const place = now.places.get(item.key);
                // Names keep their size on the screen while the platform changes its own.
                item.element.style.setProperty('--city-name', `${(12.5 / place.scale).toFixed(1)}px`);
                move(item.pill.element, {x: place.x, y: place.y + ((item.half[0] + item.half[1]) / 2 * UNIT + 22) * place.scale + 6});
                item.flags.forEach(({element, house}) => move(element, {x: place.x + house.top[0] * place.scale, y: place.y + house.top[1] * place.scale - 22}));
            });
            const core = now.places.get('core');
            move(view.coreTag.element, {x: core.x, y: core.y + 62 * core.scale + 12});
            view.gates.forEach(item => {
                const place = now.places.get(item.key);
                move(item.tag.element, {x: place.x, y: place.y + 43 * place.scale + 16});
            });
            view.streets.forEach(({key, paths}) => {
                const d = `M${now.roads[key].map(point => text([point.x, point.y])).join('L')}`;
                paths.forEach(path => path.setAttribute('d', d));
            });
            // Back to front on the ground: what lies wholly behind something else is drawn before it.
            const open = view.order.map(item => {
                const place = now.places.get(item.key);
                const [x, y] = ground(place.x, place.y);
                const [wide, deep] = item.half.map(value => value * UNIT * place.scale);
                return [item, [x - wide, y - deep, x + wide, y + deep]];
            });
            const behind = (a, b) => (a[2] <= b[0] + 1 || a[3] <= b[1] + 1) && !(b[2] <= a[0] + 1 || b[3] <= a[1] + 1);
            const sorted = [];
            while (open.length) {
                const next = open.findIndex(([, rect], index) => !open.some(([, other], at) => at !== index && behind(other, rect)));
                sorted.push(open.splice(Math.max(0, next), 1)[0][0]);
            }
            if (sorted.some((item, index) => view.layers.things.children[index] !== item.element)) view.layers.things.append(...sorted.map(item => item.element));
        }
        /** Servers without a route need no names above them: the label of their platform says it for all. */
        const flagged = district => !district.platform.missing && district.targets.some(target => ['bad', 'live'].includes(target.state));
        function place({jump = false} = {}) {
            const {map} = view;
            if (!map.districts.some(district => district.key === view.focus)) view.focus = null;
            const before = view.drawn;
            view.drawn = Layout.layout(map, {width: view.width, focus: view.focus, names: labelOf,
                flags: flagged});
            if (!view.drawn) return false;
            view.drawn.focus = view.drawn.mode === 'open' ? view.focus : null;
            const keys = drawn => [...drawn.places.keys()].sort().join();
            const same = before && !jump && view.canvas?.isConnected && keys(before) === keys(view.drawn) && Object.keys(before.roads).sort().join() === Object.keys(view.drawn.roads).sort().join();
            if (!same) build();
            view.canvas.setAttribute('viewBox', `0 0 ${view.drawn.width} ${view.drawn.height}`);
            view.plates.forEach(item => {
                item.element.toggleAttribute('data-small', small(item));
                item.pill.element.toggleAttribute('hidden', !small(item));
                item.flags.forEach(flag => flag.element.toggleAttribute('hidden', !small(item)));
                item.detours.replaceChildren(...item.houses.flatMap((house, index) => detourPaths(item.plate, house.target, cell(item.plate, index))));
            });
            const to = scene(view.drawn);
            win.cancelAnimationFrame(view.frame);
            if (!same || !view.now || still()) show(to);
            else {
                const from = view.now;
                const begin = win.performance.now();
                const step = time => {
                    const part = Math.min(1, Math.max(0, (time - begin) / MOVE));
                    show(part < 1 ? mix(from, to, 1 - (1 - part) ** 4) : to);
                    if (part < 1) view.frame = win.requestAnimationFrame(step);
                };
                view.frame = win.requestAnimationFrame(step);
            }
            tabs();
            mark();
            return true;
        }
        /** The jump host route of a server is always drawn up to its house. */
        function detourPaths(plate, target, at) {
            const draw = d => (d ? [svg('path', {d, class: 'od-city-detour', 'data-target': target.id})] : []);
            if (target.isGate) {
                return view.map.links.filter(link => link.from === plate.key && link.gate === target.isGate)
                    .flatMap(link => draw(laneOn(plate, at, meets(plate, link.key, false))));
            }
            if (!detour(target)) return [];
            const inside = cellOf(plate, block => block.isGate === target.gate);
            return draw(laneOn(plate, inside || meets(plate, streetsTo(target).at(-1), true), at));
        }

        // ---------- what is selected and how it is reached
        function mark() {
            const shown = view.hover || view.traced || view.selected;
            const target = shown ? view.targets.get(shown) : null;
            const streets = target ? streetsTo(target) : [];
            const ways = target && reachable(target) ? waysOver(target) : {};
            view.canvas.toggleAttribute('data-tracing', Boolean(target));
            const live = new Set([...view.targets.values()].filter(item => item.state === 'live').flatMap(item => (
                view.drawn.mode !== 'stack' || !item.district || view.drawn.plates.some(plate => plate.district === item.district) ? streetsTo(item) : [])));
            view.streets.forEach(({key, paths}) => {
                const on = streets.includes(key);
                paths.forEach(path => { path.dataset.live = String(live.has(key)); path.dataset.on = String(on); });
                if (on) view.layers.lines.append(paths[2]);
            });
            view.plates.forEach(item => {
                item.element.toggleAttribute('data-on', item.plate.district === target?.district);
                item.houses.forEach(house => {
                    house.element.toggleAttribute('data-on', house.target === target);
                    house.element.toggleAttribute('data-selected', house.target.id === view.selected);
                });
                item.detours.childNodes.forEach(path => path.toggleAttribute('data-on', path.dataset.target === target?.id));
                item.way.setAttribute('d', ways[item.key] || '');
            });
            view.gates.forEach(item => item.element.toggleAttribute('data-on', Boolean(target) && (item.target === target || streets.some(key => key.endsWith(`>${item.key}`)))));
            describe(view.hover || view.selected);
        }
        function describe(id) {
            const target = id ? view.targets.get(id) : null;
            info.hidden = false;
            info.dataset.filled = String(Boolean(target));
            const signature = JSON.stringify([id, target?.state, target?.name, view.drawn.mode, view.drawn.zoomable, win.i18n?.getLanguage?.()]);
            if (info.dataset.shown === signature) return;
            info.dataset.shown = signature;
            if (!target) {
                const legend = node('ul', 'od-city-legend');
                [['low', tw('cityLegendContainer', 'Container or server')], ['high', tw('cityLegendVm', 'Virtual machine')],
                    ['lot', tw('cityLegendOff', 'Switched off')], ['gate', tw('cityLegendGate', 'Reached through a jump host')]].forEach(([kind, label]) => {
                    const item = node('li', '', label);
                    item.dataset.kind = kind;
                    legend.append(item);
                });
                info.replaceChildren(node('p', 'od-city-hint', view.drawn.mode === 'overview' ? tw('cityHintArea', 'Select an area to open its servers')
                    : tw('cityHintServer', 'Select a server to see its route and connect')), legend);
                return;
            }
            const who = node('div', 'od-city-who');
            const state = node('span', 'od-city-state', {ready: tw('stateReady', 'Ready'), live: tw('stateLive', 'Session open'), bad: tw('stateUnreachable', 'Unreachable'),
                action: tw('stateAction', 'Needs action'), off: tw('cityLegendOff', 'Switched off'),
                plain: target.host || target.kind === 'gate' ? tw('loading', 'Loading…') : target.guest?.type === 'lxc' ? tw('cityStateRunning', 'Running') : tw('cityNotSaved', 'Not saved as a host')}[target.state]);
            state.dataset.state = target.state;
            if (target.host?.state === 'broken') state.textContent = tw('cityMissing', 'Route missing');
            if (target.kind === 'gate' && !target.host) state.textContent = tw('cityNotSaved', 'Not saved as a host');
            const name = node('strong', '', target.name);
            who.append(name, state);
            const facts = node('dl', 'od-city-facts');
            const fact = (label, value) => facts.append(node('dt', '', label), value);
            fact(tw('cityRunsOn', 'Runs on'), node('dd', '', target.kind === 'node' ? tw('cityOwnHardware', 'Proxmox host')
                : target.guest ? `${target.node.name} · ${target.guest.type === 'lxc' ? tw('cityContainer', 'Container {id}', {id: target.guest.vmid}) : tw('cityVm', 'VM {id}', {id: target.guest.vmid})}`
                    : tw('cityNoNode', 'No saved Proxmox host')));
            const way = node('dd', 'od-city-steps');
            if (reachable(target) || target.kind === 'gate') {
                const via = target.gate;
                const steps = [['WebSSH'], ...(via ? [[via.name, 'gate']] : []), ...(target.guest && !target.host && !target.isGate ? [[target.node.name]] : []), [target.name]];
                steps.forEach(([label, kind]) => {
                    const step = node('span', '', label);
                    if (kind) step.dataset.kind = kind;
                    way.append(step);
                });
            } else way.append(node('span', 'od-city-none', target.state === 'off' ? tw('cityStartFirst', 'Start it first, then connect') : tw('cityNoConnection', 'No connection saved yet')));
            fact(tw('cityConnection', 'Connection'), way);
            const action = (label, className, run) => {
                const button = node('button', className, label);
                button.type = 'button';
                button.addEventListener('click', run);
                return button;
            };
            const parts = [who, facts];
            if (reachable(target)) {
                parts.push(action(target.state === 'live' ? tw('cityOpenSession', 'Open session') : tw('cityConnect', 'Connect'), 'od-city-connect',
                    () => enter(target)));
                if (target.host && actions.mapOffered?.(target.host)) {
                    const map = action(win.i18n?.t('serviceMap.title') || 'X-ray view', 'od-city-map', () => actions.openMap(target.host, map));
                    map.title = win.ServiceMap.hostHint();
                    map.dataset.key = `city-map:${target.host.id}`;
                    parts.push(map);
                }
            } else if (target.guest && target.state !== 'off') {
                parts.push(action(tw('citySave', 'Save as host'), 'od-city-save', () => actions.saveGuest(target.node, target.guest)));
            }
            info.replaceChildren(...parts);
        }
        function tabs() {
            const {map, drawn} = view;
            bar.hidden = !drawn.zoomable;
            const entries = drawn.zoomable ? [{key: null, name: tw('cityAll', 'All'), count: map.districts.reduce((sum, district) => sum + district.blocks.length, 0)},
                ...map.districts.map(district => ({key: district.key, name: districtName(district), count: district.blocks.length, district}))] : [];
            const active = doc.activeElement?.closest?.('[data-city-area]')?.dataset.cityArea;
            bar.replaceChildren(...entries.map(({key, name, count, district}) => {
                const button = node('button');
                button.type = 'button';
                button.dataset.cityArea = key || '';
                button.setAttribute('aria-pressed', String(key === view.focus));
                if (district?.platform.node) button.append(node('i', 'od-city-tab-logo'));
                button.append(node('span', '', name), node('small', '', String(count)));
                if (district && [district.target, ...district.targets].some(target => target?.state === 'bad')) {
                    const alarm = node('i', 'od-city-alarm');
                    alarm.setAttribute('role', 'img');
                    alarm.setAttribute('aria-label', tw('stateUnreachable', 'Unreachable'));
                    button.append(alarm);
                }
                button.addEventListener('click', () => open(key));
                return button;
            }));
            if (active !== undefined) bar.querySelector(`[data-city-area="${win.CSS.escape(active)}"]`)?.focus({preventScroll: true});
            const pressed = bar.querySelector('[aria-pressed="true"]');
            if (pressed && bar.scrollWidth > bar.clientWidth) bar.scrollLeft = pressed.offsetLeft - (bar.clientWidth - pressed.offsetWidth) / 2;
        }
        const enter = target => (target.host ? actions.connect(target.host) : actions.openGuest(target.node, target.guest));
        function open(key) {
            view.focus = key;
            view.selected = null;
            view.hover = null;
            place();
        }
        function select(id) {
            view.selected = id;
            view.hover = null;
            mark();
            // In a narrow panel the bar lies over the lower part of the drawing.
            const house = view.plates.flatMap(item => item.houses).find(item => item.target.id === id)?.element;
            if (house && house.getBoundingClientRect().bottom > info.getBoundingClientRect().top) house.scrollIntoView({block: 'center', behavior: still() ? 'auto' : 'smooth'});
        }
        /** Back to the whole map with nothing selected. */
        function home() {
            if (view.focus) open(null);
            else if (view.selected) select(null);
        }

        // ---------- pointer and keyboard
        const inSmall = element => element.closest('[data-small]');
        function onClick(event) {
            if (!view.canvas?.contains(event.target)) { if (event.target === view.holder) { home(); actions.reset(); } return; }
            const district = event.target.closest('.od-city-pill, .od-city-flag, [data-small]')?.dataset.district;
            if (district) { open(district); return; }
            const target = event.target.closest('[data-target]')?.dataset.target;
            if (target) {
                const found = actions.clickConnects?.() && view.targets.get(target);
                // A server that cannot be reached from here is still selected, so its card says why.
                if (found && reachable(found)) enter(found);
                else select(view.selected === target ? null : target);
                return;
            }
            // The ground of an open platform only drops the selection; everything around it leads back to the whole map.
            if (event.target.closest('.od-city-plate')) { select(null); return; }
            home();
            actions.reset();
        }
        function onPointer(event) {
            if (event.pointerType !== 'mouse' || !view.canvas) return;
            const element = event.type === 'pointerleave' ? null : event.target;
            const target = element && !inSmall(element) ? element.closest('[data-target]')?.dataset.target || null : null;
            if (target === view.hover) return;
            view.hover = target;
            mark();
        }
        function onKey(event) {
            if (event.key !== 'Escape' || event.defaultPrevented || !view.drawn || !(view.selected || view.focus)) return;
            event.preventDefault();
            event.stopPropagation();
            if (view.selected) select(null);
            else open(null);
        }
        bar.addEventListener('keydown', onKey);
        info.addEventListener('keydown', onKey);

        return {
            /** Draws the hosts; an opened district and a selected server stay. False when there are too many areas for a map. */
            render(holder, hosts, {jumps, socks, matching, width}) {
                if (view.holder !== holder) {
                    view.holder = holder;
                    holder.addEventListener('click', event => { if (holder.dataset.mode === 'city') onClick(event); });
                    ['pointerover', 'pointerleave'].forEach(type => holder.addEventListener(type, event => { if (holder.dataset.mode === 'city') onPointer(event); }));
                }
                view.map = Layout.city(root.CityMapModel.plan(hosts, {jumps, socks}));
                view.targets = targetsOf(view.map, matching, hosts.some(host => !matching.has(host.id)));
                view.width = width;
                view.hover = null;
                view.traced = null;
                if (!view.targets.has(view.selected)) view.selected = null;
                delete info.dataset.shown;
                if (place({jump: true})) return true;
                this.hide();
                info.dataset.filled = 'false';
                info.replaceChildren(node('p', 'od-city-hint', tw('cityTooMany', 'Too many areas or jump hosts for the city map. This is the classic view.')));
                info.hidden = false;
                return false;
            },
            hide() {
                win.cancelAnimationFrame(view.frame);
                bar.hidden = true;
                info.hidden = true;
            },
            /** Lights the route of a host that is pointed at elsewhere on the page. */
            trace(id) {
                if (!view.canvas?.isConnected) return;
                const target = id && [...view.targets.values()].find(item => item.host?.id === id || item.isGate?.hosts.some(host => host.id === id));
                const shown = target && (view.drawn.mode !== 'stack' || view.drawn.plates.some(plate => plate.district === target.district)) ? target.id : null;
                if (shown === view.traced) return;
                view.traced = shown;
                mark();
            },
        };
    }

    root.CityMap = {create};
}(window));
