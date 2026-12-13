/* The moving part of every theme scene, drawn over its image in the overview
 * heading and on the sign-in pages: snow on the fjord, rain in the city, mist,
 * fireflies. Volt Mesh draws its whole scene. Nothing moves with reduced
 * motion, and nothing is drawn while the scene is out of view or unused. */
(function () {
    'use strict';
    const host = document.querySelector('.od-scene')
        || (document.body.classList.contains('webssh-auth') ? document.body : null);
    const still = window.matchMedia?.('(prefers-reduced-motion: reduce)');
    if (!host || !still || !window.IntersectionObserver) return;

    // Each layer: what is drawn, the part of the image it belongs to as
    // [left, top, right, bottom], how many at most, the colours, the size and
    // the speed in pixels per second as [x, y]. sway moves sideways, pulse
    // changes the brightness.
    const FULL = [0, 0, 1, 1];
    const SCENES = {
        glass: [
            {draw: 'dot', area: [0, 0, 1, 0.3], count: 90, colors: ['#dbe7ff'], size: [2, 6], pulse: 1.6, shooting: true},
            {draw: 'mist', area: [0, 0.36, 1, 0.72], count: 9, colors: ['#7da6e0'], size: [220, 460], speed: [9, 0], alpha: 0.22},
            {draw: 'dot', area: [0.56, 0.3, 0.92, 0.72], count: 22, colors: ['#ffb45c'], size: [3, 8], speed: [4, -13], sway: 9, pulse: 2.2},
        ],
        solar: [
            {draw: 'dot', area: [0, 0, 1, 0.34], count: 100, colors: ['#dceaff', '#ffe2b0'], size: [2, 6], speed: [1.5, 0], pulse: 1.4, shooting: true},
            {draw: 'glint', area: [0, 0.5, 0.5, 0.82], count: 55, colors: ['#ffc46b', '#9cc4ff'], size: [8, 26], pulse: 1.8},
        ],
        'arctic-ice': [
            {draw: 'dot', area: FULL, count: 130, colors: ['#ffffff', '#d6f3ff'], size: [3, 11], speed: [-12, 30], sway: 12},
            {draw: 'glint', area: [0.1, 0.6, 0.75, 0.95], count: 30, colors: ['#7df0d2'], size: [8, 26], pulse: 1.5},
        ],
        'cyberpunk-neon': [
            {draw: 'rain', area: FULL, count: 160, colors: ['#ff7be9', '#7fdcff', '#c9b6ff'], size: [10, 26], speed: [-70, 620], alpha: 0.65},
            {draw: 'mist', area: [0.2, 0.4, 1, 0.8], count: 8, colors: ['#d545c9'], size: [200, 420], speed: [12, 0], alpha: 0.2},
        ],
        'emerald-matrix': [
            {draw: 'dot', area: [0, 0.25, 1, 1], count: 46, colors: ['#d8ff7a', '#ffe08a'], size: [7, 17], speed: [5, -4], sway: 26, pulse: 1.9},
            {draw: 'mist', area: [0, 0.3, 0.8, 0.66], count: 8, colors: ['#a9c9b4'], size: [200, 420], speed: [8, 0], alpha: 0.18},
        ],
        noir: [
            {draw: 'mist', area: [0, 0.38, 1, 0.85], count: 15, colors: ['#c3c9d6'], size: [240, 520], speed: [15, 0], alpha: 0.26},
        ],
        obsidian: [
            {draw: 'mist', area: [0, 0.6, 0.9, 1], count: 14, colors: ['#bda9dc'], size: [200, 460], speed: [24, -3], alpha: 0.24},
            {draw: 'dot', area: [0.1, 0.45, 0.8, 0.95], count: 40, colors: ['#d9ccf2'], size: [2, 6], speed: [26, -16], sway: 6, pulse: 1.5},
        ],
        'rose-gold': [
            {draw: 'dot', area: [0, 0.25, 1, 1], count: 80, colors: ['#ffd9b8', '#ffb9a0'], size: [2, 8], speed: [42, -5], sway: 8, pulse: 1.1},
            {draw: 'mist', area: [0, 0.5, 0.7, 0.8], count: 8, colors: ['#f0a58e'], size: [220, 460], speed: [20, 0], alpha: 0.18},
        ],
        retro: [
            {draw: 'dot', area: [0, 0.2, 1, 1], count: 55, colors: ['#ffce85'], size: [3, 9], speed: [4, -6], sway: 14, pulse: 0.9},
            {draw: 'dot', area: [0, 0.5, 0.5, 0.63], count: 60, colors: ['#ffb04a', '#ffe0a3'], size: [3, 7], pulse: 2.4},
        ],
        werkbank: [
            {draw: 'dot', area: [0.3, 0.05, 1, 0.95], count: 70, colors: ['#ffe6b8'], size: [3, 9], speed: [-5, 5], sway: 14, pulse: 0.9},
        ],
        paper: [
            {draw: 'glint', area: [0, 0.62, 0.85, 1], count: 70, colors: ['#ffffff'], size: [12, 44], speed: [6, 0], pulse: 1.5},
            {draw: 'leaf', area: FULL, count: 16, colors: ['#7f9470', '#a9b48c'], size: [5, 10], speed: [-24, 18], sway: 22, alpha: 0.8},
        ],
        letterpress: [
            {draw: 'line', area: FULL, count: 9, colors: ['#b14828', '#176eb5', '#8d8775'], size: [90, 260], speed: [46, 0], alpha: 0.6},
        ],
    };
    const FRAME = 30;
    // Without input for this long the scene stands still, so that a page left open costs nothing.
    const REST = 60_000;
    const TILT = 0.42;
    const IMAGE = [1672, 941];
    const page = host === document.body;
    const canvas = document.createElement('canvas');
    canvas.className = 'theme-scene-canvas';
    canvas.setAttribute('aria-hidden', 'true');
    const context = canvas.getContext('2d');
    if (!context) return;
    const pointer = {x: -1e4, y: -1e4, turn: 0, lean: 0};
    let shown = null;
    let paint = null;
    let request = 0;
    let visible = false;
    let drawn = 0;
    let used = performance.now();
    let width = 0;
    let height = 0;

    const between = ([from, to], part = Math.random()) => from + (to - from) * part;

    // A soft dot of light. A core of 0 leaves out the bright centre.
    function glow(color, core = 1) {
        const sprite = Object.assign(document.createElement('canvas'), {width: 64, height: 64});
        const brush = sprite.getContext('2d');
        const light = brush.createRadialGradient(32, 32, 0, 32, 32, 32);
        if (core) {
            light.addColorStop(0, '#fff');
            light.addColorStop(0.16, color);
            light.addColorStop(0.3, `${color}55`);
        } else {
            light.addColorStop(0, color);
            light.addColorStop(0.5, `${color}59`);
        }
        light.addColorStop(1, `${color}00`);
        brush.fillStyle = light;
        brush.fillRect(0, 0, 64, 64);
        return sprite;
    }

    function stamp(sprite, x, y, size, alpha, flat = 1) {
        context.globalAlpha = alpha;
        context.drawImage(sprite, x - size / 2, y - size * flat / 2, size, size * flat);
    }

    // Where the image lies: it covers the scene at the position from the styles.
    function frame() {
        const style = getComputedStyle(host, page ? '::before' : null);
        const [x = 50, y = 50] = (style.backgroundPosition.split(',').pop().match(/[\d.]+(?=%)/g) || []).map(Number);
        const scale = Math.max(width / IMAGE[0], height / IMAGE[1]);
        const size = IMAGE.map(side => side * scale);
        return {left: (width - size[0]) * x / 100, top: (height - size[1]) * y / 100, width: size[0], height: size[1]};
    }

    function layer({draw, area, count, colors, size, speed = [0, 0], sway = 0, pulse = 0, alpha = 1, shooting}) {
        const image = frame();
        const box = {
            left: Math.max(0, image.left + area[0] * image.width), right: Math.min(width, image.left + area[2] * image.width),
            top: Math.max(0, image.top + area[1] * image.height), bottom: Math.min(height, image.top + area[3] * image.height),
        };
        const [wide, high] = [box.right - box.left, box.bottom - box.top];
        if (wide < 40 || high < 12) return () => {};
        // A heading is a narrow strip of the image: fewer, but never none.
        const share = draw === 'mist' || draw === 'line' ? Math.max(0.8, Math.min(1, high / 500))
            : Math.max(0.8, Math.min(1, wide * high / 700000));
        const inks = colors.map(color => (['dot', 'glint', 'mist'].includes(draw) ? glow(color, draw === 'mist' ? 0 : 1) : color));
        const items = Array.from({length: Math.ceil(count * share)}, () => ({
            x: Math.random() * wide, y: Math.random() * high, depth: Math.random() ** 1.5,
            ink: inks[Math.floor(Math.random() * inks.length)], phase: Math.random() * 6.3, rate: 0.6 + Math.random() * 0.8,
        }));
        const star = {wait: 3, progress: 1};
        let time = 0;
        return step => {
            time += step;
            items.forEach(item => {
                const length = between(size, item.depth);
                const pace = 0.45 + 0.55 * item.depth;
                const margin = draw === 'mist' ? length / 2 : draw === 'line' ? length : 12;
                const [w, h] = [wide + 2 * margin, high + (speed[1] ? 2 * margin : 0)];
                item.x = (item.x + speed[0] * pace * step + w) % w;
                item.y = (item.y + speed[1] * pace * step + h) % h;
                const x = box.left - margin + item.x + sway * Math.sin(time * item.rate + item.phase) - pointer.turn * 60 * item.depth;
                const y = box.top - (speed[1] ? margin : 0) + item.y;
                const light = alpha * (0.45 + 0.55 * item.depth) * (pulse ? 0.5 + 0.5 * Math.sin(time * pulse * item.rate + item.phase) : 1);
                if (draw === 'dot') stamp(item.ink, x, y, length * 2.4, light);
                else if (draw === 'glint') stamp(item.ink, x, y, length * 2, light, 0.14);
                else if (draw === 'mist') stamp(item.ink, x, y, length, light, 0.42);
                else if (draw === 'leaf') {
                    context.globalAlpha = light;
                    context.fillStyle = item.ink;
                    context.beginPath();
                    context.ellipse(x, y, length, length * (0.18 + 0.2 * Math.abs(Math.sin(time * item.rate))), time * item.rate * 0.7 + item.phase, 0, 6.3);
                    context.fill();
                } else {
                    // Rain falls along its speed, a printed line grows behind its ring.
                    const rain = draw === 'rain';
                    context.globalAlpha = light;
                    context.strokeStyle = item.ink;
                    context.lineWidth = rain ? 1 : 1.4;
                    context.beginPath();
                    context.moveTo(x, y);
                    context.lineTo(x - (rain ? length * speed[0] / speed[1] : length), rain ? y - length : y);
                    if (!rain) {
                        context.moveTo(x + 9, y);
                        context.arc(x + 4.5, y, 4.5, 0, 6.3);
                    }
                    context.stroke();
                }
            });
            if (!shooting) return;
            if (star.progress >= 1) {
                star.wait -= step;
                if (star.wait > 0) return;
                Object.assign(star, {progress: 0, wait: 5 + Math.random() * 7, x: between([box.left, box.right]), y: box.top + Math.random() * high * 0.5});
            }
            star.progress += step * 1.3;
            const [x, y] = [star.x - star.progress * 260, star.y + star.progress * 90];
            const tail = context.createLinearGradient(x, y, x + 110, y - 38);
            tail.addColorStop(0, '#fff');
            tail.addColorStop(1, '#ffffff00');
            context.globalAlpha = Math.sin(Math.min(1, star.progress) * Math.PI);
            context.strokeStyle = tail;
            context.lineWidth = 1.6;
            context.beginPath();
            context.moveTo(x, y);
            context.lineTo(x + 110, y - 38);
            context.stroke();
        };
    }

    // Nodes spread evenly over a sphere, each joined to its nearest neighbours.
    function build(count) {
        const nodes = Array.from({length: count}, (_, index) => {
            const y = 1 - 2 * (index + 0.5) / count;
            const turn = index * 2.399963;
            const ring = Math.sqrt(1 - y * y);
            const size = 1 + (Math.random() - 0.5) * 0.12;
            return {x: Math.cos(turn) * ring * size, y: y * size, z: Math.sin(turn) * ring * size,
                bright: Math.random() > 0.94, links: [], sx: 0, sy: 0, depth: 0};
        });
        const edges = [];
        nodes.forEach((node, index) => {
            nodes.map((other, at) => [(other.x - node.x) ** 2 + (other.y - node.y) ** 2 + (other.z - node.z) ** 2, at])
                .sort((a, b) => a[0] - b[0]).slice(1, 5).forEach(([, at]) => {
                    if (node.links.includes(at)) return;
                    node.links.push(at);
                    nodes[at].links.push(index);
                    edges.push([node, nodes[at]]);
                });
        });
        return {nodes, edges};
    }

    function launch(signal, from) {
        signal.from = from;
        signal.to = from.links[Math.floor(Math.random() * from.links.length)];
        signal.progress = 0;
        return signal;
    }

    // Volt Mesh: a turning sphere of nodes with signals that run along its lines.
    function sphere() {
        const accent = getComputedStyle(document.body).getPropertyValue('--ws2-accent').trim();
        const color = /^#[\da-f]{6}$/i.test(accent) ? accent : '#c6ff3d';
        const mesh = build(window.innerWidth < 768 ? 420 : 820);
        const sprites = [glow(color), glow('#49cffc')];
        const signals = Array.from({length: 16}, () => launch({}, mesh.nodes[Math.floor(Math.random() * mesh.nodes.length)]));
        const lean = [Math.sin(TILT), Math.cos(TILT)];
        let angle = 0;
        return step => {
            angle += step * 0.14;
            const radius = page ? Math.max(width * 0.34, height * 0.52) : Math.max(height * 1.02, 210);
            const left = width * (page ? 0.5 : 0.74);
            const top = height * (page ? 0.5 : 0.56);
            const sin = Math.sin(angle + pointer.turn);
            const cos = Math.cos(angle + pointer.turn);
            mesh.nodes.forEach(node => {
                const x = node.x * cos + node.z * sin;
                const z = node.z * cos - node.x * sin;
                node.sx = left + x * radius;
                node.sy = top + (node.y * lean[1] - z * lean[0]) * radius;
                node.depth = (node.y * lean[0] + z * lean[1]) / 2 + 0.5;
            });
            // One path per depth keeps the number of draw calls small. The last
            // one holds the lines around the pointer.
            const paths = Array.from({length: 6}, () => new Path2D());
            mesh.edges.forEach(([a, b]) => {
                const near = (a.sx - pointer.x) ** 2 + (a.sy - pointer.y) ** 2 < (page ? 12000 : 5000);
                const path = paths[near ? 5 : Math.max(0, Math.min(4, Math.floor((a.depth + b.depth) * 2.5)))];
                path.moveTo(a.sx, a.sy);
                path.lineTo(b.sx, b.sy);
            });
            context.strokeStyle = color;
            [0.06, 0.11, 0.18, 0.28, 0.42, 0.65].forEach((alpha, index) => {
                context.globalAlpha = alpha;
                context.lineWidth = index === 5 ? 1.2 : 0.9;
                context.stroke(paths[index]);
            });
            mesh.nodes.forEach(node => {
                if (node.bright) stamp(sprites[0], node.sx, node.sy, 8 + 12 * node.depth, 0.2 + 0.8 * node.depth);
            });
            signals.forEach(signal => {
                signal.progress += step * 1.7;
                if (signal.progress >= 1) launch(signal, mesh.nodes[signal.to]);
                const to = mesh.nodes[signal.to];
                const {from, progress} = signal;
                const depth = from.depth + (to.depth - from.depth) * progress;
                stamp(sprites[1], from.sx + (to.sx - from.sx) * progress, from.sy + (to.sy - from.sy) * progress,
                    12 + 16 * depth, 0.25 + 0.75 * depth);
            });
        };
    }

    function resize() {
        const scale = Math.min(1.5, window.devicePixelRatio || 1);
        width = canvas.clientWidth;
        height = canvas.clientHeight;
        canvas.width = Math.round(width * scale);
        canvas.height = Math.round(height * scale);
        context.setTransform(scale, 0, 0, scale, 0, 0);
        if (shown !== 'volt') paint = null;
    }

    function draw(now) {
        if (now - used > REST) {
            request = 0;
            return;
        }
        request = window.requestAnimationFrame(draw);
        const passed = now - drawn;
        if (passed < FRAME || !width) return;
        drawn = now;
        const step = Math.min(passed, 100) / 1000;
        pointer.turn += (pointer.lean - pointer.turn) * Math.min(1, step * 3);
        if (!paint) {
            const layers = shown === 'volt' ? [sphere()] : SCENES[shown].map(layer);
            paint = time => layers.forEach(part => part(time));
        }
        context.clearRect(0, 0, width, height);
        paint(step);
        context.globalAlpha = 1;
    }

    function update() {
        const {theme, customBackground} = document.body.dataset;
        const live = (theme === 'volt' || Object.hasOwn(SCENES, theme)) && customBackground === undefined && !still.matches;
        window.cancelAnimationFrame(request);
        request = 0;
        if (!live) {
            delete host.dataset.liveScene;
            canvas.remove();
            return;
        }
        host.dataset.liveScene = theme;
        // Beside the dimmed image of the heading, in front of the one of the page.
        if (!canvas.isConnected) host[page ? 'prepend' : 'after'](canvas);
        if (visible) request = window.requestAnimationFrame(draw);
    }

    new window.IntersectionObserver(entries => {
        visible = entries.at(-1).isIntersecting;
        used = performance.now();
        update();
    }).observe(canvas);
    new window.ResizeObserver(resize).observe(canvas);
    new MutationObserver(() => {
        shown = document.body.dataset.theme;
        paint = null;
        used = performance.now();
        update();
    }).observe(document.body, {
        attributes: true, attributeFilter: ['data-theme', 'data-custom-theme', 'data-custom-background'],
    });
    still.addEventListener('change', update);
    ['pointermove', 'pointerdown', 'keydown'].forEach(type => window.addEventListener(type, () => {
        used = performance.now();
        if (!request && visible) update();
    }, {passive: true}));
    window.addEventListener('pointermove', event => {
        if (!visible || event.pointerType !== 'mouse') return;
        const box = canvas.getBoundingClientRect();
        pointer.x = event.clientX - box.left;
        pointer.y = event.clientY - box.top;
        pointer.lean = (event.clientX / window.innerWidth - 0.5) * 0.7;
    }, {passive: true});
    shown = document.body.dataset.theme;
    update();
})();
