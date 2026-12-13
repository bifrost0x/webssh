/* The moving part of every theme scene, drawn over its image in the overview
 * heading and on the sign-in pages: northern lights over the fjord, surf on the
 * coast, wind over the dunes. Volt Mesh and Emerald Matrix draw their whole
 * scene. Nothing moves with reduced motion, and nothing is drawn while the scene
 * is out of view or unused. */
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
            {draw: 'dot', area: [0, 0, 1, 0.34], count: 100, colors: ['#dbe7ff'], size: [2, 6], pulse: 1.6, shooting: true},
            {draw: 'mist', area: [0, 0.36, 1, 0.72], count: 9, colors: ['#7da6e0'], size: [220, 460], speed: [9, 0], alpha: 0.22},
            {draw: 'mist', area: [0.62, 0.2, 0.86, 0.5], count: 7, colors: ['#b4c1d6'], size: [70, 190], speed: [7, -12], alpha: 0.16},
        ],
        solar: [
            {draw: 'trails', area: [0, 0, 1, 0.46], count: 130, colors: ['#dceaff', '#ffe2b0'], center: [0.79, 0.12], alpha: 0.85},
            {draw: 'glint', area: [0, 0.5, 0.5, 0.82], count: 45, colors: ['#ffc46b', '#9cc4ff'], size: [8, 26], pulse: 1.8},
        ],
        'arctic-ice': [
            {draw: 'aurora', area: [0, 0, 1, 0.36], count: 3, colors: ['#4dffc3', '#39d7e8', '#6fa8ff'], alpha: 0.55},
            {draw: 'dot', area: FULL, count: 70, colors: ['#ffffff', '#d6f3ff'], size: [2, 7], speed: [-12, 26], sway: 12, alpha: 0.8},
        ],
        'cyberpunk-neon': [
            {draw: 'rain', area: FULL, count: 160, colors: ['#ff7be9', '#7fdcff', '#c9b6ff'], size: [10, 26], speed: [-70, 620], alpha: 0.55},
            {draw: 'streak', area: [0, 0.34, 1, 0.6], count: 9, colors: ['#ff5fd2', '#7fe7ff'], size: [50, 150], speed: [190, 0]},
            {draw: 'streak', area: [0, 0.36, 1, 0.62], count: 7, colors: ['#ffd9f5', '#62c8ff'], size: [40, 120], speed: [-150, 0]},
            {draw: 'mist', area: [0.2, 0.4, 1, 0.8], count: 8, colors: ['#d545c9'], size: [200, 420], speed: [12, 0], alpha: 0.2},
        ],
        'emerald-matrix': [
            {draw: 'code', area: FULL, colors: ['#1fae58', '#d9ffe6'], size: [12, 12], speed: [4, 9], alpha: 0.34},
            {draw: 'code', area: FULL, colors: ['#35e07a', '#f2fff6'], size: [20, 20], speed: [7, 17]},
        ],
        noir: [
            {draw: 'mist', area: [0, 0.02, 0.62, 0.36], count: 8, colors: ['#08090b'], size: [240, 460], speed: [11, 0], alpha: 0.5},
            {draw: 'mist', area: [0, 0.38, 1, 0.85], count: 16, colors: ['#c3c9d6'], size: [240, 520], speed: [17, 0], alpha: 0.32},
        ],
        obsidian: [
            {draw: 'surf', area: [0, 0.56, 0.72, 1], count: 7, colors: ['#e2d6f7'], alpha: 0.42},
            {draw: 'mist', area: [0.25, 0.55, 0.8, 0.95], count: 11, colors: ['#bda9dc'], size: [120, 320], speed: [12, -14], alpha: 0.22},
        ],
        'rose-gold': [
            {draw: 'streak', area: [0, 0.42, 1, 1], count: 46, colors: ['#ffd9b8', '#f5b79c'], size: [60, 200], speed: [120, 0], sway: 7, alpha: 0.5},
            {draw: 'mist', area: [0, 0.5, 0.8, 0.95], count: 10, colors: ['#f0a58e'], size: [220, 460], speed: [38, 0], alpha: 0.2},
        ],
        retro: [
            {draw: 'scope', area: [0, 0.1, 0.62, 0.42], colors: ['#ffbf66'], alpha: 0.8},
            {draw: 'dot', area: [0, 0.5, 0.5, 0.63], count: 60, colors: ['#ffb04a', '#ffe0a3'], size: [3, 7], pulse: 2.4},
        ],
        werkbank: [
            {draw: 'beam', area: FULL, count: 5, colors: ['#ffdfa6'], alpha: 0.2},
            {draw: 'speck', area: FULL, count: 70, colors: ['#ffe6b8'], size: [0.6, 1.7], speed: [-5, 4], sway: 14, pulse: 0.9, alpha: 0.7},
        ],
        paper: [
            {draw: 'ripple', area: [0, 0.6, 0.85, 1], count: 8, colors: ['#ffffff', '#5f86a3'], size: [60, 190], alpha: 0.75},
            {draw: 'leaf', area: FULL, count: 16, colors: ['#7f9470', '#a9b48c'], size: [5, 10], speed: [-24, 18], sway: 22, alpha: 0.8},
        ],
        letterpress: [
            {draw: 'line', area: FULL, count: 9, colors: ['#b14828', '#176eb5', '#8d8775'], size: [90, 260], speed: [46, 0], alpha: 0.6},
        ],
    };
    // Strokes of the falling characters on a grid of six by six, so that they
    // look the same without a font for them: points as "xy", strokes by spaces.
    const GLYPHS = [
        '0151 5133 3326', '4013 3136', '1151 5135 3516 3032', '1252 3236 0656', '0252 4046 4216', '1151 3036 1151 0353',
        '2011 1151 5146', '0151 5156 5606', '0252 2126 4145 4536', '1021 1323 5116', '1151 5116 3346', '3016 1151 5136 2243',
        '1021 3042 5136', '1050 0353 3336', '2026 2254', '1151 0656', '1151 5126 1335', '3036 1252 2416', '2116 4156',
        '1015 1555 5313', '0151 5136', '0332 3255', '0252 3036 1416 5456', '1141 4126 2446', '1031 1333 1536', '3016 1656 4355',
        '1050 1252 5236', '1014 5036 3616', '2016 4046 4655', '1016 1653', '1151 5155 5515 1511', '1121 5116',
        '1050 5056 5610 1610', '3036 2130', '1050 5052 5216 1656', '1050 5056 5610 1353', '1013 1353 5056', '5010 1013 1353 5356 5616',
    ].map(glyph => glyph.split(' ').map(stroke => [...stroke].map(Number)));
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

    function part(area) {
        const image = frame();
        return {
            left: Math.max(0, image.left + area[0] * image.width), right: Math.min(width, image.left + area[2] * image.width),
            top: Math.max(0, image.top + area[1] * image.height), bottom: Math.min(height, image.top + area[3] * image.height),
        };
    }

    // A motif that carries the scene uses the whole strip where the image shows
    // less than a quarter of the height.
    function motif(area) {
        const box = part(area);
        if (box.right - box.left < width / 3 || box.bottom - box.top < height / 4) return {left: 0, top: 0, right: width, bottom: height};
        return box;
    }

    // Characters fall in columns: bright at the front, fading behind, and now and
    // then one changes. Columns near the pointer are brighter.
    function code({colors: [tail, head], size: [cell], speed, alpha = 1}) {
        const scale = Math.min(1.5, window.devicePixelRatio || 1);
        const print = (glyph, color) => {
            const sprite = Object.assign(document.createElement('canvas'), {width: cell * scale, height: cell * scale});
            const brush = sprite.getContext('2d');
            brush.scale(cell * scale / 7.4, cell * scale / 7.4);
            brush.strokeStyle = color;
            brush.lineWidth = 0.75;
            brush.lineCap = 'round';
            brush.beginPath();
            glyph.forEach(([fromX, fromY, toX, toY]) => {
                brush.moveTo(fromX + 0.9, fromY + 0.7);
                brush.lineTo(toX + 0.9, toY + 0.7);
            });
            brush.stroke();
            return sprite;
        };
        const [tails, heads] = [tail, head].map(color => GLYPHS.map(glyph => print(glyph, color)));
        const light = glow(tail, 0);
        const columns = Math.ceil(width / cell);
        const rows = Math.ceil(height / cell) + 1;
        const glyphs = Array.from({length: columns * rows}, () => Math.floor(Math.random() * GLYPHS.length));
        const renew = drop => Object.assign(drop, {length: 7 + Math.floor(Math.random() * Math.max(12, rows * 0.55)), rate: between(speed)});
        const drops = Array.from({length: columns}, () => renew({row: Math.random() * rows * 1.8 - rows * 0.4}));
        return step => {
            for (let change = 0; change < columns / 4; change += 1) {
                glyphs[Math.floor(Math.random() * glyphs.length)] = Math.floor(Math.random() * GLYPHS.length);
            }
            drops.forEach((drop, column) => {
                drop.row += drop.rate * step;
                if (drop.row - drop.length > rows) renew(drop).row = -Math.random() * rows * 0.5;
                const front = Math.floor(drop.row);
                const x = column * cell;
                const near = Math.abs(x - pointer.x) < 70 ? 1 : 0.72;
                for (let back = 0; back < drop.length; back += 1) {
                    const row = front - back;
                    if (row < 0 || row >= rows) continue;
                    context.globalAlpha = alpha * (back ? near * (1 - back / drop.length) ** 1.3 : 1);
                    context.drawImage((back ? tails : heads)[glyphs[column * rows + row]], x, row * cell, cell, cell);
                }
                if (front >= 0 && front < rows) stamp(light, x + cell / 2, (front + 0.5) * cell, cell * 2.6, alpha * 0.26);
            });
        };
    }

    // Curtains of light that wave and brighten in places.
    function aurora({area, count, colors, alpha}) {
        const box = motif(area);
        const [wide, high] = [box.right - box.left, box.bottom - box.top];
        const strips = colors.map(color => {
            const sprite = Object.assign(document.createElement('canvas'), {width: 1, height: 128});
            const brush = sprite.getContext('2d');
            const light = brush.createLinearGradient(0, 0, 0, 128);
            [[0, '00'], [0.55, '66'], [0.88, 'ff'], [1, '00']].forEach(([at, opacity]) => light.addColorStop(at, color + opacity));
            brush.fillStyle = light;
            brush.fillRect(0, 0, 1, 128);
            return sprite;
        });
        const stride = 4;
        let time = Math.random() * 60;
        return step => {
            time += step;
            context.globalCompositeOperation = 'screen';
            for (let band = 0; band < count; band += 1) {
                for (let x = 0; x < wide; x += stride) {
                    const at = x / wide * 7 + band * 2.1;
                    const wave = Math.sin(at + time * 0.32) + 0.5 * Math.sin(at * 2.3 - time * 0.45) + 0.2 * Math.sin(at * 6.1 + time * 0.8);
                    const fold = 0.5 + 0.5 * Math.sin(at * 3.4 - time * 0.6 + Math.sin(at * 1.3 + time * 0.2) * 2);
                    const length = high * (0.46 + 0.16 * fold);
                    context.globalAlpha = alpha * (0.2 + 0.8 * fold * fold) * Math.sin(Math.PI * x / wide) * (1 - band * 0.2);
                    context.drawImage(strips[band], box.left + x - pointer.turn * 30 * (band + 1),
                        box.top + high * (0.62 + 0.1 * band + 0.11 * wave) - length, stride, length);
                }
            }
            context.globalCompositeOperation = 'source-over';
        };
    }

    // Stars circle the pole of the sky and leave an arc behind them.
    function trails({area, count, colors, center, alpha}) {
        const box = motif(area);
        const image = frame();
        const pole = [image.left + center[0] * image.width, Math.min(box.top + (box.bottom - box.top) * 0.3, image.top + center[1] * image.height)];
        const reach = Math.max(pole[0] - box.left, box.right - pole[0]);
        const stars = Array.from({length: count}, () => ({
            radius: 14 + reach * Math.random() ** 0.8, angle: Math.random() * 6.3, length: 0.14 + Math.random() * 0.34,
            ink: colors[Math.floor(Math.random() * colors.length)], light: 0.25 + 0.75 * Math.random(), width: 0.6 + Math.random() * 0.9,
        }));
        return step => {
            context.save();
            context.beginPath();
            context.rect(0, 0, width, box.bottom);
            context.clip();
            stars.forEach(star => {
                star.angle += step * 0.045;
                const y = pole[1] + Math.sin(star.angle) * star.radius;
                const x = pole[0] + Math.cos(star.angle) * star.radius;
                // Towards the horizon the sky is too bright for them.
                const shown = Math.min(1, (box.bottom - y) / ((box.bottom - box.top) * 0.4));
                if (shown <= 0 || x < -200 || x > width + 200 || y < -200) return;
                context.strokeStyle = star.ink;
                context.lineWidth = star.width;
                for (let piece = 0; piece < 3; piece += 1) {
                    context.globalAlpha = alpha * star.light * shown * (1 - piece * 0.32);
                    context.beginPath();
                    context.arc(pole[0], pole[1], star.radius, star.angle - star.length * (piece + 1) / 3, star.angle - star.length * piece / 3);
                    context.stroke();
                }
            });
            context.restore();
        };
    }

    // Foam that comes in from the horizon and grows towards the rocks, dense in
    // some places of a wave and torn open in others.
    function surf({area, count, colors: [color], alpha}) {
        const box = motif(area);
        const [wide, high] = [box.right - box.left, box.bottom - box.top];
        const foam = glow(color, 0);
        let time = Math.random() * 60;
        return step => {
            time += step;
            for (let index = 0; index < count; index += 1) {
                const progress = (index / count + time * 0.04) % 1;
                const near = progress ** 1.6;
                const size = 26 + 90 * near;
                for (let x = 0; x < wide; x += size * 0.3) {
                    const at = x / wide * (14 - 8 * near) + index * 2.7;
                    const torn = Math.max(0, 0.35 + 0.4 * Math.sin(at * 1.9 + time * 0.25) + 0.3 * Math.sin(at * 5.3 - time * 0.4));
                    const wave = Math.sin(at + time * 0.5) + 0.5 * Math.sin(at * 2.7 - time * 0.8);
                    const shore = Math.min(1, (wide - x) / (wide * 0.35));
                    stamp(foam, box.left + x, box.top + high * near + (1.5 + 12 * near) * wave, size, alpha * torn * shore * Math.sin(Math.PI * progress), 0.16);
                }
            }
        };
    }

    // The trace of an oscilloscope: a main line and its fading echoes.
    function scope({area, colors: [color], alpha}) {
        const box = motif(area);
        const [wide, high] = [box.right - box.left, box.bottom - box.top];
        const middle = box.top + high / 2;
        let time = Math.random() * 60;
        return step => {
            time += step;
            context.strokeStyle = color;
            context.lineJoin = 'round';
            for (let echo = 4; echo >= 0; echo -= 1) {
                const then = time - echo * 0.09;
                const path = new Path2D();
                for (let x = 0; x <= wide; x += 3) {
                    const at = x / wide;
                    const beat = 0.45 + 0.55 * Math.sin(then * 1.3 + at * 4) ** 2;
                    const y = middle + high * 0.4 * beat * Math.sin(Math.PI * at) ** 2
                        * (0.6 * Math.sin(at * 26 - then * 2.6) + 0.3 * Math.sin(at * 61 + then * 3.7) + 0.1 * Math.sin(at * 140 - then * 6));
                    if (x) path.lineTo(box.left + x, y);
                    else path.moveTo(box.left, y);
                }
                context.globalAlpha = alpha * [0.95, 0.3, 0.2, 0.12, 0.07][echo];
                context.lineWidth = 1.5;
                context.stroke(path);
                if (echo) continue;
                context.globalAlpha = alpha * 0.16;
                context.lineWidth = 7;
                context.stroke(path);
            }
        };
    }

    // Sunlight that falls through in slanted shafts and wanders over the wall.
    function beam({count, colors: [color], alpha}) {
        const sprite = Object.assign(document.createElement('canvas'), {width: 128, height: 1});
        const brush = sprite.getContext('2d');
        const light = brush.createLinearGradient(0, 0, 128, 0);
        [[0, '00'], [0.3, 'cc'], [0.6, 'ff'], [1, '00']].forEach(([at, opacity]) => light.addColorStop(at, color + opacity));
        brush.fillStyle = light;
        brush.fillRect(0, 0, 128, 1);
        const shafts = Array.from({length: count}, (_, index) => ({at: (index + 0.5) / count, wide: 0.05 + Math.random() * 0.12, phase: Math.random() * 6.3}));
        let time = 0;
        return step => {
            time += step;
            context.save();
            context.transform(1, 0, -0.9, 1, 0, 0);
            const span = width + height * 0.9;
            shafts.forEach(shaft => {
                context.globalAlpha = alpha * (0.35 + 0.65 * Math.sin(time * 0.28 + shaft.phase) ** 2);
                const x = span * (shaft.at + 0.05 * Math.sin(time * 0.11 + shaft.phase)) - pointer.turn * 40;
                context.drawImage(sprite, x, 0, span * shaft.wide, height);
            });
            context.restore();
        };
    }

    // Rings that open on the water, flat as seen from the shore.
    function ripple({area, count, colors, size, alpha}) {
        const box = motif(area);
        const fall = (ring, age) => {
            const depth = Math.random();
            return Object.assign(ring, {x: between([box.left, box.right]), y: box.top + (box.bottom - box.top) * depth, depth, age, life: 4 + Math.random() * 3});
        };
        const rings = Array.from({length: count}, () => fall({}, Math.random()));
        return step => {
            rings.forEach(ring => {
                ring.age += step / ring.life;
                if (ring.age >= 1) fall(ring, -Math.random() * 0.4);
                [0, 0.16, 0.32].forEach(delay => {
                    const age = (ring.age - delay) / (1 - delay);
                    if (age <= 0) return;
                    const radius = between(size, ring.depth) * (1 - (1 - age) ** 2);
                    colors.forEach((color, shade) => {
                        context.globalAlpha = alpha * (1 - age) * (shade ? 0.5 : 1);
                        context.strokeStyle = color;
                        context.lineWidth = 1 + ring.depth;
                        context.beginPath();
                        context.ellipse(ring.x, ring.y + shade * (1 + ring.depth), radius, radius * 0.22, 0, 0, 6.3);
                        context.stroke();
                    });
                });
            });
        };
    }

    const MOTIFS = {code, aurora, trails, surf, scope, beam, ripple};

    function particles({draw, area, count, colors, size, speed = [0, 0], sway = 0, pulse = 0, alpha = 1, shooting}) {
        const box = part(area);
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
                const margin = draw === 'mist' ? length / 2 : ['line', 'streak'].includes(draw) ? length : 12;
                const [w, h] = [wide + 2 * margin, high + (speed[1] ? 2 * margin : 0)];
                item.x = (item.x + speed[0] * pace * step + w) % w;
                item.y = (item.y + speed[1] * pace * step + h) % h;
                const x = box.left - margin + item.x + sway * Math.sin(time * item.rate + item.phase) - pointer.turn * 60 * item.depth;
                const y = box.top - (speed[1] ? margin : 0) + item.y;
                const light = alpha * (0.45 + 0.55 * item.depth) * (pulse ? 0.5 + 0.5 * Math.sin(time * pulse * item.rate + item.phase) : 1);
                if (draw === 'dot') stamp(item.ink, x, y, length * 2.4, light);
                else if (draw === 'glint') stamp(item.ink, x, y, length * 2, light, 0.14);
                else if (draw === 'mist') stamp(item.ink, x, y, length, light, 0.42);
                else if (draw === 'speck') {
                    context.globalAlpha = light;
                    context.fillStyle = item.ink;
                    context.beginPath();
                    context.arc(x, y, length, 0, 6.3);
                    context.fill();
                } else if (draw === 'streak') {
                    const back = x - Math.sign(speed[0]) * length;
                    const trail = context.createLinearGradient(x, 0, back, 0);
                    trail.addColorStop(0, item.ink);
                    trail.addColorStop(1, `${item.ink}00`);
                    context.globalAlpha = light;
                    context.strokeStyle = trail;
                    context.lineWidth = 0.8 + item.depth * 1.2;
                    context.beginPath();
                    context.moveTo(x, y + sway * Math.sin(x / 90 + item.phase));
                    context.quadraticCurveTo((x + back) / 2, y + sway * Math.sin((x + back) / 180 + item.phase), back, y + sway * Math.sin(back / 90 + item.phase));
                    context.stroke();
                } else if (draw === 'leaf') {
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
        const styles = getComputedStyle(document.body);
        const pick = (name, fallback) => {
            const value = styles.getPropertyValue(name).trim();
            return /^#[\da-f]{6}$/i.test(value) ? value : fallback;
        };
        const color = pick('--ws2-accent', '#c6ff3d');
        const mesh = build(window.innerWidth < 768 ? 420 : 820);
        const lights = glow(color);
        const sparks = [2, 3, 4].map(hue => glow(pick(`--ui-hue-${hue}`, color)));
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
                if (node.bright) stamp(lights, node.sx, node.sy, 8 + 12 * node.depth, 0.2 + 0.8 * node.depth);
            });
            signals.forEach((signal, index) => {
                signal.progress += step * 1.7;
                if (signal.progress >= 1) launch(signal, mesh.nodes[signal.to]);
                const to = mesh.nodes[signal.to];
                const {from, progress} = signal;
                const depth = from.depth + (to.depth - from.depth) * progress;
                stamp(sparks[index % sparks.length], from.sx + (to.sx - from.sx) * progress, from.sy + (to.sy - from.sy) * progress,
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
            const layers = shown === 'volt' ? [sphere()] : SCENES[shown].map(layer => (MOTIFS[layer.draw] || particles)(layer));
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
