// web/catedral_sketch.js
// Sketch raiz do Painel da Catedral — registra a camada de extensão
// `updateCatedralState()` no loop `draw()` (padrão p5 da Catedral).

/* global state, updateCatedralState, initCatedralA11yController */

let state = {};

function setup() {
    const wrap = document.getElementById('canvas-wrap');
    const canvas = createCanvas(760, 420);
    canvas.parent(wrap);
    if (canvas && canvas.elt) {
        canvas.elt.setAttribute('role', 'img');
        canvas.elt.setAttribute(
            'aria-label',
            'Painel da Catedral: telemetria constitucional Φ_C, 19 invariantes, TemporalChain e healthcheck'
        );
        canvas.elt.setAttribute('aria-describedby', 'catedral-telemetry-summary');
    }
    frameRate(10);
    textFont('ui-monospace, Menlo, Consolas, monospace');

    const ctrl = typeof initCatedralA11yController === 'function'
        ? initCatedralA11yController()
        : window.catedralA11yController;
    if (ctrl && typeof ctrl.attachP5 === 'function') {
        ctrl.attachP5({
            pause: function () { noLoop(); },
            resume: function () { loop(); },
            redraw: function () { redraw(); },
        });
    }
}

function draw() {
    background('#07090f');
    drawFrame();
    if (typeof updateCatedralState === 'function') {
        updateCatedralState();
    }
}

function drawFrame() {
    stroke('#1e2740');
    strokeWeight(1);
    noFill();
    rect(1, 1, width - 2, height - 2);
    noStroke();
    fill('#94a3b8');
    textAlign(RIGHT, BOTTOM);
    textSize(8);
    text('arkhe · constitutional container runtime · v552.1', width - 10, height - 6);
}