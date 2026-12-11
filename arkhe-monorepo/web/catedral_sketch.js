// web/catedral_sketch.js
// Controlador raiz do Painel da Catedral — inicializa o estado constitucional
// e agenda atualizações periódicas de telemetria SVG/DOM via setInterval.

/* global state, updateCatedralState, initCatedralA11yController */

let state = {};
let _catedralInterval = null;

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
        if (_catedralInterval !== null) {
            clearInterval(_catedralInterval);
        }
        _catedralInterval = setInterval(updateCatedralState, 1000);
    }
}

if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', startCatedralLoop);
    } else {
        startCatedralLoop();
    }
}
