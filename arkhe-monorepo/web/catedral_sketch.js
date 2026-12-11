// web/catedral_sketch.js
// Controlador raiz do Painel da Catedral — inicializa o estado constitucional
// e agenda atualizações periódicas de telemetria SVG/DOM via setInterval.

/* global state, updateCatedralState, initCatedralA11yController */

let state = {};
let _catedralInterval = null;

function startCatedralLoop() {
    const ctrl = typeof initCatedralA11yController === 'function'
        ? initCatedralA11yController()
        : window.catedralA11yController;

    if (typeof updateCatedralState === 'function') {
        updateCatedralState();
        if (!ctrl) {
            if (_catedralInterval !== null) {
                clearInterval(_catedralInterval);
            }
            _catedralInterval = setInterval(updateCatedralState, 1000);
        }
    }
}

if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', startCatedralLoop);
    } else {
        startCatedralLoop();
    }
}
