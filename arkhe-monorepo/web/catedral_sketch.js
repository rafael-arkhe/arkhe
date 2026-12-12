// web/catedral_sketch.js
// Controlador raiz do Painel da Catedral — inicializa o estado constitucional
// e delega o agendamento periódico de telemetria SVG/DOM ao ArkheDashboardA11y.

/* global state, updateCatedralState, initCatedralA11yController */

let state = {};

function bootCatedralDashboard() {
    if (typeof window !== 'undefined' && !window.state) {
        window.state = state;
    }
    if (typeof initCatedralA11yController === 'function') {
        initCatedralA11yController();
    }
    if (typeof updateCatedralState === 'function' && (!state._catedral || !state._catedral.chain)) {
        updateCatedralState();
    }
}

if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', bootCatedralDashboard);
    } else {
        bootCatedralDashboard();
    }
}
