// web/catedral_sketch.js
// Controlador raiz do Painel da Catedral — inicializa o estado constitucional
// e delega o agendamento periódico de telemetria SVG/DOM ao ArkheDashboardA11y.

/* global updateCatedralState, initCatedralA11yController */

var state = (typeof window !== 'undefined' && window.state) ? window.state : {};
if (typeof window !== 'undefined') {
    window.state = state;
}

function bootstrapCatedral() {
    if (typeof initCatedralA11yController === 'function') {
        initCatedralA11yController();
    }
    if (typeof updateCatedralState === 'function') {
        updateCatedralState();
    }
}

if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', bootstrapCatedral);
    } else {
        bootstrapCatedral();
    }
}
