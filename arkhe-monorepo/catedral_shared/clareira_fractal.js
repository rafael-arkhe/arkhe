// ============================================================================
// SUBSTRATO 203: A TELA INFINITA — Motor Compartilhado (p5.js + Reduced Motion)
// Compartilhado entre Catedral OS v8.7 e v9.8
// ============================================================================

(function (global) {
    'use strict';

    let t = 0;
    const d = 20;
    const w = 200;
    let W = w * 2;
    let systemAlpha = 0.3;

    let isPaused = typeof global.matchMedia === 'function'
        ? global.matchMedia('(prefers-reduced-motion: reduce)').matches
        : false;
    let controlsInitialized = false;
    let controller = null;

    const config = {
        onInit: null,
        onSetup: null,
        fetchMetrics: null,
        pollIntervalMs: 2000,
    };

    function setAnimationPaused(paused) {
        if (controller) {
            if (paused) {
                controller.pause('api');
            } else {
                controller.resume('api');
            }
            isPaused = controller.isPaused();
            return;
        }
        isPaused = Boolean(paused);
        if (isPaused) {
            if (typeof global.noLoop === 'function') global.noLoop();
        } else {
            if (typeof global.loop === 'function') global.loop();
        }
    }

    function announceCriticalState(alpha) {
        if (!controller) return;
        const value = Number(alpha);
        if (!Number.isFinite(value)) return;
        if (value > 0.95) {
            controller.announceAlert(
                `Alerta crítico: VETO ATIVADO e INTERRUPTOR DE PARADA (α = ${value.toFixed(3)}).`,
                'clareira:veto-killswitch'
            );
        } else if (value > 0.85) {
            controller.announceAlert(
                `Alerta crítico: estado ESCALONAR (α = ${value.toFixed(3)}).`,
                'clareira:escalonar'
            );
        } else if (value > 0.70) {
            controller.announceAlert(
                `Alerta crítico: estado CRÍTICO (α = ${value.toFixed(3)}).`,
                'clareira:critico'
            );
        } else {
            controller.clearAlert();
        }
    }

    function initControls() {
        if (controlsInitialized) return;
        controlsInitialized = true;

        if (global.ArkheDashboardA11y && typeof global.ArkheDashboardA11y.createController === 'function') {
            controller = global.ArkheDashboardA11y.createController({
                container: '#a11y-control-bar',
                statusLiveEl: '#a11y-status-live',
                alertLiveEl: '#a11y-alert-live',
                toggleButtonId: 'motion-toggle-btn',
                defaultIntervalMs: config.pollIntervalMs,
                manageP5: true,
                runInitialPoll: false,
                onPoll: () => {
                    if (typeof config.fetchMetrics === 'function') {
                        config.fetchMetrics();
                    }
                },
                onPauseChange: (paused) => {
                    isPaused = Boolean(paused);
                },
            });
            isPaused = controller.isPaused();
        }

        if (typeof config.onInit === 'function') {
            config.onInit();
        }
    }

    function bindDomInit() {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', initControls);
        } else {
            initControls();
        }
    }

    global.setup = function setup() {
        const cnv = global.createCanvas(W = w * 2, W);
        const container = document.getElementById('canvas-container');
        if (container) cnv.parent(container);
        global.colorMode(global.HSB);

        if (!controlsInitialized) {
            initControls();
        }

        if (controller && typeof controller.attachP5 === 'function') {
            controller.attachP5({
                pause: () => {
                    if (typeof global.noLoop === 'function') global.noLoop();
                },
                resume: () => {
                    if (typeof global.loop === 'function') global.loop();
                },
                redraw: () => {
                    if (typeof global.redraw === 'function') global.redraw();
                },
            });
        } else if (isPaused) {
            if (typeof global.noLoop === 'function') global.noLoop();
            if (typeof global.redraw === 'function') global.redraw();
        }

        if (typeof config.onSetup === 'function') {
            config.onSetup();
        }
    };

    global.draw = function draw() {
        // AXIOMA IV: O Tempo Epistêmico
        global.background(w * global.sin(t / 31), 0.1);

        // AXIOMA II: A Flutuação Termodinâmica
        const F = (u) => global.tan(t / 71) * d * (global.int(u / d) % 2 ? -1 : 1);

        global.strokeWeight(d - 2);

        for (let x = 0; x < W; x += d) {
            for (let y = 0; y < W; y += d) {
                // AXIOMA I: A Clareira
                const M = global.mag(x - w, y - w);

                // AXIOMA III: O Gradiente de Coerência
                global.stroke((M / w) * 360, w, w, 0.4);

                // VETO DE ANÚBIS: Clareira encolhe se α alto
                const radiusLimit = w * (1.1 - systemAlpha * 0.5);
                if (M < radiusLimit) {
                    global.point(x + F(y), y + F(x));
                }
            }
        }
        const paused = controller ? controller.isPaused() : isPaused;
        if (!paused) {
            t++;
        }
    };

    global.ClareiraFractal = {
        init(options) {
            if (options && typeof options === 'object') {
                if (typeof options.onInit === 'function') config.onInit = options.onInit;
                if (typeof options.onSetup === 'function') config.onSetup = options.onSetup;
                if (typeof options.fetchMetrics === 'function') config.fetchMetrics = options.fetchMetrics;
                if (typeof options.pollIntervalMs === 'number') config.pollIntervalMs = options.pollIntervalMs;
            }
            bindDomInit();
        },
        setAlpha(alpha) {
            systemAlpha = alpha;
        },
        getAlpha() {
            return systemAlpha;
        },
        getTime() {
            return t;
        },
        isPaused() {
            return controller ? controller.isPaused() : isPaused;
        },
        setAnimationPaused,
        announceCriticalState,
        getController() {
            return controller;
        },
    };
})(window);
