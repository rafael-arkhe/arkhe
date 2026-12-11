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

    const reducedMotionQuery = global.matchMedia('(prefers-reduced-motion: reduce)');
    let isPaused = reducedMotionQuery.matches;
    let controlsInitialized = false;
    let pollTimer = null;
    let a11yController = null;

    const config = {
        onInit: null,
        onSetup: null,
        fetchMetrics: null,
        pollIntervalMs: 2000,
        a11y: null,
    };

    function updateMotionButton() {
        const btn = document.getElementById('motion-toggle-btn');
        if (!btn) return;
        btn.setAttribute('aria-pressed', String(isPaused));
        btn.textContent = isPaused ? '▶ Retomar Animação' : '⏸ Pausar Animação';
    }

    function setAnimationPaused(paused) {
        if (a11yController) {
            if (paused) {
                a11yController.pause('api');
            } else {
                a11yController.resume('api');
            }
            return;
        }
        isPaused = paused;
        updateMotionButton();
        if (isPaused) {
            if (typeof global.noLoop === 'function') global.noLoop();
        } else {
            if (typeof global.loop === 'function') global.loop();
        }
    }

    function initMotionControls() {
        if (controlsInitialized) return;
        controlsInitialized = true;

        if (config.a11y && global.ArkheDashboardA11y) {
            a11yController = global.ArkheDashboardA11y.createController({
                container: config.a11y.container || '#a11y-control-bar',
                statusLiveEl: config.a11y.statusLiveEl || '#a11y-status-live',
                alertLiveEl: config.a11y.alertLiveEl || '#a11y-alert-live',
                toggleButtonId: config.a11y.toggleButtonId || 'motion-toggle-btn',
                defaultIntervalMs: config.pollIntervalMs,
                manageP5: true,
                onPoll: config.fetchMetrics,
                runInitialPoll: false,
            });
            if (config.a11y.globalName) {
                global[config.a11y.globalName] = a11yController;
            }
        } else {
            updateMotionButton();
            const motionBtn = document.getElementById('motion-toggle-btn');
            if (motionBtn) {
                motionBtn.addEventListener('click', () => setAnimationPaused(!isPaused));
            }
            if (typeof reducedMotionQuery.addEventListener === 'function') {
                reducedMotionQuery.addEventListener('change', (e) => {
                    if (e.matches) setAnimationPaused(true);
                });
            }
        }
        if (typeof config.onInit === 'function') {
            config.onInit();
        }
    }

    function bindDomInit() {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', initMotionControls);
        } else {
            initMotionControls();
        }
    }

    global.setup = function setup() {
        const cnv = global.createCanvas(W = w * 2, W);
        const container = document.getElementById('canvas-container');
        if (container) cnv.parent(container);
        global.colorMode(global.HSB);

        if (!controlsInitialized) {
            initMotionControls();
        }
        if (typeof config.onSetup === 'function') {
            config.onSetup();
        }
        if (a11yController && typeof a11yController.attachP5 === 'function') {
            a11yController.attachP5({
                pause: () => global.noLoop(),
                resume: () => global.loop(),
                redraw: () => global.redraw(),
            });
        } else {
            if (pollTimer) {
                clearInterval(pollTimer);
                pollTimer = null;
            }
            if (typeof config.fetchMetrics === 'function') {
                pollTimer = setInterval(config.fetchMetrics, config.pollIntervalMs);
            }
            if (isPaused) {
                global.noLoop();
                global.redraw();
            }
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
        const paused = a11yController ? a11yController.isPaused() : isPaused;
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
                if (options.a11y && typeof options.a11y === 'object') config.a11y = options.a11y;
            }
            bindDomInit();
        },
        getA11yController() {
            return a11yController;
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
            return a11yController ? a11yController.isPaused() : isPaused;
        },
        setAnimationPaused,
    };
})(window);
