/* Shared Dashboard Accessibility Controller (ES2020, zero dependencies)
 * Implements WCAG 2.2 SC 2.2.2 (Pause, Stop, Hide — G186, G4) and
 * SC 4.1.3 (Status Messages — ARIA22, ARIA19) across standalone dashboards.
 */
(function (global) {
    'use strict';

    const DEFAULT_INTERVALS = [
        { value: 1000, label: '1s' },
        { value: 2000, label: '2s' },
        { value: 5000, label: '5s' },
        { value: 10000, label: '10s' },
    ];

    let instanceCounter = 0;
    const controllerRegistry = new WeakMap();
    const registeredControllers = [];

    const ALERT_PRESETS = {
        alphaCritical: [
            {
                gt: 0.95,
                key: 'alpha:veto',
                message: function (val) {
                    return 'Alerta crítico: α em ' + Number(val).toFixed(3) + ' — VETO ativado (interruptor de emergência).';
                },
            },
            {
                gt: 0.85,
                key: 'alpha:escalate',
                message: function (val) {
                    return 'Alerta crítico: α em ' + Number(val).toFixed(3) + ' — estado ESCALAR.';
                },
            },
            {
                gt: 0.70,
                key: 'alpha:critical',
                message: function (val) {
                    return 'Alerta crítico: α em ' + Number(val).toFixed(3) + ' — estado CRÍTICO.';
                },
            },
        ],
    };

    /**
     * Populates a DOM element with text nodes and <span lang="..."> elements
     * without using innerHTML (WCAG 2.2 SC 3.1.2 / Technique H58).
     */
    function renderLangSegments(el, segments) {
        if (!el) return;
        el.textContent = '';
        if (!Array.isArray(segments)) return;
        for (let i = 0; i < segments.length; i++) {
            const seg = segments[i];
            if (typeof seg === 'string') {
                el.appendChild(document.createTextNode(seg));
            } else if (seg && typeof seg.text === 'string') {
                const span = document.createElement('span');
                if (seg.lang) {
                    span.setAttribute('lang', seg.lang);
                }
                span.textContent = seg.text;
                el.appendChild(span);
            }
        }
    }

    function resolveElement(target) {
        if (!target) return null;
        if (typeof target === 'string') {
            return document.querySelector(target);
        }
        return target;
    }

    function formatClock(date) {
        try {
            return (date || new Date()).toLocaleTimeString('pt-BR');
        } catch (_err) {
            return new Date().toTimeString().slice(0, 8);
        }
    }

    function formatIntervalShort(ms) {
        const secs = Math.round(Number(ms) / 1000);
        return secs + 's';
    }

    /**
     * Creates a deduplicating live-region announcer using pre-mounted DOM nodes.
     * Separates polite status messages (role="status") from assertive alerts (role="alert").
     */
    function createLiveAnnouncer(options) {
        const opts = options || {};
        const statusEl = resolveElement(opts.statusEl);
        const alertEl = resolveElement(opts.alertEl);

        let lastStatusKey = null;
        let lastAlertKey = null;

        function ensureAttributes(el, role, politeness) {
            if (!el) return;
            if (!el.getAttribute('role')) el.setAttribute('role', role);
            if (!el.getAttribute('aria-live')) el.setAttribute('aria-live', politeness);
            if (!el.getAttribute('aria-atomic')) el.setAttribute('aria-atomic', 'true');
        }

        ensureAttributes(statusEl, 'status', 'polite');
        ensureAttributes(alertEl, 'alert', 'assertive');

        function announceStatus(message, key) {
            if (!statusEl) return false;
            const text = message ? String(message).trim() : '';
            const dedupeKey = key !== undefined && key !== null ? String(key) : text;
            if (dedupeKey === lastStatusKey && statusEl.textContent === text) {
                return false;
            }
            lastStatusKey = dedupeKey;
            statusEl.textContent = text;
            return true;
        }

        function announceAlert(message, key) {
            if (!alertEl) return false;
            const text = message ? String(message).trim() : '';
            if (!text) {
                lastAlertKey = null;
                if (alertEl.textContent !== '') {
                    alertEl.textContent = '';
                }
                return false;
            }
            const dedupeKey = key !== undefined && key !== null ? String(key) : text;
            if (dedupeKey === lastAlertKey) {
                return false;
            }
            lastAlertKey = dedupeKey;
            // Write into pre-mounted alert container without moving keyboard focus.
            alertEl.textContent = text;
            return true;
        }

        function clearAlert(key) {
            if (!alertEl) return;
            if (key !== undefined && key !== null && String(key) !== lastAlertKey) {
                return;
            }
            lastAlertKey = null;
            if (alertEl.textContent !== '') {
                alertEl.textContent = '';
            }
        }

        return {
            announceStatus: announceStatus,
            announceAlert: announceAlert,
            clearAlert: clearAlert,
            getLastAlertKey: function () { return lastAlertKey; },
            getLastStatusKey: function () { return lastStatusKey; },
        };
    }

    /**
     * Subscribes to prefers-reduced-motion media query with Safari/legacy fallback.
     */
    function watchReducedMotion(onChange) {
        if (typeof global.matchMedia !== 'function') {
            return { matches: false, unwatch: function () {} };
        }
        const mq = global.matchMedia('(prefers-reduced-motion: reduce)');
        const handler = function (event) {
            if (typeof onChange === 'function') {
                onChange(Boolean(event && event.matches));
            }
        };

        if (typeof mq.addEventListener === 'function') {
            mq.addEventListener('change', handler);
        } else if (typeof mq.addListener === 'function') {
            mq.addListener(handler);
        }

        return {
            matches: Boolean(mq.matches),
            unwatch: function () {
                if (typeof mq.removeEventListener === 'function') {
                    mq.removeEventListener('change', handler);
                } else if (typeof mq.removeListener === 'function') {
                    mq.removeListener(handler);
                }
            },
        };
    }

    /**
     * Creates a unified dashboard accessibility controller managing:
     * - Pause / Resume toggle button (aria-pressed)
     * - Refresh interval selector (1s, 2s, 5s, 10s, Pausado)
     * - Manual Refresh Now button
     * - p5.js animation loop (noLoop / loop / redraw)
     * - setInterval polling timer
     * - prefers-reduced-motion: reduce detection
     * - Polite status & assertive alert live-region announcements
     */
    function createController(options) {
        const opts = Object.assign({}, options || {});
        const container = resolveElement(opts.container);

        if (container && controllerRegistry.has(container)) {
            const existing = controllerRegistry.get(container);
            if (options && typeof existing.configure === 'function') {
                existing.configure(options);
            }
            return existing;
        }

        instanceCounter += 1;
        const uid = 'arkhe-a11y-' + instanceCounter;

        const intervals = Array.isArray(opts.intervals) && opts.intervals.length
            ? opts.intervals
            : DEFAULT_INTERVALS;

        const defaultIntervalMs = Number(opts.defaultIntervalMs) || 2000;
        let manageP5 = Boolean(opts.manageP5);
        const runInitialPoll = opts.runInitialPoll !== false;

        let activeIntervalMs = defaultIntervalMs;
        let timerId = null;
        let p5Adapter = opts.p5Adapter || null;
        let lastUpdateTime = formatClock();
        let destroyed = false;
        let initialPollExecuted = false;

        const reducedMotion = watchReducedMotion(function (matches) {
            if (matches) {
                setPaused(true, 'reduced-motion', true);
            }
        });

        let paused = Boolean(opts.startPaused) || reducedMotion.matches;

        // Pre-mounted live regions (caller should pre-mount in HTML; fallback only if absent)
        let statusLiveEl = resolveElement(opts.statusLiveEl);
        let alertLiveEl = resolveElement(opts.alertLiveEl);

        if (container) {
            container.classList.add('arkhe-a11y-bar');
            if (!container.getAttribute('aria-label') && !container.getAttribute('aria-labelledby')) {
                container.setAttribute('aria-label', 'Controles de atualização e acessibilidade');
            }
            if (container.tagName === 'DIV' && !container.getAttribute('role')) {
                container.setAttribute('role', 'region');
            }
        }

        if (!statusLiveEl && container) {
            statusLiveEl = document.createElement('div');
            statusLiveEl.className = 'arkhe-a11y-sr-only';
            statusLiveEl.setAttribute('role', 'status');
            statusLiveEl.setAttribute('aria-live', 'polite');
            statusLiveEl.setAttribute('aria-atomic', 'true');
            container.appendChild(statusLiveEl);
        }

        if (!alertLiveEl && container) {
            alertLiveEl = document.createElement('div');
            alertLiveEl.className = 'arkhe-a11y-sr-only';
            alertLiveEl.setAttribute('role', 'alert');
            alertLiveEl.setAttribute('aria-live', 'assertive');
            alertLiveEl.setAttribute('aria-atomic', 'true');
            container.appendChild(alertLiveEl);
        }

        const announcer = createLiveAnnouncer({
            statusEl: statusLiveEl,
            alertEl: alertLiveEl,
        });

        // Build UI controls inside container
        const toggleBtnId = opts.toggleButtonId || (uid + '-toggle');
        const selectId = opts.selectId || (uid + '-interval');
        const refreshBtnId = opts.refreshButtonId || (uid + '-refresh');

        let toggleBtn = null;
        let intervalSelect = null;
        let refreshBtn = null;
        let statusStateSpan = null;
        let statusTimeSpan = null;

        if (container) {
            const controlsGroup = document.createElement('div');
            controlsGroup.className = 'arkhe-a11y-controls';

            // 1. Pause / Resume toggle button
            toggleBtn = document.createElement('button');
            toggleBtn.type = 'button';
            toggleBtn.id = toggleBtnId;
            toggleBtn.className = 'arkhe-a11y-btn arkhe-a11y-toggle';
            toggleBtn.setAttribute('aria-pressed', String(paused));
            controlsGroup.appendChild(toggleBtn);

            // 2. Refresh interval selector
            const selectWrap = document.createElement('div');
            selectWrap.className = 'arkhe-a11y-select-wrap';

            const selectLabel = document.createElement('label');
            selectLabel.className = 'arkhe-a11y-sr-only';
            selectLabel.setAttribute('for', selectId);
            selectLabel.textContent = 'Intervalo de atualização';
            selectWrap.appendChild(selectLabel);

            intervalSelect = document.createElement('select');
            intervalSelect.id = selectId;
            intervalSelect.className = 'arkhe-a11y-select';
            intervalSelect.setAttribute('aria-label', 'Intervalo de atualização');

            for (let i = 0; i < intervals.length; i++) {
                const item = intervals[i];
                const opt = document.createElement('option');
                opt.value = String(item.value);
                opt.textContent = 'Intervalo: ' + item.label;
                intervalSelect.appendChild(opt);
            }

            const pausedOpt = document.createElement('option');
            pausedOpt.value = 'paused';
            pausedOpt.textContent = 'Intervalo: Pausado';
            intervalSelect.appendChild(pausedOpt);

            selectWrap.appendChild(intervalSelect);

            const chevron = document.createElement('span');
            chevron.className = 'arkhe-a11y-select-chevron';
            chevron.setAttribute('aria-hidden', 'true');
            chevron.textContent = '▾';
            selectWrap.appendChild(chevron);

            controlsGroup.appendChild(selectWrap);

            // 3. Manual Refresh Now button
            refreshBtn = document.createElement('button');
            refreshBtn.type = 'button';
            refreshBtn.id = refreshBtnId;
            refreshBtn.className = 'arkhe-a11y-btn arkhe-a11y-refresh';
            refreshBtn.textContent = 'Atualizar agora';
            controlsGroup.appendChild(refreshBtn);

            container.appendChild(controlsGroup);

            // 4. Right-aligned calm status readout
            const statusLine = document.createElement('div');
            statusLine.className = 'arkhe-a11y-status';
            statusLine.appendChild(document.createTextNode('Status: '));

            statusStateSpan = document.createElement('span');
            statusStateSpan.className = 'arkhe-a11y-status-state';
            statusLine.appendChild(statusStateSpan);

            statusLine.appendChild(document.createTextNode(' · '));

            statusTimeSpan = document.createElement('span');
            statusTimeSpan.className = 'arkhe-a11y-status-time';
            statusTimeSpan.textContent = lastUpdateTime;
            statusLine.appendChild(statusTimeSpan);

            container.appendChild(statusLine);
        }

        function applyP5State(isPausedState) {
            if (!manageP5 && !p5Adapter) return;
            if (p5Adapter) {
                if (isPausedState && typeof p5Adapter.pause === 'function') {
                    p5Adapter.pause();
                } else if (!isPausedState && typeof p5Adapter.resume === 'function') {
                    p5Adapter.resume();
                }
                return;
            }
            if (isPausedState && typeof global.noLoop === 'function') {
                global.noLoop();
            } else if (!isPausedState && typeof global.loop === 'function') {
                global.loop();
            }
        }

        function redrawP5Once() {
            if (p5Adapter && typeof p5Adapter.redraw === 'function') {
                p5Adapter.redraw();
            } else if (manageP5 && typeof global.redraw === 'function') {
                global.redraw();
            }
        }

        function clearPollTimer() {
            if (timerId !== null) {
                global.clearInterval(timerId);
                timerId = null;
            }
        }

        function executePoll(isManual) {
            if (destroyed) return;
            lastUpdateTime = formatClock();
            if (statusTimeSpan) {
                statusTimeSpan.textContent = lastUpdateTime;
            }
            const fn = isManual && typeof opts.onManualRefresh === 'function'
                ? opts.onManualRefresh
                : opts.onPoll;
            if (typeof fn === 'function') {
                try {
                    fn({ manual: Boolean(isManual), paused: paused, intervalMs: activeIntervalMs });
                } catch (err) {
                    if (typeof console !== 'undefined' && console.error) {
                        console.error('[ArkheDashboardA11y] poll error:', err);
                    }
                }
            }
        }

        function startPollTimer() {
            clearPollTimer();
            if (paused || destroyed) return;
            if (typeof opts.onPoll === 'function' && activeIntervalMs > 0) {
                timerId = global.setInterval(function () {
                    executePoll(false);
                }, activeIntervalMs);
            }
        }

        function syncUI() {
            if (toggleBtn) {
                toggleBtn.setAttribute('aria-pressed', String(paused));
                toggleBtn.textContent = paused ? 'Retomar atualizações' : 'Pausar atualizações';
            }
            if (intervalSelect) {
                intervalSelect.value = paused ? 'paused' : String(activeIntervalMs);
            }
            if (statusStateSpan) {
                statusStateSpan.textContent = paused
                    ? 'Atualizações pausadas'
                    : 'Atualizações ativas (' + formatIntervalShort(activeIntervalMs) + ')';
                statusStateSpan.classList.toggle('is-paused', paused);
            }
            if (statusTimeSpan) {
                statusTimeSpan.textContent = lastUpdateTime;
            }
        }

        function setPaused(nextPaused, reason, announce) {
            const targetPaused = Boolean(nextPaused);
            paused = targetPaused;

            if (paused) {
                clearPollTimer();
                applyP5State(true);
            } else {
                applyP5State(false);
                startPollTimer();
            }

            syncUI();

            if (typeof opts.onPauseChange === 'function') {
                opts.onPauseChange(paused, {
                    reason: reason || 'api',
                    intervalMs: activeIntervalMs,
                });
            }

            if (announce) {
                if (paused) {
                    const msg = reason === 'reduced-motion'
                        ? 'Atualizações pausadas automaticamente devido à preferência de movimento reduzido.'
                        : 'Atualizações pausadas.';
                    announcer.announceStatus(msg, 'state:paused:' + (reason || 'manual'));
                } else {
                    announcer.announceStatus(
                        'Atualizações retomadas a cada ' + formatIntervalShort(activeIntervalMs) + '.',
                        'state:active:' + activeIntervalMs
                    );
                }
            }
        }

        function setIntervalMs(ms, announce) {
            const parsed = Number(ms);
            if (!Number.isFinite(parsed) || parsed <= 0) {
                setPaused(true, 'select', announce !== false);
                return;
            }
            activeIntervalMs = parsed;
            if (paused) {
                paused = false;
                applyP5State(false);
                if (typeof opts.onPauseChange === 'function') {
                    opts.onPauseChange(false, { reason: 'interval', intervalMs: activeIntervalMs });
                }
            }
            startPollTimer();
            syncUI();

            if (announce !== false) {
                announcer.announceStatus(
                    'Intervalo de atualização alterado para ' + formatIntervalShort(activeIntervalMs) + '.',
                    'interval:' + activeIntervalMs
                );
            }
        }

        function refreshNow() {
            executePoll(true);
            if (paused) {
                redrawP5Once();
            }
            announcer.announceStatus(
                'Atualização manual concluída às ' + lastUpdateTime + '.',
                'manual-refresh:' + Date.now()
            );
        }

        function attachP5(adapter) {
            p5Adapter = adapter || null;
            if (paused) {
                applyP5State(true);
                redrawP5Once();
            } else {
                applyP5State(false);
            }
        }

        // Event bindings (keyboard-operable via native <button> and <select>)
        if (toggleBtn) {
            toggleBtn.addEventListener('click', function () {
                setPaused(!paused, 'toggle', true);
            });
        }

        if (intervalSelect) {
            intervalSelect.addEventListener('change', function () {
                if (intervalSelect.value === 'paused') {
                    setPaused(true, 'select', true);
                } else {
                    setIntervalMs(Number(intervalSelect.value), true);
                }
            });
        }

        if (refreshBtn) {
            refreshBtn.addEventListener('click', function () {
                refreshNow();
            });
        }

        // Initial state sync
        syncUI();
        if (paused) {
            applyP5State(true);
            if (reducedMotion.matches) {
                announcer.announceStatus(
                    'Atualizações pausadas automaticamente devido à preferência de movimento reduzido.',
                    'init:reduced-motion'
                );
            }
        } else {
            startPollTimer();
        }

        if (runInitialPoll && typeof opts.onPoll === 'function') {
            initialPollExecuted = true;
            executePoll(false);
        }

        function evaluateThresholdRule(value, rule) {
            if (!rule || typeof rule !== 'object') return false;
            if (typeof rule.test === 'function') {
                return Boolean(rule.test(value));
            }
            const num = Number(value);
            if (!Number.isFinite(num)) return false;
            if (typeof rule.gt === 'number' && !(num > rule.gt)) return false;
            if (typeof rule.gte === 'number' && !(num >= rule.gte)) return false;
            if (typeof rule.lt === 'number' && !(num < rule.lt)) return false;
            if (typeof rule.lte === 'number' && !(num <= rule.lte)) return false;
            return (
                typeof rule.gt === 'number' ||
                typeof rule.gte === 'number' ||
                typeof rule.lt === 'number' ||
                typeof rule.lte === 'number'
            );
        }

        function announceThresholdAlert(value, rules) {
            if (!Array.isArray(rules) || rules.length === 0) {
                return false;
            }
            for (let i = 0; i < rules.length; i++) {
                const rule = rules[i];
                if (evaluateThresholdRule(value, rule)) {
                    const msg = typeof rule.message === 'function'
                        ? rule.message(value, rule)
                        : rule.message;
                    return announcer.announceAlert(msg, rule.key);
                }
            }
            announcer.clearAlert();
            return false;
        }

        function configure(nextOpts) {
            if (!nextOpts || typeof nextOpts !== 'object' || destroyed) return;
            let pollAttached = false;
            if (typeof nextOpts.onPoll === 'function') {
                opts.onPoll = nextOpts.onPoll;
                pollAttached = true;
            }
            if (typeof nextOpts.onManualRefresh === 'function') {
                opts.onManualRefresh = nextOpts.onManualRefresh;
            }
            if (typeof nextOpts.onPauseChange === 'function') {
                opts.onPauseChange = nextOpts.onPauseChange;
            }
            if (typeof nextOpts.manageP5 === 'boolean') {
                manageP5 = nextOpts.manageP5;
            }
            if (nextOpts.p5Adapter) {
                attachP5(nextOpts.p5Adapter);
            }
            if (typeof nextOpts.defaultIntervalMs === 'number' && Number.isFinite(nextOpts.defaultIntervalMs) && nextOpts.defaultIntervalMs > 0) {
                activeIntervalMs = nextOpts.defaultIntervalMs;
                syncUI();
            }
            if (!paused && pollAttached) {
                startPollTimer();
            }
            const shouldRunInitial = nextOpts.runInitialPoll !== false;
            if (pollAttached && shouldRunInitial && !initialPollExecuted) {
                initialPollExecuted = true;
                executePoll(false);
            }
        }

        const controller = {
            pause: function (reason) { setPaused(true, reason || 'api', true); },
            resume: function (reason) { setPaused(false, reason || 'api', true); },
            toggle: function () { setPaused(!paused, 'toggle', true); },
            setIntervalMs: function (ms) { setIntervalMs(ms, true); },
            refreshNow: refreshNow,
            isPaused: function () { return paused; },
            getIntervalMs: function () { return activeIntervalMs; },
            attachP5: attachP5,
            configure: configure,
            announceStatus: announcer.announceStatus,
            announceAlert: announcer.announceAlert,
            announceThresholdAlert: announceThresholdAlert,
            clearAlert: announcer.clearAlert,
            destroy: function () {
                destroyed = true;
                clearPollTimer();
                reducedMotion.unwatch();
                if (container) {
                    controllerRegistry.delete(container);
                    delete container.dataset.a11yInitialized;
                }
                const idx = registeredControllers.indexOf(controller);
                if (idx !== -1) {
                    registeredControllers.splice(idx, 1);
                }
            },
        };

        if (container) {
            container.dataset.a11yInitialized = 'true';
            controllerRegistry.set(container, controller);
        }
        registeredControllers.push(controller);

        return controller;
    }

    function readDatasetOptions(el) {
        const ds = el && el.dataset ? el.dataset : {};
        const parsed = {};
        if (ds.a11yStatus) {
            parsed.statusLiveEl = ds.a11yStatus;
        } else if (el) {
            parsed.statusLiveEl = el.querySelector('[role="status"]') || document.getElementById('a11y-status-live');
        }
        if (ds.a11yAlert) {
            parsed.alertLiveEl = ds.a11yAlert;
        } else if (el) {
            parsed.alertLiveEl = el.querySelector('[role="alert"]') || document.getElementById('a11y-alert-live');
        }
        if (ds.a11yInterval) {
            const ms = Number(ds.a11yInterval);
            if (Number.isFinite(ms) && ms > 0) {
                parsed.defaultIntervalMs = ms;
            }
        }
        if (ds.a11yManageP5 === 'true') {
            parsed.manageP5 = true;
        }
        if (ds.a11yStartPaused === 'true') {
            parsed.startPaused = true;
        }
        if (ds.a11yToggleId) {
            parsed.toggleButtonId = ds.a11yToggleId;
        }
        if (ds.a11ySelectId) {
            parsed.selectId = ds.a11ySelectId;
        }
        if (ds.a11yRefreshId) {
            parsed.refreshButtonId = ds.a11yRefreshId;
        }
        return parsed;
    }

    /**
     * Scans [data-a11y-bar] containers and initializes controllers once per element.
     * Safe to call multiple times; subsequent calls with options configure existing instances.
     */
    function bootstrap(options) {
        if (typeof document === 'undefined') return [];
        const opts = options && typeof options === 'object' ? options : null;
        const root = (opts && opts.root) || document;
        let elements = [];

        if (opts && opts.container) {
            const target = resolveElement(opts.container);
            if (target) elements = [target];
        } else if (root && typeof root.querySelectorAll === 'function') {
            elements = Array.prototype.slice.call(root.querySelectorAll('[data-a11y-bar]'));
        }

        const results = [];
        for (let i = 0; i < elements.length; i++) {
            const el = elements[i];
            if (controllerRegistry.has(el)) {
                const existing = controllerRegistry.get(el);
                if (opts) {
                    existing.configure(opts);
                }
                results.push(existing);
            } else {
                const merged = Object.assign(
                    readDatasetOptions(el),
                    opts || {},
                    { container: el }
                );
                results.push(createController(merged));
            }
        }
        return results;
    }

    function getController(target) {
        if (target) {
            const el = resolveElement(target);
            if (el && controllerRegistry.has(el)) {
                return controllerRegistry.get(el);
            }
            return null;
        }
        return registeredControllers.length > 0 ? registeredControllers[0] : null;
    }

    global.ArkheDashboardA11y = {
        createController: createController,
        createLiveAnnouncer: createLiveAnnouncer,
        watchReducedMotion: watchReducedMotion,
        renderLangSegments: renderLangSegments,
        bootstrap: bootstrap,
        getController: getController,
        ALERT_PRESETS: ALERT_PRESETS,
        DEFAULT_INTERVALS: DEFAULT_INTERVALS,
    };

    if (typeof document !== 'undefined') {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', function () {
                bootstrap();
            });
        } else {
            bootstrap();
        }
    }
})(typeof window !== 'undefined' ? window : globalThis);
