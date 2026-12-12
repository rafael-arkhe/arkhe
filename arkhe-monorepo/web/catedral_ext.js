// web/catedral_ext.js
// Extensão do Painel da Catedral — camadas constitucionais (bloco 1070+).
//
// Módulo autónomo: define `updateCatedralState()` e funções de renderização
// SVG/DOM por camada. Espera um objeto global `state`. O controlador raiz
// (`catedral_sketch.js`) invoca `updateCatedralState()` periodicamente.
//
// ⚠️ STATUS: PROTÓTIPO VISUAL (mockup). Todos os dados são ESTÁTICOS —
// simulados no cliente. NÃO conectado a nenhum backend /api/v1. Nenhuma
// cadeia verificada criptograficamente aqui.
//
// Banda Φ_C (Gap-1) — origem documentada em docs/coherence_metric.md §1:
//   - piso 0.577350 = truncamento de 1/√3 = 0.5773502691… (constante mágica,
//     blob par packages/arkhe-field-stability/src/phi.rs:98 GAP1_INFERIOR);
//   - teto 0.999900 = 1 − 10⁻⁴ (Φ=1 ideal assintótico, jamais certificável:
//     Λ=1 exigiria latência nula — docs/coherence_metric.md:17).

/* global state */

const PHI_MIN = 0.577350;
const PHI_MAX = 0.999900;
const PHI_ARC_LENGTH = Math.PI * 84; // semicircle radius = 84 in viewBox 0 0 240 150

// ─── Dados estáticos: 19 Invariantes Constitucionais ────────────────────────
// Segmentos em inglês não isentos (WCAG 2.2 SC 3.1.2 / Technique H58) são
// declarados como `{ text, lang: 'en' }`; nomes próprios e identificadores
// técnicos (TemporalChain, TLSNotary, etc.) permanecem sem etiqueta.
const CATEDRAL_INVARIANTS = [
    ['Ghost-1',       'Integridade de substrato',    'manifest.sha3 bate com hashes'],
    ['Ghost-2',       'Selo de manifesto',           [{ text: 'container sealed', lang: 'en' }]],
    ['Ghost-3',       ['Verificação ', { text: 'cross-substrate', lang: 'en' }], 'dependências resolvem'],
    ['Loopseal-1',    'Âncora TemporalChain',        'toda ação ancorada'],
    ['Loopseal-2',    ['Imutabilidade do ', { text: 'proof log', lang: 'en' }], [{ text: 'append-only, tamper-evident', lang: 'en' }]],
    ['Loopseal-3',    [{ text: 'Audit trail', lang: 'en' }, ' completo'], 'rastro integral'],
    ['Gap-1',         'Bound Φ_C',                   '0.577350 < Φ ≤ 0.999900'],
    ['Gap-2',         [{ text: 'Entropy budget', lang: 'en' }], 'entropia criptográfica'],
    ['Gap-3',         'Consistência dimensional',    'invariantes × pesos'],
    ['Runtime-1',     'Isolamento de container',     'runtime isolado'],
    ['Runtime-2',     'Integridade venv',            '/arkhe/venv isolado'],
    ['Runtime-3',     'Healthcheck',                 'passa a cada 60s'],
    ['Ethics-1',      'Alinhamento 227-F',           'constitucional'],
    ['Ethics-2',      [{ text: 'Data minimization', lang: 'en' }], 'só o necessário'],
    ['Simplicity-1',  'Complexidade ciclomática',    'abaixo do limiar'],
    ['Simplicity-2',  'Superfície de dependências',  'árvore mínima auditada'],
    ['Correlation-1', 'Referências cruzadas',        'verificadas'],
    ['Gravity-1',     'Consistência temporal',       'timestamps monotónicos'],
    ['Provenance-1',  'Notarização TLSNotary',       'comms notarizadas'],
];

/**
 * Popula um elemento DOM com nós de texto e `<span lang="...">` sem usar
 * `innerHTML` (WCAG 2.2 SC 3.1.2 / Technique H58).
 *
 * Limitações de tecnologia de apoio: os leitores de ecrã só alternam para a
 * voz inglesa quando existe uma voz instalada para `en`, e a leitura de
 * tooltips `title` varia entre navegadores e tecnologias de apoio.
 */
function renderLangSegments(el, segments) {
    if (typeof window !== 'undefined' &&
        window.ArkheDashboardA11y &&
        typeof window.ArkheDashboardA11y.renderLangSegments === 'function') {
        window.ArkheDashboardA11y.renderLangSegments(el, segments);
        return;
    }
    if (!el) return;
    el.textContent = '';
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

function segmentsToText(segments) {
    let out = '';
    for (let i = 0; i < segments.length; i++) {
        const seg = segments[i];
        out += typeof seg === 'string' ? seg : (seg && seg.text ? seg.text : '');
    }
    return out;
}

function buildInvariantSegments(inv, ok) {
    const segments = [inv[0] + ' ('];
    if (Array.isArray(inv[1])) {
        for (let i = 0; i < inv[1].length; i++) segments.push(inv[1][i]);
    } else {
        segments.push(inv[1]);
    }
    segments.push('): ');
    segments.push(ok ? { text: 'PASS', lang: 'en' } : 'VIOLADO');
    segments.push(' — ');
    if (Array.isArray(inv[2])) {
        for (let i = 0; i < inv[2].length; i++) segments.push(inv[2][i]);
    } else {
        segments.push(inv[2]);
    }
    return segments;
}

// ─── Substratos ativos (mais recentes) ──────────────────────────────────────
const CATEDRAL_SUBSTRATOS = [
    { id: '546-LASER-PHOTONIC-ENGINE',         v: 'v1.1',   phi: 0.994 },
    { id: '565-TLSNOTARY-BRIDGE',              v: 'v2.0',   phi: 0.999 },
    { id: '569-TELEPORT-QUANTUM-LINK',         v: 'v1.0',   phi: 0.988 },
    { id: '570-CLAUDE-CODE-ORCHESTRATOR',      v: 'v1.0',   phi: 0.984 },
    { id: 'KSM680-TORUS-TELEPORT',             v: 'v1.0',   phi: 0.976 },
    { id: '924-POTT-INTERPLANETARY-TRANSPORT', v: 'v359.0', phi: 0.990 },
    { id: '972-ARKHE-BITCOIN',                 v: 'v360.0', phi: 0.997 },
    { id: 'FIELD-STABILITY-COHERENCE',         v: 'v375.5', phi: 0.984 },
];

const CATEDRAL_SELO =
    'f595dfe1eb4d651749b9faa04aaf585f4f7f8de590b5899e20b252989eeec861';

// ─── Fonte de dados ─────────────────────────────────────────────────────────
// DADOS: ESTÁTICOS (mock). Fontes reais disponíveis (não conectadas):
//   Φ_C real ..... CoherenceLedger (crate arkhe-field-stability, Fase 4)
//   Cadeia real .. bloco_*.json encadeados por hash_anterior (git SHA-256)
const CATEDRAL_DATA_ORIGIN = 'MOCK · dados estáticos · sem /api/v1';

function clamp(val, min, max) {
    return Math.min(Math.max(val, min), max);
}

// ─── Camada Φ_C (Gap-1) em SVG nativo ───────────────────────────────────────
function renderPhiGauge(phi) {
    const clamped = clamp(phi, PHI_MIN, PHI_MAX);
    const ratio = (clamped - PHI_MIN) / (PHI_MAX - PHI_MIN);
    const dashOffset = PHI_ARC_LENGTH * (1 - ratio);
    const strokeColor = phi >= 0.98 ? '#4ade80' : (phi > PHI_MIN ? '#fbbf24' : '#f87171');
    const phiStr = phi.toFixed(4);

    const svgEl = document.getElementById('phi-gauge-svg');
    if (svgEl) {
        svgEl.setAttribute('aria-valuenow', phiStr);
        svgEl.setAttribute('aria-valuetext', 'Φ_C ' + phiStr + ' na jurisdição [0.577350, 0.999900]');
    }

    const activeArc = document.getElementById('phi-arc-active');
    if (activeArc) {
        activeArc.setAttribute('stroke', strokeColor);
        activeArc.setAttribute('stroke-dasharray', PHI_ARC_LENGTH.toFixed(2));
        activeArc.setAttribute('stroke-dashoffset', dashOffset.toFixed(2));
    }

    const valueText = document.getElementById('phi-gauge-value');
    if (valueText && valueText.textContent !== phiStr) {
        valueText.textContent = phiStr;
    }

    const primaryMeta = document.getElementById('phi-meta-primary');
    if (primaryMeta) {
        primaryMeta.style.color = strokeColor;
    }
}

function buildInvariantDescSegments(inv) {
    const segments = [];
    if (Array.isArray(inv[1])) {
        for (let i = 0; i < inv[1].length; i++) segments.push(inv[1][i]);
    } else {
        segments.push(inv[1]);
    }
    segments.push(' — ');
    if (Array.isArray(inv[2])) {
        for (let i = 0; i < inv[2].length; i++) segments.push(inv[2][i]);
    } else {
        segments.push(inv[2]);
    }
    return segments;
}

// ─── Camada dos 19 invariantes em CSS Grid nativo ───────────────────────────
function renderInvariantsGrid() {
    const gridEl = document.getElementById('invariants-grid');
    const invCount = CATEDRAL_INVARIANTS.length;
    let okCount = 0;

    if (!gridEl) {
        for (let i = 0; i < invCount; i++) {
            if (state.invariantes[CATEDRAL_INVARIANTS[i][0]] !== false) okCount++;
        }
        return { okCount: okCount, invCount: invCount };
    }

    if (gridEl.childElementCount !== invCount) {
        gridEl.textContent = '';
        CATEDRAL_INVARIANTS.forEach(function (inv) {
            const ok = state.invariantes[inv[0]] !== false;
            if (ok) okCount++;

            const descSegments = buildInvariantDescSegments(inv);

            const li = document.createElement('li');
            li.className = 'invariant-item' + (ok ? '' : ' is-bad');
            li.title = segmentsToText(descSegments);

            const nameWrap = document.createElement('span');
            nameWrap.className = 'invariant-name-wrap';

            const dot = document.createElement('span');
            dot.className = 'pill ' + (ok ? 'ok' : 'bad');
            dot.setAttribute('aria-hidden', 'true');
            nameWrap.appendChild(dot);

            const name = document.createElement('span');
            name.className = 'invariant-name';
            name.textContent = inv[0];
            nameWrap.appendChild(name);

            const desc = document.createElement('span');
            desc.className = 'arkhe-a11y-sr-only';
            renderLangSegments(desc, [' ('].concat(descSegments, [') ']));

            const badge = document.createElement('span');
            badge.className = 'invariant-status ' + (ok ? 'is-ok' : 'is-bad');
            renderLangSegments(badge, ok ? [{ text: 'PASS', lang: 'en' }] : ['VIOLADO']);

            li.appendChild(nameWrap);
            li.appendChild(desc);
            li.appendChild(badge);
            gridEl.appendChild(li);
        });
    } else {
        const items = gridEl.children;
        for (let i = 0; i < invCount; i++) {
            const inv = CATEDRAL_INVARIANTS[i];
            const ok = state.invariantes[inv[0]] !== false;
            if (ok) okCount++;

            const li = items[i];
            const expectedClass = 'invariant-item' + (ok ? '' : ' is-bad');
            if (li.className !== expectedClass) {
                li.className = expectedClass;
                const dot = li.querySelector('.pill');
                if (dot) dot.className = 'pill ' + (ok ? 'ok' : 'bad');
                const badge = li.querySelector('.invariant-status');
                if (badge) {
                    badge.className = 'invariant-status ' + (ok ? 'is-ok' : 'is-bad');
                    renderLangSegments(badge, ok ? [{ text: 'PASS', lang: 'en' }] : ['VIOLADO']);
                }
            }
        }
    }

    const headingEl = document.getElementById('invariants-heading');
    const headingText = 'Invariantes Constitucionais (' + okCount + '/' + invCount + ')';
    if (headingEl && headingEl.textContent !== headingText) {
        headingEl.textContent = headingText;
    }

    return { okCount: okCount, invCount: invCount };
}

// ─── Camada do mini-ledger (TemporalChain) em DOM nativo ────────────────────
function renderLedgerMini() {
    const entries = state.chain;
    const dotsEl = document.getElementById('ledger-mini-dots');
    if (dotsEl && dotsEl.childElementCount !== entries.length) {
        dotsEl.textContent = '';
        for (let i = 0; i < entries.length; i++) {
            const dot = document.createElement('span');
            dot.className = 'pill ' + (entries[i].ok ? 'ok' : 'bad');
            dotsEl.appendChild(dot);
        }
    }

    const summaryEl = document.getElementById('ledger-mini-summary');
    const summaryText = entries.length + ' blocos selados · hashes SHA-256 encadeados';
    if (summaryEl && summaryEl.textContent !== summaryText) {
        summaryEl.textContent = summaryText;
    }

    const anchorEl = document.getElementById('ledger-mini-anchor');
    const last = entries[entries.length - 1];
    if (anchorEl && last) {
        const expected = 'última âncora: bloco ' + last.bloco + ' (' + last.nome + ')';
        if (anchorEl.dataset.rendered !== expected) {
            anchorEl.dataset.rendered = expected;
            anchorEl.textContent = '';
            anchorEl.appendChild(document.createTextNode('última âncora: '));
            const b = document.createElement('b');
            b.textContent = 'bloco ' + last.bloco + ' (' + last.nome + ')';
            anchorEl.appendChild(b);
        }
    }
}

// ─── Camada de healthcheck (Runtime-3) em DOM nativo ────────────────────────
function renderHealth() {
    const healthy = Boolean(state.health && state.health.runtime && state.health.audit === null);
    const listEl = document.getElementById('health-list');
    if (!listEl) return healthy;

    const rows = [
        {
            ok: healthy,
            primary: true,
            segments: [{ text: 'Healthcheck', lang: 'en' }, ': ' + (healthy ? 'OK' : 'FALHA') + ' · proc. (Runtime-3)'],
        },
        {
            ok: Boolean(state.health.runtime),
            primary: false,
            segments: ['venv /arkhe/venv (Runtime-2): ' + (state.health.runtime ? 'ISOLADO' : 'VIOLADO')],
        },
        {
            ok: state.health.audit === null,
            primary: false,
            segments: ['loopseal-2 ', { text: 'proof log', lang: 'en' }, ': ' + (state.health.audit === null ? 'IMUTÁVEL' : 'ALTERADO')],
        },
        {
            ok: Boolean(state.health.pg),
            primary: false,
            segments: ['provenance-1 tlsnotary: ' + (state.health.pg ? 'NOTARIZADO' : 'PENDENTE')],
        },
    ];

    const key = rows.map(function (r) { return (r.ok ? '1' : '0') + segmentsToText(r.segments); }).join('|');
    if (listEl.dataset.rendered === key) return healthy;
    listEl.dataset.rendered = key;

    listEl.textContent = '';
    rows.forEach(function (r) {
        const li = document.createElement('li');
        li.className = 'health-item ' + (r.primary ? 'is-primary' : (r.ok ? 'is-ok' : 'is-bad'));
        const dot = document.createElement('span');
        dot.className = 'pill ' + (r.ok ? 'ok' : 'bad');
        dot.setAttribute('aria-hidden', 'true');
        li.appendChild(dot);
        const label = document.createElement('span');
        renderLangSegments(label, r.segments);
        li.appendChild(label);
        listEl.appendChild(li);
    });
    return healthy;
}

// ─── Camada de rótulo de origem (honestidade) ───────────────────────────────
function renderDataOrigin() {
    const bannerEl = document.getElementById('data-origin-banner');
    const expected = 'FONTE: ' + CATEDRAL_DATA_ORIGIN;
    if (bannerEl && bannerEl.dataset.rendered !== expected) {
        bannerEl.dataset.rendered = expected;
        renderLangSegments(bannerEl, [
            'FONTE: ',
            { text: 'MOCK', lang: 'en' },
            ' · dados estáticos · sem /api/v1',
        ]);
    }
}

// ─── Atualização periódica do estado + hidratação DOM ───────────────────────
function _clampPhi(val, min, max) {
    if (typeof constrain === 'function') {
        return constrain(val, min, max);
    }
    return Math.max(min, Math.min(max, val));
}

let _initializingCatedralA11yController = false;

function initCatedralA11yController() {
    if (window.catedralA11yController) {
        return window.catedralA11yController;
    }
    if (!window.ArkheDashboardA11y) {
        return null;
    }
    const barEl = document.getElementById('a11y-control-bar');
    if (!barEl) {
        return null;
    }
    const controllerOpts = {
        container: barEl,
        statusLiveEl: '#a11y-status-live',
        alertLiveEl: '#a11y-alert-live',
        defaultIntervalMs: 1000,
        manageP5: false,
        runInitialPoll: true,
        onPoll: function () {
            if (typeof state === 'undefined' || !state) {
                window.state = {};
            }
            updateCatedralState();
        },
        onManualRefresh: function () {
            if (typeof state === 'undefined' || !state) {
                window.state = {};
            }
            if (!state._catedral) {
                state._catedral = { phi: 0.9792, chain: null, lastTickAt: 0 };
            }
            state._catedral.pendingManualTick = true;
            updateCatedralState({ manualRefresh: true });
        },
    };
    if (typeof window.ArkheDashboardA11y.bootstrap === 'function') {
        const controllers = window.ArkheDashboardA11y.bootstrap(controllerOpts);
        window.catedralA11yController = controllers[0] || (
            typeof window.ArkheDashboardA11y.getController === 'function'
                ? window.ArkheDashboardA11y.getController(barEl)
                : null
        );
    } else if (typeof window.ArkheDashboardA11y.createController === 'function') {
        window.catedralA11yController = window.ArkheDashboardA11y.createController(controllerOpts);
    }
    return window.catedralA11yController;
}

if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () {
            initCatedralA11yController();
        });
    } else {
        initCatedralA11yController();
    }
}

function updateCatedralState(options) {
    const opts = options || {};
    if (typeof state === 'undefined' || !state) {
        window.state = {};
    }
    if (!state._catedral) {
        state._catedral = { phi: 0.9792, chain: null, lastTickAt: 0, pendingManualTick: false };
    }

    const ctrl = window.catedralA11yController || initCatedralA11yController();
    const isPaused = typeof opts.paused === 'boolean'
        ? opts.paused
        : Boolean(ctrl && typeof ctrl.isPaused === 'function' && ctrl.isPaused());
    const intervalMs = typeof opts.intervalMs === 'number'
        ? opts.intervalMs
        : (ctrl && typeof ctrl.getIntervalMs === 'function' ? ctrl.getIntervalMs() : 1000);
    const isInitial = !state._catedral.chain;
    const isManual = Boolean(opts.manualRefresh || state._catedral.pendingManualTick);
    state._catedral.pendingManualTick = false;

    const now = Date.now();
    const dueForTick = !isPaused && (Boolean(opts.fromPoll) || (now - (state._catedral.lastTickAt || 0) >= intervalMs));
    const shouldMutateTelemetry = isManual || dueForTick;

    // Φ_C com leve ruído na banda constitucional (jitter < 10%, faixa operacional)
    if (shouldMutateTelemetry) {
        const base = state._catedral.phi;
        const jitter = (Math.random() - 0.47) * 0.003;
        state._catedral.phi = _clampPhi(base + jitter, 0.977, 0.999);
        state._catedral.lastTickAt = now;
    }

    state.invariantes = state.invariantes || {};
    state.chain = state.chain || [];
    state.health = state.health || { runtime: true, audit: null, pg: true };

    // Ledger append (padrão Loopseal-2: só cresce, nunca reescreve)
    if (!state._catedral.chain) {
        state._catedral.chain = true;
        const ledger = [
            { bloco: 1058, nome: 'errata-chain closeout',       ok: true },
            { bloco: 1052, nome: 'consolidação MEV+ANTH+ARKHE', ok: true },
            { bloco: 1008, nome: 'ponte consciência host',      ok: true },
            { bloco: 1009, nome: 'lean-bridge',                 ok: true },
            { bloco: 1010, nome: 'orchestrator-gate',           ok: true },
            { bloco: 1011, nome: 'camada gpu',                  ok: true },
            { bloco: 1070, nome: 'registro ratificado',         ok: true },
        ];
        state.chain = ledger.concat(state.chain);
    }

    renderPhiGauge(state._catedral.phi);
    const invSummary = renderInvariantsGrid() || { okCount: 0, invCount: CATEDRAL_INVARIANTS.length };
    renderLedgerMini();
    const healthy = Boolean(renderHealth());
    renderDataOrigin();
    hydrateDom(isInitial || shouldMutateTelemetry, invSummary, healthy);
}

// ─── Hidratação do DOM lateral e resumo acessível ───────────────────────────
function hydrateDom(updateClock, invSummary, healthy) {
    const resolvedInvSummary = invSummary || { okCount: CATEDRAL_INVARIANTS.length, invCount: CATEDRAL_INVARIANTS.length };
    const resolvedHealthy = typeof healthy === 'boolean'
        ? healthy
        : Boolean(state.health && state.health.runtime && state.health.audit === null);
    const setText = function (id, val) {
        const el = document.getElementById(id);
        if (el && el.textContent !== val) el.textContent = val;
    };

    const phiStr = state._catedral.phi.toFixed(4);
    const okCount = resolvedInvSummary.okCount;
    const invCount = resolvedInvSummary.invCount;

    setText('stat-phi', phiStr);
    setText('stat-bloco', String(state.chain[state.chain.length - 1].bloco));
    setText('stat-sub', String(CATEDRAL_SUBSTRATOS.length));
    setText('stat-inv', okCount + '/' + invCount);

    // Ledger lateral
    const chainEl = document.getElementById('chain');
    if (chainEl && chainEl.childElementCount === 0) {
        for (let i = state.chain.length - 1; i >= 0; i--) {
            const ok = Boolean(state.chain[i].ok);
            const li = document.createElement('li');
            const dot = document.createElement('span');
            dot.className = 'pill ' + (ok ? 'ok' : 'bad');
            dot.setAttribute('aria-hidden', 'true');
            li.appendChild(dot);
            const badge = document.createElement('span');
            badge.className = 'status-badge ' + (ok ? 'status-ok' : 'status-bad');
            badge.textContent = ok ? 'OK' : 'VIOLADO';
            li.appendChild(badge);
            li.appendChild(document.createTextNode(' '));
            const t = document.createElement('span');
            t.className = 'ts';
            t.textContent = '#' + state.chain[i].bloco + ' ' + state.chain[i].nome;
            li.appendChild(t);
            chainEl.appendChild(li);
        }
    }

    // Substratos
    const subEl = document.getElementById('subs');
    if (subEl && subEl.childElementCount === 0) {
        CATEDRAL_SUBSTRATOS.forEach(function (s) {
            const ok = s.phi >= PHI_MIN;
            const li = document.createElement('li');
            const dot = document.createElement('span');
            dot.className = 'pill ' + (ok ? 'ok' : 'bad');
            dot.setAttribute('aria-hidden', 'true');
            li.appendChild(dot);
            const badge = document.createElement('span');
            badge.className = 'status-badge ' + (ok ? 'status-ok' : 'status-bad');
            badge.textContent = ok ? 'OK' : 'VIOLADO';
            li.appendChild(badge);
            li.appendChild(document.createTextNode(' ' + s.id + ' ' + s.v + ' Φ ' + s.phi.toFixed(3)));
            subEl.appendChild(li);
        });
    }

    // Selo
    const se = document.getElementById('selo');
    if (se && se.textContent !== CATEDRAL_SELO) {
        se.textContent = CATEDRAL_SELO;
    }

    if (updateClock !== false) {
        setText('clock', new Date().toLocaleTimeString('pt-BR'));
    }

    const ctrl = window.catedralA11yController;
    if (ctrl && typeof ctrl.announceAlert === 'function') {
        if (!resolvedHealthy || okCount < invCount) {
            const alertKey = 'catedral:' + (resolvedHealthy ? 'ok' : 'fail') + ':' + okCount + '/' + invCount;
            ctrl.announceAlert(
                'Alerta constitucional: healthcheck ' + (resolvedHealthy ? 'OK' : 'FALHA') +
                ', invariantes ' + okCount + '/' + invCount + '.',
                alertKey
            );
        } else if (typeof ctrl.clearAlert === 'function') {
            ctrl.clearAlert();
        }
    }
}
