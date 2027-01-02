import { Button } from '@arkhe/ui';
import {
  Activity,
  AlertOctagon,
  Cpu,
  GitBranch,
  Link2,
  Send,
  ShieldAlert,
  Square,
  Wrench,
  X,
} from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { copyToClipboardResult } from './browser-io';
import {
  assertLocalLoopbackUrl,
  buildCitationEvidencePayload,
  COGNITIVE_RUNTIME_IDS,
  COGNITIVE_RUNTIMES,
  type CognitiveCitationEvent,
  type CognitiveCitationEvidencePayload,
  type CognitiveDpgRejectEvent,
  type CognitiveRuntimeHealth,
  type CognitiveRuntimeId,
  type CognitiveRuntimeSelection,
  type CognitiveToolCallEvent,
  type CognitiveWormGraphEdgeEvent,
  type CognitiveWormGraphPolarity,
  canDispatchCognitivePrompt,
  consumeCognitiveSseStream,
  createInitialRuntimeHealthMap,
  createInitialTurnState,
  filterWormGraphEdges,
  formatCompactDigest,
  probeLocalCognitiveRuntimeHealth,
  reduceCognitiveStreamState,
} from './cognitive-stream';
import { useModalFocusTrap } from './verification/shared-ui';

export interface CognitiveComposerMessage {
  readonly id: string;
  readonly role: 'user' | 'assistant';
  readonly text: string;
  readonly runtime?: CognitiveRuntimeId;
  readonly reasoning?: string;
  readonly toolCalls?: readonly CognitiveToolCallEvent[];
  readonly citations?: readonly CognitiveCitationEvent[];
  readonly dpgReject?: CognitiveDpgRejectEvent | null;
  readonly wormgraphEdges?: readonly CognitiveWormGraphEdgeEvent[];
}

export interface CognitiveComposerViewProps {
  /** Implementação opcional de fetch (injetável em testes; validada contra loopback local). */
  fetchImpl?: typeof fetch;
}

export function CognitiveComposerView({ fetchImpl }: CognitiveComposerViewProps = {}) {
  const activeFetch = fetchImpl ?? globalThis.fetch;
  const promptInputRef = useRef<HTMLTextAreaElement | null>(null);
  const abortControllerRef = useRef<AbortController | null>(null);
  const turnCounterRef = useRef(0);

  // Default fail-closed: exige seleção explícita do runtime local + health check saudável
  const [selectedRuntime, setSelectedRuntime] = useState<CognitiveRuntimeSelection>(null);
  const [runtimeHealth, setRuntimeHealth] = useState<
    Record<CognitiveRuntimeId, CognitiveRuntimeHealth>
  >(() => createInitialRuntimeHealthMap());

  const [messages, setMessages] = useState<CognitiveComposerMessage[]>([]);
  const [prompt, setPrompt] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [cancelNotice, setCancelNotice] = useState('');

  // Modal agi-evidence-inspector para citações JCS clicáveis
  const [activeEvidence, setActiveEvidence] = useState<CognitiveCitationEvidencePayload | null>(
    null,
  );
  const [copyStatus, setCopyStatus] = useState('');
  const evidenceInspectorRef = useRef<HTMLDivElement | null>(null);

  // Aba/gaveta WormGraph (NEG) + Timeline Causal JCS (RFC 8785)
  const [causalTab, setCausalTab] = useState<'wormgraph' | 'timeline'>('wormgraph');
  const [wormFilter, setWormFilter] = useState<'ALL' | CognitiveWormGraphPolarity>('NEG');

  useEffect(() => {
    return () => {
      abortControllerRef.current?.abort();
      abortControllerRef.current = null;
    };
  }, []);

  const closeEvidenceInspector = useCallback(() => {
    setActiveEvidence(null);
    setCopyStatus('');
  }, []);

  useModalFocusTrap({
    open: activeEvidence !== null,
    containerRef: evidenceInspectorRef,
    onClose: closeEvidenceInspector,
  });

  const dispatchAllowed = canDispatchCognitivePrompt(selectedRuntime, runtimeHealth);

  const allWormEdges = useMemo(
    () => messages.flatMap((message) => message.wormgraphEdges ?? []),
    [messages],
  );
  const filteredWormEdges = useMemo(
    () => filterWormGraphEdges(allWormEdges, wormFilter),
    [allWormEdges, wormFilter],
  );
  const allCitations = useMemo(
    () => messages.flatMap((message) => message.citations ?? []),
    [messages],
  );

  const runHealthCheck = useCallback(
    async (runtime: CognitiveRuntimeId) => {
      setRuntimeHealth((prev) => ({
        ...prev,
        [runtime]: {
          ...prev[runtime],
          status: 'checking',
          detailPtBr: `Verificando saúde em ${COGNITIVE_RUNTIMES[runtime].healthUrl}…`,
        },
      }));
      const result = await probeLocalCognitiveRuntimeHealth(runtime, activeFetch);
      setRuntimeHealth((prev) => ({
        ...prev,
        [runtime]: result,
      }));
    },
    [activeFetch],
  );

  const handleSelectRuntime = useCallback(
    (runtime: CognitiveRuntimeId) => {
      setSelectedRuntime(runtime);
      setError('');
      void runHealthCheck(runtime);
    },
    [runHealthCheck],
  );

  const handleCancel = useCallback(() => {
    const controller = abortControllerRef.current;
    if (!controller) return;
    controller.abort();
    abortControllerRef.current = null;
  }, []);

  const handleCopyEvidence = useCallback(async (text: string) => {
    const result = await copyToClipboardResult(text);
    if (result.ok) {
      setCopyStatus('Recibo RFC 8785 JCS copiado para a área de transferência.');
      return;
    }
    if (result.reason === 'unavailable') {
      setCopyStatus('Área de transferência indisponível neste ambiente.');
      return;
    }
    setCopyStatus('Não foi possível copiar o recibo RFC 8785 JCS.');
  }, []);

  const handleSubmit = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      const question = prompt.trim();
      if (busy || !question) return;
      if (!selectedRuntime || !canDispatchCognitivePrompt(selectedRuntime, runtimeHealth)) {
        setError(
          'Selecione explicitamente um runtime local saudável (BitLLM 127.0.0.1:7778 ou Ollama local) antes de enviar.',
        );
        return;
      }

      const streamUrl = assertLocalLoopbackUrl(COGNITIVE_RUNTIMES[selectedRuntime].streamUrl);
      const turnId = `desktop-turn-${++turnCounterRef.current}`;
      const assistantId = `${turnId}-assistant`;
      const runtime = selectedRuntime;

      abortControllerRef.current?.abort();
      const controller = new AbortController();
      abortControllerRef.current = controller;

      setBusy(true);
      setError('');
      setCancelNotice('');
      setPrompt('');
      setMessages((old) => [...old, { id: turnId, role: 'user', text: question }]);

      let turnState = createInitialTurnState(runtime);
      let assistantInserted = false;

      const syncAssistant = () => {
        const nextMsg: CognitiveComposerMessage = {
          id: assistantId,
          role: 'assistant',
          runtime,
          text: turnState.output,
          reasoning: turnState.reasoning,
          toolCalls: turnState.toolCalls,
          citations: turnState.citations,
          dpgReject: turnState.dpgReject,
          wormgraphEdges: turnState.wormgraphEdges,
        };
        setMessages((old) => {
          if (!assistantInserted) {
            assistantInserted = true;
            return [...old, nextMsg];
          }
          return old.map((item) => (item.id === assistantId ? nextMsg : item));
        });
      };

      try {
        const response = await activeFetch(streamUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'text/event-stream',
          },
          body: JSON.stringify({ prompt: question, runtime, stream: true }),
          signal: controller.signal,
        });

        if (!response.ok) {
          throw new Error(
            `Runtime local ${COGNITIVE_RUNTIMES[runtime].shortLabel} retornou HTTP ${response.status}.`,
          );
        }
        if (!response.body) {
          throw new Error('Resposta sem ReadableStream SSE disponível (fail-closed).');
        }

        await consumeCognitiveSseStream(
          response.body,
          (streamEvent) => {
            turnState = reduceCognitiveStreamState(turnState, streamEvent);
            syncAssistant();
          },
          controller.signal,
        );
      } catch (err) {
        setMessages((old) => old.filter((m) => m.id !== turnId && m.id !== assistantId));
        setPrompt(question);
        if (err instanceof DOMException && err.name === 'AbortError') {
          setError('');
          setCancelNotice('Geração cancelada. Sua pergunta foi preservada para edição.');
        } else if (err instanceof Error) {
          setError(err.message);
        } else {
          setError('Falha ao consumir o fluxo SSE local (fail-closed).');
        }
      } finally {
        if (abortControllerRef.current === controller) {
          abortControllerRef.current = null;
        }
        setBusy(false);
      }
    },
    [activeFetch, busy, prompt, runtimeHealth, selectedRuntime],
  );

  return (
    <section
      className="ovb-card"
      data-testid="desktop-cognitive-composer"
      aria-label="Composer Cognitivo Local"
    >
      <div className="ovb-card__header">
        <div>
          <h2 className="ovb-card__title">Composer Cognitivo · Loopback Local</h2>
          <p className="ovb-text-muted">
            Conexão restrita a loopback local (127.0.0.1:7778 BitLLM ou 127.0.0.1:11434 Ollama) com
            streaming tipado CognitiveStreamEventV1, DPG S1 e WormGraph (NEG).
          </p>
        </div>
        <span className="ovb-pill" data-testid="desktop-composer-runtime-pill">
          <Cpu size={14} aria-hidden="true" />
          {selectedRuntime
            ? COGNITIVE_RUNTIMES[selectedRuntime].shortLabel
            : 'Runtime não selecionado (fail-closed)'}
        </span>
      </div>

      {/* Seletor de runtime local (default fail-closed) */}
      <fieldset
        data-testid="cognitive-runtime-selector"
        style={{
          border: '1px solid var(--arkhe-border-strong, #64748b)',
          borderRadius: 8,
          padding: '12px 14px',
          marginBottom: 16,
        }}
      >
        <legend style={{ fontSize: 12, fontWeight: 700, padding: '0 6px' }}>
          Runtime local obrigatório (fail-closed · somente loopback)
        </legend>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center' }}>
          {COGNITIVE_RUNTIME_IDS.map((runtimeId) => {
            const descriptor = COGNITIVE_RUNTIMES[runtimeId];
            const health = runtimeHealth[runtimeId];
            const isSelected = selectedRuntime === runtimeId;
            return (
              <div
                key={runtimeId}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 8,
                  padding: '6px 10px',
                  borderRadius: 6,
                  border: isSelected
                    ? '2px solid var(--arkhe-focus-ring, #3755c3)'
                    : '1px solid var(--arkhe-border-strong, #64748b)',
                }}
              >
                <Button
                  type="button"
                  variant={isSelected ? 'primary' : 'secondary'}
                  aria-pressed={isSelected}
                  data-testid={`runtime-option-${runtimeId}`}
                  disabled={busy}
                  onClick={() => handleSelectRuntime(runtimeId)}
                >
                  <Cpu size={14} aria-hidden="true" />
                  {descriptor.label}
                </Button>
                <span data-testid={`runtime-health-${runtimeId}`} style={{ fontSize: 12 }}>
                  {health.status === 'healthy'
                    ? 'Saudável'
                    : health.status === 'checking'
                      ? 'Verificando…'
                      : health.status === 'unhealthy'
                        ? 'Indisponível'
                        : 'Não verificado'}
                </span>
              </div>
            );
          })}
          {selectedRuntime ? (
            <Button
              type="button"
              variant="secondary"
              data-testid="runtime-recheck-health-btn"
              disabled={busy}
              onClick={() => void runHealthCheck(selectedRuntime)}
            >
              <Activity size={14} aria-hidden="true" />
              Verificar saúde
            </Button>
          ) : null}
        </div>
        <p className="ovb-text-muted" style={{ marginTop: 8, fontSize: 12 }} role="status">
          {selectedRuntime
            ? runtimeHealth[selectedRuntime].detailPtBr
            : 'Nenhum runtime selecionado. Escolha BitLLM (127.0.0.1:7778) ou Ollama local e aguarde o health check para habilitar o envio.'}
        </p>
      </fieldset>

      {/* Fluxo de mensagens */}
      <div
        aria-live="polite"
        aria-busy={busy}
        style={{ display: 'grid', gap: 12, marginBottom: 16 }}
      >
        {messages.map((message) => (
          <article
            key={message.id}
            style={{
              padding: '12px 14px',
              borderRadius: 8,
              border: '1px solid var(--arkhe-border-strong, #64748b)',
            }}
          >
            <strong>
              {message.role === 'user'
                ? 'Você'
                : `${message.runtime ? COGNITIVE_RUNTIMES[message.runtime].shortLabel : 'Composer'} · proposta para revisão`}
            </strong>

            {message.role === 'assistant' && message.dpgReject ? (
              <div
                role="alert"
                data-testid="dpg-s1-reject-banner"
                style={{
                  marginTop: 10,
                  marginBottom: 10,
                  padding: '10px 12px',
                  borderRadius: 6,
                  border: '1px solid #760009',
                  background: '#fff5f5',
                  color: '#760009',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 700 }}>
                  <AlertOctagon size={16} aria-hidden="true" />
                  <span>DPG · S1 {message.dpgReject.code}</span>
                </div>
                <p style={{ margin: '6px 0 0', color: '#760009' }}>
                  {message.dpgReject.reason_pt_br}
                </p>
              </div>
            ) : null}

            {message.role === 'assistant' && message.reasoning ? (
              <details
                data-testid="composer-reasoning-details"
                style={{
                  marginTop: 8,
                  marginBottom: 8,
                  padding: '8px 10px',
                  borderRadius: 6,
                  border: '1px solid var(--arkhe-border-strong, #64748b)',
                }}
              >
                <summary style={{ cursor: 'pointer', fontWeight: 600, fontSize: 13 }}>
                  Raciocínio estruturado (trilha colapsável separada)
                </summary>
                <p style={{ margin: '8px 0 0', fontSize: 13, whiteSpace: 'pre-wrap' }}>
                  {message.reasoning}
                </p>
              </details>
            ) : null}

            {message.role === 'assistant' && message.toolCalls && message.toolCalls.length > 0 ? (
              <ul
                data-testid="composer-tool-calls"
                style={{
                  listStyle: 'none',
                  padding: 0,
                  margin: '8px 0',
                  display: 'flex',
                  flexWrap: 'wrap',
                  gap: 6,
                }}
              >
                {message.toolCalls.map((tc) => (
                  <li
                    key={tc.call_id}
                    style={{
                      fontSize: 12,
                      padding: '3px 8px',
                      borderRadius: 4,
                      border: '1px solid var(--arkhe-border-strong, #64748b)',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 6,
                    }}
                  >
                    <Wrench size={12} aria-hidden="true" />
                    <span>
                      {tc.tool_name} · {tc.status}
                    </span>
                  </li>
                ))}
              </ul>
            ) : null}

            {message.text ? <p style={{ margin: '8px 0 0' }}>{message.text}</p> : null}

            {message.role === 'assistant' && message.citations && message.citations.length > 0 ? (
              <div
                data-testid="composer-citations-list"
                style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 10 }}
              >
                {message.citations.map((citation) => (
                  <Button
                    key={`${citation.jcs_sha256}-${citation.source_uri}`}
                    type="button"
                    variant="secondary"
                    data-testid="composer-citation-badge"
                    onClick={() => {
                      setCopyStatus('');
                      setActiveEvidence(buildCitationEvidencePayload(citation, message.id));
                    }}
                  >
                    <Link2 size={13} aria-hidden="true" />
                    <span>
                      {citation.label || citation.source_uri} · {citation.signature_status} ·{' '}
                      {formatCompactDigest(citation.jcs_sha256)}
                    </span>
                  </Button>
                ))}
              </div>
            ) : null}
          </article>
        ))}
      </div>

      {cancelNotice ? (
        <div role="status" style={{ marginBottom: 12 }}>
          {cancelNotice}
        </div>
      ) : null}
      {error ? (
        <div
          role="alert"
          style={{
            marginBottom: 12,
            padding: '8px 12px',
            borderRadius: 6,
            border: '1px solid #760009',
            background: '#fff5f5',
            color: '#760009',
          }}
        >
          {error}
        </div>
      ) : null}

      <form onSubmit={handleSubmit} style={{ display: 'grid', gap: 10, marginBottom: 20 }}>
        <label htmlFor="desktop-composer-prompt" style={{ fontWeight: 600, fontSize: 13 }}>
          Pergunta para inferência local
        </label>
        <textarea
          ref={promptInputRef}
          id="desktop-composer-prompt"
          rows={3}
          maxLength={8000}
          value={prompt}
          onChange={(e) => setPrompt(e.target.value)}
          disabled={busy}
          placeholder="Descreva a tarefa ou consulta para o runtime local selecionado…"
          style={{
            width: '100%',
            padding: '8px 10px',
            borderRadius: 6,
            border: '1px solid var(--arkhe-border-strong, #64748b)',
          }}
        />
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
          {busy ? (
            <Button
              type="button"
              variant="secondary"
              data-testid="composer-cancel-btn"
              onClick={handleCancel}
            >
              <Square size={14} aria-hidden="true" />
              Cancelar resposta
            </Button>
          ) : null}
          <Button
            type="submit"
            variant="primary"
            data-testid="composer-submit-btn"
            disabled={busy || !dispatchAllowed || !prompt.trim()}
          >
            <Send size={14} aria-hidden="true" />
            {busy ? 'Transmitindo…' : 'Enviar pergunta'}
          </Button>
        </div>
      </form>

      {/* Aba/gaveta WormGraph (NEG) + Timeline Causal JCS (RFC 8785) */}
      <section
        data-testid="wormgraph-causal-panel"
        aria-label="WormGraph (NEG) e Timeline Causal JCS (RFC 8785)"
        style={{
          padding: '12px 14px',
          borderRadius: 8,
          border: '1px solid var(--arkhe-border-strong, #64748b)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
          <GitBranch size={18} aria-hidden="true" />
          <h3 style={{ margin: 0, fontSize: 15 }}>
            WormGraph (NEG) + Timeline Causal JCS (RFC 8785)
          </h3>
        </div>

        <div
          role="tablist"
          aria-label="Abas de auditoria causal"
          style={{ display: 'flex', gap: 8, marginBottom: 12 }}
        >
          <Button
            type="button"
            role="tab"
            id="desktop-tab-wormgraph-neg"
            aria-selected={causalTab === 'wormgraph'}
            aria-controls="desktop-panel-wormgraph-neg"
            variant={causalTab === 'wormgraph' ? 'primary' : 'secondary'}
            onClick={() => setCausalTab('wormgraph')}
          >
            WormGraph ({allWormEdges.length})
          </Button>
          <Button
            type="button"
            role="tab"
            id="desktop-tab-timeline-jcs"
            aria-selected={causalTab === 'timeline'}
            aria-controls="desktop-panel-timeline-jcs"
            variant={causalTab === 'timeline' ? 'primary' : 'secondary'}
            onClick={() => setCausalTab('timeline')}
          >
            Timeline JCS ({allCitations.length})
          </Button>
        </div>

        {causalTab === 'wormgraph' ? (
          <div
            id="desktop-panel-wormgraph-neg"
            role="tabpanel"
            aria-labelledby="desktop-tab-wormgraph-neg"
          >
            <div style={{ display: 'flex', gap: 6, marginBottom: 10 }}>
              {(['NEG', 'POS', 'ALL'] as const).map((pol) => (
                <Button
                  key={pol}
                  type="button"
                  variant={wormFilter === pol ? 'primary' : 'secondary'}
                  aria-pressed={wormFilter === pol}
                  data-testid={`wormgraph-filter-${pol}`}
                  onClick={() => setWormFilter(pol)}
                >
                  {pol === 'ALL' ? 'Todos' : pol}
                </Button>
              ))}
            </div>
            {filteredWormEdges.length === 0 ? (
              <p className="ovb-text-muted" style={{ fontSize: 13 }}>
                Nenhuma aresta WormGraph ({wormFilter}) registrada nesta sessão.
              </p>
            ) : (
              <ul style={{ listStyle: 'none', padding: 0, margin: 0, display: 'grid', gap: 8 }}>
                {filteredWormEdges.map((edge) => (
                  <li
                    key={`${edge.node_id}-${edge.parent_jcs_sha256}`}
                    data-testid={`wormgraph-edge-${edge.polarity}`}
                    style={{
                      padding: '8px 10px',
                      borderRadius: 6,
                      border:
                        edge.polarity === 'NEG'
                          ? '1px solid #760009'
                          : '1px solid var(--arkhe-border-strong, #64748b)',
                      fontSize: 12,
                    }}
                  >
                    <div
                      style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 700 }}
                    >
                      <span>{edge.node_id}</span>
                      <span>{edge.polarity}</span>
                    </div>
                    <div style={{ fontFamily: 'monospace', marginTop: 4 }}>
                      pai: {formatCompactDigest(edge.parent_jcs_sha256)}
                    </div>
                    {edge.label_pt_br ? (
                      <p style={{ margin: '4px 0 0' }}>{edge.label_pt_br}</p>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </div>
        ) : (
          <div
            id="desktop-panel-timeline-jcs"
            role="tabpanel"
            aria-labelledby="desktop-tab-timeline-jcs"
          >
            {allCitations.length === 0 ? (
              <p className="ovb-text-muted" style={{ fontSize: 13 }}>
                Nenhuma evidência RFC 8785 JCS registrada nesta sessão.
              </p>
            ) : (
              <ol style={{ paddingLeft: 18, margin: 0, display: 'grid', gap: 8 }}>
                {allCitations.map((citation) => (
                  <li
                    key={`${citation.jcs_sha256}-${citation.source_uri}`}
                    style={{ fontSize: 12 }}
                  >
                    <strong>{citation.source_uri}</strong> · {citation.signature_status} ·{' '}
                    <code>{formatCompactDigest(citation.jcs_sha256)}</code>
                  </li>
                ))}
              </ol>
            )}
          </div>
        )}
      </section>

      <p
        className="ovb-text-muted"
        style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 12, fontSize: 12 }}
      >
        <ShieldAlert size={14} aria-hidden="true" />
        Loopback estrito: nenhuma telemetria ou inferência sai de 127.0.0.1.
      </p>

      {/* Modal agi-evidence-inspector */}
      {activeEvidence ? (
        <div
          ref={evidenceInspectorRef}
          id="agi-evidence-inspector"
          role="dialog"
          aria-modal="true"
          aria-labelledby="composer-evidence-title"
          data-testid="composer-agi-evidence-inspector"
          style={{
            marginTop: 16,
            padding: 16,
            borderRadius: 8,
            border: '2px solid var(--arkhe-focus-ring, #3755c3)',
            background: 'var(--arkhe-surface, #ffffff)',
          }}
        >
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: 10,
            }}
          >
            <h3 id="composer-evidence-title" style={{ margin: 0, fontSize: 16 }}>
              Inspetor de Evidência AGI (RFC 8785 JCS)
            </h3>
            <Button
              type="button"
              variant="secondary"
              aria-label="Fechar inspetor de evidência"
              data-testid="composer-evidence-close-btn"
              onClick={closeEvidenceInspector}
            >
              <X size={14} aria-hidden="true" />
              Fechar
            </Button>
          </div>
          <dl style={{ display: 'grid', gap: 6, fontSize: 13 }}>
            <div>
              <dt style={{ fontWeight: 700 }}>Origem (source_uri)</dt>
              <dd style={{ margin: 0, fontFamily: 'monospace' }}>{activeEvidence.source_uri}</dd>
            </div>
            <div>
              <dt style={{ fontWeight: 700 }}>Digest SHA-256 (JCS)</dt>
              <dd style={{ margin: 0, fontFamily: 'monospace', wordBreak: 'break-all' }}>
                {activeEvidence.jcs_sha256}
              </dd>
            </div>
            <div>
              <dt style={{ fontWeight: 700 }}>Status de assinatura</dt>
              <dd style={{ margin: 0 }}>{activeEvidence.signature_status}</dd>
            </div>
          </dl>
          <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
            <Button
              type="button"
              variant="secondary"
              data-testid="composer-evidence-copy-btn"
              onClick={() => void handleCopyEvidence(activeEvidence.canonical_json)}
            >
              Copiar recibo JCS
            </Button>
          </div>
          {copyStatus ? (
            <p role="status" style={{ fontSize: 12, marginTop: 8 }}>
              {copyStatus}
            </p>
          ) : null}
          <pre
            style={{
              marginTop: 10,
              padding: 10,
              borderRadius: 6,
              border: '1px solid var(--arkhe-border-strong, #64748b)',
              fontSize: 12,
              overflowX: 'auto',
            }}
          >
            {activeEvidence.canonical_json}
          </pre>
        </div>
      ) : null}
    </section>
  );
}
