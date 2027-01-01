import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  BrowserP2PClient,
  createSignedSdpOffer,
  loadOrCreateBrowserNodeIdentity,
  signChallengeWithBrowserNode,
  verifyAndAcceptSignedSdpEnvelope,
  type BrowserNodeSignatureSelfTest,
  type SignedSdpOfferResult,
  type VerifiedSdpAcceptanceResult,
} from "../../lib/browser-p2p-client";
import {
  ALLOWED_P2_RELAYS,
  BROWSER_NODE_LIMITATIONS,
  buildDecentralizedCspPolicy,
  type BrowserNodeConnectionState,
  type BrowserNodeIdentity,
  type BrowserNodeTransport,
  type ConnectivitySnapshot,
} from "../../lib/p2p-contract";

function formatTransportLabel(transport: BrowserNodeTransport): string {
  switch (transport) {
    case "webtransport":
      return "WebTransport (QUIC/HTTP3)";
    case "webrtc":
      return "WebRTC DataChannel";
    case "circuit-relay-v2":
      return "Circuit Relay v2 (WSS)";
    case "disconnected":
    default:
      return "Desconectado";
  }
}

function formatConnectionBadge(state: BrowserNodeConnectionState): {
  label: string;
  className: string;
} {
  switch (state) {
    case "connected":
      return { label: "CONECTADO", className: "badge-ok" };
    case "connecting":
      return { label: "CONECTANDO", className: "badge-info" };
    case "degraded":
      return { label: "DEGRADADO", className: "badge-warn" };
    case "disconnected":
    default:
      return { label: "DESCONECTADO · FAIL-CLOSED", className: "badge-warn" };
  }
}

export function NetworkPage() {
  const clientRef = useRef<BrowserP2PClient | null>(null);
  if (clientRef.current === null) {
    clientRef.current = new BrowserP2PClient();
  }

  const [identity, setIdentity] = useState<BrowserNodeIdentity | null>(null);
  const [identityError, setIdentityError] = useState<string | null>(null);
  const [identityLoading, setIdentityLoading] = useState<boolean>(true);
  const [snapshot, setSnapshot] = useState<ConnectivitySnapshot>(() =>
    clientRef.current!.getSnapshot(),
  );
  const [copyStatus, setCopyStatus] = useState<string | null>(null);
  const [selfTest, setSelfTest] = useState<BrowserNodeSignatureSelfTest | null>(null);
  const [selfTestError, setSelfTestError] = useState<string | null>(null);
  const [selfTestRunning, setSelfTestRunning] = useState<boolean>(false);
  const [oobOffer, setOobOffer] = useState<SignedSdpOfferResult | null>(null);
  const [oobOfferGenerating, setOobOfferGenerating] = useState<boolean>(false);
  const [oobOfferError, setOobOfferError] = useState<string | null>(null);
  const [oobCopyStatus, setOobCopyStatus] = useState<string | null>(null);
  const [oobRemoteInput, setOobRemoteInput] = useState<string>("");
  const [oobVerifying, setOobVerifying] = useState<boolean>(false);
  const [oobVerifiedResult, setOobVerifiedResult] = useState<VerifiedSdpAcceptanceResult | null>(
    null,
  );
  const [oobVerifyError, setOobVerifyError] = useState<string | null>(null);

  useEffect(() => {
    const client = clientRef.current!;
    const unsubscribe = client.subscribe((next) => {
      setSnapshot(next);
    });

    let active = true;
    loadOrCreateBrowserNodeIdentity()
      .then((loaded) => {
        if (!active) return;
        setIdentity(loaded);
        setIdentityError(null);
      })
      .catch((error: unknown) => {
        if (!active) return;
        const message =
          error instanceof Error ? error.message : "Falha ao inicializar identidade Ed25519.";
        setIdentity(null);
        setIdentityError(message);
      })
      .finally(() => {
        if (active) {
          setIdentityLoading(false);
        }
      });

    return () => {
      active = false;
      unsubscribe();
      client.disconnect("Painel /network desmontado.");
    };
  }, []);

  const handleConnect = useCallback(async () => {
    const client = clientRef.current;
    if (!client) return;
    await client.connect(identity);
  }, [identity]);

  const handleDisconnect = useCallback(() => {
    clientRef.current?.disconnect("Desconexão solicitada pelo operador no painel /network.");
  }, []);

  const handleCopyDid = useCallback(async () => {
    if (!identity) return;
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(identity.did);
        setCopyStatus("DID público copiado para a área de transferência.");
      } else {
        setCopyStatus("Área de transferência indisponível neste navegador.");
      }
    } catch {
      setCopyStatus("Não foi possível copiar o DID público.");
    }
  }, [identity]);

  const handleSignatureSelfTest = useCallback(async () => {
    if (!identity) return;
    setSelfTestRunning(true);
    setSelfTestError(null);
    try {
      const challenge = new TextEncoder().encode(`arkhe-browser-node-p6:${identity.did}`);
      const result = await signChallengeWithBrowserNode(challenge);
      setSelfTest(result);
    } catch (error: unknown) {
      setSelfTest(null);
      setSelfTestError(
        error instanceof Error ? error.message : "Falha no autoteste de assinatura Ed25519.",
      );
    } finally {
      setSelfTestRunning(false);
    }
  }, [identity]);

  const handleGenerateOobSdpOffer = useCallback(async () => {
    if (!identity) return;
    setOobOfferGenerating(true);
    setOobOfferError(null);
    setOobCopyStatus(null);
    try {
      const result = await createSignedSdpOffer();
      setOobOffer(result);
    } catch (error: unknown) {
      const rawMessage =
        error instanceof Error ? error.message : "Falha ao gerar oferta SDP assinada.";
      setOobOffer(null);
      setOobOfferError(
        rawMessage.includes("FAIL_CLOSED") ? rawMessage : `FAIL_CLOSED: ${rawMessage}`,
      );
    } finally {
      setOobOfferGenerating(false);
    }
  }, [identity]);

  const handleCopyOobSdpOffer = useCallback(async () => {
    if (!oobOffer) return;
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(oobOffer.qrPayload);
        setOobCopyStatus("Oferta SDP assinada copiada para a área de transferência.");
      } else {
        setOobCopyStatus("Área de transferência indisponível neste navegador.");
      }
    } catch {
      setOobCopyStatus("Não foi possível copiar a oferta SDP assinada.");
    }
  }, [oobOffer]);

  const handleVerifyOobSdpEnvelope = useCallback(
    async (event?: FormEvent<HTMLFormElement>) => {
      event?.preventDefault();
      setOobVerifying(true);
      setOobVerifyError(null);
      try {
        const verified = await verifyAndAcceptSignedSdpEnvelope(oobRemoteInput);
        setOobVerifiedResult(verified);
      } catch (error: unknown) {
        const rawMessage =
          error instanceof Error
            ? error.message
            : "Envelope SDP out-of-band rejeitado na verificação fail-closed.";
        setOobVerifiedResult(null);
        setOobVerifyError(
          rawMessage.includes("FAIL_CLOSED") ? rawMessage : `FAIL_CLOSED: ${rawMessage}`,
        );
      } finally {
        setOobVerifying(false);
      }
    },
    [oobRemoteInput],
  );

  const connectionBadge = formatConnectionBadge(snapshot.connectionState);
  const isConnecting = snapshot.connectionState === "connecting";
  const cspPolicy = buildDecentralizedCspPolicy(ALLOWED_P2_RELAYS);

  return (
    <>
      <section className="hero" aria-labelledby="network-page-heading">
        <p className="hero-eyebrow">arkhe.computer · browser node p6 · rede p2p</p>
        <h1 id="network-page-heading">Rede e Conectividade</h1>
        <p>
          Painel verificável do Browser Node P6 com identidade <code>DID:key</code> (Ed25519
          não-extraível em IndexedDB), cliente P2P restrito aos relays autenticados do Domínio B
          (P2) e telemetria estritamente real sem métricas fabricadas.
        </p>

        <div className="kpi-grid" role="group" aria-label="Resumo operacional de conectividade">
          <div className="kpi-card">
            <p className="kpi-label">Modo do Nó</p>
            <p className="kpi-value" data-testid="browser-node-mode">
              {snapshot.mode}
            </p>
            <p className="kpi-sub">Cliente P2P no navegador</p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">Peers Verificados</p>
            <p className="kpi-value" data-testid="verified-peers-count">
              {snapshot.verifiedPeers}
            </p>
            <p className="kpi-sub">
              Origem: <code>{snapshot.origin}</code>
            </p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">Transporte Ativo</p>
            <p className="kpi-value" data-testid="active-transport">
              {formatTransportLabel(snapshot.activeTransport)}
            </p>
            <p className="kpi-sub">WebRTC · WebTransport · Circuit Relay v2</p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">Chave Privada Extraível</p>
            <p className="kpi-value" data-testid="key-extractable-status">
              Não (false)
            </p>
            <p className="kpi-sub">WebCrypto Ed25519 · IndexedDB</p>
          </div>
        </div>
      </section>

      <section className="section" aria-labelledby="identity-heading">
        <div className="section-header">
          <h2 id="identity-heading">Identidade Criptográfica Local (DID:key · Ed25519)</h2>
          <p className="section-subtitle">
            Gerada via <code>SubtleCrypto.generateKey(&quot;Ed25519&quot;, false)</code> e persistida
            somente em IndexedDB. Apenas a chave pública/DID é exibida; segredos nunca são
            exportados nem gravados em <code>localStorage</code>.
          </p>
        </div>

        {identityLoading ? (
          <div className="api-state-box" role="status">
            Inicializando chave Ed25519 não-extraível em IndexedDB...
          </div>
        ) : identityError ? (
          <div className="api-state-box api-state-error" role="alert" data-testid="identity-error">
            <strong>Identidade indisponível (fail-closed):</strong> {identityError}
          </div>
        ) : identity ? (
          <article className="card" data-testid="browser-node-identity-card">
            <div className="card-title-row">
              <h3>Chave Pública do Browser Node</h3>
              <span className="badge badge-ok">extractable: false</span>
            </div>
            <ul className="details-list">
              <li>
                <strong>DID:key:</strong>{" "}
                <code data-testid="browser-node-did">{identity.did}</code>
              </li>
              <li>
                <strong>Chave Pública (Multibase):</strong>{" "}
                <code data-testid="browser-node-pubkey">{identity.publicKeyMultibase}</code>
              </li>
              <li>
                <strong>Algoritmo:</strong> <code>{identity.algorithm}</code>
              </li>
              <li>
                <strong>Persistência:</strong> <code>{identity.persistedIn}</code> (zero escrita em{" "}
                <code>localStorage</code>)
              </li>
              <li>
                <strong>Criada em:</strong> <code>{identity.createdAt}</code>
              </li>
            </ul>

            <div className="not-found-actions">
              <button type="button" className="btn btn-primary" onClick={() => void handleCopyDid()}>
                Copiar DID público
              </button>{" "}
              <button
                type="button"
                className="btn"
                disabled={selfTestRunning}
                onClick={() => void handleSignatureSelfTest()}
              >
                {selfTestRunning
                  ? "Executando assinatura Ed25519..."
                  : "Testar assinatura não-extraível"}
              </button>
            </div>

            {copyStatus ? (
              <p className="status-note" role="status">
                {copyStatus}
              </p>
            ) : null}

            {selfTest ? (
              <div className="status-note" role="status" data-testid="signature-selftest-result">
                <strong>Autoteste Ed25519:</strong>{" "}
                {selfTest.verified ? "Assinatura verificada com sucesso" : "Falha na verificação"} ·{" "}
                <code>{selfTest.signatureHex.slice(0, 24)}...</code>
              </div>
            ) : null}

            {selfTestError ? (
              <div className="api-state-box api-state-error" role="alert">
                {selfTestError}
              </div>
            ) : null}
          </article>
        ) : null}
      </section>

      <section className="section" aria-labelledby="connectivity-heading">
        <div className="section-header">
          <h2 id="connectivity-heading">Conectividade Real aos Relays do Domínio B (P2)</h2>
          <p className="section-subtitle">
            O cliente P2P reporta exclusivamente o estado verificado da conexão ativa. Quando
            offline ou sem resposta dos relays autenticados, o painel permanece em modo fail-closed
            com 0 peers verificados.
          </p>
        </div>

        <article className="card" data-testid="connectivity-status-card">
          <div className="card-title-row">
            <h3>Estado da Sessão P2P</h3>
            <span className={`badge ${connectionBadge.className}`} data-testid="connection-state-badge">
              {connectionBadge.label}
            </span>
          </div>

          <ul className="details-list">
            <li>
              <strong>Transporte ativo:</strong>{" "}
              <code>{snapshot.activeTransport}</code> ({formatTransportLabel(snapshot.activeTransport)})
            </li>
            <li>
              <strong>Relay Peer ID autenticado:</strong>{" "}
              <code data-testid="relay-peer-id">{snapshot.relayPeerId ?? "nenhum"}</code>
            </li>
            <li>
              <strong>Endpoint do relay ativo:</strong>{" "}
              <code>{snapshot.relayEndpoint ?? "nenhum"}</code>
            </li>
            <li>
              <strong>Peers verificados:</strong>{" "}
              <code>{snapshot.verifiedPeers}</code>
            </li>
            <li>
              <strong>Última observação:</strong> <code>{snapshot.observedAt}</code>
            </li>
          </ul>

          {snapshot.fallbackReason ? (
            <div className="usf-degraded-alert" role="status" data-testid="connectivity-fallback-reason">
              <div className="usf-degraded-alert-body">
                <strong>Fallback explícito (fail-closed):</strong> {snapshot.fallbackReason}
              </div>
            </div>
          ) : null}

          <div className="not-found-actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={isConnecting || identityLoading}
              onClick={() => void handleConnect()}
              data-testid="connect-p2-relays-btn"
            >
              {isConnecting ? "Conectando aos relays P2..." : "Conectar aos relays P2"}
            </button>{" "}
            <button
              type="button"
              className="btn"
              disabled={snapshot.connectionState === "disconnected"}
              onClick={handleDisconnect}
              data-testid="disconnect-p2-relays-btn"
            >
              Desconectar
            </button>
          </div>
        </article>
      </section>

      <section className="section" aria-labelledby="relays-allowlist-heading">
        <div className="section-header">
          <h2 id="relays-allowlist-heading">Allowlist Explícita de Relays P2 e CSP connect-src</h2>
          <p className="section-subtitle">
            Política CSP canônica compartilhada entre builds estáticos descentralizados (IPFS/DNSLink,
            Arweave/ENS/ArNS) e gateways próprios: somente origens explícitas abaixo são permitidas
            em <code>connect-src</code> (sem wildcards <code>*</code>, sem plaintext e sem relays
            centralizados).
          </p>
        </div>

        <div className="table-wrap" tabIndex={0}>
          <table>
            <thead>
              <tr>
                <th scope="col">Relay</th>
                <th scope="col">Região</th>
                <th scope="col">Endpoint WSS</th>
                <th scope="col">Relay Peer ID (Pin)</th>
              </tr>
            </thead>
            <tbody>
              {ALLOWED_P2_RELAYS.length === 0 ? (
                <tr>
                  <td colSpan={4} data-testid="no-relays-configured-row">
                    Nenhum relay P2 configurado em <code>VITE_ARKHE_P2_RELAYS</code> (modo
                    fail-closed: configure endpoints <code>wss://.../p2p/browser-handshake</code>{" "}
                    com PeerID Ed25519 real).
                  </td>
                </tr>
              ) : (
                ALLOWED_P2_RELAYS.map((relay) => (
                  <tr key={relay.id}>
                    <td>
                      <strong>{relay.label}</strong>
                    </td>
                    <td>
                      <code>{relay.region}</code>
                    </td>
                    <td>
                      <code>{relay.wssUrl}</code>
                    </td>
                    <td>
                      <code>{relay.relayPeerId}</code>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <p className="status-note" data-testid="portable-csp-connect-src">
          Diretiva CSP canônica (<code>{cspPolicy.distributionTargets.join(" · ")}</code>):{" "}
          <code>{cspPolicy.connectSrcDirective}</code>
        </p>
      </section>

      <section
        className="section"
        aria-labelledby="webrtc-oob-sdp-heading"
        data-testid="webrtc-oob-sdp-section"
      >
        <div className="section-header">
          <h2 id="webrtc-oob-sdp-heading">Sinalização WebRTC Direct Out-of-Band (SDP/QR)</h2>
          <p className="section-subtitle">
            Troca direta de envelopes SDP assinados em Ed25519 (<code>arkhe-sdp1:...</code>) sem
            servidor de sinalização centralizado. A verificação fail-closed valida DID, chave
            pública, janela TTL e assinatura sem incrementar <code>verifiedPeers</code> (I-11:
            sinalização OOB verificada não equivale a sessão WebRTC ativa).
          </p>
        </div>

        <div className="card-grid">
          <article className="card">
            <div className="card-title-row">
              <h3>Gerar Oferta SDP Assinada</h3>
              <span className="badge badge-info">Ed25519 · OOB/QR</span>
            </div>
            <p>
              Gera uma oferta WebRTC local assinada pela chave Ed25519 não-extraível persistida em
              IndexedDB e codificada em payload compacto para troca out-of-band ou QR code.
            </p>

            <div className="not-found-actions">
              <button
                type="button"
                className="btn btn-primary"
                disabled={oobOfferGenerating || identityLoading || !identity}
                onClick={() => void handleGenerateOobSdpOffer()}
                data-testid="generate-oob-sdp-offer-btn"
              >
                {oobOfferGenerating
                  ? "Gerando oferta SDP assinada..."
                  : "Gerar oferta SDP assinada (arkhe-sdp1:...)"}
              </button>
              {oobOffer ? (
                <button
                  type="button"
                  className="btn"
                  onClick={() => void handleCopyOobSdpOffer()}
                  data-testid="copy-oob-sdp-offer-btn"
                >
                  Copiar oferta SDP
                </button>
              ) : null}
            </div>

            {oobOfferError ? (
              <div className="api-state-box api-state-error" role="alert">
                {oobOfferError}
              </div>
            ) : null}

            {oobCopyStatus ? (
              <p className="status-note" role="status">
                {oobCopyStatus}
              </p>
            ) : null}

            {oobOffer ? (
              <div className="api-state-box" role="status">
                <ul className="details-list">
                  <li>
                    <strong>Session ID:</strong>{" "}
                    <code data-testid="oob-sdp-offer-session-id">{oobOffer.envelope.sessionId}</code>
                  </li>
                  <li>
                    <strong>DID emissor:</strong>{" "}
                    <code data-testid="oob-sdp-offer-did">{oobOffer.envelope.did}</code>
                  </li>
                  <li>
                    <strong>Expira em (TTL):</strong>{" "}
                    <code data-testid="oob-sdp-offer-expires-at">{oobOffer.envelope.expiresAt}</code>
                  </li>
                  <li>
                    <strong>Payload QR/OOB:</strong>{" "}
                    <code data-testid="oob-sdp-offer-payload">{oobOffer.qrPayload}</code>
                  </li>
                </ul>
              </div>
            ) : null}
          </article>

          <article className="card">
            <div className="card-title-row">
              <h3>Verificar Envelope SDP Remoto</h3>
              <span className="badge badge-ok">FAIL-CLOSED</span>
            </div>
            <form onSubmit={(event) => void handleVerifyOobSdpEnvelope(event)} noValidate>
              <div className="verify-field">
                <label htmlFor="oob-sdp-remote-input">
                  Envelope SDP remoto (<code>arkhe-sdp1:...</code> ou JSON assinado)
                </label>
                <p id="oob-sdp-remote-hint" className="field-hint">
                  Cole um payload <code>arkhe-sdp1:...</code> ou objeto JSON assinado. Payloads
                  inválidos, adulterados ou expirados são rejeitados em modo fail-closed.
                </p>
                <textarea
                  id="oob-sdp-remote-input"
                  data-testid="oob-sdp-remote-input"
                  className="field-textarea"
                  aria-describedby="oob-sdp-remote-hint"
                  aria-invalid={oobVerifyError ? "true" : undefined}
                  value={oobRemoteInput}
                  onChange={(event) => setOobRemoteInput(event.target.value)}
                  placeholder="arkhe-sdp1:..."
                />
              </div>

              <div className="not-found-actions">
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={oobVerifying}
                  data-testid="verify-oob-sdp-btn"
                >
                  {oobVerifying
                    ? "Verificando assinatura Ed25519..."
                    : "Verificar envelope SDP remoto"}
                </button>
              </div>
            </form>

            {oobVerifyError ? (
              <div
                className="api-state-box api-state-error"
                role="alert"
                data-testid="oob-sdp-error"
              >
                {oobVerifyError}
              </div>
            ) : null}

            {oobVerifiedResult ? (
              <div
                className="api-state-box"
                role="status"
                data-testid="oob-sdp-verified-result"
              >
                <ul className="details-list">
                  <li>
                    <strong>Status:</strong> Envelope SDP out-of-band verificado (sem incremento de{" "}
                    <code>verifiedPeers</code> · I-11)
                  </li>
                  <li>
                    <strong>Remote DID:</strong> <code>{oobVerifiedResult.remoteDid}</code>
                  </li>
                  <li>
                    <strong>Remote Peer ID:</strong> <code>{oobVerifiedResult.remotePeerId}</code>
                  </li>
                  <li>
                    <strong>Session ID:</strong>{" "}
                    <code>{oobVerifiedResult.envelope.sessionId}</code>
                  </li>
                  <li>
                    <strong>Verificado em:</strong> <code>{oobVerifiedResult.verifiedAt}</code>
                  </li>
                </ul>
              </div>
            ) : null}
          </article>
        </div>
      </section>

      <section
        className="section"
        aria-labelledby="limitations-heading"
        data-testid="browser-node-limitations"
      >
        <div className="section-header">
          <h2 id="limitations-heading">Limitações Permanentes do Browser Node</h2>
          <p className="section-subtitle">
            Aviso permanente de fronteira arquitetural (I-13 · P2P-AC24 · P2P-AC28): o Browser Node
            opera sob o sandbox do navegador e não substitui um nó nativo de sistema operacional.
          </p>
        </div>

        <div className="card-grid">
          {BROWSER_NODE_LIMITATIONS.map((item) => (
            <article key={item.code} className="card">
              <div className="card-title-row">
                <h3>{item.title}</h3>
                <span className="badge badge-warn">LIMITAÇÃO FIXA</span>
              </div>
              <p>{item.description}</p>
            </article>
          ))}
        </div>
      </section>
    </>
  );
}

export default NetworkPage;
