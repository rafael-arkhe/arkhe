import { useState } from "react";
import type {
  ArkheChainGate,
  ArkheChainResponse,
  ArkheGateStatus,
  ArkheMilestone,
  ArkheStatusResponse,
} from "../../lib/contracts";
import { GATE_LABELS } from "../data/snapshot";
import type { BackendHydrationState } from "./EcosystemPanel";

const FILTER_OPTIONS: Array<{ value: "all" | ArkheGateStatus; label: string }> = [
  { value: "all", label: "Todos" },
  { value: "logged", label: "Registrado" },
  { value: "partial", label: "Parcial" },
  { value: "pending", label: "Pendente" },
  { value: "open", label: "Aberto" },
  { value: "scaffold", label: "Scaffold" },
];

export interface VerificationPanelProps {
  gates?: ArkheChainGate[];
  chainData?: ArkheChainResponse | null;
  statusData?: ArkheStatusResponse | null;
  milestones?: ArkheMilestone[] | null;
  sourceState?: BackendHydrationState;
  errorMessage?: string | null;
  onRetry?: () => void;
}

export function VerificationPanel({
  gates,
  chainData = null,
  statusData = null,
  milestones = null,
  sourceState = "unavailable",
  errorMessage = null,
  onRetry,
}: VerificationPanelProps = {}) {
  const [gateFilter, setGateFilter] = useState<"all" | ArkheGateStatus>("all");

  const resolvedGates: ArkheChainGate[] = gates ?? chainData?.spec?.gates ?? [];
  const agiChecklist = chainData?.spec?.agiChecklist ?? statusData?.arkheChain?.agiChecklist ?? null;
  const rattleM1A = chainData?.spec?.rattleM1A ?? statusData?.arkheChain?.rattleM1A ?? null;
  const agievm = chainData?.spec?.agievm ?? null;
  const chainSpec = chainData?.spec ?? null;
  const devnetRpc = statusData?.arkheChain?.devnetRpc ?? null;

  const visibleGates =
    gateFilter === "all"
      ? resolvedGates
      : resolvedGates.filter((gate) => gate.status === gateFilter);

  const isDegradedOrUnavailable =
    sourceState === "degraded" ||
    sourceState === "unavailable" ||
    statusData?.status === "degraded";

  return (
    <section className="section" aria-labelledby="verification-heading">
      <div className="section-header">
        <h2 id="verification-heading">Estado de Verificação &amp; Gates de Release</h2>
        <p className="section-subtitle">
          {sourceState === "live"
            ? "Reportagem autoritativa hidratada do backend sem maquiagem de gates pendentes."
            : sourceState === "loading"
              ? "Consultando /api/chain e /api/status no backend..."
              : "Backend degradado ou indisponível: dados estáticos não são exibidos como estado vivo."}
        </p>
      </div>

      {sourceState === "loading" && (
        <div className="usf-degraded-alert" role="status" aria-live="polite">
          <div className="usf-degraded-alert-body">
            <strong>Consultando backend:</strong> Verificando resposta JSON autoritativa de{" "}
            <code>GET /api/chain</code> e <code>GET /api/status</code>.
          </div>
          {onRetry && (
            <button type="button" className="btn" disabled>
              Consultando...
            </button>
          )}
        </div>
      )}

      {isDegradedOrUnavailable && (
        <div className="usf-degraded-alert" role="alert">
          <div className="usf-degraded-alert-body">
            <strong>
              {sourceState === "unavailable" ? "Backend UNAVAILABLE:" : "Estado DEGRADED:"}
            </strong>{" "}
            {errorMessage ??
              (statusData?.status === "degraded"
                ? "GET /api/status reportou status: degraded (RPC Solana Devnet inacessível ou modo skipLive)."
                : "Não foi possível obter resposta JSON autoritativa de /api/chain ou /api/status.")}
          </div>
          {onRetry && (
            <button type="button" className="btn" onClick={onRetry}>
              Tentar novamente
            </button>
          )}
        </div>
      )}

      <div className="card-grid section-block">
        <article className="card">
          <div className="card-title-row">
            <h3>Checklist AGI Verificável</h3>
            <span className={`badge ${agiChecklist ? "badge-ok" : "badge-error"}`}>
              {agiChecklist
                ? `${agiChecklist.passed}/${agiChecklist.total} (${agiChecklist.percentage})`
                : sourceState === "loading"
                  ? "Consultando..."
                  : "UNAVAILABLE"}
            </span>
          </div>
          {agiChecklist ? (
            <>
              <p>
                O-06: <strong>{agiChecklist.o06Status}</strong> · freeze_gate:{" "}
                <strong>{agiChecklist.freezeGate}</strong>
              </p>
              {chainSpec && (
                <div className="meta-row">
                  <span>
                    {chainSpec.repository}@{chainSpec.commit}
                  </span>
                  <span>PR #{chainSpec.latestPr}</span>
                </div>
              )}
            </>
          ) : (
            <p>
              Sem confirmação autoritativa do backend (<code>GET /api/chain</code> /{" "}
              <code>GET /api/status</code>).
            </p>
          )}
        </article>

        <article className="card">
          <div className="card-title-row">
            <h3>Rattle M1-A</h3>
            <span className={`badge ${rattleM1A ? "badge-warn" : "badge-error"}`}>
              {rattleM1A
                ? `${rattleM1A.status} / ${rattleM1A.execution}`
                : sourceState === "loading"
                  ? "Consultando..."
                  : "UNAVAILABLE"}
            </span>
          </div>
          <p>
            Gate mantido explicitamente aberto até execução empírica reproduzível, seguindo
            disciplina epistêmica fail-closed.
          </p>
        </article>

        <article className="card">
          <div className="card-title-row">
            <h3>RPC Devnet &amp; AGIEVM</h3>
            <span
              className={`badge ${
                devnetRpc?.reachable
                  ? "badge-ok"
                  : devnetRpc
                    ? "badge-warn"
                    : agievm
                      ? "badge-info"
                      : "badge-error"
              }`}
            >
              {devnetRpc
                ? devnetRpc.reachable
                  ? "AVAILABLE"
                  : "DEGRADED"
                : agievm
                  ? agievm.status
                  : sourceState === "loading"
                    ? "Consultando..."
                    : "UNAVAILABLE"}
            </span>
          </div>
          {agievm ? (
            <p>
              Roteamento PQC via <code>{agievm.pqcRouter}</code> +{" "}
              <code>{agievm.pqcAdapter}</code>.
              {devnetRpc && (
                <>
                  {" "}
                  RPC Devnet: <code>{devnetRpc.mode}</code> (
                  {devnetRpc.reachable ? "acessível" : "inacessível"}).
                </>
              )}
            </p>
          ) : devnetRpc ? (
            <p>
              Sonda <code>GET /api/status</code>: rede <code>{devnetRpc.network}</code> em modo{" "}
              <code>{devnetRpc.mode}</code> ({devnetRpc.reachable ? "acessível" : "inacessível"}).
            </p>
          ) : (
            <p>
              Sem telemetria ao vivo de <code>GET /api/chain</code> ou <code>GET /api/status</code>.
            </p>
          )}
        </article>
      </div>

      <div className="filter-bar" role="group" aria-label="Filtrar gates por estado">
        {FILTER_OPTIONS.map((option) => (
          <button
            key={option.value}
            type="button"
            className="btn"
            aria-pressed={gateFilter === option.value}
            onClick={() => setGateFilter(option.value)}
          >
            {option.label}
          </button>
        ))}
      </div>

      <p role="status" aria-live="polite" className="section-subtitle status-count">
        Exibindo {visibleGates.length} de {resolvedGates.length} gates de release.
      </p>

      <div className="table-wrap section-block">
        <table>
          <thead>
            <tr>
              <th scope="col">Gate</th>
              <th scope="col">Estado</th>
              <th scope="col">Resumo</th>
              <th scope="col">Referência</th>
            </tr>
          </thead>
          <tbody>
            {visibleGates.length === 0 ? (
              <tr role="status">
                <td colSpan={4}>
                  {resolvedGates.length === 0
                    ? "Nenhum gate hidratado do backend no momento. "
                    : "Nenhum gate corresponde ao filtro selecionado. "}
                  <button
                    type="button"
                    className="btn"
                    onClick={() => setGateFilter("all")}
                  >
                    Limpar filtro
                  </button>
                </td>
              </tr>
            ) : (
              visibleGates.map((gate) => (
                <tr key={gate.id}>
                  <td>
                    <strong>{gate.name}</strong>
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        gate.status === "logged"
                          ? "badge-ok"
                          : gate.status === "pending"
                            ? "badge-warn"
                            : "badge-info"
                      }`}
                    >
                      {GATE_LABELS[gate.status]}
                    </span>
                  </td>
                  <td>{gate.summary}</td>
                  <td>
                    <code>{gate.evidenceRef}</code>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {Array.isArray(milestones) && milestones.length > 0 && (
        <details className="details-box">
          <summary>Marcos recentes hidratados do backend</summary>
          <ul className="details-list">
            {milestones.map((milestone) => (
              <li key={milestone.id}>
                <strong>{milestone.repo}</strong> ({milestone.ref}): {milestone.title}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
