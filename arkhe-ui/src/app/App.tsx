import { type FormEvent, useCallback, useEffect, useRef, useState } from 'react';
import { Check, Copy } from 'lucide-react';

import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
  Input,
} from '@arkhe/ui';

import {
  inspectGgufModel,
  nativeInspectionAvailable,
  verifyGgufAttestation,
  type InspectionResult,
  type ModelAttestation,
  type ModelAttestationResult,
  type ModelInspection,
} from './gguf-adapter';
import {
  checkForUpdate,
  updaterRuntimeAvailable,
  type UpdateCheck,
  type UpdateInfo,
} from './updater-adapter';
import { loadVerify, type AttestationReport, type VerifyApi } from './verify-adapter';

/** Os quatro estágios do pipeline, na ordem em que o crate os reporta. */
const STAGES = [
  { key: 'sha256', label: 'Digest SHA-256 do payload' },
  { key: 'signature', label: 'Assinatura Ed25519 contra o trust root' },
  { key: 'inclusion', label: 'Inclusão Merkle (RFC 6962)' },
  { key: 'quorum', label: 'Quórum de testemunhas distintas (≥ 2)' },
] as const;

type VerificationMode = 'attestation' | 'model-attestation';

/**
 * O estado do carregamento do WASM. Três estados explícitos em vez de
 * `api | null` + `error | null`: com dois `null` é possível representar
 * "carregado e falhado ao mesmo tempo", que não existe.
 */
type WasmState =
  | { kind: 'loading' }
  | { kind: 'ready'; api: VerifyApi }
  | { kind: 'failed'; message: string };

export function App() {
  const [wasm, setWasm] = useState<WasmState>({ kind: 'loading' });
  const [mode, setMode] = useState<VerificationMode>('attestation');
  const [unifiedModelPath, setUnifiedModelPath] = useState('');
  const [attestationJson, setAttestationJson] = useState('');
  const [trustRootJson, setTrustRootJson] = useState('');
  const [report, setReport] = useState<AttestationReport | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [modelAttestation, setModelAttestation] = useState<ModelAttestationResult | null>(null);
  const [verifyingModel, setVerifyingModel] = useState(false);

  // O núcleo nativo é uma capacidade do ambiente, não um estado que a app
  // controla: pergunta-se uma vez, no primeiro render, e a resposta não muda
  // durante a vida da página.
  const [nativeAvailable] = useState(nativeInspectionAvailable);
  const [modelPath, setModelPath] = useState('');
  const [inspection, setInspection] = useState<InspectionResult | null>(null);
  const [inspecting, setInspecting] = useState(false);

  // O mesmo critério para o updater: é uma capacidade do ambiente. Lido à parte
  // do `nativeAvailable` porque são fronteiras diferentes — o updater é um
  // plugin de terceiros e esta fase só consulta; não descarrega nem instala.
  const [updaterAvailable] = useState(updaterRuntimeAvailable);
  const [updateCheck, setUpdateCheck] = useState<UpdateCheck | null>(null);
  const [checking, setChecking] = useState(false);

  useEffect(() => {
    let cancelled = false;
    loadVerify().then(
      (api) => {
        if (!cancelled) setWasm({ kind: 'ready', api });
      },
      (error: unknown) => {
        if (!cancelled) {
          setWasm({
            kind: 'failed',
            message: error instanceof Error ? error.message : String(error),
          });
        }
      },
    );
    return () => {
      cancelled = true;
    };
  }, []);

  const onSubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();

      if (mode === 'model-attestation') {
        if (
          !nativeAvailable ||
          unifiedModelPath.trim() === '' ||
          attestationJson.trim() === '' ||
          trustRootJson.trim() === '' ||
          verifyingModel
        ) {
          return;
        }
        setVerifyingModel(true);
        verifyGgufAttestation(unifiedModelPath, attestationJson, trustRootJson).then((result) => {
          setModelAttestation(result);
          setVerifyingModel(false);
        });
        return;
      }

      if (wasm.kind !== 'ready') return;
      try {
        setReport(wasm.api.verifyAttestation(attestationJson, trustRootJson));
        setFailure(null);
      } catch (error: unknown) {
        // O crate não lança sobre bytes não confiáveis; o que pode falhar aqui
        // é a interpretação do relatório — e isso é um bug, não um veredito.
        setReport(null);
        setFailure(error instanceof Error ? error.message : String(error));
      }
    },
    [mode, nativeAvailable, unifiedModelPath, attestationJson, trustRootJson, verifyingModel, wasm],
  );

  const canVerify =
    mode === 'attestation'
      ? wasm.kind === 'ready' && attestationJson.trim() !== ''
      : nativeAvailable &&
        unifiedModelPath.trim() !== '' &&
        attestationJson.trim() !== '' &&
        trustRootJson.trim() !== '' &&
        !verifyingModel;

  const primaryBusy = mode === 'attestation' ? wasm.kind === 'loading' : verifyingModel;
  const primaryHint =
    mode === 'attestation'
      ? wasm.kind === 'loading'
        ? 'a carregar o verificador…'
        : null
      : verifyingModel
        ? 'a verificar o modelo e a atestação…'
        : null;

  /**
   * O botão fica desactivado durante o pedido, portanto há no máximo um em voo —
   * e não é preciso correlacionar respostas fora de ordem pelo `path` que o
   * comando ecoa. (O eco continua a valer: mostra *que* ficheiro foi lido.)
   */
  const onInspect = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!nativeAvailable || modelPath.trim() === '' || inspecting) return;

      setInspecting(true);
      // `inspectGgufModel` nunca lança: as três saídas vêm no resultado.
      inspectGgufModel(modelPath).then((result) => {
        setInspection(result);
        setInspecting(false);
      });
    },
    [nativeAvailable, modelPath, inspecting],
  );

  /**
   * A consulta ao plugin de actualização.
   *
   * O botão fica desactivado durante o pedido, portanto há no máximo um em voo —
   * a mesma razão do formulário do modelo acima. E `checkForUpdate` **nunca
   * lança**: as cinco saídas vêm no resultado, incluindo a de "não há runtime
   * Tauri", que é o que um `dist-app` servido no navegador recebe.
   */
  const onCheckUpdate = useCallback(() => {
    if (checking) return;
    setChecking(true);
    checkForUpdate().then((result) => {
      setUpdateCheck(result);
      setChecking(false);
    });
  }, [checking]);

  return (
    <div className="app">
      <header className="app__header">
        <h1 className="app__title">Verificação de atestações</h1>
        <p className="app__lede">
          O veredito é calculado localmente por um módulo WebAssembly derivado do crate{' '}
          <code className="app__code">arkhe-verify-wasm</code> (alvo{' '}
          <code className="app__code">web</code>) ou pelo núcleo nativo Tauri. Nada do que se
          escreve abaixo é enviado a um servidor.
        </p>
        <div className="app__badge-row" role="status" aria-live="polite" aria-atomic="true">
          <WasmStatusBadge state={wasm} />
          <Badge status={nativeAvailable ? 'verified' : 'pending'}>
            {nativeAvailable ? 'núcleo nativo: disponível' : 'núcleo nativo: indisponível'}
          </Badge>
        </div>
      </header>

      <main className="app__main">
      <Card>
        <div className="app-mode__tabs" role="tablist" aria-label="Modo de verificação">
          <button
            id="tab-attestation"
            type="button"
            role="tab"
            className="app-mode__tab"
            aria-selected={mode === 'attestation'}
            onClick={() => setMode('attestation')}
          >
            Atestação
          </button>
          <button
            id="tab-model-attestation"
            type="button"
            role="tab"
            className="app-mode__tab"
            aria-selected={mode === 'model-attestation'}
            disabled={!nativeAvailable}
            aria-describedby={!nativeAvailable ? 'model-attestation-unavailable-note' : undefined}
            onClick={() => {
              if (nativeAvailable) setMode('model-attestation');
            }}
          >
            Modelo GGUF + Atestação
          </button>
        </div>
        {!nativeAvailable && (
          <p id="model-attestation-unavailable-note" className="app-mode__note">
            O modo <strong>Modelo GGUF + Atestação</strong> está indisponível fora do Tauri
            (requer núcleo nativo). A verificação de atestações por WASM continua funcional.
          </p>
        )}
        <form onSubmit={onSubmit} aria-busy={primaryBusy}>
          <CardHeader>
            <CardTitle as="h2">
              {mode === 'attestation' ? 'Atestação e trust root' : 'Modelo GGUF + Atestação'}
            </CardTitle>
            <CardDescription>
              {mode === 'attestation' ? (
                'O JSON da atestação e a lista de chaves públicas em que se confia (array de chaves em hex).'
              ) : (
                <>
                  Lê o modelo GGUF no processo Rust (até 64 MiB) e valida o cabeçalho, a ligação ao
                  payload e os quatro estágios da atestação pelo comando{' '}
                  <code className="app__code">verify_gguf_attestation</code>.
                </>
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="app-form__fields">
            {mode === 'model-attestation' && (
              <div className="app-form__field">
                <label htmlFor="attestation-model-path" className="app-form__label">
                  Caminho do modelo
                </label>
                <Input
                  id="attestation-model-path"
                  name="attestation-model-path"
                  value={unifiedModelPath}
                  onChange={(event) => setUnifiedModelPath(event.target.value)}
                  placeholder="/modelos/arkhe-q4.gguf"
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>
            )}
            <div className="app-form__field">
              <label htmlFor="attestation" className="app-form__label">
                Atestação (JSON)
              </label>
              <Input
                id="attestation"
                name="attestation"
                value={attestationJson}
                onChange={(event) => setAttestationJson(event.target.value)}
                placeholder='{"payload_b64":"…","merkle_root_hex":"…", …}'
                autoComplete="off"
                spellCheck={false}
              />
            </div>
            <div className="app-form__field">
              <label htmlFor="trust-root" className="app-form__label">
                Trust root (JSON)
              </label>
              <Input
                id="trust-root"
                name="trust-root"
                value={trustRootJson}
                onChange={(event) => setTrustRootJson(event.target.value)}
                placeholder='["1f8f…c2","a30b…77"]'
                autoComplete="off"
                spellCheck={false}
              />
            </div>
          </CardContent>
          <CardFooter>
            <Button type="submit" disabled={!canVerify}>
              {mode === 'attestation' ? 'Verificar' : 'Verificar modelo'}
            </Button>
            <span className="app__hint" role="status" aria-live="polite">
              {primaryHint}
            </span>
          </CardFooter>
        </form>
      </Card>

      {mode === 'attestation' && failure !== null && (
        <Card variant="surface" role="alert">
          <CardHeader>
            <CardTitle as="h2">Falha ao verificar</CardTitle>
            <CardDescription>
              Isto não é um veredito: o verificador não chegou a produzir um relatório.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <pre
              className="app-failure__detail"
              tabIndex={0}
              role="region"
              aria-label="Detalhes do erro da verificação"
            >
              {failure}
            </pre>
          </CardContent>
        </Card>
      )}

      {mode === 'attestation' && report !== null && <ReportCard report={report} />}

      {mode === 'model-attestation' && modelAttestation !== null && (
        <ModelAttestationCard result={modelAttestation} />
      )}

      <Card>
        <form onSubmit={onInspect} aria-busy={inspecting}>
          <CardHeader>
            <div className="app-result__heading">
              <CardTitle as="h2">Modelo GGUF — núcleo nativo</CardTitle>
              <Badge status={nativeAvailable ? 'verified' : 'pending'}>
                {nativeAvailable ? 'núcleo nativo: disponível' : 'núcleo nativo: indisponível'}
              </Badge>
            </div>
            <CardDescription>
              Lê o arquivo <em>no processo Rust</em> e devolve o SHA-256 e o cabeçalho dos{' '}
              <strong>mesmos</strong> bytes, pelo comando{' '}
              <code className="app__code">inspect_gguf_model</code>. Os bytes não atravessam o
              IPC — é por isso que esta rota existe ao lado da do WASM.
            </CardDescription>
          </CardHeader>
          <CardContent className="app-form__fields">
            <div className="app-form__field">
              <label htmlFor="model-path" className="app-form__label">
                Caminho do modelo
              </label>
              <Input
                id="model-path"
                name="model-path"
                value={modelPath}
                onChange={(event) => setModelPath(event.target.value)}
                placeholder="C:\modelos\modelo.gguf"
                autoComplete="off"
                spellCheck={false}
              />
            </div>
            {/*
              Degradação honesta: fora do Tauri não há processo nativo. Diz-se o
              que não está disponível e o que continua a funcionar, em vez de
              esconder o formulário ou falhar em silêncio.
            */}
            {!nativeAvailable && (
              <p className="app__hint" role="note">
                Não há processo nativo a atender: esta página está a correr fora do Tauri (no
                navegador), onde não existe acesso ao sistema de ficheiros. A verificação de
                atestações acima continua a funcionar — é WASM. Para inspeccionar um modelo,
                correr <code className="app__code">npm run tauri:dev</code>.
              </p>
            )}
          </CardContent>
          <CardFooter>
            <Button
              type="submit"
              disabled={!nativeAvailable || modelPath.trim() === '' || inspecting}
            >
              Inspecionar
            </Button>
            <span className="app__hint" role="status" aria-live="polite">
              {inspecting ? 'a ler o arquivo…' : null}
            </span>
          </CardFooter>
        </form>
      </Card>

      {inspection !== null && <InspectionCard result={inspection} />}

      <Card>
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">Actualizações da aplicação</CardTitle>
            <Badge status={updaterAvailable ? 'verified' : 'pending'}>
              {updaterAvailable ? 'runtime: disponível' : 'runtime: indisponível'}
            </Badge>
          </div>
          <CardDescription>
            Resolve a referência de release publicada em hashtree e diz se há versão mais recente
            para esta plataforma, pelo comando{' '}
            <code className="app__code">plugin:hashtree-updater|check</code>. Este controlo{' '}
            <strong>só lê o manifesto</strong>: não descarrega nem substitui nada.
          </CardDescription>
        </CardHeader>
        {/*
          O botão continua activo fora do Tauri, ao contrário do de inspecção.
          É deliberado: se estivesse desactivado, o estado "indisponível fora do
          Tauri" nunca seria mostrado — e é um dos desfechos que a interface tem
          de saber dizer. Carregar aqui é o que o torna observável no navegador.
        */}
        {!updaterAvailable && (
          <CardContent>
            <p className="app__hint" role="note">
              Não há processo nativo a atender o IPC: esta página está a correr fora do Tauri (no
              navegador), onde não existe o runtime que fala com os relays. O botão funciona na
              mesma e diz isso mesmo — não é um erro de rede nem um "não há novidade". Para
              consultar a sério, correr <code className="app__code">npm run tauri:dev</code>.
            </p>
          </CardContent>
        )}
        <CardFooter>
          <Button onClick={onCheckUpdate} disabled={checking} aria-busy={checking}>
            Procurar actualizações
          </Button>
          <span className="app__hint" role="status" aria-live="polite">
            {checking ? 'a ler o manifesto publicado…' : null}
          </span>
        </CardFooter>
      </Card>

      {updateCheck !== null && <UpdateResultCard result={updateCheck} />}
      </main>
    </div>
  );
}

function WasmStatusBadge({ state }: { state: WasmState }) {
  if (state.kind === 'loading') {
    return <Badge status="pending">verificador WASM: a carregar</Badge>;
  }
  if (state.kind === 'failed') {
    return <Badge status="error">verificador WASM: indisponível</Badge>;
  }
  return <Badge status="verified">verificador WASM: pronto</Badge>;
}

const VERDICTS = {
  verified: { status: 'verified', label: 'Verificada' },
  partial: { status: 'partial', label: 'Parcial' },
  error: { status: 'error', label: 'Rejeitada' },
} as const;

function ReportCard({ report }: { report: AttestationReport }) {
  const failed = STAGES.filter((stage) => !report[stage.key]).length;
  const verdict =
    report.ok ? VERDICTS.verified : failed === STAGES.length ? VERDICTS.error : VERDICTS.partial;

  return (
    <Card role="status" aria-live="polite">
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">Resultado</CardTitle>
          {/* O texto do badge carrega o significado; a cor só reforça. */}
          <Badge status={verdict.status}>{verdict.label}</Badge>
        </div>
        <CardDescription>
          {report.ok
            ? 'Os quatro estágios do pipeline concordam.'
            : `${failed} de ${STAGES.length} estágios falharam.`}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <ul className="app-result__stages">
          {STAGES.map((stage) => {
            const passed = report[stage.key];
            return (
              <li key={stage.key} className="app-result__stage">
                <span className="app-result__stage-label">{stage.label}</span>
                <Badge status={passed ? 'verified' : 'error'}>
                  {passed ? 'confere' : 'falha'}
                </Badge>
              </li>
            );
          })}
        </ul>
      </CardContent>
      {report.error !== null && (
        <CardFooter>
          <p className="app-result__cause">
            <span className="app-result__cause-term">Causa: </span>
            {report.error}
          </p>
        </CardFooter>
      )}
    </Card>
  );
}

/**
 * O resultado de uma inspecção nativa — os três casos do [`InspectionResult`].
 *
 * `unavailable` não devia ser alcançável (o botão está desactivado quando não há
 * runtime), mas está tratado por inteiro de propósito: um caso por omissão numa
 * união é exactamente o sítio onde um estado impossível se torna um ecrã em
 * branco. Aqui, se acontecer, diz-se o que aconteceu — e diz-se que **não** é
 * uma falha de leitura, porque não é.
 */
function InspectionCard({ result }: { result: InspectionResult }) {
  if (result.kind === 'unavailable') {
    return (
      <Card variant="surface" role="status">
        <CardHeader>
          <CardTitle as="h2">Inspecção indisponível</CardTitle>
          <CardDescription>
            O pedido foi feito sem um runtime Tauri, portanto não houve processo nativo que
            pudesse ler o arquivo. Isto não é um erro de leitura nem um veredito sobre o
            modelo.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (result.kind === 'failed') {
    return (
      <Card variant="surface" role="alert">
        <CardHeader>
          <CardTitle as="h2">Inspecção não produziu resultado</CardTitle>
          <CardDescription>
            Isto não é um veredito sobre o modelo: o comando não chegou a devolver uma
            inspecção.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <pre
            className="app-failure__detail"
            tabIndex={0}
            role="region"
            aria-label="Detalhes do erro da inspecção"
          >
            {result.message}
          </pre>
        </CardContent>
      </Card>
    );
  }

  return <InspectionReportCard inspection={result.inspection} />;
}

/** `null` é "o byte não estava lá", não zero — e escreve-se assim. */
function ausenteOu(value: number | null): string {
  return value === null ? 'ausente' : String(value);
}

function CopyDigestButton({ digest, label }: { digest: string; label: string }) {
  const [copyState, setCopyState] = useState<'idle' | 'copied' | 'error'>('idle');
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) clearTimeout(timerRef.current);
    };
  }, []);

  const onCopy = useCallback(() => {
    const scheduleReset = () => {
      if (timerRef.current !== null) clearTimeout(timerRef.current);
      timerRef.current = setTimeout(() => {
        setCopyState('idle');
        timerRef.current = null;
      }, 2000);
    };

    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
      setCopyState('error');
      scheduleReset();
      return;
    }

    navigator.clipboard.writeText(digest).then(
      () => {
        setCopyState('copied');
        scheduleReset();
      },
      () => {
        setCopyState('error');
        scheduleReset();
      },
    );
  }, [digest]);

  const statusText =
    copyState === 'copied'
      ? `${label} copiado para a área de transferência.`
      : copyState === 'error'
        ? `Não foi possível copiar ${label.toLowerCase()}.`
        : '';

  return (
    <span className="app-copy">
      <Button
        type="button"
        variant="secondary"
        size="sm"
        onClick={onCopy}
        aria-label={`Copiar ${label}`}
      >
        {copyState === 'copied' ? (
          <Check size={14} aria-hidden="true" />
        ) : (
          <Copy size={14} aria-hidden="true" />
        )}
        <span>{copyState === 'copied' ? 'Copiado' : 'Copiar'}</span>
      </Button>
      <span className="app-copy__status" role="status" aria-live="polite">
        {statusText}
      </span>
    </span>
  );
}

function ModelAttestationCard({ result }: { result: ModelAttestationResult }) {
  if (result.kind === 'unavailable') {
    return (
      <Card variant="surface" role="status">
        <CardHeader>
          <CardTitle as="h2">Verificação de modelo indisponível</CardTitle>
          <CardDescription>
            O pedido foi feito sem um runtime Tauri, portanto não houve processo nativo para ler o
            modelo no disco. Isto não é um veredito sobre o modelo nem sobre a atestação.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (result.kind === 'failed') {
    return (
      <Card variant="surface" role="alert">
        <CardHeader>
          <CardTitle as="h2">Verificação não produziu resultado</CardTitle>
          <CardDescription>
            Isto não é um veredito sobre o modelo: o comando não chegou a devolver um relatório de
            atestação.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <pre
            className="app-failure__detail"
            tabIndex={0}
            role="region"
            aria-label="Detalhes do erro da verificação do modelo"
          >
            {result.message}
          </pre>
        </CardContent>
      </Card>
    );
  }

  return <ModelAttestationReportCard report={result.report} />;
}

function ModelAttestationReportCard({ report }: { report: ModelAttestation }) {
  const { header, attestation } = report;
  const linkOk = report.link?.ok === true;
  const checks = [
    header.ok,
    linkOk,
    report.payload_is_model,
    attestation.sha256,
    attestation.signature,
    attestation.inclusion,
    attestation.quorum,
  ];
  const passedCount = checks.filter(Boolean).length;
  const verdict = report.ok
    ? VERDICTS.verified
    : passedCount === 0
      ? VERDICTS.error
      : VERDICTS.partial;

  const showDeclaredDigest =
    report.declared_payload_digest_hex !== null &&
    report.declared_payload_digest_hex !== report.model_digest_hex;

  return (
    <Card role="status" aria-live="polite">
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">Verificação do modelo e atestação</CardTitle>
          <Badge status={verdict.status}>{verdict.label}</Badge>
        </div>
        <CardDescription>
          Lido de <code className="app__code">{report.path}</code> —{' '}
          {report.ok
            ? 'todos os controlos concordam.'
            : `${checks.length - passedCount} de ${checks.length} controlos falharam.`}
        </CardDescription>
      </CardHeader>
      <CardContent className="app-report__sections">
        <section className="app-report__section" aria-labelledby="section-gguf-header">
          <h3 id="section-gguf-header" className="app-report__section-title">
            Cabeçalho GGUF
          </h3>
          <dl className="app-inspect__facts app-report__group">
            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">Digest SHA-256 do modelo</dt>
              <dd className="app-inspect__fact-value app-digest">
                <code className="app-digest__code">{report.model_digest_hex}</code>
                <CopyDigestButton
                  digest={report.model_digest_hex}
                  label="Digest SHA-256 do modelo"
                />
              </dd>
            </div>
            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">Bytes entregues ao parser</dt>
              <dd className="app-inspect__fact-value">{report.bytes}</dd>
            </div>
            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">Magic GGUF</dt>
              <dd className="app-inspect__fact-value">
                <Badge status={header.magic_ok ? 'verified' : 'error'}>
                  {header.magic_ok ? 'confere' : 'não confere'}
                </Badge>
              </dd>
            </div>
            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">Versão declarada</dt>
              <dd className="app-inspect__fact-value">{ausenteOu(header.version)}</dd>
            </div>
            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">Tensores</dt>
              <dd className="app-inspect__fact-value">{ausenteOu(header.tensor_count)}</dd>
            </div>
            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">Pares chave-valor</dt>
              <dd className="app-inspect__fact-value">{ausenteOu(header.metadata_kv_count)}</dd>
            </div>
          </dl>
        </section>

        <section className="app-report__section" aria-labelledby="section-model-link">
          <h3 id="section-model-link" className="app-report__section-title">
            Ligação modelo ↔ atestação
          </h3>
          <div className="app-report__group">
            <ul className="app-result__stages">
              <li className="app-result__stage">
                <span className="app-result__stage-label">
                  Digest do modelo coincide com a atestação
                </span>
                <Badge status={linkOk ? 'verified' : 'error'}>{linkOk ? 'confere' : 'falha'}</Badge>
              </li>
              <li className="app-result__stage">
                <span className="app-result__stage-label">
                  Identidade exacta dos bytes do payload
                </span>
                <Badge status={report.payload_is_model ? 'verified' : 'error'}>
                  {report.payload_is_model ? 'confere' : 'falha'}
                </Badge>
              </li>
            </ul>
            {showDeclaredDigest && report.declared_payload_digest_hex !== null && (
              <dl className="app-inspect__facts app-report__declared">
                <div className="app-inspect__fact">
                  <dt className="app-inspect__fact-term">Digest declarado na atestação</dt>
                  <dd className="app-inspect__fact-value app-digest">
                    <code className="app-digest__code">{report.declared_payload_digest_hex}</code>
                    <CopyDigestButton
                      digest={report.declared_payload_digest_hex}
                      label="Digest declarado na atestação"
                    />
                  </dd>
                </div>
              </dl>
            )}
          </div>
        </section>

        <section className="app-report__section" aria-labelledby="section-attestation-pipeline">
          <h3 id="section-attestation-pipeline" className="app-report__section-title">
            Pipeline da atestação
          </h3>
          <ul className="app-result__stages app-report__group">
            {STAGES.map((stage) => {
              const passed = attestation[stage.key];
              return (
                <li key={stage.key} className="app-result__stage">
                  <span className="app-result__stage-label">{stage.label}</span>
                  <Badge status={passed ? 'verified' : 'error'}>
                    {passed ? 'confere' : 'falha'}
                  </Badge>
                </li>
              );
            })}
          </ul>
        </section>
      </CardContent>
      {report.error !== null && (
        <CardFooter>
          <p className="app-result__cause">
            <span className="app-result__cause-term">Causa: </span>
            {report.error}
          </p>
        </CardFooter>
      )}
    </Card>
  );
}

/**
 * O relatório, com os quatro factos **separados**.
 *
 * O digest e o cabeçalho aparecem lado a lado mesmo quando um deles falha: um
 * ficheiro truncado tem um digest perfeitamente calculável e um cabeçalho que
 * não interpreta, e esconder o digest por causa do cabeçalho esconderia o único
 * dado que existe.
 */
function InspectionReportCard({ inspection }: { inspection: ModelInspection }) {
  const { header } = inspection;

  return (
    <Card role="status" aria-live="polite">
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">Inspecção do modelo</CardTitle>
          <Badge status={header.ok ? 'verified' : 'error'}>
            {header.ok ? 'cabeçalho GGUF válido' : 'cabeçalho recusado'}
          </Badge>
        </div>
        <CardDescription>
          Lido de <code className="app__code">{inspection.path}</code>
        </CardDescription>
      </CardHeader>
      <CardContent>
        <dl className="app-inspect__facts">
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Digest SHA-256 do modelo</dt>
            <dd className="app-inspect__fact-value app-digest">
              <code className="app-digest__code">{inspection.digest_hex}</code>
              <CopyDigestButton
                digest={inspection.digest_hex}
                label="Digest SHA-256 do modelo"
              />
            </dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Bytes entregues ao parser</dt>
            <dd className="app-inspect__fact-value">{inspection.bytes}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Magic `GGUF`</dt>
            <dd className="app-inspect__fact-value">
              {header.magic_ok ? 'confere' : 'não confere'}
            </dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Versão declarada</dt>
            <dd className="app-inspect__fact-value">{ausenteOu(header.version)}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Tensores</dt>
            <dd className="app-inspect__fact-value">{ausenteOu(header.tensor_count)}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Pares chave-valor</dt>
            <dd className="app-inspect__fact-value">{ausenteOu(header.metadata_kv_count)}</dd>
          </div>
        </dl>
      </CardContent>
      {header.error !== null && (
        <CardFooter>
          <p className="app-result__cause">
            <span className="app-result__cause-term">Causa: </span>
            {header.error}
          </p>
        </CardFooter>
      )}
    </Card>
  );
}

/**
 * O resultado da consulta de actualizações — os cinco casos do
 * [`UpdateCheck`](./updater-adapter.ts), cada um com o **seu próprio** texto.
 *
 * A separação que importa é entre `failed` e os dois "não há novidade"
 * (`current` e `no-release`). Com os relays a não responder, o `check()`
 * rejeita; apresentar isso como "está actualizado" seria trocar "não consegui
 * perguntar" por "confirmei que não há nada" — a única resposta que este ecrã
 * não pode dar. Os cartões de erro usam `role="alert"` e os restantes
 * `role="status"`, como os outros resultados da app.
 *
 * `no-release` tem cartão próprio por uma segunda razão, mais fina: o plugin
 * devolve `Ok(None)` tanto para "nada publicado" como para "nenhum asset serve
 * este alvo", e o README dele recomenda tratá-lo como "sem novidade" e ficar
 * calado — bom conselho para um banner automático, insuficiente para uma
 * consulta que o utilizador pediu. Aqui diz-se o que se sabe: não houve nada
 * aplicável, e portanto não houve comparação de versões nenhuma.
 */
function UpdateResultCard({ result }: { result: UpdateCheck }) {
  if (result.kind === 'failed') {
    return (
      <Card variant="surface" role="alert">
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">Não foi possível consultar</CardTitle>
            {/*
              O badge diz "falha na consulta" e não "erro de rede": o mesmo
              caminho de rejeição transporta causas que não são de rede — o
              plugin responde `AssetNotFound` ("no update asset matched target
              …") quando o manifesto não tem asset para esta plataforma, e isso
              não é um problema de rede. A causa vem em texto e é mostrada
              abaixo, como veio. Com os relays em baixo — o estado de hoje — a
              mensagem é de rede, e é o caso que este cartão mostra na prática.
            */}
            <Badge status="error">falha na consulta</Badge>
          </div>
          <CardDescription>
            Isto <strong>não</strong> é "não há novidade": a consulta não chegou a produzir um
            veredito. A causa está abaixo, no texto que o plugin devolveu — hoje é a resolução da
            árvore de releases, que nenhum dos relays responde.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <pre
            className="app-failure__detail"
            tabIndex={0}
            role="region"
            aria-label="Detalhes do erro da actualização"
          >
            {result.message}
          </pre>
        </CardContent>
      </Card>
    );
  }

  if (result.kind === 'unavailable') {
    return (
      <Card variant="surface" role="status">
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">Consulta indisponível</CardTitle>
            <Badge status="pending">fora do Tauri</Badge>
          </div>
          <CardDescription>
            O pedido foi feito sem runtime Tauri, portanto não houve processo nativo que pudesse
            falar com os relays. Isto não é um erro de rede nem um "não há novidade" — é uma
            consulta que <strong>não foi feita</strong>. A verificação de atestações acima continua
            a funcionar: é WASM.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (result.kind === 'no-release') {
    return (
      <Card variant="surface" role="status">
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">Nada publicado</CardTitle>
            <Badge status="pending">sem release</Badge>
          </div>
          <CardDescription>
            O plugin não encontrou release nem manifesto no caminho declarado — é o que responde
            quando ainda não se publicou nada. Deliberadamente distinto de "já actualizado": aqui
            não houve comparação de versões nenhuma, e portanto não há nada a afirmar sobre estar
            ou não em dia. (Um manifesto que exista mas não tenha asset para esta plataforma{' '}
            <strong>não</strong> cai aqui: chega como falha, com a causa em texto.)
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  const available = result.kind === 'available';

  return (
    <Card role="status" aria-live="polite">
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">{available ? 'Actualização disponível' : 'Sem novidade'}</CardTitle>
          {/*
            `partial` para "há actualização" não é um veredito de verificação — é
            o estado de atenção da paleta. O texto é que carrega o significado
            (WCAG 2.2 SC 1.4.1), como nos outros badges.
          */}
          <Badge status={available ? 'partial' : 'verified'}>
            {available ? `versão ${result.update.version}` : 'já actualizado'}
          </Badge>
        </div>
        <CardDescription>{updateSummary(result.update, available)}</CardDescription>
      </CardHeader>
      <CardContent>
        {/* A mesma lista termo/valor da inspecção: aqui os valores longos são
            nomes de asset, que têm de poder quebrar em vez de empurrar o termo
            para fora do cartão. */}
        <dl className="app-inspect__facts">
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Versão em execução</dt>
            <dd className="app-inspect__fact-value">{result.update.currentVersion}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Versão publicada</dt>
            <dd className="app-inspect__fact-value">{result.update.version}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Asset seleccionado</dt>
            <dd className="app-inspect__fact-value">{result.update.assetName}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Tipo</dt>
            <dd className="app-inspect__fact-value">{result.update.assetKind}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Publicado em</dt>
            <dd className="app-inspect__fact-value">
              {result.update.publishedAt ?? 'não declarado'}
            </dd>
          </div>
        </dl>
      </CardContent>
      {result.update.notes !== null && (
        <CardFooter>
          <p className="app-result__cause">
            <span className="app-result__cause-term">Notas: </span>
            {result.update.notes}
          </p>
        </CardFooter>
      )}
    </Card>
  );
}

/**
 * A frase de estado, com os números dentro.
 *
 * "Não é mais recente" e não "é mais antiga": as duas versões podem ser iguais
 * (o caso normal) ou a publicada pode ser anterior — um rollback. Uma frase que
 * só admitisse a igualdade estaria a mentir num dos dois casos.
 */
function updateSummary(update: UpdateInfo, available: boolean): string {
  return available
    ? `Corre a ${update.currentVersion}; está publicado ${update.version}, que é mais recente.`
    : `Corre a ${update.currentVersion}; a versão publicada (${update.version}) não é mais recente.`;
}
