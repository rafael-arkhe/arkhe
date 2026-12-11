import {
  type ChangeEvent,
  type DragEvent,
  type FormEvent,
  useCallback,
  useEffect,
  useRef,
  useState,
} from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  FileJson,
  FolderOpen,
  ShieldCheck,
  Upload,
  XCircle,
} from 'lucide-react';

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
  Textarea,
} from '@arkhe/ui';

import {
  inspectGgufModel,
  nativeInspectionAvailable,
  pickGgufModelFile,
  verifyModelAttestation,
  type GgufAttestationReport,
  type InspectionResult,
  type ModelAttestationResult,
  type ModelInspection,
} from './gguf-adapter';
import { SAMPLE_ATTESTATION_JSON, SAMPLE_TRUST_ROOT_JSON } from './sample-fixture';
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

/**
 * O estado do carregamento do WASM. Três estados explícitos em vez de
 * `api | null` + `error | null`: com dois `null` é possível representar
 * "carregado e falhado ao mesmo tempo", que não existe.
 */
type WasmState =
  | { kind: 'loading' }
  | { kind: 'ready'; api: VerifyApi }
  | { kind: 'failed'; message: string };

/**
 * Mensagem de recurso quando `loadVerify()` rejeita sem texto utilizável
 * (por exemplo, `new Error('')` ou `undefined`). Mantém a região de erro
 * legível e nunca vazia.
 */
const WASM_ERROR_FALLBACK = 'Erro desconhecido ao carregar o verificador WASM.';

function formatWasmLoadError(error: unknown): string {
  const raw =
    error instanceof Error
      ? error.message
      : typeof error === 'string'
        ? error
        : error == null
          ? ''
          : String(error);
  const trimmed = raw.trim();
  return trimmed === '' ? WASM_ERROR_FALLBACK : trimmed;
}

function readFileAsText(file: File): Promise<string> {
  if (typeof file.text === 'function') {
    return file.text();
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : '');
    reader.onerror = () => reject(reader.error ?? new Error('falha ao ler o ficheiro'));
    reader.readAsText(file);
  });
}

export function App() {
  const [wasm, setWasm] = useState<WasmState>({ kind: 'loading' });
  const [wasmAttempt, setWasmAttempt] = useState(0);
  const [attestationJson, setAttestationJson] = useState('');
  const [trustRootJson, setTrustRootJson] = useState('');
  const [report, setReport] = useState<AttestationReport | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [draggingField, setDraggingField] = useState<'attestation' | 'trust-root' | null>(null);

  const attestationFileRef = useRef<HTMLInputElement>(null);
  const trustRootFileRef = useRef<HTMLInputElement>(null);

  // O núcleo nativo é uma capacidade do ambiente, não um estado que a app
  // controla: pergunta-se uma vez, no primeiro render, e a resposta não muda
  // durante a vida da página.
  const [nativeAvailable] = useState(nativeInspectionAvailable);
  const [modelPath, setModelPath] = useState('');
  const [picking, setPicking] = useState(false);
  const [pickError, setPickError] = useState<string | null>(null);
  const [inspection, setInspection] = useState<InspectionResult | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const [modelAttestation, setModelAttestation] = useState<ModelAttestationResult | null>(null);
  const [verifyingModel, setVerifyingModel] = useState(false);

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
            message: formatWasmLoadError(error),
          });
        }
      },
    );
    return () => {
      cancelled = true;
    };
  }, [wasmAttempt]);

  const onRetryWasm = useCallback(() => {
    if (wasm.kind === 'loading') return;
    setWasm({ kind: 'loading' });
    setWasmAttempt((attempt) => attempt + 1);
  }, [wasm.kind]);

  const onSubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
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
    [wasm, attestationJson, trustRootJson],
  );

  const canVerify = wasm.kind === 'ready' && attestationJson.trim() !== '';

  const onLoadSample = useCallback(() => {
    setAttestationJson(SAMPLE_ATTESTATION_JSON);
    setTrustRootJson(SAMPLE_TRUST_ROOT_JSON);
    setReport(null);
    setFailure(null);
  }, []);

  const loadJsonFileIntoField = useCallback(
    (field: 'attestation' | 'trust-root', file: File | undefined) => {
      if (!file) return;
      readFileAsText(file).then(
        (text) => {
          if (field === 'attestation') {
            setAttestationJson(text);
          } else {
            setTrustRootJson(text);
          }
          setFailure(null);
        },
        (error: unknown) => {
          setFailure(error instanceof Error ? error.message : String(error));
        },
      );
    },
    [],
  );

  const onJsonFileChange = useCallback(
    (field: 'attestation' | 'trust-root') => (event: ChangeEvent<HTMLInputElement>) => {
      const file = event.target.files?.[0];
      loadJsonFileIntoField(field, file);
      event.target.value = '';
    },
    [loadJsonFileIntoField],
  );

  const onJsonDragOver = useCallback(
    (field: 'attestation' | 'trust-root') => (event: DragEvent<HTMLDivElement>) => {
      event.preventDefault();
      setDraggingField(field);
    },
    [],
  );

  const onJsonDragLeave = useCallback((event: DragEvent<HTMLDivElement>) => {
    if (!event.currentTarget.contains(event.relatedTarget as Node | null)) {
      setDraggingField(null);
    }
  }, []);

  const onJsonDrop = useCallback(
    (field: 'attestation' | 'trust-root') => (event: DragEvent<HTMLDivElement>) => {
      event.preventDefault();
      setDraggingField(null);
      const file = event.dataTransfer?.files?.[0];
      loadJsonFileIntoField(field, file);
    },
    [loadJsonFileIntoField],
  );

  const onPickModelFile = useCallback(() => {
    if (!nativeAvailable || inspecting || picking) return;
    setPicking(true);
    setPickError(null);
    pickGgufModelFile().then((result) => {
      setPicking(false);
      if (result.kind === 'selected') {
        setModelPath(result.path);
      } else if (result.kind === 'failed') {
        setPickError(result.message);
      }
    });
  }, [nativeAvailable, inspecting, picking]);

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
      setModelAttestation(null);
      // `inspectGgufModel` nunca lança: as três saídas vêm no resultado.
      inspectGgufModel(modelPath).then((result) => {
        setInspection(result);
        setInspecting(false);
      });
    },
    [nativeAvailable, modelPath, inspecting],
  );

  const onVerifyModelAttestation = useCallback(
    (path: string) => {
      if (!nativeAvailable || verifyingModel || attestationJson.trim() === '') return;
      setVerifyingModel(true);
      verifyModelAttestation(path, attestationJson, trustRootJson).then((result) => {
        setModelAttestation(result);
        setVerifyingModel(false);
      });
    },
    [nativeAvailable, verifyingModel, attestationJson, trustRootJson],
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
          <code className="app__code">web</code>). Nada do que se escreve abaixo é enviado a um
          servidor.
        </p>
        <div className="app__badge-row" role="status" aria-live="polite" aria-atomic="true">
          <WasmStatusBadge state={wasm} />
        </div>
      </header>

      <main className="app__main">
      {wasm.kind === 'failed' && (
        <Card variant="surface" role="alert">
          <CardHeader>
            <CardTitle as="h2">Falha ao carregar o verificador WASM</CardTitle>
            <CardDescription>
              A verificação de atestações está bloqueada até o módulo WebAssembly carregar.
              Verifique a ligação ou o suporte a WebAssembly e tente novamente.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <pre
              className="app-failure__detail"
              tabIndex={0}
              role="region"
              aria-label="Detalhes do erro: verificador WASM"
            >
              {wasm.message}
            </pre>
          </CardContent>
          <CardFooter>
            <Button onClick={onRetryWasm}>Tentar novamente</Button>
          </CardFooter>
        </Card>
      )}

      <Card>
        <form onSubmit={onSubmit} aria-busy={wasm.kind === 'loading'}>
          <CardHeader>
            <div className="app-result__heading">
              <CardTitle as="h2">Atestação e trust root</CardTitle>
              <Button variant="secondary" size="sm" onClick={onLoadSample}>
                <FileJson size={15} aria-hidden="true" />
                Carregar exemplo
              </Button>
            </div>
            <CardDescription>
              O JSON da atestação e a lista de chaves públicas em que se confia (array de chaves em
              hex). Cole JSON multilinha, carregue ficheiros <code className="app__code">.json</code>{' '}
              ou largue-os sobre cada campo.
            </CardDescription>
          </CardHeader>
          <CardContent className="app-form__fields">
            <div
              className="app-form__field app-form__dropzone"
              data-dragging={draggingField === 'attestation' ? 'true' : undefined}
              onDragOver={onJsonDragOver('attestation')}
              onDragLeave={onJsonDragLeave}
              onDrop={onJsonDrop('attestation')}
            >
              <div className="app-form__label-row">
                <label htmlFor="attestation" className="app-form__label">
                  Atestação (JSON)
                </label>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => attestationFileRef.current?.click()}
                >
                  <Upload size={14} aria-hidden="true" />
                  Carregar .json
                </Button>
                <input
                  ref={attestationFileRef}
                  type="file"
                  accept=".json,application/json"
                  className="app-form__file-input"
                  aria-hidden="true"
                  tabIndex={-1}
                  onChange={onJsonFileChange('attestation')}
                />
              </div>
              <Textarea
                id="attestation"
                name="attestation"
                rows={5}
                className="app-form__textarea"
                value={attestationJson}
                onChange={(event) => setAttestationJson(event.target.value)}
                placeholder={'{\n  "payload_b64": "…",\n  "merkle_root_hex": "…"\n}'}
                autoComplete="off"
                spellCheck={false}
              />
            </div>
            <div
              className="app-form__field app-form__dropzone"
              data-dragging={draggingField === 'trust-root' ? 'true' : undefined}
              onDragOver={onJsonDragOver('trust-root')}
              onDragLeave={onJsonDragLeave}
              onDrop={onJsonDrop('trust-root')}
            >
              <div className="app-form__label-row">
                <label htmlFor="trust-root" className="app-form__label">
                  Trust root (JSON)
                </label>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => trustRootFileRef.current?.click()}
                >
                  <Upload size={14} aria-hidden="true" />
                  Carregar .json
                </Button>
                <input
                  ref={trustRootFileRef}
                  type="file"
                  accept=".json,application/json"
                  className="app-form__file-input"
                  aria-hidden="true"
                  tabIndex={-1}
                  onChange={onJsonFileChange('trust-root')}
                />
              </div>
              <Textarea
                id="trust-root"
                name="trust-root"
                rows={3}
                className="app-form__textarea"
                value={trustRootJson}
                onChange={(event) => setTrustRootJson(event.target.value)}
                placeholder={'[\n  "1f8f…c2",\n  "a30b…77"\n]'}
                autoComplete="off"
                spellCheck={false}
              />
            </div>
          </CardContent>
          <CardFooter>
            <Button type="submit" disabled={!canVerify}>
              Verificar
            </Button>
            <span className="app__hint" role="status" aria-live="polite">
              {wasm.kind === 'loading' ? 'a carregar o verificador…' : null}
            </span>
          </CardFooter>
        </form>
      </Card>

      {failure !== null && (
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
              aria-label="Detalhes do erro: verificação"
            >
              {failure}
            </pre>
          </CardContent>
        </Card>
      )}

      {report !== null && <ReportCard report={report} />}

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
              <div className="app-form__path-row">
                <Input
                  id="model-path"
                  name="model-path"
                  value={modelPath}
                  onChange={(event) => setModelPath(event.target.value)}
                  placeholder="/modelos/modelo.gguf"
                  autoComplete="off"
                  spellCheck={false}
                />
                <Button
                  variant="secondary"
                  onClick={onPickModelFile}
                  disabled={!nativeAvailable || inspecting || picking}
                >
                  <FolderOpen size={16} aria-hidden="true" />
                  Selecionar ficheiro
                </Button>
              </div>
              {pickError !== null && (
                <p className="app-result__cause" role="alert">
                  <span className="app-result__cause-term">Erro ao seleccionar ficheiro: </span>
                  {pickError}
                </p>
              )}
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

      {inspection !== null && (
        <InspectionCard
          result={inspection}
          nativeAvailable={nativeAvailable}
          hasAttestation={attestationJson.trim() !== ''}
          verifyingModel={verifyingModel}
          modelAttestation={modelAttestation}
          onVerifyModel={onVerifyModelAttestation}
        />
      )}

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
interface InspectionCardProps {
  result: InspectionResult;
  nativeAvailable: boolean;
  hasAttestation: boolean;
  verifyingModel: boolean;
  modelAttestation: ModelAttestationResult | null;
  onVerifyModel: (path: string) => void;
}

function InspectionCard({
  result,
  nativeAvailable,
  hasAttestation,
  verifyingModel,
  modelAttestation,
  onVerifyModel,
}: InspectionCardProps) {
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
            aria-label="Detalhes do erro: inspecção"
          >
            {result.message}
          </pre>
        </CardContent>
      </Card>
    );
  }

  return (
    <InspectionReportCard
      inspection={result.inspection}
      nativeAvailable={nativeAvailable}
      hasAttestation={hasAttestation}
      verifyingModel={verifyingModel}
      modelAttestation={modelAttestation}
      onVerifyModel={onVerifyModel}
    />
  );
}

/** `null` é "o byte não estava lá", não zero — e escreve-se assim. */
function ausenteOu(value: number | null): string {
  return value === null ? 'ausente' : String(value);
}

interface InspectionReportCardProps {
  inspection: ModelInspection;
  nativeAvailable: boolean;
  hasAttestation: boolean;
  verifyingModel: boolean;
  modelAttestation: ModelAttestationResult | null;
  onVerifyModel: (path: string) => void;
}

/**
 * O relatório, com os quatro factos **separados**.
 *
 * O digest e o cabeçalho aparecem lado a lado mesmo quando um deles falha: um
 * ficheiro truncado tem um digest perfeitamente calculável e um cabeçalho que
 * não interpreta, e esconder o digest por causa do cabeçalho esconderia o único
 * dado que existe.
 */
function InspectionReportCard({
  inspection,
  nativeAvailable,
  hasAttestation,
  verifyingModel,
  modelAttestation,
  onVerifyModel,
}: InspectionReportCardProps) {
  const { header } = inspection;
  const [copied, setCopied] = useState(false);
  const [copyAnnouncement, setCopyAnnouncement] = useState('');
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    setCopied(false);
    setCopyAnnouncement('');
    return () => {
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, [inspection.digest_hex]);

  const onCopyDigest = useCallback(() => {
    if (copyTimerRef.current !== null) {
      clearTimeout(copyTimerRef.current);
    }
    const clipboard = navigator.clipboard;
    if (!clipboard || typeof clipboard.writeText !== 'function') {
      setCopyAnnouncement('Não foi possível copiar o digest SHA-256.');
      return;
    }
    clipboard.writeText(inspection.digest_hex).then(
      () => {
        setCopied(true);
        setCopyAnnouncement('Digest SHA-256 copiado para a área de transferência.');
        copyTimerRef.current = setTimeout(() => {
          setCopied(false);
          copyTimerRef.current = null;
        }, 1800);
      },
      () => {
        setCopied(false);
        setCopyAnnouncement('Não foi possível copiar o digest SHA-256.');
      },
    );
  }, [inspection.digest_hex]);

  const canVerifyModel = nativeAvailable && hasAttestation && !verifyingModel;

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
            <dd className="app-inspect__fact-value">
              <div className="app-inspect__digest-row">
                <code className="app-inspect__digest-code">{inspection.digest_hex}</code>
                <Button variant="secondary" size="sm" onClick={onCopyDigest}>
                  {copied ? (
                    <Check size={14} aria-hidden="true" />
                  ) : (
                    <Copy size={14} aria-hidden="true" />
                  )}
                  {copied ? 'Copiado' : 'Copiar'}
                </Button>
                <span className="app__sr-only" role="status" aria-live="polite">
                  {copyAnnouncement}
                </span>
              </div>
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
      <CardFooter className="app-inspect__footer">
        {header.error !== null && (
          <p className="app-result__cause">
            <span className="app-result__cause-term">Causa: </span>
            {header.error}
          </p>
        )}
        <div className="app-inspect__actions">
          <Button
            onClick={() => onVerifyModel(inspection.path)}
            disabled={!canVerifyModel}
            aria-busy={verifyingModel}
          >
            <ShieldCheck size={16} aria-hidden="true" />
            Verificar atestação deste modelo
          </Button>
          {verifyingModel && (
            <span className="app-result__cause" role="status" aria-live="polite">
              a verificar ligação modelo-atestação…
            </span>
          )}
          {!verifyingModel && !hasAttestation && (
            <span className="app-result__cause">
              Preencha a atestação acima para verificar a ligação deste modelo.
            </span>
          )}
        </div>
        {modelAttestation !== null && (
          <LinkedModelAttestationSummary result={modelAttestation} />
        )}
      </CardFooter>
    </Card>
  );
}

function LinkedModelAttestationSummary({ result }: { result: ModelAttestationResult }) {
  if (result.kind === 'unavailable') {
    return (
      <div className="app-linked" role="status" aria-live="polite">
        <p className="app-result__cause">
          A verificação ligada modelo-atestação requer o runtime Tauri.
        </p>
      </div>
    );
  }

  if (result.kind === 'failed') {
    return (
      <div className="app-linked" data-status="error" role="alert">
        <p className="app-result__cause">
          <span className="app-result__cause-term">Falha ao verificar ligação do modelo: </span>
        </p>
        <pre
          className="app-failure__detail"
          tabIndex={0}
          role="region"
          aria-label="Detalhes do erro: ligação do modelo"
        >
          {result.message}
        </pre>
      </div>
    );
  }

  return <LinkedModelReportView report={result.report} />;
}

function LinkedModelReportView({ report }: { report: GgufAttestationReport }) {
  const linkOk = report.link?.ok === true;
  const passedStages = STAGES.filter((stage) => report.attestation[stage.key]).length;

  const checks = [
    { key: 'header', label: 'Cabeçalho GGUF', ok: report.header.ok },
    { key: 'link', label: 'Digest SHA-256', ok: linkOk },
    { key: 'bytes', label: 'Identidade dos bytes', ok: report.payload_is_model },
    {
      key: 'pipeline',
      label: `Pipeline (${passedStages}/${STAGES.length} estágios)`,
      ok: report.attestation.ok,
    },
  ];

  return (
    <div
      className="app-linked"
      data-status={report.ok ? 'verified' : 'error'}
      role="status"
      aria-live="polite"
    >
      <div className="app-linked__summary">
        <span className="app-linked__verdict">
          {report.ok ? (
            <CheckCircle2 size={16} aria-hidden="true" />
          ) : (
            <XCircle size={16} aria-hidden="true" />
          )}
          Ligação modelo-atestação: {report.ok ? 'Verificada' : 'Rejeitada'}
        </span>
        <ul className="app-linked__checks">
          {checks.map((check) => (
            <li key={check.key} className="app-linked__check" data-ok={check.ok ? 'true' : 'false'}>
              {check.ok ? (
                <CheckCircle2 size={14} aria-hidden="true" />
              ) : (
                <XCircle size={14} aria-hidden="true" />
              )}
              <span>{check.label}</span>
            </li>
          ))}
        </ul>
      </div>
      <ul className="app-linked__stages">
        {STAGES.map((stage) => {
          const passed = report.attestation[stage.key];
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
      {report.error !== null && (
        <p className="app-result__cause">
          <span className="app-result__cause-term">Causa: </span>
          {report.error}
        </p>
      )}
    </div>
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
            aria-label="Detalhes do erro: actualizações"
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
