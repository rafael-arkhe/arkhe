/**
 * Leitura e classificação local de ficheiros de verificação no navegador.
 *
 * Tudo corre localmente sobre `File.text()` — sem pedidos de rede e antes de
 * qualquer chamada ao módulo WASM. Rejeita pacotes `.ovb` (ZIP/CBOR, ainda não
 * suportados no verificador do navegador), ficheiros acima de 5 MB e JSON
 * malformado ou de forma desconhecida.
 */

export const MAX_FILE_BYTES = 5 * 1024 * 1024;

export type ClassifiedRole = 'attestation' | 'trust-root' | 'bundle';

export interface AttachedFileMeta {
  id: string;
  name: string;
  size: number;
  role: ClassifiedRole;
}

export interface IntakeResult {
  attestationJson?: string;
  trustRootJson?: string;
  attached: AttachedFileMeta[];
  errors: string[];
}

export type ClassifiedJson =
  | { kind: 'attestation'; attestationJson: string }
  | { kind: 'trust-root'; trustRootJson: string }
  | { kind: 'bundle'; attestationJson: string; trustRootJson: string }
  | { kind: 'unknown' };

const ATTESTATION_KEYS = [
  'payload_b64',
  'payload_sha256_hex',
  'merkle_root_hex',
  'merkle_proof_hex',
  'signer_public_key_hex',
  'signature_hex',
] as const;

const TRUST_ROOT_BUNDLE_KEYS = [
  'trust_root',
  'trustRoot',
  'trust_roots',
  'trusted_keys',
] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function isAttestationObject(value: unknown): value is Record<string, unknown> {
  if (!isRecord(value)) return false;
  return ATTESTATION_KEYS.some((key) => key in value);
}

/** Formata o tamanho do ficheiro em KB ou MB para apresentação compacta. */
export function formatFileSize(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  const kb = Math.max(0.1, bytes / 1024);
  return `${kb.toFixed(1)} KB`;
}

/** Rótulo em português europeu para o badge de classificação do ficheiro. */
export function roleLabel(role: ClassifiedRole): string {
  switch (role) {
    case 'attestation':
      return 'Atestação';
    case 'trust-root':
      return 'Trust root';
    case 'bundle':
      return 'Atestação + Trust root';
  }
}

/** Classifica um valor JSON já analisado pela sua forma estrutural. */
export function classifyParsedJson(parsed: unknown, rawText: string): ClassifiedJson {
  if (isStringArray(parsed)) {
    return {
      kind: 'trust-root',
      trustRootJson: rawText.trim(),
    };
  }

  if (isRecord(parsed)) {
    // Objecto combinado contendo atestação e trust root no mesmo ficheiro.
    const nestedAttestation = parsed.attestation;
    if (isAttestationObject(nestedAttestation)) {
      for (const key of TRUST_ROOT_BUNDLE_KEYS) {
        const candidate = parsed[key];
        if (isStringArray(candidate)) {
          return {
            kind: 'bundle',
            attestationJson: JSON.stringify(nestedAttestation, null, 2),
            trustRootJson: JSON.stringify(candidate, null, 2),
          };
        }
      }
    }

    if (isAttestationObject(parsed)) {
      return {
        kind: 'attestation',
        attestationJson: rawText.trim(),
      };
    }
  }

  return { kind: 'unknown' };
}

function isZipSignature(text: string): boolean {
  return text.startsWith('PK\u0003\u0004') || text.startsWith('PK\u0005\u0006');
}

/**
 * Lê e classifica localmente uma lista de ficheiros soltos ou seleccionados.
 * Ficheiros válidos são aceites mesmo quando outro ficheiro no mesmo lote é
 * rejeitado; todos os erros são devolvidos em português europeu.
 */
export async function parseIntakeFiles(files: readonly File[]): Promise<IntakeResult> {
  const result: IntakeResult = {
    attached: [],
    errors: [],
  };

  for (const file of files) {
    const lowerName = file.name.toLowerCase();

    if (lowerName.endsWith('.ovb')) {
      result.errors.push(
        `Ficheiro "${file.name}": os pacotes .ovb ainda não são suportados no verificador do navegador. Carregue os ficheiros .json de atestação e trust root.`,
      );
      continue;
    }

    if (file.size > MAX_FILE_BYTES) {
      result.errors.push(
        `Ficheiro "${file.name}" excede o limite de 5 MB (${formatFileSize(file.size)}).`,
      );
      continue;
    }

    let rawText: string;
    try {
      rawText = await file.text();
    } catch {
      result.errors.push(`Não foi possível ler o ficheiro "${file.name}".`);
      continue;
    }

    if (isZipSignature(rawText)) {
      result.errors.push(
        `Ficheiro "${file.name}": arquivos ZIP/.ovb ainda não são suportados no verificador do navegador. Carregue os ficheiros .json de atestação e trust root.`,
      );
      continue;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      result.errors.push(
        `Ficheiro "${file.name}" não contém JSON válido. Verifique a sintaxe e tente novamente.`,
      );
      continue;
    }

    const classified = classifyParsedJson(parsed, rawText);
    if (classified.kind === 'unknown') {
      result.errors.push(
        `Ficheiro "${file.name}" não corresponde a uma atestação nem a um trust root JSON reconhecido.`,
      );
      continue;
    }

    const meta: AttachedFileMeta = {
      id: `${classified.kind}:${file.name}:${file.size}`,
      name: file.name,
      size: file.size,
      role: classified.kind,
    };

    if (classified.kind === 'attestation') {
      result.attestationJson = classified.attestationJson;
    } else if (classified.kind === 'trust-root') {
      result.trustRootJson = classified.trustRootJson;
    } else {
      result.attestationJson = classified.attestationJson;
      result.trustRootJson = classified.trustRootJson;
    }

    result.attached.push(meta);
  }

  return result;
}
