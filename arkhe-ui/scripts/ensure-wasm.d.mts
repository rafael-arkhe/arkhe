export interface PrebuiltManifest {
  tag?: string;
  tarballUrl?: string;
  tarballSha256?: string;
  checksumsUrl?: string;
  checksumsSha256?: string;
  wasmBindgenVersion?: string;
}

export interface ToolchainManifest {
  wasmBindgenVersion?: string;
  wasmBindgenCli?: {
    version?: string;
    artifacts?: Record<string, { url?: string; sha256?: string }>;
  };
  binaryen?: {
    version?: string;
    archive?: string;
    sha256?: string;
  };
  wasmArtifact?: {
    crate?: string;
    version?: string;
    tag?: string;
    archive?: string;
    url?: string;
    sha256?: string;
    maxWasmBytes?: number;
    wasmBytes?: number;
    files?: Record<string, string>;
  };
  [key: string]: unknown;
}

export interface InstallPrebuiltOptions {
  manifest?: PrebuiltManifest;
  manifestPath?: string;
  pkgDir?: string;
  fetchImpl?: typeof fetch;
  logger?: Pick<Console, 'log' | 'warn' | 'error'>;
}

export const DEFAULT_MANIFEST_PATH: string;
export const DEFAULT_TOOLCHAIN_MANIFEST_PATH: string;
export const WORKSPACE_DIST_DIR: string;
export const REQUIRED_OUTPUTS: readonly string[];
export const WASM_RELEASE_PROFILE: string;
export const WASM_OPT_FLAGS: readonly string[];

export function sha256Hex(buffer: Uint8Array | string): string;
export function digestsEqual(a: string, b: string): boolean;
export function verifySha256(
  buffer: Uint8Array | string,
  expectedHex: string,
  label?: string,
): string;
export function parseSha256Sums(content: string): Map<string, string>;
export function loadPrebuiltManifest(manifestPath?: string): PrebuiltManifest;
export function loadToolchainManifest(manifestPath?: string): ToolchainManifest;
export function resolveMaxWasmBytes(manifest: ToolchainManifest): number;
export function assertWasmSizeWithinBudget(
  actualBytes: number,
  maxWasmBytes: number,
  label?: string,
): number;
export function isWorkspaceDistUpToDate(pkgDir?: string): boolean;
export function installPrebuiltWasm(options?: InstallPrebuiltOptions): Promise<{
  mode: string;
  tag: string;
  tarballSha256: string;
  files: Record<string, string>;
}>;
