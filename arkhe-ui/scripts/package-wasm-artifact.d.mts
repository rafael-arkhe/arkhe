export interface PackageWasmArtifactOptions {
  inDir?: string;
  outDir?: string;
  version?: string;
  gitCommit?: string;
  wasmBindgenVersion?: string;
  tag?: string;
  repo?: string;
}

export function packageWasmArtifact(options?: PackageWasmArtifactOptions): {
  tarballPath: string;
  tarballSha256: string;
  checksumsPath: string;
  checksumsSha256: string;
  manifestPath: string;
  manifest: Record<string, unknown>;
};
