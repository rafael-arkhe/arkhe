export interface TarEntry {
  name: string;
  content: Buffer;
}

export function createDeterministicTar(entries: TarEntry[]): Buffer;
export function createDeterministicTarGz(entries: TarEntry[]): Buffer;
