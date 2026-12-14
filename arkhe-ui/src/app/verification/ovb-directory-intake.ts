/**
 * Recursive directory traversal and multi-file intake for `.ovb` bundles.
 *
 * Mirrors `collect_ovb_paths` in `arkhe-cli` (`crates/arkhe-cli/src/main.rs`):
 * - Filters directory entries to `.ovb` files (case-insensitive)
 * - Preserves normalized relative paths sorted deterministically
 * - Enforces bounded depth (default 8) and file count (default 200) to avoid UI stalls
 * - Falls back cleanly when `webkitGetAsEntry` / `webkitdirectory` are unavailable
 */

export const MAX_TRAVERSAL_DEPTH = 8;
export const MAX_TRAVERSAL_FILES = 200;

export interface DiscoveredOvbFile {
  /** Relative path within the dropped/selected folder (or file name for flat uploads). */
  path: string;
  file: File;
}

export interface DirectoryTraversalOptions {
  /** Maximum recursion depth for nested directories (default: 8). */
  maxDepth?: number;
  /** Maximum number of `.ovb` files to collect (default: 200). */
  maxFiles?: number;
}

export interface DirectoryTraversalResult {
  files: DiscoveredOvbFile[];
  /** Common top-level directory name when all discovered files come from a folder, or null. */
  rootName: string | null;
  /** True when the intake came from a folder drop or folder selection. */
  isDirectoryIntake: boolean;
  /** Number of non-`.ovb` files ignored during traversal. */
  ignoredNonOvbCount: number;
  /** True if traversal skipped subdirectories deeper than `maxDepth`. */
  truncatedByDepth: boolean;
  /** True if traversal stopped collecting files after reaching `maxFiles`. */
  truncatedByCount: boolean;
  /** True if `webkitGetAsEntry` was unavailable and flat `dataTransfer.files` fallback was used. */
  usedFallback: boolean;
}

/** Minimal FileSystemEntry-compatible shape returned by `DataTransferItem.webkitGetAsEntry()`. */
export interface FileSystemEntryLike {
  readonly isFile: boolean;
  readonly isDirectory: boolean;
  readonly name: string;
  readonly fullPath?: string;
}

export interface FileSystemFileEntryLike extends FileSystemEntryLike {
  readonly isFile: true;
  readonly isDirectory: false;
  file(
    successCallback: (file: File) => void,
    errorCallback?: (error: DOMException | Error) => void,
  ): void;
}

export interface FileSystemDirectoryReaderLike {
  readEntries(
    successCallback: (entries: FileSystemEntryLike[]) => void,
    errorCallback?: (error: DOMException | Error) => void,
  ): void;
}

export interface FileSystemDirectoryEntryLike extends FileSystemEntryLike {
  readonly isFile: false;
  readonly isDirectory: true;
  createReader(): FileSystemDirectoryReaderLike;
}

export interface DataTransferItemWithEntry {
  kind?: string;
  webkitGetAsEntry?: () => FileSystemEntryLike | null;
  getAsFile?: () => File | null;
}

export interface DataTransferLike {
  readonly files?: FileList | readonly File[] | null;
  readonly items?: ArrayLike<DataTransferItemWithEntry> | null;
}

function isOvbFilename(name: string): boolean {
  return name.trim().toLowerCase().endsWith('.ovb');
}

function normalizeRelativePath(raw: string): string {
  return raw
    .replace(/\\/g, '/')
    .replace(/^\/+/, '')
    .replace(/^\.\//, '')
    .replace(/\/{2,}/g, '/');
}

function extractCommonRootName(paths: readonly string[]): string | null {
  if (paths.length === 0) return null;
  let root: string | null = null;
  for (const p of paths) {
    const slashIdx = p.indexOf('/');
    if (slashIdx <= 0) return null;
    const segment = p.slice(0, slashIdx);
    if (root === null) {
      root = segment;
    } else if (root !== segment) {
      return null;
    }
  }
  return root;
}

/**
 * Checks whether the current browser supports `<input type="file" webkitdirectory>`.
 */
export function supportsDirectorySelection(): boolean {
  if (typeof document === 'undefined') return false;
  try {
    const input = document.createElement('input');
    return 'webkitdirectory' in input;
  } catch {
    return false;
  }
}

/**
 * Checks whether `DataTransferItem.prototype.webkitGetAsEntry` is supported.
 */
export function supportsDirectoryDrop(): boolean {
  if (typeof DataTransferItem === 'undefined') return false;
  return typeof DataTransferItem.prototype.webkitGetAsEntry === 'function';
}

function readAllDirectoryEntries(
  reader: FileSystemDirectoryReaderLike,
): Promise<FileSystemEntryLike[]> {
  return new Promise((resolve, reject) => {
    const all: FileSystemEntryLike[] = [];
    const readBatch = () => {
      reader.readEntries(
        (batch) => {
          if (batch.length === 0) {
            resolve(all);
            return;
          }
          all.push(...batch);
          readBatch();
        },
        (error) => {
          reject(error instanceof Error ? error : new Error(String(error)));
        },
      );
    };
    readBatch();
  });
}

function readFileFromEntry(entry: FileSystemFileEntryLike): Promise<File> {
  return new Promise((resolve, reject) => {
    entry.file(
      (file) => resolve(file),
      (error) => reject(error instanceof Error ? error : new Error(String(error))),
    );
  });
}

/**
 * Collects `.ovb` files from a `FileList` or `File[]` (from `<input type="file">`
 * with `multiple` or `webkitdirectory`, or from flat drag-and-drop fallback).
 */
export function collectOvbFromFileList(
  fileList: FileList | readonly File[] | null | undefined,
  options: DirectoryTraversalOptions & { isDirectorySelection?: boolean } = {},
): DirectoryTraversalResult {
  const maxFiles = Math.max(1, options.maxFiles ?? MAX_TRAVERSAL_FILES);
  const maxDepth = Math.max(1, options.maxDepth ?? MAX_TRAVERSAL_DEPTH);
  const rawFiles = fileList ? Array.from(fileList) : [];

  const hasRelativePaths = rawFiles.some((f) => {
    const rel = (f as File & { webkitRelativePath?: string }).webkitRelativePath;
    return typeof rel === 'string' && rel.includes('/');
  });
  const isDirectoryIntake = Boolean(options.isDirectorySelection) || hasRelativePaths;

  // Single non-directory file upload preserves `.ovb` / `.zip` direct selection compatibility.
  if (!isDirectoryIntake && rawFiles.length === 1) {
    const single = rawFiles[0];
    return {
      files: [{ path: normalizeRelativePath(single.name), file: single }],
      rootName: null,
      isDirectoryIntake: false,
      ignoredNonOvbCount: 0,
      truncatedByDepth: false,
      truncatedByCount: false,
      usedFallback: false,
    };
  }

  const discovered: DiscoveredOvbFile[] = [];
  let ignoredNonOvbCount = 0;
  let truncatedByDepth = false;
  let truncatedByCount = false;

  const orderedRaw = isDirectoryIntake
    ? [...rawFiles].sort((a, b) => {
        const pathA = normalizeRelativePath(
          (a as File & { webkitRelativePath?: string }).webkitRelativePath || a.name,
        );
        const pathB = normalizeRelativePath(
          (b as File & { webkitRelativePath?: string }).webkitRelativePath || b.name,
        );
        return pathA.localeCompare(pathB);
      })
    : rawFiles;

  for (const file of orderedRaw) {
    const relRaw = (file as File & { webkitRelativePath?: string }).webkitRelativePath;
    const relPath = normalizeRelativePath(relRaw && relRaw.length > 0 ? relRaw : file.name);
    const depth = relPath.split('/').length - 1;

    if (isDirectoryIntake && depth > maxDepth) {
      truncatedByDepth = true;
      continue;
    }

    if (!isOvbFilename(file.name)) {
      ignoredNonOvbCount += 1;
      continue;
    }

    if (discovered.length >= maxFiles) {
      truncatedByCount = true;
      continue;
    }

    discovered.push({ path: relPath, file });
  }

  const rootName = isDirectoryIntake
    ? extractCommonRootName(discovered.map((item) => item.path))
    : null;

  return {
    files: discovered,
    rootName,
    isDirectoryIntake,
    ignoredNonOvbCount,
    truncatedByDepth,
    truncatedByCount,
    usedFallback: false,
  };
}

/**
 * Collects `.ovb` files from a drag-and-drop `DataTransfer`.
 *
 * Uses `DataTransferItem.webkitGetAsEntry()` for recursive folder traversal when
 * available, enforcing `maxDepth` and `maxFiles`. Falls back cleanly to flat
 * `dataTransfer.files` when `webkitGetAsEntry` is unavailable.
 */
export async function collectOvbFromDataTransfer(
  dataTransfer: DataTransferLike | null | undefined,
  options: DirectoryTraversalOptions = {},
): Promise<DirectoryTraversalResult> {
  const maxDepth = Math.max(1, options.maxDepth ?? MAX_TRAVERSAL_DEPTH);
  const maxFiles = Math.max(1, options.maxFiles ?? MAX_TRAVERSAL_FILES);

  if (!dataTransfer) {
    return {
      files: [],
      rootName: null,
      isDirectoryIntake: false,
      ignoredNonOvbCount: 0,
      truncatedByDepth: false,
      truncatedByCount: false,
      usedFallback: false,
    };
  }

  const items = dataTransfer.items ? Array.from(dataTransfer.items) : [];
  const canUseEntries =
    items.length > 0 && items.some((item) => typeof item.webkitGetAsEntry === 'function');

  if (!canUseEntries) {
    const fallback = collectOvbFromFileList(dataTransfer.files, { maxDepth, maxFiles });
    return {
      ...fallback,
      usedFallback: true,
    };
  }

  const rootEntries: FileSystemEntryLike[] = [];
  for (const item of items) {
    if (item.kind && item.kind !== 'file') continue;
    const entry = item.webkitGetAsEntry?.();
    if (entry) {
      rootEntries.push(entry);
    }
  }

  if (rootEntries.length === 0) {
    const fallback = collectOvbFromFileList(dataTransfer.files, { maxDepth, maxFiles });
    return {
      ...fallback,
      usedFallback: true,
    };
  }

  const anyDirectory = rootEntries.some((entry) => entry.isDirectory);
  const discovered: DiscoveredOvbFile[] = [];
  let ignoredNonOvbCount = 0;
  let truncatedByDepth = false;
  let truncatedByCount = false;

  const walkEntry = async (
    entry: FileSystemEntryLike,
    parentPath: string,
    depth: number,
  ): Promise<void> => {
    const currentPath = normalizeRelativePath(
      parentPath ? `${parentPath}/${entry.name}` : entry.name,
    );

    if (entry.isDirectory) {
      if (depth >= maxDepth) {
        truncatedByDepth = true;
        return;
      }
      const dirEntry = entry as FileSystemDirectoryEntryLike;
      const children = await readAllDirectoryEntries(dirEntry.createReader());
      children.sort((a, b) => a.name.localeCompare(b.name));
      for (const child of children) {
        if (discovered.length >= maxFiles && !child.isDirectory) {
          if (isOvbFilename(child.name)) {
            truncatedByCount = true;
          }
          continue;
        }
        await walkEntry(child, currentPath, depth + 1);
      }
      return;
    }

    if (entry.isFile) {
      const allowAnySingleFile = !anyDirectory && rootEntries.length === 1;
      if (!allowAnySingleFile && !isOvbFilename(entry.name)) {
        ignoredNonOvbCount += 1;
        return;
      }
      if (discovered.length >= maxFiles) {
        truncatedByCount = true;
        return;
      }
      const fileEntry = entry as FileSystemFileEntryLike;
      const file = await readFileFromEntry(fileEntry);
      discovered.push({ path: currentPath, file });
    }
  };

  rootEntries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of rootEntries) {
    await walkEntry(entry, '', 0);
  }

  if (anyDirectory) {
    discovered.sort((a, b) => a.path.localeCompare(b.path));
  }

  const rootName = anyDirectory
    ? (extractCommonRootName(discovered.map((item) => item.path)) ??
      (rootEntries.length === 1 && rootEntries[0].isDirectory ? rootEntries[0].name : null))
    : null;

  return {
    files: discovered,
    rootName,
    isDirectoryIntake: anyDirectory,
    ignoredNonOvbCount,
    truncatedByDepth,
    truncatedByCount,
    usedFallback: false,
  };
}
