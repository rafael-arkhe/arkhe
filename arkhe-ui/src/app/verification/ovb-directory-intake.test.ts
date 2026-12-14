import { describe, expect, it } from 'vitest';

import {
  collectOvbFromDataTransfer,
  collectOvbFromFileList,
  type DataTransferLike,
  type FileSystemDirectoryEntryLike,
  type FileSystemEntryLike,
  type FileSystemFileEntryLike,
} from './ovb-directory-intake';

function makeFileEntry(
  name: string,
  bytes: Uint8Array<ArrayBuffer> = new Uint8Array([1, 2, 3]),
): FileSystemFileEntryLike {
  const file = new File([Uint8Array.from(bytes)], name, { type: 'application/octet-stream' });
  return {
    isFile: true,
    isDirectory: false,
    name,
    file: (onSuccess) => onSuccess(file),
  };
}

function makeDirectoryEntry(
  name: string,
  children: FileSystemEntryLike[],
  chunkSize = 2,
): FileSystemDirectoryEntryLike {
  return {
    isFile: false,
    isDirectory: true,
    name,
    createReader: () => {
      let offset = 0;
      return {
        readEntries: (onSuccess) => {
          if (offset >= children.length) {
            onSuccess([]);
            return;
          }
          const slice = children.slice(offset, offset + chunkSize);
          offset += slice.length;
          onSuccess(slice);
        },
      };
    },
  };
}

describe('ovb-directory-intake', () => {
  it('recursively traverses nested folders, filters to .ovb files, and preserves relative paths', async () => {
    const releaseDir = makeDirectoryEntry('release-2026.12', [
      makeFileEntry('README.md'),
      makeFileEntry('checksums.sha256'),
      makeDirectoryEntry('services', [
        makeDirectoryEntry('payments', [
          makeFileEntry('billing-v2.4.ovb'),
          makeFileEntry('notes.txt'),
        ]),
        makeDirectoryEntry('core', [makeFileEntry('api-v2.4.ovb'), makeFileEntry('auth-v2.4.OVB')]),
      ]),
      makeDirectoryEntry('workers', [makeFileEntry('sync-v2.4.ovb')]),
    ]);

    const dt: DataTransferLike = {
      items: [
        {
          kind: 'file',
          webkitGetAsEntry: () => releaseDir,
        },
      ],
      files: [],
    };

    const result = await collectOvbFromDataTransfer(dt);

    expect(result.isDirectoryIntake).toBe(true);
    expect(result.usedFallback).toBe(false);
    expect(result.rootName).toBe('release-2026.12');
    expect(result.ignoredNonOvbCount).toBe(3);
    expect(result.truncatedByDepth).toBe(false);
    expect(result.truncatedByCount).toBe(false);
    expect(result.files.map((f) => f.path)).toEqual([
      'release-2026.12/services/core/api-v2.4.ovb',
      'release-2026.12/services/core/auth-v2.4.OVB',
      'release-2026.12/services/payments/billing-v2.4.ovb',
      'release-2026.12/workers/sync-v2.4.ovb',
    ]);
  });

  it('enforces maxDepth and maxFiles limits during directory traversal', async () => {
    const deepLeaf = makeDirectoryEntry('level-3', [makeFileEntry('too-deep.ovb')]);
    const level2 = makeDirectoryEntry('level-2', [makeFileEntry('ok.ovb'), deepLeaf]);
    const level1 = makeDirectoryEntry('level-1', [level2]);
    const root = makeDirectoryEntry('root', [
      level1,
      makeFileEntry('a.ovb'),
      makeFileEntry('b.ovb'),
      makeFileEntry('c.ovb'),
    ]);

    const dt: DataTransferLike = {
      items: [{ kind: 'file', webkitGetAsEntry: () => root }],
      files: [],
    };

    const depthLimited = await collectOvbFromDataTransfer(dt, { maxDepth: 2, maxFiles: 50 });
    expect(depthLimited.truncatedByDepth).toBe(true);
    expect(depthLimited.files.map((f) => f.path)).not.toContain(
      'root/level-1/level-2/level-3/too-deep.ovb',
    );

    const countLimited = await collectOvbFromDataTransfer(dt, { maxDepth: 8, maxFiles: 2 });
    expect(countLimited.truncatedByCount).toBe(true);
    expect(countLimited.files).toHaveLength(2);
  });

  it('falls back cleanly to dataTransfer.files when webkitGetAsEntry is unavailable', async () => {
    const f1 = new File([new Uint8Array([1])], 'bundle-a.ovb');
    const f2 = new File([new Uint8Array([2])], 'notes.txt');
    const f3 = new File([new Uint8Array([3])], 'bundle-b.ovb');

    const dt: DataTransferLike = {
      items: [{ kind: 'file' }], // no webkitGetAsEntry
      files: [f1, f2, f3],
    };

    const result = await collectOvbFromDataTransfer(dt);
    expect(result.usedFallback).toBe(true);
    expect(result.ignoredNonOvbCount).toBe(1);
    expect(result.files.map((f) => f.path)).toEqual(['bundle-a.ovb', 'bundle-b.ovb']);
  });

  it('preserves webkitRelativePath for directory FileList selection and filters non-.ovb files', () => {
    const mkFile = (name: string, relPath: string) => {
      const f = new File([new Uint8Array([1, 2])], name);
      Object.defineProperty(f, 'webkitRelativePath', { value: relPath, configurable: true });
      return f;
    };

    const files = [
      mkFile('billing.ovb', 'release-v2/payments/billing.ovb'),
      mkFile('README.md', 'release-v2/README.md'),
      mkFile('api.ovb', 'release-v2/core/api.ovb'),
    ];

    const result = collectOvbFromFileList(files, { isDirectorySelection: true });
    expect(result.isDirectoryIntake).toBe(true);
    expect(result.rootName).toBe('release-v2');
    expect(result.ignoredNonOvbCount).toBe(1);
    expect(result.files.map((f) => f.path)).toEqual([
      'release-v2/core/api.ovb',
      'release-v2/payments/billing.ovb',
    ]);
  });
});
