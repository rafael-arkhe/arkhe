/**
 * Utilitários de I/O de navegador para download local de arquivos de texto
 * (com revogação assíncrona de Blob URL) e cópia segura para a área de transferência.
 */

/**
 * Inicia o download local de um arquivo de texto via `Blob` + `ObjectURL`,
 * revogando a URL de forma assíncrona após o clique para não interromper o download.
 */
export function downloadTextFile(
  filename: string,
  content: string,
  mimeType = 'text/plain;charset=utf-8',
): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.style.display = 'none';
  document.body.appendChild(link);
  try {
    link.click();
  } finally {
    link.remove();
    setTimeout(() => {
      if (typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') {
        URL.revokeObjectURL(url);
      }
    }, 0);
  }
}

/**
 * Copia texto para a área de transferência com guarda de disponibilidade
 * (`navigator.clipboard.writeText`) e tratamento de erro controlado.
 * Retorna `true` quando a cópia é concluída e `false` caso contrário.
 */
export async function copyToClipboardSafe(text: string): Promise<boolean> {
  if (typeof navigator === 'undefined' || typeof navigator.clipboard?.writeText !== 'function') {
    return false;
  }
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
