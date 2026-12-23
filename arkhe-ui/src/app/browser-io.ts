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
  void filename;
  void content;
  void mimeType;
  throw new Error('downloadTextFile ainda não implementado');
}

/**
 * Copia texto para a área de transferência com guarda de disponibilidade
 * (`navigator.clipboard.writeText`) e tratamento de erro controlado.
 * Retorna `true` quando a cópia é concluída e `false` caso contrário.
 */
export async function copyToClipboardSafe(text: string): Promise<boolean> {
  void text;
  throw new Error('copyToClipboardSafe ainda não implementado');
}
