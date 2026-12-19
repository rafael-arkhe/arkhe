import { useCallback, useRef, useState } from 'react';

import type { GgufSessionModel } from './GgufWorkbenchView';

/**
 * Contrato compartilhado de estado da sessão GGUF entre os shells Web (`App.tsx`)
 * e Desktop (`DesktopApp.tsx`).
 */
export interface GgufSessionState {
  readonly models: readonly GgufSessionModel[];
  readonly selectedModelId: string | null;
  readonly selectModel: (id: string | null) => void;
  readonly addOrUpdateModel: (model: GgufSessionModel) => void;
  readonly removeModel: (id: string) => void;
  readonly clearModels: () => void;
}

/**
 * Gerencia a lista de modelos GGUF inspecionados em memória na sessão atual,
 * garantindo seleção determinística após inclusão, atualização, remoção ou limpeza.
 */
export function useGgufSessionState(): GgufSessionState {
  const [models, setModels] = useState<GgufSessionModel[]>([]);
  const [selectedModelId, setSelectedModelId] = useState<string | null>(null);
  const modelsRef = useRef<GgufSessionModel[]>(models);
  modelsRef.current = models;

  const addOrUpdateModel = useCallback((model: GgufSessionModel) => {
    const prev = modelsRef.current;
    const idx = prev.findIndex((item) => item.id === model.id);
    const next =
      idx === -1 ? [model, ...prev] : [...prev.slice(0, idx), model, ...prev.slice(idx + 1)];
    modelsRef.current = next;
    setModels(next);
    setSelectedModelId(model.id);
  }, []);

  const removeModel = useCallback((id: string) => {
    const prev = modelsRef.current;
    const idx = prev.findIndex((item) => item.id === id);
    if (idx === -1) return;
    const next = [...prev.slice(0, idx), ...prev.slice(idx + 1)];
    modelsRef.current = next;
    setModels(next);
    setSelectedModelId((currentSelected) => {
      if (currentSelected !== id) return currentSelected;
      const fallback = next[idx] ?? next[idx - 1] ?? null;
      return fallback ? fallback.id : null;
    });
  }, []);

  const clearModels = useCallback(() => {
    modelsRef.current = [];
    setModels([]);
    setSelectedModelId(null);
  }, []);

  return {
    models,
    selectedModelId,
    selectModel: setSelectedModelId,
    addOrUpdateModel,
    removeModel,
    clearModels,
  };
}
