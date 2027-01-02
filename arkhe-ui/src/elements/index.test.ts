// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  type ArkheAgiFailClosedModalElement,
  type ArkheAgiSubmitDetail,
  type ArkheAgiTopBarElement,
  registerArkheElements,
  validateArkheAgiModalPreconditions,
} from './index';

const VALID_SHA256 = 'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';

describe('@arkhe/ui/elements — contrato fail-closed G0-G5, O-06 (48/48) e confirmação em 2 etapas', () => {
  let container: HTMLDivElement;

  beforeEach(() => {
    registerArkheElements();
    container = document.createElement('div');
    document.body.appendChild(container);
  });

  afterEach(() => {
    container.remove();
  });

  it('rejeita conjunto legado G1..G4 em agi-dispatch-action e exige G0..G5 completo', () => {
    const legacyResult = validateArkheAgiModalPreconditions('agi-dispatch-action', {
      tau: 'VERIFIED',
      'freeze-gate': 'AUTHORIZED',
      'action-scope': 'usf://agi/preflight/verify',
      'consent-scope': 'lgpd:auditoria-preflight',
      'budget-cost': '5',
      'budget-remaining': '20',
      'pii-detected': 'false',
      'safety-veto': 'false',
      'gates-passed': 'G1,G2,G3,G4',
    });

    expect(legacyResult.allowed).toBe(false);
    expect(legacyResult.verdict).toBe('BLOCKED_FAIL_CLOSED');
    expect(legacyResult.errors.some((err) => err.includes('G0') && err.includes('G5'))).toBe(true);

    const fullResult = validateArkheAgiModalPreconditions('agi-dispatch-action', {
      tau: 'VERIFIED',
      'freeze-gate': 'AUTHORIZED',
      'action-scope': 'usf://agi/preflight/verify',
      'consent-scope': 'lgpd:auditoria-preflight',
      'budget-cost': '5',
      'budget-remaining': '20',
      'pii-detected': 'false',
      'safety-veto': 'false',
      'gates-passed': 'G0,G1,G2,G3,G4,G5',
    });

    expect(fullResult.allowed).toBe(true);
    expect(fullResult.verdict).toBe('ALLOWED');
    expect(fullResult.summaryPtBr).toContain('G0-G5');
  });

  it('bloqueia agi-model-promotion sem O-06 (48/48) ou sem confirmação em 2 etapas e libera apenas com ambos', () => {
    const baseAttrs = {
      tau: 'VERIFIED',
      'freeze-gate': 'AUTHORIZED',
      'model-id': 'arkhe-nc1-candidate-v4',
      'registry-op': 'promote',
      expressivity: 'NC1',
      'evidence-digest': VALID_SHA256,
      'pending-gates': '0',
    };

    const missingO06 = validateArkheAgiModalPreconditions('agi-model-promotion', {
      ...baseAttrs,
      'o06-passed-count': '47',
      'o06-total-count': '48',
      'step2-confirmed': 'true',
    });
    expect(missingO06.allowed).toBe(false);
    expect(missingO06.verdict).toBe('BLOCKED_FAIL_CLOSED');
    expect(missingO06.errors.some((err) => err.includes('O-06 (48/48)'))).toBe(true);

    const missingStep2 = validateArkheAgiModalPreconditions('agi-model-promotion', {
      ...baseAttrs,
      'o06-passed-count': '48',
      'o06-total-count': '48',
      'step2-confirmed': 'false',
    });
    expect(missingStep2.allowed).toBe(false);
    expect(missingStep2.verdict).toBe('BLOCKED_FAIL_CLOSED');
    expect(missingStep2.errors.some((err) => err.includes('2 etapas'))).toBe(true);

    const allowed = validateArkheAgiModalPreconditions('agi-model-promotion', {
      ...baseAttrs,
      'o06-passed-count': '48',
      'o06-total-count': '48',
      'step2-confirmed': 'true',
    });
    expect(allowed.allowed).toBe(true);
    expect(allowed.verdict).toBe('ALLOWED');
    expect(allowed.summaryPtBr).toContain('O-06 (48/48)');
    expect(allowed.summaryPtBr).toContain('2 etapas');
  });

  it('exige checkbox da etapa 2 no Shadow DOM de <arkhe-agi-fail-closed-modal> antes de emitir arkhe-submit', () => {
    const modal = document.createElement(
      'arkhe-agi-fail-closed-modal',
    ) as ArkheAgiFailClosedModalElement;
    modal.setAttribute('modal-kind', 'agi-model-promotion');
    modal.setAttribute('open', 'true');
    modal.setAttribute('tau', 'VERIFIED');
    modal.setAttribute('freeze-gate', 'AUTHORIZED');
    modal.setAttribute('model-id', 'arkhe-hybrid-v5');
    modal.setAttribute('registry-op', 'promote');
    modal.setAttribute('expressivity', 'Hybrid');
    modal.setAttribute('evidence-digest', VALID_SHA256);
    modal.setAttribute('pending-gates', '0');
    modal.setAttribute('o06-passed-count', '48');
    modal.setAttribute('o06-total-count', '48');
    container.appendChild(modal);

    const submitted: ArkheAgiSubmitDetail[] = [];
    modal.addEventListener('arkhe-submit', (event) => {
      submitted.push((event as CustomEvent<ArkheAgiSubmitDetail>).detail);
    });

    const submitBeforeStep2 = modal.shadowRoot?.querySelector<HTMLButtonElement>(
      '[data-testid="agi-modal-submit-btn"]',
    );
    expect(submitBeforeStep2).not.toBeNull();
    submitBeforeStep2?.click();
    expect(submitted).toHaveLength(0);
    expect(modal.shadowRoot?.querySelector('[data-testid="agi-modal-alert"]')).not.toBeNull();

    const step2Checkbox = modal.shadowRoot?.querySelector<HTMLInputElement>(
      '[data-testid="agi-modal-step2-checkbox"]',
    );
    expect(step2Checkbox).not.toBeNull();
    expect(step2Checkbox?.checked).toBe(false);
    if (step2Checkbox) {
      step2Checkbox.checked = true;
      step2Checkbox.dispatchEvent(new Event('change'));
    }

    const submitAfterStep2 = modal.shadowRoot?.querySelector<HTMLButtonElement>(
      '[data-testid="agi-modal-submit-btn"]',
    );
    submitAfterStep2?.click();
    expect(submitted).toHaveLength(1);
    expect(submitted[0]?.modalKind).toBe('agi-model-promotion');
    expect(submitted[0]?.verdict).toBe('ALLOWED');
  });

  it('mantém padrões fail-closed em <arkhe-agi-top-bar> sem atributos (tau=HOLD, bitllm-health=UNKNOWN)', () => {
    const topBar = document.createElement('arkhe-agi-top-bar') as ArkheAgiTopBarElement;
    container.appendChild(topBar);

    expect(topBar.tauState).toBe('HOLD');
    expect(topBar.freezeGateStatus).toBe('NOT_AUTHORIZED');
    expect(topBar.bitllmHealth).toBe('UNKNOWN');
    expect(topBar.isAuthorityLocked).toBe(true);
  });
});
