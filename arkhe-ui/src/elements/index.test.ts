import axe from 'axe-core';
import { describe, expect, it, vi } from 'vitest';
import { AGI_COMMAND_CATEGORY_LABELS_PT_BR } from '../app/agi-shell-contract';
import {
  type ArkheAgiFailClosedModalElement,
  type ArkheAgiSubmitDetail,
  type ArkheAgiTopBarElement,
  registerArkheElements,
  validateArkheAgiModalPreconditions,
} from './index';

const VALID_EVIDENCE_SHA256 =
  'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';
const VALID_CURRENT_SHA256 =
  'sha256:a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0';
const VALID_CANDIDATE_SHA256 =
  'sha256:f0e1d2c3b4a5968778695a4b3c2d1e0ffedcba9876543210fedcba9876543210';

describe('Contrato fail-closed G0–G5, O-06 (48/48) e confirmação em 2 etapas (@arkhe/ui/elements)', () => {
  it('alinha o rótulo da categoria action-gate em agi-shell-contract.ts para ActionGate (G0–G5)', () => {
    expect(AGI_COMMAND_CATEGORY_LABELS_PT_BR['action-gate']).toBe('ActionGate (G0–G5)');
  });

  it('bloqueia agi-dispatch-action em modo fail-closed quando G0 ou G5 estão pendentes e libera apenas com G0..G5 completos', () => {
    const baseAttrs = {
      tau: 'VERIFIED',
      'freeze-gate': 'AUTHORIZED',
      'action-scope': 'usf://agi/dispatch/safe-op',
      'consent-scope': 'lgpd:auditoria-local',
      'budget-cost': '10',
      'budget-remaining': '50',
      'pii-detected': 'false',
      'safety-veto': 'false',
    };

    const legacyG1G4 = validateArkheAgiModalPreconditions('agi-dispatch-action', {
      ...baseAttrs,
      'gates-passed': 'G1,G2,G3,G4',
    });
    expect(legacyG1G4.allowed).toBe(false);
    expect(legacyG1G4.verdict).toBe('BLOCKED_FAIL_CLOSED');
    expect(legacyG1G4.errors.some((e) => e.includes('G0') && e.includes('G5'))).toBe(true);

    const missingG0 = validateArkheAgiModalPreconditions('agi-dispatch-action', {
      ...baseAttrs,
      'gates-passed': 'G1,G2,G3,G4,G5',
    });
    expect(missingG0.allowed).toBe(false);
    expect(missingG0.verdict).toBe('BLOCKED_FAIL_CLOSED');
    expect(missingG0.errors.some((e) => e.includes('G0'))).toBe(true);

    const missingG5 = validateArkheAgiModalPreconditions('agi-dispatch-action', {
      ...baseAttrs,
      'gates-passed': 'G0,G1,G2,G3,G4',
    });
    expect(missingG5.allowed).toBe(false);
    expect(missingG5.verdict).toBe('BLOCKED_FAIL_CLOSED');
    expect(missingG5.errors.some((e) => e.includes('G5'))).toBe(true);

    const fullG0G5 = validateArkheAgiModalPreconditions('agi-dispatch-action', {
      ...baseAttrs,
      'gates-passed': 'G0,G1,G2,G3,G4,G5',
    });
    expect(fullG0G5.allowed).toBe(true);
    expect(fullG0G5.verdict).toBe('ALLOWED');
    expect(fullG0G5.summaryPtBr).toContain('G0–G5');
  });

  it('bloqueia agi-model-promotion quando O-06 < 48/48, digest inválido/idêntico ou submissão direta sem etapa 2', async () => {
    registerArkheElements();
    const host = document.createElement('div');
    document.body.appendChild(host);
    try {
      const modal = document.createElement(
        'arkhe-agi-fail-closed-modal',
      ) as ArkheAgiFailClosedModalElement;
      modal.setAttribute('modal-kind', 'agi-model-promotion');
      modal.setAttribute('open', 'true');
      modal.setAttribute('tau', 'VERIFIED');
      modal.setAttribute('freeze-gate', 'AUTHORIZED');
      modal.setAttribute('model-id', 'arkhe-bitllm-7b-v2');
      modal.setAttribute('registry-op', 'promote');
      modal.setAttribute('expressivity', 'Hybrid');
      modal.setAttribute('evidence-digest', VALID_EVIDENCE_SHA256);
      modal.setAttribute('current-digest', VALID_CURRENT_SHA256);
      modal.setAttribute('candidate-digest', VALID_CANDIDATE_SHA256);
      modal.setAttribute('pending-gates', '0');
      modal.setAttribute('o06-passed', '47');
      modal.setAttribute('o06-total', '48');
      modal.setAttribute('confirm-step', '2');
      host.appendChild(modal);

      const onSubmit = vi.fn();
      modal.addEventListener('arkhe-submit', (event) => {
        onSubmit((event as CustomEvent<ArkheAgiSubmitDetail>).detail);
      });

      // O-06 < 48/48 bloqueia fail-closed
      const o06Blocked = modal.attemptSubmit();
      expect(o06Blocked.allowed).toBe(false);
      expect(o06Blocked.verdict).toBe('BLOCKED_FAIL_CLOSED');
      expect(o06Blocked.errors.some((e) => e.includes('47/48'))).toBe(true);
      expect(onSubmit).not.toHaveBeenCalled();

      // promote com current-digest === candidate-digest bloqueia
      modal.setAttribute('o06-passed', '48');
      modal.setAttribute('candidate-digest', VALID_CURRENT_SHA256);
      const sameDigestBlocked = modal.attemptSubmit();
      expect(sameDigestBlocked.allowed).toBe(false);
      expect(sameDigestBlocked.errors.some((e) => e.includes('candidate-digest'))).toBe(true);
      expect(onSubmit).not.toHaveBeenCalled();

      // Submissão direta na etapa 1 bloqueia fail-closed (SA-I01/SA-I03)
      modal.setAttribute('candidate-digest', VALID_CANDIDATE_SHA256);
      modal.setAttribute('confirm-step', '1');
      const step1Blocked = modal.attemptSubmit();
      expect(step1Blocked.allowed).toBe(false);
      expect(step1Blocked.verdict).toBe('BLOCKED_FAIL_CLOSED');
      expect(step1Blocked.errors.some((e) => e.includes('2 etapas'))).toBe(true);
      expect(onSubmit).not.toHaveBeenCalled();

      // Avança explicitamente para Etapa 2 via botão interativo e confirma
      const stepBtn = modal.shadowRoot?.querySelector<HTMLButtonElement>(
        '[data-testid="agi-modal-confirm-step-btn"]',
      );
      expect(stepBtn).not.toBeNull();
      stepBtn?.click();
      expect(modal.getAttribute('confirm-step')).toBe('2');

      const submitBtn = modal.shadowRoot?.querySelector<HTMLButtonElement>(
        '[data-testid="agi-modal-submit-btn"]',
      );
      expect(submitBtn).not.toBeNull();
      submitBtn?.click();

      expect(onSubmit).toHaveBeenCalledTimes(1);
      expect(onSubmit).toHaveBeenCalledWith(
        expect.objectContaining({
          modalKind: 'agi-model-promotion',
          verdict: 'ALLOWED',
        }),
      );

      const results = await axe.run(host);
      expect(results.violations).toEqual([]);
    } finally {
      host.remove();
    }
  });

  it('mantém padrões fail-closed em <arkhe-agi-top-bar> sem atributos (tau=HOLD, bitllm-health=UNKNOWN)', () => {
    registerArkheElements();
    const host = document.createElement('div');
    document.body.appendChild(host);
    try {
      const topBar = document.createElement('arkhe-agi-top-bar') as ArkheAgiTopBarElement;
      host.appendChild(topBar);

      expect(topBar.tauState).toBe('HOLD');
      expect(topBar.freezeGateStatus).toBe('NOT_AUTHORIZED');
      expect(topBar.bitllmHealth).toBe('UNKNOWN');
      expect(topBar.isAuthorityLocked).toBe(true);
    } finally {
      host.remove();
    }
  });
});
