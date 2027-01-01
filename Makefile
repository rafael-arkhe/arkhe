# CATHEDRAL ARKHE v5.1 — Makefile
# Arquiteto: ORCID 0009-0005-2697-4668

CC ?= gcc
AR ?= ar
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O2
HARDEN_CPPFLAGS := -D_FORTIFY_SOURCE=2
HARDEN_CFLAGS := -fstack-protector-strong
HARDEN_PIE_CFLAGS := -fPIE
HARDEN_PIE_LDFLAGS := -pie -Wl,-z,relro,-z,now
HARDEN_SHARED_LDFLAGS := -Wl,-z,relro,-z,now
SANITIZER_CFLAGS := -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
SAFETY_CSRC := crates/arkhe-safety-kernels-sys/csrc
SAFETY_TESTS := crates/arkhe-safety-kernels-sys/tests
CPPFLAGS += -I$(SAFETY_CSRC)
LDLIBS ?= -lm

SAFETY_LIB := libarkhe_safety.a
SAFETY_SHARED_LIB := libarkhe_safety.so
SAFETY_OBJS := zeno_veto.o observador_primordial.o safety_kernel_session.o metatron_observer_bridge.o
SAFETY_HEADERS := $(SAFETY_CSRC)/coherence.h $(SAFETY_CSRC)/safety_kernel_atomics.h $(SAFETY_CSRC)/safety_kernel_contract.h $(SAFETY_CSRC)/zeno_veto.h $(SAFETY_CSRC)/observador_primordial.h

DORA_OUTPUT_JSON ?= dora-report.v1.json
DORA_ARGS ?=
PYTHON ?= python3
UV ?= uv
YAML_PYTHON := $(shell if $(PYTHON) -c "import yaml" >/dev/null 2>&1; then echo "$(PYTHON)"; elif command -v $(UV) >/dev/null 2>&1; then echo "$(UV) run --no-project --with pyyaml $(PYTHON)"; else echo "$(PYTHON)"; fi)

.PHONY: validate compile test package verify install pipeline-local \
	test-v5 test-v5_1 lint clean demo demo-v5_1 preflight bootstrap dora-report \
	guardrail-scripts-tests validate-usf-p7 test-arkhe-ui-usf-studio \
	safety-check-headers test-safety test-safety-tsan test-safety-asan \
	test-safety-fuzz test-safety-hardening clean-safety

# ==========================================================================
# PIPELINE LOCAL CANÔNICO (estágios 1–6 + pipeline-local; deploy é remoto)
# ==========================================================================

validate: preflight guardrail-scripts-tests
	ruff check .
	$(PYTHON) tools/scripts/ci_supply_chain_guard.py --repo-root .
	$(PYTHON) tools/scripts/workflow_permissions_guard.py --repo-root .
	$(YAML_PYTHON) tools/scripts/validate_workflows.py --repo-root . --baseline .github/workflow-lint-baseline.json
	$(YAML_PYTHON) tools/scripts/check_workflow_hygiene.py --workflows-dir .github/workflows
	$(YAML_PYTHON) tools/scripts/audit_guardrails.py --repo-root .

guardrail-scripts-tests:
	$(YAML_PYTHON) -m unittest discover -s tools/scripts/tests -p 'test_*.py' -v

compile: $(SAFETY_LIB) $(SAFETY_SHARED_LIB) safety-check-headers

package: test-safety-hardening

verify: test-safety-asan test-safety-fuzz

install: bootstrap

pipeline-local: validate compile test package verify install
	@echo "=== Pipeline local Arkhe (estágios 1–6) concluído com sucesso! ==="

preflight:
	python3 tools/scripts/dev_bootstrap.py --check-only

bootstrap:
	python3 tools/scripts/dev_bootstrap.py

# Validação fail-closed do contrato e paridade do USF P7 · Unified Studio (?mode=usf-studio).
validate-usf-p7:
	$(PYTHON) scripts/verify_spec_lock.py --usf-p7-contract governance/usf-p7-contract.v1.json
	$(PYTHON) -m pytest tests/test_usf_p7_contract.py -v --tb=short

# Instalação limpa (npm ci) e execução determinística obrigatória de UsfStudioView.test.tsx + slop:gate (P4-R4).
test-arkhe-ui-usf-studio:
	cd arkhe-ui && npm ci && npm run ci:usf-studio

# Execução local-first do coletor DORA (lê GITHUB_TOKEN com fallback para GH_TOKEN).
dora-report:
	python3 scripts/dora_metrics.py --output-json $(DORA_OUTPUT_JSON) $(DORA_ARGS)

test: $(SAFETY_SHARED_LIB) test-safety
	$(PYTHON) -m pytest tests/ -v --tb=short

test-v5:
	python -m pytest tests/test_orchestrator_v5.py -v --tb=short

test-v5_1: $(SAFETY_SHARED_LIB)
	python -m pytest tests/test_orchestrator_v5_1.py -v --tb=short

lint:
	python -m py_compile lib/cathedral_orchestrator_v5.py
	python -m py_compile lib/cathedral_v5_1.py

clean: clean-safety
	rm -rf __pycache__ .pytest_cache
	rm -f *.pyc *.jsonl

demo:
	python lib/cathedral_orchestrator_v5.py

demo-v5_1:
	python lib/cathedral_v5_1.py

# ==========================================================================
# C SAFETY KERNELS (libarkhe_safety.a + libarkhe_safety.so)
# ==========================================================================

$(SAFETY_LIB): $(SAFETY_OBJS)
	$(AR) rcs $@ $^

$(SAFETY_SHARED_LIB): $(SAFETY_CSRC)/zeno_veto.c $(SAFETY_CSRC)/observador_primordial.c $(SAFETY_CSRC)/safety_kernel_session.c $(SAFETY_HEADERS) $(SAFETY_CSRC)/zeno_params.h
	$(CC) $(CPPFLAGS) $(HARDEN_CPPFLAGS) $(CFLAGS) $(HARDEN_CFLAGS) -fPIC -shared -Wl,--no-undefined $(HARDEN_SHARED_LDFLAGS) \
		$(SAFETY_CSRC)/zeno_veto.c \
		$(SAFETY_CSRC)/observador_primordial.c \
		$(SAFETY_CSRC)/safety_kernel_session.c \
		-o $@ $(LDLIBS)

zeno_veto.o: $(SAFETY_CSRC)/zeno_veto.c $(SAFETY_CSRC)/zeno_veto.h $(SAFETY_CSRC)/coherence.h $(SAFETY_CSRC)/zeno_params.h $(SAFETY_CSRC)/safety_kernel_atomics.h $(SAFETY_CSRC)/safety_kernel_contract.h
	$(CC) $(CPPFLAGS) $(HARDEN_CPPFLAGS) $(CFLAGS) $(HARDEN_CFLAGS) -fPIC -c $< -o $@

observador_primordial.o: $(SAFETY_CSRC)/observador_primordial.c $(SAFETY_CSRC)/observador_primordial.h $(SAFETY_CSRC)/coherence.h $(SAFETY_CSRC)/zeno_params.h $(SAFETY_CSRC)/safety_kernel_atomics.h $(SAFETY_CSRC)/safety_kernel_contract.h
	$(CC) $(CPPFLAGS) $(HARDEN_CPPFLAGS) $(CFLAGS) $(HARDEN_CFLAGS) -fPIC -c $< -o $@

safety_kernel_session.o: $(SAFETY_CSRC)/safety_kernel_session.c $(SAFETY_HEADERS) $(SAFETY_CSRC)/zeno_params.h
	$(CC) $(CPPFLAGS) $(HARDEN_CPPFLAGS) $(CFLAGS) $(HARDEN_CFLAGS) -fPIC -c $< -o $@

metatron_observer_bridge.o: arkhe-monorepo/bloco_517/metatron_observer_bridge.c $(SAFETY_CSRC)/observador_primordial.h $(SAFETY_CSRC)/coherence.h $(SAFETY_CSRC)/safety_kernel_atomics.h $(SAFETY_CSRC)/safety_kernel_contract.h
	$(CC) $(CPPFLAGS) $(HARDEN_CPPFLAGS) $(CFLAGS) $(HARDEN_CFLAGS) -fPIC -c $< -o $@

safety-check-headers:
	@for hdr in $(SAFETY_HEADERS); do \
		echo "Checking header isolation: $$hdr"; \
		$(CC) $(CPPFLAGS) $(CFLAGS) -x c -fsyntax-only "$$hdr"; \
	done

test-safety: $(SAFETY_LIB) $(SAFETY_SHARED_LIB) safety-check-headers
	$(CC) $(CPPFLAGS) $(HARDEN_CPPFLAGS) $(CFLAGS) $(HARDEN_CFLAGS) $(HARDEN_PIE_CFLAGS) $(HARDEN_PIE_LDFLAGS) -DZENO_UNIT_TEST $(SAFETY_CSRC)/zeno_veto.c -o /tmp/test_zeno $(LDLIBS)
	$(CC) $(CPPFLAGS) $(HARDEN_CPPFLAGS) $(CFLAGS) $(HARDEN_CFLAGS) $(HARDEN_PIE_CFLAGS) $(HARDEN_PIE_LDFLAGS) -DOBSERVADOR_UNIT_TEST $(SAFETY_CSRC)/observador_primordial.c -o /tmp/test_obs $(LDLIBS)
	$(CC) $(CPPFLAGS) $(HARDEN_CPPFLAGS) $(CFLAGS) $(HARDEN_CFLAGS) $(HARDEN_PIE_CFLAGS) $(HARDEN_PIE_LDFLAGS) -DARKHE_BARE_METAL -DMETATRON_UNIT_TEST $(SAFETY_CSRC)/metatron_unitary_kernel.c $(SAFETY_LIB) -o /tmp/test_metatron $(LDLIBS)
	$(CC) $(CPPFLAGS) $(HARDEN_CPPFLAGS) $(CFLAGS) $(HARDEN_CFLAGS) $(HARDEN_PIE_CFLAGS) $(HARDEN_PIE_LDFLAGS) -DMETATRON_BRIDGE_UNIT_TEST \
		arkhe-monorepo/bloco_517/metatron_observer_bridge.c \
		arkhe-monorepo/bloco_517/metatron_unitary_kernel_ppu.c \
		$(SAFETY_LIB) -o /tmp/test_bridge $(LDLIBS)
	$(CC) $(CPPFLAGS) $(HARDEN_CPPFLAGS) $(CFLAGS) $(HARDEN_CFLAGS) $(HARDEN_PIE_CFLAGS) $(HARDEN_PIE_LDFLAGS) \
		$(SAFETY_TESTS)/aae6_1khz_budget.c \
		$(SAFETY_CSRC)/zeno_veto.c -o /tmp/test_aae6_1khz_budget $(LDLIBS)
	/tmp/test_zeno
	/tmp/test_obs
	/tmp/test_metatron
	/tmp/test_bridge
	/tmp/test_aae6_1khz_budget

test-safety-asan:
	$(CC) $(CPPFLAGS) -std=c11 -Wall -Wextra -Werror $(SANITIZER_CFLAGS) -DZENO_UNIT_TEST $(SAFETY_CSRC)/zeno_veto.c -o /tmp/test_zeno_asan $(LDLIBS)
	$(CC) $(CPPFLAGS) -std=c11 -Wall -Wextra -Werror $(SANITIZER_CFLAGS) -DOBSERVADOR_UNIT_TEST $(SAFETY_CSRC)/observador_primordial.c -o /tmp/test_obs_asan $(LDLIBS)
	$(CC) $(CPPFLAGS) -std=c11 -Wall -Wextra -Werror $(SANITIZER_CFLAGS) \
		$(SAFETY_TESTS)/aae6_1khz_budget.c \
		$(SAFETY_CSRC)/zeno_veto.c -o /tmp/test_aae6_1khz_budget_asan $(LDLIBS)
	$(CC) $(CPPFLAGS) -std=c11 -Wall -Wextra -Werror $(SANITIZER_CFLAGS) -DARKHE_FUZZ_STANDALONE_MAIN \
		$(SAFETY_TESTS)/fuzz_safety_kernels.c \
		$(SAFETY_CSRC)/zeno_veto.c \
		$(SAFETY_CSRC)/observador_primordial.c \
		$(SAFETY_CSRC)/safety_kernel_session.c \
		-o /tmp/fuzz_safety_kernels_asan $(LDLIBS)
	/tmp/test_zeno_asan
	/tmp/test_obs_asan
	/tmp/test_aae6_1khz_budget_asan
	/tmp/fuzz_safety_kernels_asan

test-safety-fuzz:
	@if command -v clang >/dev/null 2>&1 && \
		printf '#include <stddef.h>\n#include <stdint.h>\nint LLVMFuzzerTestOneInput(const uint8_t *d, size_t s){(void)d;(void)s;return 0;}\n' \
		| clang -x c - -fsanitize=fuzzer,address,undefined -o /tmp/arkhe_libfuzzer_probe 2>/dev/null; then \
		rm -f /tmp/arkhe_libfuzzer_probe; \
		echo "[OSEE] Compilando e executando libFuzzer + ASan/UBSan com clang"; \
		clang $(CPPFLAGS) -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer \
			$(SAFETY_TESTS)/fuzz_safety_kernels.c \
			$(SAFETY_CSRC)/zeno_veto.c \
			$(SAFETY_CSRC)/observador_primordial.c \
			$(SAFETY_CSRC)/safety_kernel_session.c \
			-o /tmp/fuzz_safety_kernels_libfuzzer $(LDLIBS); \
		/tmp/fuzz_safety_kernels_libfuzzer -runs=2000 -max_len=512; \
	else \
		rm -f /tmp/arkhe_libfuzzer_probe; \
		echo "[OSEE] libclang_rt.fuzzer indisponível; executando smoke-test determinístico com $(CC) + ASan/UBSan"; \
		$(CC) $(CPPFLAGS) -std=c11 -Wall -Wextra -Werror $(SANITIZER_CFLAGS) -DARKHE_FUZZ_STANDALONE_MAIN \
			$(SAFETY_TESTS)/fuzz_safety_kernels.c \
			$(SAFETY_CSRC)/zeno_veto.c \
			$(SAFETY_CSRC)/observador_primordial.c \
			$(SAFETY_CSRC)/safety_kernel_session.c \
			-o /tmp/fuzz_safety_kernels_smoke $(LDLIBS); \
		/tmp/fuzz_safety_kernels_smoke; \
	fi

test-safety-hardening:
	python3 -m unittest discover -s tests -p test_c_hardening_and_fuzz.py -v

test-safety-tsan:
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsanitize=thread -Wno-tsan -pthread -DOBSERVADOR_CONCURRENCY_TEST $(SAFETY_CSRC)/observador_primordial.c -o /tmp/test_obs_tsan $(LDLIBS)
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsanitize=thread -Wno-tsan -pthread -DZENO_CONCURRENCY_TEST $(SAFETY_CSRC)/zeno_veto.c -o /tmp/test_zeno_tsan $(LDLIBS)
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsanitize=thread -Wno-tsan -pthread -DSAFETY_SESSION_CONCURRENCY_TEST \
		$(SAFETY_CSRC)/safety_kernel_session.c \
		$(SAFETY_CSRC)/observador_primordial.c \
		$(SAFETY_CSRC)/zeno_veto.c \
		-o /tmp/test_session_tsan $(LDLIBS)
	/tmp/test_obs_tsan
	/tmp/test_zeno_tsan
	/tmp/test_session_tsan

clean-safety:
	rm -f $(SAFETY_LIB) $(SAFETY_SHARED_LIB) $(SAFETY_OBJS) \
		/tmp/test_zeno /tmp/test_obs /tmp/test_metatron /tmp/test_bridge /tmp/test_aae6_1khz_budget \
		/tmp/test_zeno_asan /tmp/test_obs_asan /tmp/test_aae6_1khz_budget_asan \
		/tmp/fuzz_safety_kernels_asan /tmp/fuzz_safety_kernels_libfuzzer /tmp/fuzz_safety_kernels_smoke \
		/tmp/arkhe_libfuzzer_probe \
		/tmp/test_obs_tsan /tmp/test_zeno_tsan /tmp/test_session_tsan
