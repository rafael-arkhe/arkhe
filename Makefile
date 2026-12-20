# CATHEDRAL ARKHE v5.1 — Makefile
# Arquiteto: ORCID 0009-0005-2697-4668

CC ?= gcc
AR ?= ar
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O2
SAFETY_CSRC := crates/arkhe-safety-kernels-sys/csrc
CPPFLAGS += -I$(SAFETY_CSRC)
LDLIBS ?= -lm

SAFETY_LIB := libarkhe_safety.a
SAFETY_SHARED_LIB := libarkhe_safety.so
SAFETY_OBJS := zeno_veto.o observador_primordial.o safety_kernel_session.o metatron_observer_bridge.o
SAFETY_HEADERS := $(SAFETY_CSRC)/coherence.h $(SAFETY_CSRC)/safety_kernel_atomics.h $(SAFETY_CSRC)/safety_kernel_contract.h $(SAFETY_CSRC)/zeno_veto.h $(SAFETY_CSRC)/observador_primordial.h

.PHONY: test test-v5 test-v5_1 lint clean demo demo-v5_1 preflight bootstrap \
	safety-check-headers test-safety test-safety-tsan clean-safety

preflight:
	python3 tools/scripts/dev_bootstrap.py --check-only

bootstrap:
	python3 tools/scripts/dev_bootstrap.py

test: $(SAFETY_SHARED_LIB)
	python -m pytest tests/ -v --tb=short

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
	$(CC) $(CPPFLAGS) $(CFLAGS) -fPIC -shared -Wl,--no-undefined \
		$(SAFETY_CSRC)/zeno_veto.c \
		$(SAFETY_CSRC)/observador_primordial.c \
		$(SAFETY_CSRC)/safety_kernel_session.c \
		-o $@ $(LDLIBS)

zeno_veto.o: $(SAFETY_CSRC)/zeno_veto.c $(SAFETY_CSRC)/zeno_veto.h $(SAFETY_CSRC)/coherence.h $(SAFETY_CSRC)/zeno_params.h $(SAFETY_CSRC)/safety_kernel_atomics.h $(SAFETY_CSRC)/safety_kernel_contract.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

observador_primordial.o: $(SAFETY_CSRC)/observador_primordial.c $(SAFETY_CSRC)/observador_primordial.h $(SAFETY_CSRC)/coherence.h $(SAFETY_CSRC)/zeno_params.h $(SAFETY_CSRC)/safety_kernel_atomics.h $(SAFETY_CSRC)/safety_kernel_contract.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

safety_kernel_session.o: $(SAFETY_CSRC)/safety_kernel_session.c $(SAFETY_HEADERS) $(SAFETY_CSRC)/zeno_params.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

metatron_observer_bridge.o: arkhe-monorepo/bloco_517/metatron_observer_bridge.c $(SAFETY_CSRC)/observador_primordial.h $(SAFETY_CSRC)/coherence.h $(SAFETY_CSRC)/safety_kernel_atomics.h $(SAFETY_CSRC)/safety_kernel_contract.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

safety-check-headers:
	@for hdr in $(SAFETY_HEADERS); do \
		echo "Checking header isolation: $$hdr"; \
		$(CC) $(CPPFLAGS) $(CFLAGS) -x c -fsyntax-only "$$hdr"; \
	done

test-safety: $(SAFETY_LIB) $(SAFETY_SHARED_LIB) safety-check-headers
	$(CC) $(CPPFLAGS) $(CFLAGS) -DZENO_UNIT_TEST $(SAFETY_CSRC)/zeno_veto.c -o /tmp/test_zeno $(LDLIBS)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DOBSERVADOR_UNIT_TEST $(SAFETY_CSRC)/observador_primordial.c -o /tmp/test_obs $(LDLIBS)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DARKHE_BARE_METAL -DMETATRON_UNIT_TEST $(SAFETY_CSRC)/metatron_unitary_kernel.c $(SAFETY_LIB) -o /tmp/test_metatron $(LDLIBS)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DMETATRON_BRIDGE_UNIT_TEST \
		arkhe-monorepo/bloco_517/metatron_observer_bridge.c \
		arkhe-monorepo/bloco_517/metatron_unitary_kernel_ppu.c \
		$(SAFETY_LIB) -o /tmp/test_bridge $(LDLIBS)
	$(CC) $(CPPFLAGS) $(CFLAGS) \
		crates/arkhe-safety-kernels-sys/tests/aae6_1khz_budget.c \
		$(SAFETY_CSRC)/zeno_veto.c -o /tmp/test_aae6_1khz_budget $(LDLIBS)
	/tmp/test_zeno
	/tmp/test_obs
	/tmp/test_metatron
	/tmp/test_bridge
	/tmp/test_aae6_1khz_budget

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
	rm -f $(SAFETY_LIB) $(SAFETY_SHARED_LIB) $(SAFETY_OBJS) /tmp/test_zeno /tmp/test_obs /tmp/test_metatron /tmp/test_bridge /tmp/test_aae6_1khz_budget /tmp/test_obs_tsan /tmp/test_zeno_tsan /tmp/test_session_tsan
