/*
 * safety_kernel_atomics.h — Primitivas atômicas e seqlock compartilhadas (Kernel AQ2)
 * Protocolo: SASC-SAFETY-ATOMICS-2026
 * Plataforma: AURIX TC4x (Infineon) / host (C11 e fallback C99 __STDC_NO_ATOMICS__)
 */

#ifndef SAFETY_KERNEL_ATOMICS_H
#define SAFETY_KERNEL_ATOMICS_H

#include <stdint.h>
#include <stdbool.h>

#if !defined(__STDC_NO_ATOMICS__) && defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#include <stdatomic.h>

typedef _Atomic bool SafetyProcessingFlag;
typedef _Atomic uint32_t SafetySeqCounter;
typedef _Atomic uint32_t SafetyAtomicU32;
typedef _Atomic uint64_t SafetyAtomicU64;
typedef _Atomic double SafetyAtomicDouble;
typedef _Atomic bool SafetyAtomicBool;

#define SAFETY_PROCESSING_TRY_ACQUIRE(flag_ptr) \
    (!atomic_exchange_explicit((flag_ptr), true, memory_order_acquire))
#define SAFETY_PROCESSING_RELEASE(flag_ptr) \
    atomic_store_explicit((flag_ptr), false, memory_order_release)
#define SAFETY_PROCESSING_IS_SET(flag_ptr) \
    atomic_load_explicit((flag_ptr), memory_order_acquire)

#define SAFETY_SEQ_INIT(seq_ptr) \
    atomic_store_explicit((seq_ptr), 0U, memory_order_relaxed)
#define SAFETY_SEQ_LOAD_ACQUIRE(seq_ptr) \
    atomic_load_explicit((seq_ptr), memory_order_acquire)
#define SAFETY_SEQ_WRITE_BEGIN(seq_ptr) \
    atomic_fetch_add_explicit((seq_ptr), 1U, memory_order_acq_rel)
#define SAFETY_SEQ_WRITE_END(seq_ptr) \
    atomic_fetch_add_explicit((seq_ptr), 1U, memory_order_release)
#define SAFETY_SEQ_READ_FENCE() \
    atomic_thread_fence(memory_order_acquire)

#define SAFETY_ATOMIC_INIT(ptr, val) \
    atomic_init((ptr), (val))
#define SAFETY_ATOMIC_LOAD_U32(ptr) \
    atomic_load_explicit((ptr), memory_order_relaxed)
#define SAFETY_ATOMIC_LOAD_U32_ACQUIRE(ptr) \
    atomic_load_explicit((ptr), memory_order_acquire)
#define SAFETY_ATOMIC_STORE_U32(ptr, val) \
    atomic_store_explicit((ptr), (val), memory_order_relaxed)
#define SAFETY_ATOMIC_STORE_U32_RELEASE(ptr, val) \
    atomic_store_explicit((ptr), (val), memory_order_release)
#define SAFETY_ATOMIC_LOAD_U64(ptr) \
    atomic_load_explicit((ptr), memory_order_relaxed)
#define SAFETY_ATOMIC_STORE_U64(ptr, val) \
    atomic_store_explicit((ptr), (val), memory_order_relaxed)
#define SAFETY_ATOMIC_LOAD_DOUBLE(ptr) \
    atomic_load_explicit((ptr), memory_order_relaxed)
#define SAFETY_ATOMIC_STORE_DOUBLE(ptr, val) \
    atomic_store_explicit((ptr), (val), memory_order_relaxed)
#define SAFETY_ATOMIC_LOAD_BOOL(ptr) \
    atomic_load_explicit((ptr), memory_order_relaxed)
#define SAFETY_ATOMIC_STORE_BOOL(ptr, val) \
    atomic_store_explicit((ptr), (val), memory_order_relaxed)

#else
/* Fallback lock-free para toolchains embarcados sem <stdatomic.h> (ex.: AURIX) */
typedef volatile bool SafetyProcessingFlag;
typedef volatile uint32_t SafetySeqCounter;
typedef uint32_t SafetyAtomicU32;
typedef uint64_t SafetyAtomicU64;
typedef double SafetyAtomicDouble;
typedef bool SafetyAtomicBool;

#define SAFETY_PROCESSING_TRY_ACQUIRE(flag_ptr) \
    (!__atomic_test_and_set((flag_ptr), __ATOMIC_ACQUIRE))
#define SAFETY_PROCESSING_RELEASE(flag_ptr) \
    __atomic_clear((flag_ptr), __ATOMIC_RELEASE)
#define SAFETY_PROCESSING_IS_SET(flag_ptr) \
    __atomic_load_n((flag_ptr), __ATOMIC_ACQUIRE)

#define SAFETY_SEQ_INIT(seq_ptr) \
    __atomic_store_n((seq_ptr), 0U, __ATOMIC_RELAXED)
#define SAFETY_SEQ_LOAD_ACQUIRE(seq_ptr) \
    __atomic_load_n((seq_ptr), __ATOMIC_ACQUIRE)
#define SAFETY_SEQ_WRITE_BEGIN(seq_ptr) \
    __atomic_fetch_add((seq_ptr), 1U, __ATOMIC_ACQ_REL)
#define SAFETY_SEQ_WRITE_END(seq_ptr) \
    __atomic_fetch_add((seq_ptr), 1U, __ATOMIC_RELEASE)
#define SAFETY_SEQ_READ_FENCE() \
    __atomic_thread_fence(__ATOMIC_ACQUIRE)

static inline uint32_t safety_atomic_load_u32_relaxed(const SafetyAtomicU32 *ptr) {
    uint32_t val;
    __atomic_load(ptr, &val, __ATOMIC_RELAXED);
    return val;
}
static inline uint32_t safety_atomic_load_u32_acquire(const SafetyAtomicU32 *ptr) {
    uint32_t val;
    __atomic_load(ptr, &val, __ATOMIC_ACQUIRE);
    return val;
}
static inline void safety_atomic_store_u32_relaxed(SafetyAtomicU32 *ptr, uint32_t val) {
    __atomic_store(ptr, &val, __ATOMIC_RELAXED);
}
static inline void safety_atomic_store_u32_release(SafetyAtomicU32 *ptr, uint32_t val) {
    __atomic_store(ptr, &val, __ATOMIC_RELEASE);
}
static inline uint64_t safety_atomic_load_u64_relaxed(const SafetyAtomicU64 *ptr) {
    uint64_t val;
    __atomic_load(ptr, &val, __ATOMIC_RELAXED);
    return val;
}
static inline void safety_atomic_store_u64_relaxed(SafetyAtomicU64 *ptr, uint64_t val) {
    __atomic_store(ptr, &val, __ATOMIC_RELAXED);
}
static inline double safety_atomic_load_double_relaxed(const SafetyAtomicDouble *ptr) {
    double val;
    __atomic_load(ptr, &val, __ATOMIC_RELAXED);
    return val;
}
static inline void safety_atomic_store_double_relaxed(SafetyAtomicDouble *ptr, double val) {
    __atomic_store(ptr, &val, __ATOMIC_RELAXED);
}
static inline bool safety_atomic_load_bool_relaxed(const SafetyAtomicBool *ptr) {
    bool val;
    __atomic_load(ptr, &val, __ATOMIC_RELAXED);
    return val;
}
static inline void safety_atomic_store_bool_relaxed(SafetyAtomicBool *ptr, bool val) {
    __atomic_store(ptr, &val, __ATOMIC_RELAXED);
}

#define SAFETY_ATOMIC_INIT(ptr, val) \
    do { *(ptr) = (val); } while (0)
#define SAFETY_ATOMIC_LOAD_U32(ptr) \
    safety_atomic_load_u32_relaxed((ptr))
#define SAFETY_ATOMIC_LOAD_U32_ACQUIRE(ptr) \
    safety_atomic_load_u32_acquire((ptr))
#define SAFETY_ATOMIC_STORE_U32(ptr, val) \
    safety_atomic_store_u32_relaxed((ptr), (val))
#define SAFETY_ATOMIC_STORE_U32_RELEASE(ptr, val) \
    safety_atomic_store_u32_release((ptr), (val))
#define SAFETY_ATOMIC_LOAD_U64(ptr) \
    safety_atomic_load_u64_relaxed((ptr))
#define SAFETY_ATOMIC_STORE_U64(ptr, val) \
    safety_atomic_store_u64_relaxed((ptr), (val))
#define SAFETY_ATOMIC_LOAD_DOUBLE(ptr) \
    safety_atomic_load_double_relaxed((ptr))
#define SAFETY_ATOMIC_STORE_DOUBLE(ptr, val) \
    safety_atomic_store_double_relaxed((ptr), (val))
#define SAFETY_ATOMIC_LOAD_BOOL(ptr) \
    safety_atomic_load_bool_relaxed((ptr))
#define SAFETY_ATOMIC_STORE_BOOL(ptr, val) \
    safety_atomic_store_bool_relaxed((ptr), (val))
#endif

/* Aliases retrocompatíveis para consumidores de observador_primordial.h */
typedef SafetyProcessingFlag ObsProcessingFlag;
typedef SafetySeqCounter ObsSeqCounter;
typedef SafetyAtomicU32 ObsAtomicU32;
typedef SafetyAtomicDouble ObsAtomicDouble;
typedef SafetyAtomicBool ObsAtomicBool;

#define OBS_PROCESSING_TRY_ACQUIRE(flag_ptr) SAFETY_PROCESSING_TRY_ACQUIRE(flag_ptr)
#define OBS_PROCESSING_RELEASE(flag_ptr)     SAFETY_PROCESSING_RELEASE(flag_ptr)
#define OBS_PROCESSING_IS_SET(flag_ptr)      SAFETY_PROCESSING_IS_SET(flag_ptr)
#define OBS_SEQ_INIT(seq_ptr)                SAFETY_SEQ_INIT(seq_ptr)
#define OBS_SEQ_LOAD_ACQUIRE(seq_ptr)        SAFETY_SEQ_LOAD_ACQUIRE(seq_ptr)
#define OBS_SEQ_WRITE_BEGIN(seq_ptr)         SAFETY_SEQ_WRITE_BEGIN(seq_ptr)
#define OBS_SEQ_WRITE_END(seq_ptr)           SAFETY_SEQ_WRITE_END(seq_ptr)
#define OBS_SEQ_READ_FENCE()                 SAFETY_SEQ_READ_FENCE()
#define OBS_ATOMIC_INIT(ptr, val)            SAFETY_ATOMIC_INIT(ptr, val)
#define OBS_ATOMIC_LOAD_U32(ptr)             SAFETY_ATOMIC_LOAD_U32(ptr)
#define OBS_ATOMIC_STORE_U32(ptr, val)       SAFETY_ATOMIC_STORE_U32(ptr, val)
#define OBS_ATOMIC_LOAD_DOUBLE(ptr)          SAFETY_ATOMIC_LOAD_DOUBLE(ptr)
#define OBS_ATOMIC_STORE_DOUBLE(ptr, val)    SAFETY_ATOMIC_STORE_DOUBLE(ptr, val)
#define OBS_ATOMIC_LOAD_BOOL(ptr)            SAFETY_ATOMIC_LOAD_BOOL(ptr)
#define OBS_ATOMIC_STORE_BOOL(ptr, val)      SAFETY_ATOMIC_STORE_BOOL(ptr, val)

#endif /* SAFETY_KERNEL_ATOMICS_H */
