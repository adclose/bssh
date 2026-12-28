/*
 * Extra entropy from the machine's physical state, mixed into OpenSSL's
 * generator before every operation that draws randomness.
 *
 * This only ever ADDS to what the operating system supplies. The samples are
 * credited with zero entropy, so a machine whose readings are predictable is
 * exactly as strong as one without this file.
 */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif
#include "ossl.h"

#define POOL 512

struct pool {
    uint64_t v[POOL];
    size_t n;
};

static void put(struct pool *p, uint64_t x) {
    if (p->n < POOL) p->v[p->n++] = x;
}

/* Plain library calls: Blood refuses inline assembly in downloaded packages. */
static uint64_t ticks(void) {
    struct timespec t;
#ifdef CLOCK_MONOTONIC_RAW
    clock_gettime(CLOCK_MONOTONIC_RAW, &t);
#else
    clock_gettime(CLOCK_MONOTONIC, &t);
#endif
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

static void put_clock(struct pool *p, clockid_t id) {
    struct timespec t;
    if (clock_gettime(id, &t) == 0) {
        put(p, (uint64_t)t.tv_sec);
        put(p, (uint64_t)t.tv_nsec);
    }
}

/* How long cache-unfriendly memory accesses take. */
static void src_memory_timing(struct pool *p) {
    static _Thread_local unsigned char area[1 << 16];
    size_t at = 0;
    for (int i = 0; i < 64; i++) {
        uint64_t start = ticks();
        for (int j = 0; j < 64; j++) {
            at = (at + 4099) & (sizeof area - 1);
            *(volatile unsigned char *)&area[at] += 1;
        }
        put(p, ticks() - start);
    }
}

static void src_scheduler_timing(struct pool *p) {
    for (int i = 0; i < 16; i++) {
        uint64_t start = ticks();
        sched_yield();
        put(p, ticks() - start);
    }
}

static void src_clocks(struct pool *p) {
    put_clock(p, CLOCK_REALTIME);
    put_clock(p, CLOCK_MONOTONIC);
    put_clock(p, CLOCK_PROCESS_CPUTIME_ID);
    put_clock(p, CLOCK_THREAD_CPUTIME_ID);
}

static void src_usage(struct pool *p) {
    struct rusage u;
    if (getrusage(RUSAGE_SELF, &u) != 0) return;
    put(p, (uint64_t)u.ru_utime.tv_usec);
    put(p, (uint64_t)u.ru_stime.tv_usec);
    put(p, (uint64_t)u.ru_maxrss);
    put(p, (uint64_t)u.ru_minflt);
    put(p, (uint64_t)u.ru_majflt);
    put(p, (uint64_t)u.ru_nvcsw);
    put(p, (uint64_t)u.ru_nivcsw);
}

static void src_load(struct pool *p) {
    double load[3];
    int n = getloadavg(load, 3);
    for (int i = 0; i < n; i++) {
        uint64_t bits = 0;
        memcpy(&bits, &load[i], sizeof bits);
        put(p, bits);
    }
}

static void src_free_memory(struct pool *p) {
#ifdef __APPLE__
    uint32_t pages = 0;
    size_t len = sizeof pages;
    if (sysctlbyname("vm.page_free_count", &pages, &len, NULL, 0) == 0)
        put(p, pages);
#else
    long pages = sysconf(_SC_AVPHYS_PAGES);
    if (pages >= 0) put(p, (uint64_t)pages);
#endif
}

static void src_disk(struct pool *p) {
    struct statvfs s;
    if (statvfs("/", &s) == 0) {
        put(p, (uint64_t)s.f_bfree);
        put(p, (uint64_t)s.f_ffree);
    }
}

static void src_layout(struct pool *p) {
    int local = 0;
    void *heap = malloc(1);
    put(p, (uint64_t)(uintptr_t)&local);
    put(p, (uint64_t)(uintptr_t)heap);
    put(p, (uint64_t)getpid());
    free(heap);
}

static void (*const SOURCES[])(struct pool *) = {
    src_memory_timing, src_scheduler_timing, src_clocks, src_usage,
    src_load, src_free_memory, src_disk, src_layout,
};
#define NSOURCES (sizeof SOURCES / sizeof SOURCES[0])
#define AT_LEAST 4

/*
 * Samples a randomly chosen set of at least four sources. Returns how many were
 * used, or -1 if the generator itself is not working.
 */
int bssh_mix_physical(void) {
    struct pool p = { .n = 0 };
    unsigned char choice[NSOURCES], digest[64];
    unsigned int len = 0;
    size_t order[NSOURCES], count;
    int result = -1;

    if (RAND_priv_bytes(choice, (int)sizeof choice) != 1) return -1;
    for (size_t i = 0; i < NSOURCES; i++) order[i] = i;
    for (size_t i = NSOURCES - 1; i > 0; i--) {
        size_t j = choice[i] % (i + 1), t = order[i];
        order[i] = order[j];
        order[j] = t;
    }
    count = AT_LEAST + choice[0] % (NSOURCES - AT_LEAST + 1);
    for (size_t i = 0; i < count; i++) SOURCES[order[i]](&p);
    put(&p, ticks());

    if (EVP_Digest(p.v, p.n * sizeof p.v[0], digest, &len, EVP_sha512(), NULL) == 1 && len == 64) {
        RAND_add(digest, 64, 0.0);
        result = (int)count;
    }
    OPENSSL_cleanse(&p, sizeof p);
    OPENSSL_cleanse(digest, sizeof digest);
    OPENSSL_cleanse(choice, sizeof choice);
    return result;
}
