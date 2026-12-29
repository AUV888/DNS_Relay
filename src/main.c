#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../include/DNS_arguments.h"
#include "../include/DNS_cache.h"
#include "../include/DNS_debug.h"
#include "../include/DNS_server.h"
#include "../include/DNS_struct.h"

/* Shutdown flag.  Written only by the signal handler, polled by the
 * server event loop (and later by every worker thread). */
_Atomic int g_shutdown = 0;

/* Number of worker threads; detected at start-up, before any thread is
 * created.  Used by server_mode_blocking_set(). */
long worker_thread_cnt = 0;

typedef struct {
    int package_id;
    int core_id;
} physical_core_t;

/*
 * Count distinct (physical id, core id) pairs from /proc/cpuinfo.
 * sysconf(_SC_NPROCESSORS_ONLN) reports logical CPUs and therefore counts
 * SMT siblings twice; the worker target is physical cores minus one.
 */
static long detect_physical_cores(void) {
    FILE* fp = fopen("/proc/cpuinfo", "r");
    if (!fp)
        return -1;

    enum { MAX_PHYSICAL_CORES = 4096 };
    physical_core_t seen[MAX_PHYSICAL_CORES];
    long seen_count = 0;
    char line[256];
    int package_id = -1, core_id = -1;
    int have_package = 0, have_core = 0;

    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "processor", 9) == 0) {
            if (have_package && have_core && seen_count < MAX_PHYSICAL_CORES) {
                int duplicate = 0;
                for (long i = 0; i < seen_count; i++) {
                    if (seen[i].package_id == package_id && seen[i].core_id == core_id) {
                        duplicate = 1;
                        break;
                    }
                }
                if (!duplicate) {
                    seen[seen_count].package_id = package_id;
                    seen[seen_count].core_id = core_id;
                    seen_count++;
                }
            }
            have_package = 0;
            have_core = 0;
        } else if (sscanf(line, "physical id : %d", &package_id) == 1) {
            have_package = 1;
        } else if (sscanf(line, "core id : %d", &core_id) == 1) {
            have_core = 1;
        }
    }

    if (have_package && have_core && seen_count < MAX_PHYSICAL_CORES) {
        int duplicate = 0;
        for (long i = 0; i < seen_count; i++) {
            if (seen[i].package_id == package_id && seen[i].core_id == core_id) {
                duplicate = 1;
                break;
            }
        }
        if (!duplicate)
            seen_count++;
    }

    fclose(fp);
    return seen_count > 0 ? seen_count : -1;
}

static void sigint_handler(int sig) {
    (void)sig;
    /* Async-signal-safe ONLY: a single lock-free atomic store.
     *
     * The old handler also called fflush(log_fp) and cache_destroy()
     * here.  Neither is async-signal-safe — fflush() takes stdio locks
     * and cache_destroy() takes the cache shard mutexes and calls
     * free() — so a signal arriving at the wrong instruction could
     * deadlock the process or corrupt the heap.  All cleanup now lives
     * on the normal exit path in main(), which runs only after the
     * event loop has observed g_shutdown and returned. */
    atomic_store(&g_shutdown, 1);
}

int main(int argc, char* argv[]) {
    long physical_cores = detect_physical_cores();
    if (physical_cores < 1)
        physical_cores = sysconf(_SC_NPROCESSORS_ONLN);
    if (physical_cores < 1)
        physical_cores = 1;
    worker_thread_cnt = physical_cores > 1 ? physical_cores - 1 : 1;
    printf("Detected \033[31m\033[1m%ld\033[0m physical core%s; starting "
           "\033[31m\033[1m%ld\033[0m worker thread%s (+ main)\n\033[0m",
           physical_cores, physical_cores == 1 ? "" : "s",
           worker_thread_cnt, worker_thread_cnt == 1 ? "" : "s");

    parse_arguments(argc, argv);
    printf("Upstream server IPv4: %s\n", dns_server_addr);

    struct sigaction sa;
    sa.sa_handler = sigint_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);

    server_socket_init();
    load_cached_dns_file(g_cache);
    if (blocking_mode) {
        server_mode_blocking_set();
    } else {
        server_mode_non_blocking_set();
    }
    printf("\nexit\n");

    /* Cleanup moved out of the signal handler.  At this point the event
     * loop has returned, so no other code path can be touching the cache
     * or the log file.  Order matters: cache_destroy() and
     * server_socket_close() may still emit debug log records, so the log
     * file must be flushed and closed last. */
    cache_destroy(&g_cache);
    server_socket_close();
    log_close();
    return 0;
}
