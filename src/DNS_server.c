#include "../include/DNS_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Helper: set a file descriptor to non-blocking mode. */
static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

#include "../include/DNS_arguments.h"
#include "../include/DNS_cache.h"
#include "../include/DNS_convert.h"
#include "../include/DNS_debug.h"
#include "../include/DNS_id.h"
#include "../include/DNS_reuseport_bpf.h"
#include "../include/DNS_struct.h"

int local_socket_fd = -1;
int remote_socket_fd = -1;
int sock_addr_len;

struct sockaddr_in local_addr;
struct sockaddr_in remote_addr;

cache_set* g_cache;

void server_socket_init() {
    log_event_t l;
    sock_addr_len = sizeof(local_addr);

    memset(&local_addr, 0, sizeof(local_addr));
    memset(&remote_addr, 0, sizeof(remote_addr));

    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = INADDR_ANY;
    local_addr.sin_port = htons(dns_listen_port);

    remote_addr.sin_family = AF_INET;
    remote_addr.sin_addr.s_addr = inet_addr(dns_server_addr);
    remote_addr.sin_port = htons(dns_upstream_port);

    g_cache = create_hset();
    cache_init(g_cache);
    /* Initialize the sharded ID map (per-shard mutexes + cursors).  The
     * old table relied on static zero-initialization; the sharded one
     * needs explicit pthread_mutex_init before first use. */
    id_map_init();

    if (blocking_mode) {
        unsigned int workers =
            (unsigned int)(worker_thread_cnt > 0 ? worker_thread_cnt : 1);
        if (reuseport_bpf_init(workers) != 0) {
            fprintf(stderr,
                    "failed to initialize eBPF SO_REUSEPORT selector; "
                    "refusing to start with uneven kernel 4-tuple hashing\n");
            exit(EXIT_FAILURE);
        }
        if (debug_mode) {
            l = SOCKET_INIT_SUCCESS;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        return;
    }

    /* Legacy single-threaded (non-blocking) path: shared global sockets. */
    local_socket_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (local_socket_fd < 0) {
        if (debug_mode) {
            l = LOCAL_SOCKET_FAILED;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        exit(EXIT_FAILURE);
    }

    int opt = 1;
    if (setsockopt(local_socket_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        if (debug_mode) {
            l = SOCKET_OPT_FAILED;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        exit(EXIT_FAILURE);
    }

    if (bind(local_socket_fd, (const struct sockaddr*)&local_addr, sizeof(local_addr)) < 0) {
        if (debug_mode) {
            l = SOCKET_BIND_FAILED;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        exit(EXIT_FAILURE);
    }

    /* Non-blocking: the legacy loop busy-polls on it and treats EAGAIN
     * as "kernel buffer empty, spin on". */
    if (set_nonblocking(local_socket_fd) < 0) {
        if (debug_mode) {
            l = NON_BLOCK_MODE_LOCAL_FSETFL_ERR;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        exit(EXIT_FAILURE);
    }

    /* Legacy single-threaded (non-blocking) path also gets a global
     * upstream socket. */
    remote_socket_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (remote_socket_fd < 0) {
        if (debug_mode) {
            l = REMOTE_SOCKET_FAILED;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        exit(EXIT_FAILURE);
    }
    if (set_nonblocking(remote_socket_fd) < 0) {
        if (debug_mode) {
            l = NON_BLOCK_MODE_LOCAL_FSETFL_ERR;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        exit(EXIT_FAILURE);
    }

    if (debug_mode) {
        l = SOCKET_INIT_SUCCESS;
        uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
            (THREAD_MASK & ((uint64_t)log_thread_id << 32));
        log_write(pl);
    }
}

void server_socket_close() {
    log_event_t l;
    if (local_socket_fd != -1) {
        close(local_socket_fd);
        local_socket_fd = -1;
    }
    if (remote_socket_fd != -1) {
        close(remote_socket_fd);
        remote_socket_fd = -1;
    }
    reuseport_bpf_close();
    if (debug_mode) {
        l = SOCKET_CLOSE_SUCCESS;
        uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
            (THREAD_MASK & ((uint64_t)log_thread_id << 32));
        log_write(pl);
    }
}

/* -----------------------------------------------------------------------
 * Multi-threaded blocking mode.
 *
 * Each worker owns a private UDP listening socket bound with
 * SO_REUSEPORT plus a private upstream socket.  There is no user-space
 * packet dispatcher or queue: the kernel delivers each incoming query
 * directly to one worker's listening socket.
 *
 * The default SO_REUSEPORT hash is derived from the 4-tuple, which is
 * highly skewed when a load generator reuses one source IP/port.  The
 * attached BPF_PROG_TYPE_SK_REUSEPORT program ignores that hash, picks
 * a worker uniformly using bpf_get_prandom_u32(), and selects it from
 * the REUSEPORT_SOCKARRAY populated by all workers.
 * ----------------------------------------------------------------------- */

static pthread_mutex_t worker_start_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t worker_start_cond = PTHREAD_COND_INITIALIZER;
static long worker_setup_done = 0;
static long worker_setup_failed = 0;
static int worker_setup_go = 0;

static void worker_mark_setup_failed(void) {
    pthread_mutex_lock(&worker_start_mutex);
    worker_setup_failed++;
    pthread_cond_broadcast(&worker_start_cond);
    pthread_mutex_unlock(&worker_start_mutex);
}

static int worker_wait_for_start(void) {
    pthread_mutex_lock(&worker_start_mutex);
    worker_setup_done++;
    pthread_cond_broadcast(&worker_start_cond);
    while (!worker_setup_go && !atomic_load(&g_shutdown))
        pthread_cond_wait(&worker_start_cond, &worker_start_mutex);
    int run = worker_setup_go && !atomic_load(&g_shutdown);
    pthread_mutex_unlock(&worker_start_mutex);
    return run;
}

static int wait_for_worker_setup(long expected) {
    pthread_mutex_lock(&worker_start_mutex);
    while (worker_setup_done + worker_setup_failed < expected)
        pthread_cond_wait(&worker_start_cond, &worker_start_mutex);
    int ok = worker_setup_failed == 0 && worker_setup_done == expected;
    pthread_mutex_unlock(&worker_start_mutex);
    return ok;
}

static void release_workers(int run) {
    pthread_mutex_lock(&worker_start_mutex);
    worker_setup_go = run;
    if (!run)
        atomic_store(&g_shutdown, 1);
    pthread_cond_broadcast(&worker_start_cond);
    pthread_mutex_unlock(&worker_start_mutex);
}

static void close_worker_sockets(worker_ctx_t* ctx) {
    if (ctx->local_fd != -1) {
        close(ctx->local_fd);
        ctx->local_fd = -1;
    }
    if (ctx->remote_fd != -1) {
        close(ctx->remote_fd);
        ctx->remote_fd = -1;
    }
}

static void* worker_main(void* arg) {
    worker_ctx_t* ctx = (worker_ctx_t*)arg;

    /* Tag every log record this worker writes with its 0-based index.
     * Must happen before the first log_write() of this thread. */
    log_thread_id = (uint16_t)ctx->tid;

    ctx->local_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (ctx->local_fd < 0) {
        if (debug_mode) {
            log_event_t l = LOCAL_SOCKET_FAILED;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        goto setup_fail;
    }

    int opt = 1;
    if (setsockopt(ctx->local_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0 ||
        setsockopt(ctx->local_fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt)) < 0) {
        if (debug_mode) {
            log_event_t l = SOCKET_OPT_FAILED;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        goto setup_fail;
    }

    /* local_addr is read-only from this point on (filled once by
     * server_socket_init before any worker was created). */
    if (bind(ctx->local_fd, (const struct sockaddr*)&local_addr, sizeof(local_addr)) < 0) {
        if (debug_mode) {
            log_event_t l = SOCKET_BIND_FAILED;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        goto setup_fail;
    }

    if (reuseport_bpf_register_socket((unsigned int)ctx->tid, ctx->local_fd) != 0)
        goto setup_fail;

    /* Each worker owns its upstream socket: replies from the upstream
     * server match this socket's 4-tuple, so they return to this worker. */
    ctx->remote_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (ctx->remote_fd < 0) {
        if (debug_mode) {
            log_event_t l = REMOTE_SOCKET_FAILED;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        goto setup_fail;
    }

    /* Non-blocking fds let the loop drain every pending datagram in one
     * select() wake-up instead of returning to select after each one. */
    if (set_nonblocking(ctx->local_fd) < 0 || set_nonblocking(ctx->remote_fd) < 0) {
        if (debug_mode) {
            log_event_t l = NON_BLOCK_MODE_LOCAL_FSETFL_ERR;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        goto setup_fail;
    }

    /* All sockets must be in the reuseport group and registered in the
     * BPF sockarray before traffic is dispatched through the program. */
    if (!worker_wait_for_start())
        goto cleanup;

    int maxfd = (ctx->local_fd > ctx->remote_fd ? ctx->local_fd : ctx->remote_fd) + 1;

    /* Per-worker throttle counter for the timeout heartbeat log. */
    int timeout_cnt = 0;

    while (!atomic_load(&g_shutdown)) {
        fd_set rset;
        FD_ZERO(&rset);
        FD_SET(ctx->local_fd, &rset);
        FD_SET(ctx->remote_fd, &rset);

        /* Wake up at least once per second so we can run housekeeping. */
        struct timeval tv = {1, 0};
        int n = select(maxfd, &rset, NULL, NULL, &tv);

        if (n < 0) {
            if (errno == EINTR) {
                if (debug_mode) {
                    log_event_t l = BLOCK_MODE_ERRNO_EINTR;
                    uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                        (THREAD_MASK & ((uint64_t)log_thread_id << 32));
                    log_write(pl);
                }
                continue;  // interrupted by signal, retry
            }
            if (debug_mode) {
                log_event_t l = BLOCK_MODE_ERRNO_SELECT;
                uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                    (THREAD_MASK & ((uint64_t)log_thread_id << 32));
                log_write(pl);
            }
            break;
        }

        if (n == 0) {
            // Timeout: run periodic housekeeping, then go back to sleep.
            // Log throttle: only write a BLOCK_MODE_TIMEOUT record every
            // 30 timeouts (30s) to avoid flooding the log.
            timeout_cnt++;
            if (debug_mode) {
                if (timeout_cnt >= 30) {
                    log_event_t l = BLOCK_MODE_TIMEOUT;
                    uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                        (THREAD_MASK & ((uint64_t)log_thread_id << 32));
                    log_write(pl);
                    timeout_cnt = 0;
                }
            }
            /* Only worker 0 sweeps the ID map.  Every shard is
             * mutex-protected so the sweep is safe to run, but doing it
             * N times per second would be pure lock contention. */
            if (ctx->tid == 0) {
                id_map_sweep_timeout();
            }
            continue;
        }

        /* Drain all pending packets from each ready socket so that the
         * kernel buffer never builds up across select() calls. */
        if (FD_ISSET(ctx->local_fd, &rset)) {
            while (1) {
                if (debug_mode) {
                    log_event_t l = BLOCK_MODE_LOCAL_RECEIVE;
                    uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                        (THREAD_MASK & ((uint64_t)log_thread_id << 32));
                    log_write(pl);
                }
                int local = local_receive(ctx);
                if (debug_mode) {
                    log_event_t l = BLOCK_MODE_LOCAL_RECEIVE_NUM;
                    uint64_t pl =
                        (EVENT_MASK & ((uint64_t)l << 48)) |
                        (THREAD_MASK & ((uint64_t)log_thread_id << 32)) |
                        (INFO_MASK & (uint64_t)local);
                    log_write(pl);
                }
                if (local == 0)
                    break;
            }
        }
        if (FD_ISSET(ctx->remote_fd, &rset)) {
            while (1) {
                if (debug_mode) {
                    log_event_t l = BLOCK_MODE_REMOTE_RECEIVE;
                    uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                        (THREAD_MASK & ((uint64_t)log_thread_id << 32));
                    log_write(pl);
                }
                int remote = remote_receive(ctx);
                if (debug_mode) {
                    log_event_t l = BLOCK_MODE_REMOTE_RECEIVE_NUM;
                    uint64_t pl =
                        (EVENT_MASK & ((uint64_t)l << 48)) |
                        (THREAD_MASK & ((uint64_t)log_thread_id << 32)) |
                        (INFO_MASK & (uint64_t)remote);
                    log_write(pl);
                }
                if (remote == 0)
                    break;
            }
        }
    }

cleanup:
    close_worker_sockets(ctx);
    return NULL;

setup_fail:
    worker_mark_setup_failed();
    goto cleanup;
}

void server_mode_blocking_set() {
    if (debug_mode) {
        log_event_t l = BLOCK_MODE_START;
        uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
            (THREAD_MASK & ((uint64_t)log_thread_id << 32));
        log_write(pl);
    }

    long n = worker_thread_cnt > 0 ? worker_thread_cnt : 1;
    pthread_t* tids = (pthread_t*)malloc((size_t)n * sizeof(pthread_t));
    worker_ctx_t* ctxs = (worker_ctx_t*)calloc((size_t)n, sizeof(worker_ctx_t));
    if (!tids || !ctxs) {
        fprintf(stderr, "failed to allocate worker thread contexts\n");
        free(tids);
        free(ctxs);
        atomic_store(&g_shutdown, 1);
        return;
    }

    long started = 0;
    for (long i = 0; i < n; i++) {
        ctxs[i].tid = (int)i;
        ctxs[i].local_fd = -1;
        ctxs[i].remote_fd = -1;
        ctxs[i].remote_addr = remote_addr; /* read-only snapshot */
        if (pthread_create(&tids[i], NULL, worker_main, &ctxs[i]) != 0) {
            fprintf(stderr, "failed to start worker thread %ld\n", i);
            break;
        }
        started++;
    }

    int setup_ok = wait_for_worker_setup(started);
    int run_workers = 0;
    if (started != n) {
        fprintf(stderr, "only %ld of %ld worker threads started; shutting down\n", started, n);
    } else if (!setup_ok) {
        fprintf(stderr, "one or more worker sockets failed to initialize; shutting down\n");
    } else if (reuseport_bpf_attach_group(ctxs[0].local_fd) == 0) {
        run_workers = 1;
        printf("eBPF SO_REUSEPORT selector enabled: random across %ld workers\n", n);
    }

    release_workers(run_workers);

    /* Wait for every worker; each one exits on its own once it observes
     * g_shutdown (at most ~1s, bounded by the select timeout), or enters
     * its receive loop after the startup barrier is released. */
    for (long i = 0; i < started; i++) {
        pthread_join(tids[i], NULL);
    }

    free(tids);
    free(ctxs);
}

void server_mode_non_blocking_set() {
    int flags;

    log_event_t l;
    if (debug_mode) {
        l = NON_BLOCK_MODE_START;
        uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
            (THREAD_MASK & ((uint64_t)log_thread_id << 32));
        log_write(pl);
    }
    flags = fcntl(local_socket_fd, F_GETFL, 0);  // get file status flags
    if (flags < 0) {
        if (debug_mode) {
            l = NON_BLOCK_MODE_LOCAL_FGETFL_ERR;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        return;
    }
    if (fcntl(local_socket_fd, F_SETFL, flags | O_NONBLOCK) < 0) {  // set file status flags
        if (debug_mode) {
            l = NON_BLOCK_MODE_LOCAL_FSETFL_ERR;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
    }

    flags = fcntl(remote_socket_fd, F_GETFL, 0);
    if (flags < 0) {
        if (debug_mode) {
            l = NON_BLOCK_MODE_REMOTE_FGETFL_ERR;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        return;
    }
    if (fcntl(remote_socket_fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        if (debug_mode) {
            l = NON_BLOCK_MODE_REMOTE_FSETFL_ERR;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
    }

    /* Wrap the two legacy global sockets in a worker context so both
     * modes share exactly the same packet-processing code path. */
    worker_ctx_t ctx;
    ctx.tid = 0;
    ctx.local_fd = local_socket_fd;
    ctx.remote_fd = remote_socket_fd;
    ctx.remote_addr = remote_addr;

    time_t last_sweep = time(NULL);

    while (1) {
        if (atomic_load(&g_shutdown)) {
            return;
        }
        local_receive(&ctx);
        if (debug_mode) {
            l = NON_BLOCK_MODE_LOCAL_RECEIVE;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        remote_receive(&ctx);
        if (debug_mode) {
            l = NON_BLOCK_MODE_REMOTE_RECEIVE;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        time_t now = time(NULL);
        if (now - last_sweep >= 1) {
            if (debug_mode) {
                l = NON_BLOCK_SWEEP;
                uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                    (THREAD_MASK & ((uint64_t)log_thread_id << 32));
                log_write(pl);
            }
            id_map_sweep_timeout();
            last_sweep = now;
        }
    }
}

static inline void cache_answers_from_msg(uint32_t* ipv4, uint32_t* ttl, char* name) {
    if (!g_cache)
        return;
    cache_insert(g_cache, name, *ipv4, *ttl);
    if (debug_mode) {
        log_event_t l = REMOTE_RECEIVE_CACHED_ANSWER_SUCCESS;
        uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
            (THREAD_MASK & ((uint64_t)log_thread_id << 32));
        log_write(pl);
    }
}

int remote_receive(worker_ctx_t* ctx) {
    uint8_t buf_recv[BUFFER_SIZE];

    log_event_t l;
    struct sockaddr_in upstream_addr;
    socklen_t upstream_len = sizeof(upstream_addr);

    int msg_size = recvfrom(ctx->remote_fd, (void*)buf_recv, sizeof(buf_recv), 0,
                            (struct sockaddr*)&upstream_addr, &upstream_len);
    if (msg_size < 0) {
        /* EAGAIN / EWOULDBLOCK means the buffer is empty — stop draining. */
        return 0;
    }
    if (msg_size < 12) {
        if (debug_mode) {
            l = REMOTE_RECEIVE_MSG_SIZE_ERR;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        return 1; /* consumed one (malformed) datagram, keep draining */
    }

    uint16_t new_id_be;
    memcpy(&new_id_be, buf_recv, 2);
    uint16_t new_id = ntohs(new_id_be);

    uint16_t orig_id = 0;
    struct sockaddr_in client_addr;
    if (!id_map_find(new_id, &orig_id, &client_addr)) {  // no original id, drop
        if (debug_mode) {
            l = REMOTE_RECEIVE_NO_ORIG_ID_DROP;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        return 1; /* consumed one datagram (dropped), keep draining */
    }

    uint16_t orig_id_be = htons(orig_id);
    memcpy(buf_recv, &orig_id_be, 2);

    sendto(ctx->local_fd, (const void*)buf_recv, msg_size, 0,
           (const struct sockaddr*)&client_addr, sizeof(client_addr));

    if (debug_mode) {
        l = REMOTE_RECEIVE_SENT_TO_CLIENT;
        uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
            (THREAD_MASK & ((uint64_t)log_thread_id << 32));
        log_write(pl);
    }
    id_map_erase(new_id);

    if (g_cache != NULL) {
        if (debug_mode) {
            l = REMOTE_RECEIVE_HAS_GLOBAL_CACHE;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        char name[DNS_RR_NAME_MAX_SIZE] = {0};
        uint32_t ipv4 = 0, ttl = 0;
        char is_A_type = 0;
        uint8_t* buf = buf_recv + 12;
        uint8_t* start = buf_recv;
        buf = get_dns_question(buf, start, start + msg_size);
        if (buf != NULL) {
            buf = get_dns_answer(buf, start, start + msg_size, name, &ipv4, &is_A_type, &ttl);
        }
        if (is_A_type) {
            cache_answers_from_msg(&ipv4, &ttl, name);
        }

    } else if (g_cache == NULL && debug_mode) {
        l = REMOTE_RECEIVE_NO_GLOBAL_CACHE;
        uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
            (THREAD_MASK & ((uint64_t)log_thread_id << 32));
        log_write(pl);
    }
    return 1; /* successfully processed one datagram */
}

/* -----------------------------------------------------------------------
 * local_process_packet — handle one already-received client query.
 *
 * Shared by the per-worker select() loop and the legacy single-threaded
 * non-blocking loop.  Both paths recvfrom() their own listening socket
 * before calling this helper.
 *
 * buf_recv must be writable: the slow path rewrites the DNS transaction
 * ID in place before forwarding to the upstream server.
 * Returns 1 once the datagram has been consumed (answered or forwarded).
 * ----------------------------------------------------------------------- */
static int local_process_packet(worker_ctx_t* ctx, uint8_t* buf_recv, int msg_size,
                                const struct sockaddr_in* client_addr, socklen_t client_len) {
    log_event_t l;
    uint8_t buf_to_send[BUFFER_SIZE];

    /* ------------------------------------------------------------------
     * Fast path: try to satisfy the query from cache without any heap
     * allocation.  Falls through to the full decode path on miss.
     * ------------------------------------------------------------------ */
    if (g_cache != NULL && msg_size >= 12) {
        dns_query_fast_t qf;
        if (dns_query_decode_fast(buf_recv, msg_size, &qf) && qf.q_type == DNS_TYPE_A) {
            if (debug_mode) {
                l = LOCAL_RECEIVE_CAN_RESOLVE_LOCALLY;
                uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                    (THREAD_MASK & ((uint64_t)log_thread_id << 32));
                log_write(pl);
            }
            uint32_t ip = 0;
            if (cache_find(g_cache, qf.q_name, &ip)) {
                if (debug_mode) {
                    l = LOCAL_RECEIVE_HIT_CACHE;
                    uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                        (THREAD_MASK & ((uint64_t)log_thread_id << 32));
                    pl |= (INFO_MASK & ip);
                    log_write(pl);
                }
                uint8_t ip_addr[4];
                ip_addr[0] = (uint8_t)((ip >> 24) & 0xFF);
                ip_addr[1] = (uint8_t)((ip >> 16) & 0xFF);
                ip_addr[2] = (uint8_t)((ip >> 8) & 0xFF);
                ip_addr[3] = (uint8_t)(ip & 0xFF);

                int nxdomain = (ip == 0);
                int reply_size = dns_reply_encode_fast(&qf, ip_addr, nxdomain, buf_to_send);
                if (reply_size > 0) {
                    sendto(ctx->local_fd, (const void*)buf_to_send, reply_size, 0,
                           (const struct sockaddr*)client_addr, client_len);
                } else {
                    if (debug_mode) {
                        l = LOCAL_RECEIVE_REPLY_SIZE_ERROR;
                        uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                            (THREAD_MASK & ((uint64_t)log_thread_id << 32));
                        log_write(pl);
                    }
                }
                if (debug_mode) {
                    l = LOCAL_RECEIVE_DNS_MESSAGE_FREE_SUCCESS;
                    uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                        (THREAD_MASK & ((uint64_t)log_thread_id << 32));
                    log_write(pl);
                }
                return 1;
            }
        }
    }

    /* ------------------------------------------------------------------
     * Slow path: full decode (cache miss, non-A query, or fast-decode
     * failure).  Forward the query to the upstream resolver.
     * ------------------------------------------------------------------ */
    if (debug_mode) {
        l = LOCAL_RECEIVE_CANNOT_HIT_CACHE;
        uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
            (THREAD_MASK & ((uint64_t)log_thread_id << 32));
        log_write(pl);
    }

    if (msg_size < 12) {
        if (debug_mode) {
            l = LOCAL_RECEIVE_DECODE_NULL_HEADER;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        return 1; /* consumed one datagram */
    }

    uint16_t orig_id = (buf_recv[0] << 8) | (buf_recv[1]);

    uint16_t new_id = 0;
    if (!id_map_insert(orig_id, client_addr, &new_id)) {  // no empty slot, drop
        if (debug_mode) {
            l = LOCAL_RECEIVE_NO_EMPTY_SLOT_DROP;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            log_write(pl);
        }
        return 1;
    }

    uint16_t new_id_be = htons(new_id);
    memcpy(buf_recv, &new_id_be, 2);

    sendto(ctx->remote_fd, (const void*)buf_recv, msg_size, 0,
           (const struct sockaddr*)&ctx->remote_addr, sizeof(ctx->remote_addr));

    if (debug_mode) {
        l = LOCAL_RECEIVE_SENT_TO_UPSTREAM;
        uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
            (THREAD_MASK & ((uint64_t)log_thread_id << 32));
        log_write(pl);
    }
    return 1;
}

/* Receive one query from this worker's private SO_REUSEPORT socket and
 * process it.  Returns 0 when non-blocking recvfrom() hits EAGAIN. */
int local_receive(worker_ctx_t* ctx) {
    uint8_t buf_recv[BUFFER_SIZE];
    struct sockaddr_in client_addr;
    socklen_t client_len = sizeof(client_addr);
    memset(&client_addr, 0, sizeof(client_addr));

    int msg_size = recvfrom(ctx->local_fd, (void*)buf_recv, sizeof(buf_recv), 0,
                            (struct sockaddr*)&client_addr, &client_len);
    if (msg_size < 0) {
        /* EAGAIN / EWOULDBLOCK: no more packets in the kernel buffer. */
        return 0;
    }
    if (msg_size == 0) {
        if (debug_mode) {
            log_event_t l = LOCAL_RECEIVE_RECVFROM_FAILED;
            uint64_t pl = (EVENT_MASK & ((uint64_t)l << 48)) |
                (THREAD_MASK & ((uint64_t)log_thread_id << 32));
            pl |= (INFO_MASK & ntohl(client_addr.sin_addr.s_addr));
            log_write(pl);
        }
        return 1; /* consumed one (empty) datagram */
    }
    return local_process_packet(ctx, buf_recv, msg_size, &client_addr, client_len);
}
