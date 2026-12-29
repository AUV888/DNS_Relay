#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../include/DNS_reuseport_bpf.h"

#include <errno.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SO_ATTACH_REUSEPORT_EBPF
#define SO_ATTACH_REUSEPORT_EBPF 52
#endif

#define SND_BPF_REG_0 0
#define SND_BPF_REG_1 1
#define SND_BPF_REG_2 2
#define SND_BPF_REG_3 3
#define SND_BPF_REG_4 4
#define SND_BPF_REG_6 6
#define SND_BPF_REG_10 10

#define SND_BPF_FUNC_GET_PRANDOM_U32 7
#define SND_BPF_FUNC_SK_SELECT_REUSEPORT 82

#define SND_BPF_INSN(CODE, DST, SRC, OFF, IMM) \
    ((struct bpf_insn){ .code = (CODE), .dst_reg = (DST), .src_reg = (SRC), \
                        .off = (OFF), .imm = (IMM) })

#define SND_BPF_MOV64_REG(DST, SRC) \
    SND_BPF_INSN(BPF_ALU64 | BPF_MOV | BPF_X, (DST), (SRC), 0, 0)
#define SND_BPF_MOV64_IMM(DST, IMM) \
    SND_BPF_INSN(BPF_ALU64 | BPF_MOV | BPF_K, (DST), 0, 0, (IMM))
#define SND_BPF_ALU64_IMM(OP, DST, IMM) \
    SND_BPF_INSN(BPF_ALU64 | (OP) | BPF_K, (DST), 0, 0, (IMM))
#define SND_BPF_STX_MEM_W(DST, SRC, OFF) \
    SND_BPF_INSN(BPF_STX | BPF_W | BPF_MEM, (DST), (SRC), (OFF), 0)
#define SND_BPF_CALL(FUNC) \
    SND_BPF_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, (FUNC))
#define SND_BPF_EXIT_INSN() \
    SND_BPF_INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)

static int reuseport_map_fd = -1;
static int reuseport_prog_fd = -1;
static unsigned int reuseport_worker_count = 0;

static int bpf_syscall(enum bpf_cmd cmd, union bpf_attr* attr) {
    return (int)syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

static int create_reuseport_map(unsigned int worker_count) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));

    attr.map_type = BPF_MAP_TYPE_REUSEPORT_SOCKARRAY;
    attr.key_size = sizeof(uint32_t);
    attr.value_size = sizeof(uint32_t);
    attr.max_entries = worker_count;
    memcpy(attr.map_name, "snd_reuseport", sizeof("snd_reuseport"));

    return bpf_syscall(BPF_MAP_CREATE, &attr);
}

static int load_reuseport_program(int map_fd, unsigned int worker_count) {
    /*
     * struct sk_reuseport_md *ctx is in r1 on entry.
     *
     *   r6 = r1                         save ctx across helper calls
     *   call bpf_get_prandom_u32()      r0 = random u32
     *   r0 %= worker_count              ignore the kernel 4-tuple hash
     *   *(u32 *)(r10 - 4) = r0          key for the reuseport sockarray
     *   r1 = r6
     *   r2 = map_fd                     BPF_PSEUDO_MAP_FD
     *   r3 = r10 - 4
     *   r4 = 0
     *   call bpf_sk_select_reuseport()
     *   r0 = SK_PASS                    helper failure falls back to hash
     *   exit
     */
    struct bpf_insn insns[] = {
        SND_BPF_MOV64_REG(SND_BPF_REG_6, SND_BPF_REG_1),
        SND_BPF_CALL(SND_BPF_FUNC_GET_PRANDOM_U32),
        SND_BPF_ALU64_IMM(BPF_MOD, SND_BPF_REG_0, (int)worker_count),
        SND_BPF_STX_MEM_W(SND_BPF_REG_10, SND_BPF_REG_0, -4),
        SND_BPF_MOV64_REG(SND_BPF_REG_1, SND_BPF_REG_6),
        SND_BPF_INSN(BPF_LD | BPF_DW | BPF_IMM, SND_BPF_REG_2,
                     BPF_PSEUDO_MAP_FD, 0, map_fd),
        SND_BPF_INSN(0, 0, 0, 0, 0),
        SND_BPF_MOV64_REG(SND_BPF_REG_3, SND_BPF_REG_10),
        SND_BPF_ALU64_IMM(BPF_ADD, SND_BPF_REG_3, -4),
        SND_BPF_MOV64_IMM(SND_BPF_REG_4, 0),
        SND_BPF_CALL(SND_BPF_FUNC_SK_SELECT_REUSEPORT),
        SND_BPF_MOV64_IMM(SND_BPF_REG_0, SK_PASS),
        SND_BPF_EXIT_INSN(),
    };
    char log_buf[16384] = {0};
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));

    attr.prog_type = BPF_PROG_TYPE_SK_REUSEPORT;
    attr.expected_attach_type = BPF_SK_REUSEPORT_SELECT;
    attr.insn_cnt = (uint32_t)(sizeof(insns) / sizeof(insns[0]));
    attr.insns = (uintptr_t)insns;
    attr.license = (uintptr_t)"GPL";
    attr.log_level = 1;
    attr.log_size = sizeof(log_buf);
    attr.log_buf = (uintptr_t)log_buf;
    memcpy(attr.prog_name, "snd_reuseport", sizeof("snd_reuseport"));

    int prog_fd = bpf_syscall(BPF_PROG_LOAD, &attr);
    if (prog_fd < 0) {
        int saved_errno = errno;
        fprintf(stderr, "reuseport eBPF load failed: %s\n", strerror(saved_errno));
        if (saved_errno == EPERM || saved_errno == EACCES) {
            fprintf(stderr,
                    "Hint: run as root or grant CAP_BPF and CAP_NET_ADMIN.\n");
        }
        if (log_buf[0] != '\0')
            fprintf(stderr, "reuseport eBPF verifier log:\n%s\n", log_buf);
        errno = saved_errno;
    }
    return prog_fd;
}

int reuseport_bpf_init(unsigned int worker_count) {
    if (worker_count == 0) {
        errno = EINVAL;
        return -1;
    }

    reuseport_bpf_close();

    int map_fd = create_reuseport_map(worker_count);
    if (map_fd < 0) {
        fprintf(stderr, "reuseport eBPF map create failed: %s\n", strerror(errno));
        return -1;
    }

    int prog_fd = load_reuseport_program(map_fd, worker_count);
    if (prog_fd < 0) {
        close(map_fd);
        return -1;
    }

    reuseport_map_fd = map_fd;
    reuseport_prog_fd = prog_fd;
    reuseport_worker_count = worker_count;
    return 0;
}

int reuseport_bpf_register_socket(unsigned int worker_index, int socket_fd) {
    if (reuseport_map_fd < 0 || worker_index >= reuseport_worker_count) {
        errno = EINVAL;
        return -1;
    }

    uint32_t key = worker_index;
    int value = socket_fd;
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)reuseport_map_fd;
    attr.key = (uintptr_t)&key;
    attr.value = (uintptr_t)&value;
    attr.flags = BPF_ANY;

    if (bpf_syscall(BPF_MAP_UPDATE_ELEM, &attr) < 0) {
        fprintf(stderr,
                "reuseport eBPF register worker %u socket failed: %s\n",
                worker_index, strerror(errno));
        return -1;
    }
    return 0;
}

int reuseport_bpf_attach_group(int socket_fd) {
    if (reuseport_prog_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    if (setsockopt(socket_fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_EBPF,
                   &reuseport_prog_fd, sizeof(reuseport_prog_fd)) < 0) {
        fprintf(stderr, "reuseport eBPF attach failed: %s\n", strerror(errno));
        return -1;
    }
    return 0;
}

void reuseport_bpf_close(void) {
    if (reuseport_prog_fd >= 0) {
        close(reuseport_prog_fd);
        reuseport_prog_fd = -1;
    }
    if (reuseport_map_fd >= 0) {
        close(reuseport_map_fd);
        reuseport_map_fd = -1;
    }
    reuseport_worker_count = 0;
}
