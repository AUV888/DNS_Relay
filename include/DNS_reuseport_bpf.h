#ifndef DNS_REUSEPORT_BPF_H
#define DNS_REUSEPORT_BPF_H

/*
 * Install an eBPF SK_REUSEPORT selector that ignores the packet 4-tuple
 * and picks a worker socket uniformly at random.
 *
 * reuseport_bpf_init() creates the REUSEPORT_SOCKARRAY map and loads the
 * eBPF program.  Each worker must bind its SO_REUSEPORT UDP socket and
 * register it with reuseport_bpf_register_socket() before
 * reuseport_bpf_attach_group() attaches the program to the group.
 */
int reuseport_bpf_init(unsigned int worker_count);
int reuseport_bpf_register_socket(unsigned int worker_index, int socket_fd);
int reuseport_bpf_attach_group(int socket_fd);
void reuseport_bpf_close(void);

#endif
