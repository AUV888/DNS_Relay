# 🚀 **SND** - **S**ND's **N**on-recursive **D**NS

[![C Standards](https://img.shields.io/badge/Language-POSIX%20C-blue.svg)]()  [![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20WSL2-brightgreen.svg)]()  [![Academic Score](https://img.shields.io/badge/Course%20Score-99%2F100-brightgreen.svg)]()  [![Full Cache](https://img.shields.io/badge/Full%20Cache-640k%20QPS-green.svg)]()  [![Artifacts Available](https://img.shields.io/badge/Artifacts-Available-brightgreen)](./artifact_evaluation/AE_README.md)

<p align="center"><a href="./README.zh-CN.md">中文</a></p>

> ⚠️
> **macOS is no longer supported starting with this multi-threaded version.** The server now depends on Linux eBPF (`BPF_PROG_TYPE_SK_REUSEPORT`, `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`, and `SO_ATTACH_REUSEPORT_EBPF`), which is unavailable on macOS. macOS users must use the stable single-threaded version.

## 📖 Project Overview

**SND** (**S**ND's **N**on-recursive **D**NS) is a lightweight, high-performance DNS relay server engineered in C, supporting DNS caching, request forwarding, concurrent query processing, and full logging. This project is the curriculum practice assignment for *Computer Network* from BUPT, running in a Linux / WSL2 environment.

The project's original name was **DNS Relay**, but we changed its name to emphasize that it is not merely a passive forwarder, but a high-capacity non-recursive DNS engine capable of blazingly fast local table lookups at scale (benchmarked at **1M+** entries) alongside transparent relaying.

This branch is the Linux/WSL2 multi-threaded version. Each worker owns a private `SO_REUSEPORT` socket, and an eBPF `SK_REUSEPORT` program distributes incoming packets independently of the packet 4-tuple.

> 🎓 **Course Project Notice:** This project was developed as the curriculum practice assignment for *Computer Networks* at BUPT and received a final score of **99 / 100** (1.5 credits).
>
> 🔬 **Artifact Evaluation:** To reproduce our figures and benchmark results, please refer to [./artifact_evaluation/AE_README.md](./artifact_evaluation/AE_README.md).

## ✨ Features

- ✅ **High Performance** - No Cache: **9,218.73** QPS, Full Cache: **640,928.34** QPS (5-run median; peak **647,296.90**)

<blockquote>

<details>
<summary>More details about performance</summary>
<br>
<p> <strong>Testing caveats and methodology:</strong> The "No Cache" figure (9,218.73 QPS) uses the 60-second test described in the artifact guide and is strongly dependent on the upstream resolver and network conditions. The full-cache benchmark is independent of upstream latency and is the primary indicator of the server's internal processing capability.</p>

<p> <strong>Full-cache result:</strong> The mutex implementation with 16 cache shards reached a five-run median of <strong>640,928.340524 QPS</strong> and a peak of <strong>647,296.897426 QPS</strong> using <code>dnsperf -T 16 -c 32</code>. The machine was an AMD Ryzen 7 8845H WSL2 environment with 8 physical cores and 16 logical CPUs; 7 server workers shared 4 physical cores while the local load generator used the other 4.</p>

<p> <strong>Local benchmark caveat:</strong> CPU affinity is important for localhost testing. An unpinned single-client <code>dnsperf</code> command can plateau near 50k QPS because one client socket receiving replies from multiple server CPUs becomes the bottleneck. Use the scripts in <code>artifact_evaluation/</code> for representative results.</p>
</details>
</blockquote>

- ✅ **eBPF `SO_REUSEPORT` Distribution** - An eBPF `BPF_PROG_TYPE_SK_REUSEPORT` program ignores `(srcIP, srcPort, dstIP, dstPort)` and selects a worker using `bpf_get_prandom_u32()` plus a `REUSEPORT_SOCKARRAY`, avoiding severe imbalance when many queries share one source IP/port.
- ✅ **No User-Space Dispatcher** - Each worker owns a private `SO_REUSEPORT` listening socket and a private upstream socket. There is no dispatcher thread or SPSC packet ring.
- ✅ **DNS Protocol Parsing** - Full DNS query/answer parsing with a zero-allocation fast path for cached A-record responses.
- ✅ **Lazy & Periodic Cleanup Cache Mechanism** - Efficient caching of DNS query results with sharded, mutex-protected cache storage.
- ✅ **Concurrent Processing** - Support for multiple simultaneous clients with sharded cache and transaction-ID tables.
- ✅ **Configuration Support** - Runtime configuration through GNU-style command-line arguments.
- ✅ **Binary Log Parser** - Includes `./bin/Parser` for inspecting binary debug logs with thread IDs.
- ❌ **macOS Unsupported** - This branch depends on Linux eBPF and does not build or run on macOS. Use the previous version for macOS.

## 🛠️ Development Environment

### Recommended Environment

- **OS**: Linux with eBPF support / WSL2
- **Kernel**: Must support `BPF_PROG_TYPE_SK_REUSEPORT`, `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`, and `SO_ATTACH_REUSEPORT_EBPF`
- **Privileges**: Root, or `CAP_BPF` and `CAP_NET_ADMIN` for blocking multi-threaded mode
- **Compiler**: GCC 13.3+
- **Debugger**: GDB
- **Editor**: VSCode with C/C++ extension

### Unsupported Environment

- **macOS is completely unsupported on this branch.** The eBPF reuseport mechanism is Linux-only. macOS users must use the single-threaded version.

## 🚀 Quick Start

### 1. Clone Repository

```bash
git clone https://github.com/AUV888/DNS_Relay.git
cd DNS_Relay
```

### 2. Build Project

```bash
make
```

Output:

- `./bin/SND`
- `./bin/Parser`

### 3. Run Server

```bash
# Required: -s/--server specifies the upstream DNS server (dotted-decimal IPv4).
# Root or CAP_BPF + CAP_NET_ADMIN is required for the eBPF selector.
sudo ./bin/SND -s 8.8.8.8

# Listen on a custom port. Binding port 53 and loading eBPF require privileges.
sudo ./bin/SND -s 8.8.8.8 -l 5353

# Legacy single-threaded non-blocking mode; this path does not load eBPF.
./bin/SND -s 8.8.8.8 -l 5353 -n

# Print full help.
./bin/SND
```

> Never configure a loopback address such as `127.0.0.1` as the upstream DNS server. The server rejects loopback upstreams to prevent routing loops and packet storms.

## ⚙️ Command-line Arguments

All options follow GNU style: short (`-d`), long (`--debug`), and single-dash long forms (`--d`) are accepted; short flags can be combined (e.g. `-dn`) as long as flags requiring an argument appear last.

| Argument           | Short  | Argument       | Default        | Description                                                                              |
| ------------------ | ------ | -------------- | -------------- | ---------------------------------------------------------------------------------------- |
| `--server`       | `-s` | `<ipv4>`     | *(required)* | Upstream DNS server address in dotted-decimal form. Program exits with usage if missing. |
| `--debug`        | `-d` | `[log_file]` | off            | Enable binary debug logging. If `log_file` is omitted, an auto-named file is used.     |
| `--cached`       | `-c` | `<file>`     | none           | Load pre-cached DNS records from `<file>` at startup.                                  |
| `--nonblocking`  | `-n` | *(none)*     | blocking       | Use the legacy single-threaded non-blocking event loop.                                  |
| `--listenport`   | `-l` | `<1-65535>`  | `53`         | Local UDP port to listen on for client DNS queries.                                      |
| `--upstreamport` | `-u` | `<1-65535>`  | `53`         | Destination UDP port when forwarding queries to the upstream server.                     |

### Examples

```bash
# Required server only.
sudo ./bin/SND -s 8.8.8.8

# Custom listen / upstream port.
sudo ./bin/SND -s 8.8.8.8 -l 5353 -u 53

# Long-option style.
sudo ./bin/SND --server 8.8.8.8 --listenport 5353

# Legacy non-blocking mode.
./bin/SND --server 8.8.8.8 --listenport 5353 --nonblocking
```

## 📁 Project Structure

```text
SND/
├── .github/
│   └── workflows/release.yml  #   tag-triggered Linux x86_64 release workflow
├── bin/                       # Build output (executable + .o files)
│   ├── SND                    #   final binary
│   └── Parser                 #   binary log parser
├── artifact_evaluation/
│   ├── AE_README.md           #   reproduction guide and latest measurements
│   ├── A_request.txt          #   1M benchmark requests
│   ├── cached_domain.txt      #   small cached-domain file
│   ├── full_cache.txt         #   1M pre-cached domains
│   ├── run_full_cache_bench.sh
│   └── run_full_cache_server.sh
├── include/                   # Public headers
│   ├── DNS_arguments.h        #   command-line argument globals and parser
│   ├── DNS_cache.h            #   sharded DNS cache
│   ├── DNS_convert.h          #   DNS wire format encode / decode
│   ├── DNS_debug.h            #   binary log writer and event enums
│   ├── DNS_id.h               #   sharded transaction-ID table
│   ├── DNS_reuseport_bpf.h    #   eBPF reuseport selector interface
│   ├── DNS_server.h           #   socket setup and worker event loops
│   └── DNS_struct.h           #   DNS message data structures
├── src/                       # Implementation files
│   ├── main.c                 #   program entry and physical-core detection
│   ├── DNS_arguments.c        #   GNU-style argv parser
│   ├── DNS_cache.c            #   cache implementation
│   ├── DNS_convert.c          #   DNS protocol parsing and reply encoding
│   ├── DNS_debug.c            #   thread-safe binary log writer
│   ├── DNS_id.c               #   transaction-ID mapping
│   ├── DNS_logparser.c        #   parser for binary logs
│   ├── DNS_reuseport_bpf.c    #   eBPF SK_REUSEPORT program loader
│   └── DNS_server.c           #   SO_REUSEPORT worker event loops
├── Makefile
├── README.md
└── README.zh-CN.md
```

## 📊 Usage Examples

### Basic Testing

```bash
sudo ./bin/SND -l 5678 -s 8.8.8.8 -c ./artifact_evaluation/cached_domain.txt -d ./testing.log
dnsperf -s 127.0.0.1 -d ./artifact_evaluation/A_request.txt -Q 50000 -q 50000 -p 5678 -l 60
```

### Configure Cached Domains

To use the `--cached (-c)` option, prepare a file containing one `<IPv4> <domain>` pair per line:

```text
# cached_domain.txt

# Standard local mappings
142.251.150.119 www.google.com
20.205.243.166 github.com

# Blocklist
0.0.0.0 blocklist_website.com

# Internal network mappings
10.3.8.6 internal_website.com
```

### Full-Cache Benchmark

The reproduction scripts automatically pin the server and `dnsperf` to disjoint physical CPU sets. By default, half of the usable physical cores are assigned to the server and half to the benchmark.

```bash
# Terminal 1
./artifact_evaluation/run_full_cache_server.sh

# Terminal 2, after the cache-load message appears
./artifact_evaluation/run_full_cache_bench.sh
```

On an 8-physical-core machine, the default taskset plan is typically:

```text
Server taskset CPUs:    0,2,4,6
Benchmark taskset CPUs: 8,10,12,14
dnsperf threads/clients: 16/32
```

The server still creates `physical_cores - 1` workers internally. The scripts use `192.0.2.1` (RFC 5737 TEST-NET-1) as the upstream placeholder so that accidental cache misses cannot contact a real public resolver.

Inspect the plan without starting the benchmark:

```bash
./artifact_evaluation/run_full_cache_server.sh --print-plan
./artifact_evaluation/run_full_cache_bench.sh --print-plan
```

The latest mutex result is a five-run median of **640,928.340524 QPS**, with a peak of **647,296.897426 QPS**. See [./artifact_evaluation/AE_README.md](./artifact_evaluation/AE_README.md) for all five measurements and override options such as `BENCH_CLIENT_CORES` and `SND_PORT`.

## 🔧 Build Options

```bash
# Standard build
make

# Clean build files
make clean

# Debug build with ThreadSanitizer
make debug

# Static x86_64 Linux release build (-O0)
make release
```

## 📝 Log Parsing

When `--debug (-d)` is enabled, the server writes a binary log. `./bin/Parser` reads the binary stream from `stdin` and prints human-readable records:

```bash
# Save parsed output.
cat /path/to/file | ./bin/Parser > /path/to/output/file 2>&1

# Filter events.
cat /path/to/file | ./bin/Parser | grep -i "cache"

# Keep ANSI colors through a pager.
cat /path/to/file | ./bin/Parser --color | less -R
```

Each record includes a writer tag such as `[main]` or `[pth3]`.

## 📈 Performance Metrics

The values below are taken from the latest [artifact evaluation guide](./artifact_evaluation/AE_README.md):

| Metric                |                 Expected | Description                                                                                                                                             |
| --------------------- | -----------------------: | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| No Cache Avg. Latency |               0.392673 s | Average query latency against a remote upstream; network dependent.                                                                                     |
| No Cache QPS          |             9,218.731278 | Network-dependent "No Cache" measurement from `AE_README.md`.                                                                                         |
| Full Cache QPS        | **640,928.340524** | Five-run median (peak 647,296.897426) for the 16-shard mutex cache with `dnsperf -T 16 -c 32`, 7 server workers, and the default 4+4 physical-core split on AMD Ryzen 7 8845H WSL2. |

## 👥 Development Team

| Contributor | Responsibilities                                                                                                   |
| ----------- | ------------------------------------------------------------------------------------------------------------------ |
| AUV888      | System Architecture, I/O Event Loop, Protocol Parsing, Binary Logging, eBPF SO_REUSEPORT Integration, Benchmarking |
