# Artifact Evaluation Guide

This Guide is to help you reproduce the results that we have showed in `README.md`. We assume that the environment has already been set up based on the `README.md` in the
root directory of the repository.

## 1. Basic Features

Please make sure that you are in the root directory of the repository and run

```bash
make clean && make
sudo ./bin/SND -l 5678 -s 8.8.8.8 -c ./artifact_evaluation/cached_domain.txt
```

If you want to test more arguments, please refer to the argument lists below.

| Argument           | Short  | Argument       | Default        | Description                                                                              |
| ------------------ | ------ | -------------- | -------------- | ---------------------------------------------------------------------------------------- |
| `--server`       | `-s` | `<ipv4>`     | *(required)* | Upstream DNS server address in dotted-decimal form. Program exits with usage if missing. |
| `--debug`        | `-d` | `[log_file]` | off            | Enable debug logging. If `log_file` is omitted, an auto-named file is used.            |
| `--cached`       | `-c` | `<file>`     | none           | Load pre-cached DNS records from `<file>` at startup.                                  |
| `--nonblocking`  | `-n` | *(none)*     | blocking       | Switch the event loop to non-blocking I/O. Without this flag, blocking mode is used.     |
| `--listenport`   | `-l` | `<1-65535>`  | `53`         | Local UDP port to listen on for client DNS queries.                                      |
| `--upstreamport` | `-u` | `<1-65535>`  | `53`         | Destination UDP port when forwarding queries to the upstream server.                     |

After that, you can open a new terminal to run `nslookup` command to test basic features, for example

```bash
nslookup

#make sure that you've entered the interactive mode

server 127.0.0.1
set port=5678 type=A
www.google.com

#test blocked domains (This domain exists but we block it deliberately)
www.bupt.edu.cn

#expected results: 
#Server:		127.0.0.1
#Address:	127.0.0.1#5678

#** server can't find www.bupt.edu.cn: NXDOMAIN
```

If you desire to test other types of DNS requests, for example, MX, just use

```bash
set type=MX
www.google.com
```

If you finished the basic tests, just press `Ctrl + C` and the program will exit gracefully.

## 2. No Cache QPS Test

Please make sure that you are in the root directory of the repository and you've compiled the binary file before.

If you haven't installed `dnsperf`, use the command below

```bash
#MacOS
brew install dnsperf

#Ubuntu/Debian
sudo apt install dnsperf

#Fedora/RedHat
sudo dnf install dnsperf
```

Now, we'll start to test the no-cache QPS of our DNS server.

```bash
#Terminal 1
sudo ./bin/SND -l 5678 -s 8.8.8.8
```

```bash
#Terminal 2
dnsperf -s 127.0.0.1 -d ./artifact_evaluation/A_request.txt -Q 50000 -q 50000 -p 5678 -l 60 | tee ./artifact_evaluation/No_Cache.log
```

If your network is fast enough or your organization does not have high-frequency UDP packets speed limits, you'll probably see the log like this:

```plaintext
DNS Performance Testing Tool
Version 2.15.0

[Status] Command line: dnsperf -s 127.0.0.1 -d ./artifact_evaluation/A_request.txt -Q 50000 -q 50000 -p 5678 -l 60
[Status] Sending queries (to 127.0.0.1:5678)
[Status] Started at: Wed Jun 10 16:16:03 2026
[Status] Stopping after 60.000000 seconds
[Status] Testing complete (time limit)

Statistics:

  Queries sent:         1348573
  Queries completed:    598351 (44.37%)
  Queries lost:         750222 (55.63%)
  Unexpected IDs:       211 (0.02%)

  Response codes:       NOERROR 561269 (93.80%), SERVFAIL 8169 (1.37%), NXDOMAIN 28896 (4.83%), REFUSED 17 (0.00%)
  Average packet size:  request 32, response 59
  Run time (s):         64.906003
  Queries per second:   9218.731278

  Average Latency (s):  0.392673 (min 0.000025, max 4.996178)
  Latency StdDev (s):   0.583499
```

The QPS will fluctuate due to your network status, but it will be at least 1k QPS. We tested this result at residential area in Beijing at Wednesday afternoon, which is less stressful than rush hours. If you try to reproduce it at 3 AM in Beijing residential area, the result may be more astonishing.


## 3. Full Cache QPS

To help you better test the performance of our program, we made up a cache file with 1 million domains with fake but legal dotted decimal IPv4 addresses, as shown in `./artifact_evaluation/full_cache.txt`. Note that the domains in `./artifact_evaluation/full_cache.txt` are exactly the same as the domains in `./artifact_evaluation/A_request.txt`.

This benchmark is designed to be served entirely from the local cache. The
reproduction scripts configure the upstream placeholder as `192.0.2.1`
(RFC 5737 TEST-NET-1), so even an unexpected cache miss cannot contact a real
public DNS resolver.

If you haven't installed `dnsperf`, see the installation commands in Section
2. Building the project and running the server require a Linux/WSL environment
with eBPF enabled.

### 3.1 Build

From the repository root:

```bash
make clean && make
```

The multi-threaded blocking server requires root (or both `CAP_BPF` and
`CAP_NET_ADMIN`) because it loads an eBPF `SK_REUSEPORT` selector.

### 3.2 CPU partitioning

Local benchmark throughput is heavily affected by CPU contention between the
server and `dnsperf`. Therefore, the two reproduction scripts automatically:

1. Detect the usable physical cores and select one allowed logical CPU per
   physical core.
2. Split the physical cores into two disjoint sets.
3. Pin the server and `dnsperf` with `taskset`.

By default, half of the physical cores are allocated to the server and the
other half to `dnsperf`. On an 8-physical-core machine, the plan is typically:

```plaintext
Server taskset CPUs:    0,2,4,6
Benchmark taskset CPUs: 8,10,12,14
dnsperf threads/clients: 16/32
```

The actual CPU numbers depend on the machine's SMT topology. The server still
creates `physical_cores - 1` worker threads internally, so on the reference
8-core machine it starts 7 workers while sharing the server's 4 assigned
physical cores. The remaining cores are reserved for the local benchmark.

You can inspect the plan without starting anything:

```bash
./artifact_evaluation/run_full_cache_server.sh --print-plan
./artifact_evaluation/run_full_cache_bench.sh --print-plan
```

To use a different split, set `BENCH_CLIENT_CORES` to the same value in both
terminals. For example, to give three physical cores to `dnsperf`:

```bash
BENCH_CLIENT_CORES=3 ./artifact_evaluation/run_full_cache_server.sh
BENCH_CLIENT_CORES=3 ./artifact_evaluation/run_full_cache_bench.sh
```

### 3.3 Run in two terminals

Keep both terminals in the repository root. Start the server first:

```bash
# Terminal 1
./artifact_evaluation/run_full_cache_server.sh
```

The script requests `sudo` automatically, pins the server with `taskset`, and
waits after printing:

```text
[server] wait for 'Load cached DNS file' before starting run_full_cache_bench.sh
```

Wait until the following message appears before starting the benchmark:

```text
Load cached DNS file: loaded 1000000, skipped 0 from './artifact_evaluation/full_cache.txt'
```

Then run the local full-cache benchmark in the second terminal:

```bash
# Terminal 2
./artifact_evaluation/run_full_cache_bench.sh
```

Both scripts use port `5678` by default. To use another port, set `SND_PORT` in
both terminals, for example:

```bash
SND_PORT=5680 ./artifact_evaluation/run_full_cache_server.sh
SND_PORT=5680 ./artifact_evaluation/run_full_cache_bench.sh
```

The benchmark script uses fixed `dnsperf -T 16 -c 32` settings and writes its output to `./artifact_evaluation/Full_Cache.log`. On the reference AMD Ryzen 7 8845H machine (8 physical cores / 16 logical CPUs), the 16-shard mutex implementation with 7 server workers produced these five runs:

```plaintext
(cache, -T, -c) = (16, 16, 32) #1 Queries per second:   614851.776604
(cache, -T, -c) = (16, 16, 32) #2 Queries per second:   647035.067459
(cache, -T, -c) = (16, 16, 32) #3 Queries per second:   635542.258646
(cache, -T, -c) = (16, 16, 32) #4 Queries per second:   647296.897426
(cache, -T, -c) = (16, 16, 32) #5 Queries per second:   640928.340524
```

The five-run median is **640,928.340524 QPS**, and the peak is **647,296.897426 QPS**.

Do not compare this benchmark using a single-client, unpinned `dnsperf`
command. In a local loopback test, one client socket receiving replies from
multiple server CPUs can become the bottleneck and plateau near 50k QPS,
even though the server itself can scale much higher.

## 4. Devices

Zero cache results were tested on a MacBook Pro (M4 Pro chip).

Full cache results were tested on a WSL laptop (AMD Ryzen R7-8845H chip).
