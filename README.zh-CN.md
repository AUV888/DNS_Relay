# 🚀 **SND** - **S**ND's **N**on-recursive **D**NS

[![C Standards](https://img.shields.io/badge/Language-POSIX%20C-blue.svg)]()  [![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20WSL2-brightgreen.svg)]()  [![Academic Score](https://img.shields.io/badge/Course%20Score-99%2F100-brightgreen.svg)]()  [![Full Cache](https://img.shields.io/badge/Full%20Cache-640k%20QPS-green.svg)]()  [![Artifacts Available](https://img.shields.io/badge/Artifacts-Available-brightgreen)](./artifact_evaluation/AE_README.md)

<p align="center"><a href="./README.md">English</a></p>

> ⚠️
> **从本多线程版本开始，macOS 完全不再受支持。** 服务端现在依赖 Linux eBPF（`BPF_PROG_TYPE_SK_REUSEPORT`、`BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` 和 `SO_ATTACH_REUSEPORT_EBPF`），而 macOS 不提供这些能力。macOS 用户必须使用稳定单线程版本。

## 📖 项目概述

**SND**（**S**ND 的 **N**on-recursive **D**NS）是一个使用 C 语言实现的高性能轻量级 DNS 中继服务器，支持 DNS 缓存、请求转发、并发查询处理以及完整的日志功能。本项目是北京邮电大学《计算机网络课程设计》项目，运行于 Linux / WSL2 环境。

项目原名 **DNS Relay**。我们修改名称是为了强调它不仅是一个被动转发器，还是一个具备大规模本地表查询能力的非递归 DNS 引擎，能够在透明中继的同时支持 **100 万级**缓存条目。

本分支是 Linux/WSL2 多线程版本。每个 worker 拥有独立的 `SO_REUSEPORT` socket，并通过 eBPF `SK_REUSEPORT` 程序绕开数据包四元组哈希，将请求分配到不同 worker。

> 🎓 **课程项目说明：** 本项目为北京邮电大学《计算机网络课程设计》项目，最终成绩为 **99 / 100**（1.5 学分）。
>
> 🔬 **Artifact Evaluation：** 如需复现性能数据和基准测试，请参考 [./artifact_evaluation/AE_README.md](./artifact_evaluation/AE_README.md)。

## ✨ 功能特性

- ✅ **高性能** — No Cache：**9,218.73** QPS；Full Cache：**640,928.34** QPS（5 次中位数，峰值 **647,296.90**）

<blockquote>

<details>
<summary>性能测试方法和注意事项</summary>
<br>
<p> <strong>测试说明：</strong> No Cache 数据（9,218.73 QPS）来自 artifact guide 中的 60 秒测试，性能会明显受到上游 DNS 和网络环境影响。Full Cache 测试不依赖上游延迟，是衡量服务器内部处理能力的主要指标。</p>

<p> <strong>最新 Full Cache 结果：</strong>16 分片 mutex 实现在 <code>dnsperf -T 16 -c 32</code> 下取得五次测试中位数 <strong>640,928.340524 QPS</strong>，峰值为 <strong>647,296.897426 QPS</strong>。测试机器为配备 AMD Ryzen 7 8845H 的 WSL2 环境，具有 8 个物理核心和 16 个逻辑 CPU；7 个服务端 worker 共享其中 4 个物理核心，本机压测端使用另外 4 个物理核心。</p>

<p> <strong>本机压测注意事项：</strong>本机 loopback 压测对 CPU 绑定非常敏感。如果不做绑核并只使用单客户端 <code>dnsperf</code>，一个客户端 socket 同时接收来自多个服务器 CPU 的响应，可能成为瓶颈，使吞吐稳定在 50k QPS 左右。请使用 <code>artifact_evaluation/</code> 中的复现脚本获得有代表性的结果。</p>
</details>
</blockquote>

- ✅ **eBPF `SO_REUSEPORT` 分配** — eBPF `BPF_PROG_TYPE_SK_REUSEPORT` 程序不依赖 `(srcIP, srcPort, dstIP, dstPort)` 四元组，而是通过 `bpf_get_prandom_u32()` 和 `REUSEPORT_SOCKARRAY` 选择 worker，解决大量请求共用同一源 IP/端口时内核哈希分配不均的问题。
- ✅ **无用户态 dispatcher** — 每个 worker 都拥有独立的 `SO_REUSEPORT` 监听 socket 和独立上游 socket，不存在额外的 dispatcher 线程或 SPSC 数据包队列。
- ✅ **DNS 协议解析** — 完整支持 DNS query/answer 解析，并为本地缓存 A 记录响应提供零堆分配快速路径。
- ✅ **惰性及周期清理缓存** — 使用分片缓存、分片锁和惰性过期删除，高效缓存 DNS 查询结果。
- ✅ **并发处理** — 缓存和事务 ID 表均采用分片设计，支持多客户端并发访问。
- ✅ **配置支持** — 支持 GNU 风格的命令行参数。
- ✅ **二进制日志解析器** — 提供 `./bin/Parser`，可解析带线程标识的二进制调试日志。
- ❌ **不支持 macOS** — 本分支依赖 Linux eBPF，无法在 macOS 上编译或运行。macOS 用户请使用之前的版本。

## 🛠️ 开发环境

### 推荐环境

- **操作系统**：支持 eBPF 的 Linux / WSL2
- **内核要求**：支持 `BPF_PROG_TYPE_SK_REUSEPORT`、`BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` 和 `SO_ATTACH_REUSEPORT_EBPF`
- **权限**：阻塞多线程模式需要 root，或同时具备 `CAP_BPF` 与 `CAP_NET_ADMIN`
- **编译器**：GCC 13.3+
- **调试器**：GDB
- **编辑器**：VSCode + C/C++ 扩展

### 不支持的环境

- **本分支完全不支持 macOS。** eBPF reuseport 机制仅存在于 Linux。macOS 用户必须使用单线程版本。

## 🚀 快速开始

### 1. 克隆仓库

```bash
git clone https://github.com/AUV888/DNS_Relay.git
cd DNS_Relay
```

### 2. 构建项目

```bash
make
```

生成文件：

- `./bin/SND`
- `./bin/Parser`

### 3. 运行服务端

```bash
# 必填：-s/--server 指定上游 DNS 服务器的 IPv4 地址。
# 加载 eBPF 选择器需要 root，或 CAP_BPF + CAP_NET_ADMIN。
sudo ./bin/SND -s 8.8.8.8

# 使用自定义端口；绑定 53 端口和加载 eBPF 都需要权限。
sudo ./bin/SND -s 8.8.8.8 -l 5353

# 兼容的单线程非阻塞模式，该路径不会加载 eBPF。
./bin/SND -s 8.8.8.8 -l 5353 -n

# 显示完整帮助。
./bin/SND
```

> 切勿将 `127.0.0.1` 等回环地址配置为上游 DNS。服务器会拒绝回环上游，以避免转发环路和流量风暴。

## ⚙️ 命令行参数

所有参数均支持 GNU 风格：短参数（`-d`）、长参数（`--debug`）以及单短横线长参数（`--d`）均可使用；短参数可以组合（例如 `-dn`），但需要参数的选项必须放在组合的最后。

| 参数               | 短参数 | 取值           | 默认值       | 说明                                         |
| ------------------ | ------ | -------------- | ------------ | -------------------------------------------- |
| `--server`       | `-s` | `<ipv4>`     | *（必填）* | 十进制点分 IPv4 格式的上游 DNS 服务器地址。  |
| `--debug`        | `-d` | `[log_file]` | 关闭         | 启用二进制调试日志；不提供文件名时自动生成。 |
| `--cached`       | `-c` | `<file>`     | 无           | 启动时从文件加载预缓存 DNS 记录。            |
| `--nonblocking`  | `-n` | *（无）*     | blocking     | 使用兼容的单线程非阻塞事件循环。             |
| `--listenport`   | `-l` | `<1-65535>`  | `53`       | 本地 UDP 监听端口。                          |
| `--upstreamport` | `-u` | `<1-65535>`  | `53`       | 向上游转发时使用的目标 UDP 端口。            |

### 示例

```bash
# 仅指定上游服务器。
sudo ./bin/SND -s 8.8.8.8

# 自定义监听端口和上游端口。
sudo ./bin/SND -s 8.8.8.8 -l 5353 -u 53

# 长参数形式。
sudo ./bin/SND --server 8.8.8.8 --listenport 5353

# 兼容的非阻塞模式。
./bin/SND --server 8.8.8.8 --listenport 5353 --nonblocking
```

## 📁 项目结构

```text
SND/
├── .github/
│   └── workflows/release.yml  #   推送 tag 时触发的 Linux x86_64 发布工作流
├── bin/                       # 构建输出（可执行文件和 .o 文件）
│   ├── SND                    #   服务端可执行文件
│   └── Parser                 #   二进制日志解析器
├── artifact_evaluation/
│   ├── AE_README.md           #   复现步骤和最新测试数据
│   ├── A_request.txt          #   100 万条基准请求
│   ├── cached_domain.txt      #   小型缓存测试文件
│   ├── full_cache.txt         #   100 万条预缓存域名
│   ├── run_full_cache_bench.sh
│   └── run_full_cache_server.sh
├── include/                   # 公共头文件
│   ├── DNS_arguments.h        #   命令行参数和全局配置
│   ├── DNS_cache.h            #   分片 DNS 缓存
│   ├── DNS_convert.h          #   DNS 报文编解码
│   ├── DNS_debug.h            #   二进制日志写入和事件枚举
│   ├── DNS_id.h               #   分片事务 ID 映射表
│   ├── DNS_reuseport_bpf.h    #   eBPF reuseport 选择器接口
│   ├── DNS_server.h           #   socket 初始化和 worker 事件循环
│   └── DNS_struct.h           #   DNS 报文数据结构
├── src/                       # 实现文件
│   ├── main.c                 #   程序入口和物理核心数量检测
│   ├── DNS_arguments.c        #   GNU 风格参数解析
│   ├── DNS_cache.c            #   缓存实现
│   ├── DNS_convert.c          #   DNS 协议解析和响应编码
│   ├── DNS_debug.c            #   线程安全二进制日志写入
│   ├── DNS_id.c               #   事务 ID 映射
│   ├── DNS_logparser.c        #   二进制日志解析器
│   ├── DNS_reuseport_bpf.c    #   eBPF SK_REUSEPORT 程序加载
│   └── DNS_server.c           #   SO_REUSEPORT worker 事件循环
├── Makefile
├── README.md
└── README.zh-CN.md
```

## 📊 使用示例

### 基础测试

```bash
sudo ./bin/SND -l 5678 -s 8.8.8.8 -c ./artifact_evaluation/cached_domain.txt -d ./testing.log
dnsperf -s 127.0.0.1 -d ./artifact_evaluation/A_request.txt -Q 50000 -q 50000 -p 5678 -l 60
```

### 配置缓存域名

使用 `--cached (-c)` 时，需要准备一个每行包含一条 `<IPv4> <domain>` 记录的文件：

```text
# cached_domain.txt

# 普通本地映射
142.251.150.119 www.google.com
20.205.243.166 github.com

# 黑名单
0.0.0.0 blocklist_website.com

# 内网映射
10.3.8.6 internal_website.com
```

### Full Cache 基准测试

复现脚本会自动检测可用物理核心，并通过 `taskset` 将服务端和 `dnsperf` 绑定到互不重叠的物理核心。默认情况下，一半物理核心分配给服务端，另一半分配给本地压测端。

```bash
# 终端 1
./artifact_evaluation/run_full_cache_server.sh

# 等待缓存加载完成提示出现后，在终端 2 执行
./artifact_evaluation/run_full_cache_bench.sh
```

在 8 物理核心机器上，默认 CPU 分配通常为：

```text
服务端 taskset CPU：  0,2,4,6
压测端 taskset CPU：  8,10,12,14
dnsperf 线程/客户端： 16/32
```

服务器内部仍会根据物理核心数创建 `physical_cores - 1` 个 worker。脚本使用 `192.0.2.1`（RFC 5737 TEST-NET-1）作为上游占位地址，确保意外的缓存未命中也不会访问真实公共 DNS。

可以只查看 CPU 分配而不启动测试：

```bash
./artifact_evaluation/run_full_cache_server.sh --print-plan
./artifact_evaluation/run_full_cache_bench.sh --print-plan
```

最新 mutex 测试结果的中位数为 **640,928.340524 QPS**，峰值为 **647,296.897426 QPS**。全部五次测试结果以及 `BENCH_CLIENT_CORES`、`SND_PORT` 等覆盖参数请参考 [./artifact_evaluation/AE_README.md](./artifact_evaluation/AE_README.md)。

## 🔧 构建选项

```bash
# 标准优化构建
make

# 清理构建产物
make clean

# 启用 ThreadSanitizer 的调试构建
make debug

# Linux x86_64 静态发布构建（-O0）
make release
```

## 📝 日志解析

启用 `--debug (-d)` 后，服务端会生成二进制日志。`./bin/Parser` 从标准输入读取二进制流并输出可读记录：

```bash
# 保存解析结果。
cat /path/to/file | ./bin/Parser > /path/to/output/file 2>&1

# 过滤事件。
cat /path/to/file | ./bin/Parser | grep -i "cache"

# 通过 pager 查看时保留 ANSI 颜色。
cat /path/to/file | ./bin/Parser --color | less -R
```

每条记录都会包含写入线程标识，例如 `[main]` 或 `[pth3]`。

## 📈 性能指标

下列数据来自最新的 [artifact evaluation guide](./artifact_evaluation/AE_README.md)：

| 指标              |                   预期值 | 说明                                                                                                                               |
| ----------------- | -----------------------: | ---------------------------------------------------------------------------------------------------------------------------------- |
| No Cache 平均延迟 |               0.392673 s | 面向远程上游时的平均查询延迟，依赖网络环境。                                                                                       |
| No Cache QPS      |             9,218.731278 | `AE_README.md` 中记录的 No Cache 数据，依赖上游和网络。                                                                          |
| Full Cache QPS    | **640,928.340524** | 16 分片 mutex 缓存配合 `dnsperf -T 16 -c 32` 的五次测试中位数（峰值 647,296.897426），使用 7 个服务端 worker 和默认 4+4 物理核心划分，测试环境为 AMD Ryzen 7 8845H WSL2。 |

## 👥 开发团队

| 贡献者 | 职责                                                                           |
| ------ | ------------------------------------------------------------------------------ |
| AUV888 | 系统架构、I/O 事件循环、协议解析、二进制日志、eBPF SO_REUSEPORT 集成、基准测试 |
