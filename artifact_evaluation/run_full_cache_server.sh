#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")"

PORT="${SND_PORT:-5678}"
# TEST-NET-1: all full-cache requests must hit locally. Using a reserved
# address also prevents accidental forwarding to a real public resolver.
UPSTREAM="${SND_UPSTREAM:-192.0.2.1}"

declare -A ALLOWED_CPUS=()

load_allowed_cpus() {
    local allowed range start end cpu
    [[ -r /proc/self/status ]] || return 0
    allowed="$(awk '/^Cpus_allowed_list:/ {print $2}' /proc/self/status)"
    [[ -n "$allowed" ]] || return 0

    local -a ranges=()
    IFS=, read -ra ranges <<<"$allowed"
    for range in "${ranges[@]}"; do
        if [[ "$range" == *-* ]]; then
            start="${range%-*}"
            end="${range#*-}"
            for ((cpu = start; cpu <= end; cpu++)); do
                ALLOWED_CPUS["$cpu"]=1
            done
        else
            ALLOWED_CPUS["$range"]=1
        fi
    done
}

detect_physical_reps() {
    local cpu socket core rest key
    local -a reps=()
    local -A seen=()

    if command -v lscpu >/dev/null 2>&1; then
        while IFS=, read -r cpu socket core rest; do
            [[ -z "${cpu:-}" || "$cpu" == \#* ]] && continue
            key="${socket}:${core}"
            [[ -n "${seen[$key]:-}" ]] && continue
            if ((${#ALLOWED_CPUS[@]} == 0)) || [[ -n "${ALLOWED_CPUS[$cpu]:-}" ]]; then
                seen["$key"]=1
                reps+=("$cpu")
            fi
        done < <(lscpu -p=CPU,SOCKET,CORE 2>/dev/null)
    fi

    # Fallback for systems without lscpu. This treats every usable CPU as
    # a separate core, so lscpu is preferred for SMT-capable machines.
    if ((${#reps[@]} == 0)); then
        if ((${#ALLOWED_CPUS[@]} > 0)); then
            mapfile -t reps < <(printf '%s\n' "${!ALLOWED_CPUS[@]}" | sort -n)
        else
            local cpu_count
            cpu_count="$(nproc --all 2>/dev/null || echo 1)"
            for ((cpu = 0; cpu < cpu_count; cpu++)); do
                reps+=("$cpu")
            done
        fi
    fi

    printf '%s\n' "${reps[@]}"
}

load_allowed_cpus
mapfile -t PHYSICAL_REPS < <(detect_physical_reps)
PHYSICAL_CORES="${#PHYSICAL_REPS[@]}"
if ((PHYSICAL_CORES == 0)); then
    echo "error: no usable CPUs found" >&2
    exit 1
fi

if ((PHYSICAL_CORES == 1)); then
    SERVER_REPS=("${PHYSICAL_REPS[0]}")
    CLIENT_REPS=("${PHYSICAL_REPS[0]}")
    echo "warning: only one physical core is usable; server and benchmark share it" >&2
else
    CLIENT_CORE_COUNT="${BENCH_CLIENT_CORES:-$((PHYSICAL_CORES / 2))}"
    if ! [[ "$CLIENT_CORE_COUNT" =~ ^[0-9]+$ ]] ||
        ((CLIENT_CORE_COUNT < 1 || CLIENT_CORE_COUNT >= PHYSICAL_CORES)); then
        echo "error: BENCH_CLIENT_CORES must be between 1 and $((PHYSICAL_CORES - 1))" >&2
        exit 1
    fi
    SERVER_CORE_COUNT=$((PHYSICAL_CORES - CLIENT_CORE_COUNT))
    SERVER_REPS=("${PHYSICAL_REPS[@]:0:SERVER_CORE_COUNT}")
    CLIENT_REPS=("${PHYSICAL_REPS[@]:SERVER_CORE_COUNT:CLIENT_CORE_COUNT}")
fi

SERVER_CPUS="$(IFS=,; printf '%s' "${SERVER_REPS[*]}")"
CLIENT_CPUS="$(IFS=,; printf '%s' "${CLIENT_REPS[*]}")"

print_plan() {
    echo "Detected usable physical cores: $PHYSICAL_CORES"
    echo "Server taskset CPUs:            $SERVER_CPUS"
    echo "Benchmark taskset CPUs:         $CLIENT_CPUS (${#CLIENT_REPS[@]} client threads)"
}

if [[ "${1:-}" == "--print-plan" ]]; then
    print_plan
    exit 0
fi
if (($# != 0)); then
    echo "Usage: $0 [--print-plan]" >&2
    exit 2
fi

if [[ "${EUID}" -ne 0 ]]; then
    echo "[server] building current sources..."
    make -C "$ROOT_DIR" build
    if ! command -v sudo >/dev/null 2>&1; then
        echo "error: eBPF requires root, but sudo is not installed" >&2
        exit 1
    fi
    echo "[server] eBPF reuseport requires root; re-running with sudo..."
    exec sudo env \
        "BENCH_CLIENT_CORES=${BENCH_CLIENT_CORES:-}" \
        "SND_PORT=${PORT}" \
        "SND_UPSTREAM=${UPSTREAM}" \
        bash "$SCRIPT_PATH"
fi

if [[ ! -x "$ROOT_DIR/bin/SND" ]]; then
    echo "[server] ./bin/SND not found; building..."
    make -C "$ROOT_DIR" build
fi

print_plan
echo "[server] listening on UDP port $PORT"
echo "[server] upstream placeholder: $UPSTREAM (full-cache requests do not leave this host)"
echo "[server] wait for 'Load cached DNS file' before starting run_full_cache_bench.sh"

cd "$ROOT_DIR"
exec taskset --cpu-list "$SERVER_CPUS" ./bin/SND \
    -l "$PORT" \
    -s "$UPSTREAM" \
    -c ./artifact_evaluation/full_cache.txt
