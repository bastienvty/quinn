#!/usr/bin/env bash
#
# Quinn MPQUIC profiling script
# Runs quinn-perf across branches with perf stat, perf record + flamegraphs, and callgrind.
#
# Usage: ./perf/bench.sh [OPTIONS]
# Run with -h for full help.
#
set -eEuo pipefail
err_line=0; err_cmd=""
trap 'err_line=$LINENO; err_cmd=$BASH_COMMAND' ERR

# ── Defaults ──────────────────────────────────────────────────────────────────
BRANCHES="main,noq,mpquic,failover"
BINARY_OVERRIDES=""
SRC_REF_OVERRIDES=""
DURATION=15
TOOLS="stat,record,callgrind"
WORKLOADS="default,1m"
OUTPUT_DIR=""
PORT=4433
CALLGRIND_DURATION=10
CALLGRIND_REQUESTS=""

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[0;33m'
BLUE='\033[0;34m'; BOLD='\033[1m'; RESET='\033[0m'

# ── Usage ─────────────────────────────────────────────────────────────────────
usage() {
    cat <<'EOF'
Usage: ./perf/bench.sh [OPTIONS]

Options:
  -b, --branches            Comma-separated branch names (default: main,mpquic,opti)
  -B, --binaries            Custom binary paths as name=path pairs, comma-separated
                            (default: bin/perf_<name> for each branch)
  -S, --src-refs            Git ref per branch for --auto source-line annotation, as
                            name=ref pairs, comma-separated (default: the branch name).
                            Needed when a bench name differs from its git ref, e.g.
                            mpquic=cysec-mpquic,failover=feat/path-failover
  -d, --duration            Test duration in seconds (default: 15)
  -t, --tools               Comma-separated: stat,record,callgrind (default: stat,record,callgrind)
  -w, --workloads           Comma-separated: default,1m (default: default,1m)
  -o, --output              Output directory (default: perf/results/runs/<timestamp>)
  -p, --port                Server port (default: 4433)
      --callgrind-duration  Callgrind duration in seconds (default: 10, ~50x slower)
      --callgrind-requests  Stop the callgrind run after N completed requests instead
                            of after --callgrind-duration. Fixed work per run makes
                            Ir/Request comparable across runs/branches (removes the
                            request-count skew from time-bounded runs). Recommended for
                            before/after comparisons.
  -h, --help                Show this help

Workloads:
  default   1M upload + 1M down per request. High RPS, stresses per-request protocol
            overhead (packet building, HashMap lookups, crypto setup). Best workload for
            measuring MPQUIC optimization impact via Ir/Request (callgrind instructions
            per completed request).
  1m        100M upload + 100M down per request. Few large transfers, throughput-bound.
            Cost is dominated by crypto (AES-GCM) and memcpy; protocol overhead is
            proportionally small. Useful for measuring bulk data path and congestion control.

Examples:
  # Quick test: one branch, perf stat only, 5s
  ./perf/bench.sh -b opti -t stat -d 5

  # Full run across all branches
  ./perf/bench.sh -b main,mpquic,opti

  # Custom binary path
  ./perf/bench.sh -b mpquic-no-gso -B no-gso=bin/perf_mpquic-no-gso -t stat -d 5

  # Only default workload with stat and record
  ./perf/bench.sh -w default -t stat,record
EOF
    exit 0
}

# ── Argument parsing ──────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        -b|--branches)         BRANCHES="$2"; shift 2 ;;
        -B|--binaries)         BINARY_OVERRIDES="$2"; shift 2 ;;
        -S|--src-refs)         SRC_REF_OVERRIDES="$2"; shift 2 ;;
        -d|--duration)         DURATION="$2"; shift 2 ;;
        -t|--tools)            TOOLS="$2"; shift 2 ;;
        -w|--workloads)        WORKLOADS="$2"; shift 2 ;;
        -o|--output)           OUTPUT_DIR="$2"; shift 2 ;;
        -p|--port)             PORT="$2"; shift 2 ;;
        --callgrind-duration)  CALLGRIND_DURATION="$2"; shift 2 ;;
        --callgrind-requests)  CALLGRIND_REQUESTS="$2"; shift 2 ;;
        -h|--help)             usage ;;
        *) echo -e "${RED}Unknown option: $1${RESET}"; usage ;;
    esac
done

# ── Resolve paths ─────────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
RUNS_DIR="$REPO_ROOT/perf/results/runs"
TIMESTAMP="$(date +%Y-%m-%d_%H%M%S)"
[[ -z "$OUTPUT_DIR" ]] && OUTPUT_DIR="$RUNS_DIR/$TIMESTAMP"

IFS=',' read -ra BRANCH_LIST <<< "$BRANCHES"
IFS=',' read -ra TOOL_LIST <<< "$TOOLS"
IFS=',' read -ra WORKLOAD_LIST <<< "$WORKLOADS"

# Build binary map: branch name -> binary path
declare -A BINARY_MAP
for b in "${BRANCH_LIST[@]}"; do
    BINARY_MAP["$b"]="$SCRIPT_DIR/bin/perf_$b"
done
if [[ -n "$BINARY_OVERRIDES" ]]; then
    IFS=',' read -ra OVERRIDES <<< "$BINARY_OVERRIDES"
    for ov in "${OVERRIDES[@]}"; do
        name="${ov%%=*}"
        path="${ov#*=}"
        BINARY_MAP["$name"]="$path"
    done
fi

# Build source-ref map: bench branch name -> git ref to snapshot for --auto source
# annotation. Defaults to the branch name; override when the name differs from the
# ref the binary was built from (e.g. mpquic=cysec-mpquic).
declare -A SRC_REF_MAP
for b in "${BRANCH_LIST[@]}"; do
    SRC_REF_MAP["$b"]="$b"
done
if [[ -n "$SRC_REF_OVERRIDES" ]]; then
    IFS=',' read -ra SREFS <<< "$SRC_REF_OVERRIDES"
    for ov in "${SREFS[@]}"; do
        SRC_REF_MAP["${ov%%=*}"]="${ov#*=}"
    done
fi

# ── Helper: check if a tool is enabled ────────────────────────────────────────
tool_enabled() {
    local t="$1"
    for x in "${TOOL_LIST[@]}"; do
        [[ "$x" == "$t" ]] && return 0
    done
    return 1
}

# ── Pre-checks ────────────────────────────────────────────────────────────────
log()  { echo -e "${BLUE}[bench]${RESET} $*"; }
ok()   { echo -e "${GREEN}  ✓${RESET} $*"; }
warn() { echo -e "${YELLOW}  ⚠${RESET} $*"; }
err()  { echo -e "${RED}  ✗ $*${RESET}" >&2; }
die()  { err "$@"; exit 1; }

log "Pre-flight checks"

for b in "${BRANCH_LIST[@]}"; do
    bin="${BINARY_MAP[$b]}"
    [[ -x "$bin" ]] || die "Binary not found or not executable: $bin"
    ok "$b → $bin"
done

if tool_enabled stat || tool_enabled record; then
    command -v perf >/dev/null 2>&1 || die "'perf' not found"
    ok "perf"
fi
if tool_enabled record; then
    command -v inferno-collapse-perf >/dev/null 2>&1 || die "'inferno-collapse-perf' not found (cargo install inferno)"
    command -v inferno-flamegraph >/dev/null 2>&1 || die "'inferno-flamegraph' not found (cargo install inferno)"
    ok "inferno (flamegraph)"
fi
if tool_enabled callgrind; then
    command -v valgrind >/dev/null 2>&1 || die "'valgrind' not found"
    ok "valgrind"
fi

# Check sysctl settings
sysctl_errors=()
check_sysctl() {
    local key="$1" expected="$2"
    local actual
    actual="$(sysctl -n "$key" 2>/dev/null || true)"
    if [[ "$actual" != "$expected" ]]; then
        sysctl_errors+=("  $key = $actual (expected $expected) → sudo sysctl -w $key=$expected")
    fi
}
check_sysctl net.core.rmem_max 8388608
check_sysctl net.core.wmem_max 8388608
if tool_enabled stat || tool_enabled record; then
    check_sysctl kernel.perf_event_paranoid -1
    check_sysctl kernel.kptr_restrict 0
fi
if (( ${#sysctl_errors[@]} )); then
    printf '%b\n' "${RED}✗ sysctl: ${#sysctl_errors[@]} setting(s) misconfigured:${RESET}"
    printf '%s\n' "${sysctl_errors[@]}"
    exit 1
fi
ok "sysctl"

# Check port free
if ss -tlnp 2>/dev/null | grep -q ":${PORT} "; then
    die "Port $PORT already in use"
fi
ok "Port $PORT free"

# ── Create output dirs ────────────────────────────────────────────────────────
mkdir -p "$OUTPUT_DIR"
for b in "${BRANCH_LIST[@]}"; do
    mkdir -p "$OUTPUT_DIR/$b"
done
log "Output: $OUTPUT_DIR"

# ── Workload args ─────────────────────────────────────────────────────────────
# default: many small requests → amplifies per-request Ir (protocol overhead)
# 1m:      few large requests  → amplifies bulk throughput (crypto + memcpy)
workload_client_args() {
    local wl="$1" dur="$2"
    case "$wl" in
        default) echo "--duration $dur" ;;
        1m)      echo "--duration $dur --upload-size 100M --download-size 100M" ;;
        *)       die "Unknown workload: $wl" ;;
    esac
}

# ── Server lifecycle ──────────────────────────────────────────────────────────
SERVER_PID=""

start_server() {
    local bin="$1"
    "$bin" server --listen "[::]:$PORT" &>/dev/null &
    SERVER_PID=$!
    # Wait for server to be ready
    local retries=0
    while ! ss -ulnp 2>/dev/null | grep -q ":${PORT} "; do
        sleep 0.1
        retries=$((retries + 1))
        if [[ $retries -ge 50 ]]; then
            die "Server failed to start (binary: $bin)"
        fi
    done
}

stop_server() {
    if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    SERVER_PID=""
    sleep 0.2
}

cleanup() {
    local rc=$?
    if [[ $rc -ne 0 && $rc -ne 130 ]]; then
        echo "[bench] FATAL: status $rc at line $err_line: $err_cmd" >&2
    fi
    stop_server
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# ── Parsing helpers ───────────────────────────────────────────────────────────

# Extract last RPS value from quinn-perf output
parse_rps() {
    grep 'RPS:' "$1" 2>/dev/null | tail -1 | sed 's/.*RPS: \([0-9.]*\).*/\1/' || true
}

# Extract total requests from last RPS line: "RPS: 5.30 (51 requests in 9.62s)"
parse_total_requests() {
    grep 'RPS:' "$1" 2>/dev/null | tail -1 | sed -n 's/.*(\([0-9]*\) requests.*/\1/p' || true
}

# Extract last P50 row values: upload_dur_us, download_dur_us, upload_mbps, download_mbps
parse_p50() {
    local file="$1"
    local line
    line="$(grep '^ P50' "$file" 2>/dev/null | tail -1 || true)"
    if [[ -z "$line" ]]; then
        echo ",,,"
        return
    fi

    local upload_dur download_dur upload_mbps download_mbps

    upload_dur="$(echo "$line" | awk -F'│' '{print $2}' | xargs)"
    download_dur="$(echo "$line" | awk -F'│' '{print $3}' | xargs)"
    upload_mbps="$(echo "$line" | awk -F'│' '{print $5}' | xargs | sed 's/ Mb\/s//')"
    download_mbps="$(echo "$line" | awk -F'│' '{print $6}' | xargs | sed 's/ Mb\/s//')"

    upload_dur_us="$(dur_to_us "$upload_dur")"
    download_dur_us="$(dur_to_us "$download_dur")"

    echo "$upload_dur_us,$download_dur_us,$upload_mbps,$download_mbps"
}

# Convert duration string (e.g. "1.42ms", "813.00µs", "2.00ns") to microseconds
dur_to_us() {
    local s="$1"
    if [[ "$s" == *ms ]]; then
        echo "$s" | sed 's/ms//' | awk '{printf "%.0f", $1 * 1000}'
    elif [[ "$s" == *µs ]]; then
        echo "$s" | sed 's/µs//' | awk '{printf "%.0f", $1}'
    elif [[ "$s" == *ns ]]; then
        echo "$s" | sed 's/ns//' | awk '{printf "%.0f", $1 / 1000}'
    elif [[ "$s" == *s ]]; then
        echo "$s" | sed 's/s//' | awk '{printf "%.0f", $1 * 1000000}'
    else
        echo "0"
    fi
}

# Extract perf stat counters from stat output
# Returns: instructions,cycles,ipc,l1_dcache_miss_pct,llc_miss_pct,branches,branch_miss_pct,ctx_switches,page_faults,user_time,sys_time
parse_perf_stat() {
    local file="$1"

    local instructions cycles ipc l1_miss_pct llc_miss_pct
    local branches branch_miss_pct ctx_switches page_faults user_time sys_time

    instructions="$(grep 'cpu_core/instructions/' "$file" 2>/dev/null | head -1 | awk '{gsub(/,/,"",$1); print $1}' || true)"
    cycles="$(grep 'cpu_core/cycles/' "$file" 2>/dev/null | head -1 | awk '{gsub(/,/,"",$1); print $1}' || true)"
    ipc="$(grep 'cpu_core/instructions/' "$file" 2>/dev/null | head -1 | sed -n 's/.*# *\([0-9.]*\) *insn per cycle.*/\1/p' || true)"
    l1_miss_pct="$(grep 'cpu_core/L1-dcache-load-misses/' "$file" 2>/dev/null | head -1 | sed -n 's/.*# *\([0-9.]*\)% *of all L1-dcache.*/\1/p' || true)"
    llc_miss_pct="$(grep 'cpu_core/LLC-load-misses/' "$file" 2>/dev/null | head -1 | sed -n 's/.*# *\([0-9.]*\)% *of all LL-cache.*/\1/p' || true)"
    branches="$(grep 'cpu_core/branches/' "$file" 2>/dev/null | head -1 | awk '{gsub(/,/,"",$1); print $1}' || true)"
    branch_miss_pct="$(grep 'cpu_core/branch-misses/' "$file" 2>/dev/null | head -1 | sed -n 's/.*# *\([0-9.]*\)% *of all branches.*/\1/p' || true)"
    ctx_switches="$(grep 'context-switches' "$file" 2>/dev/null | head -1 | awk '{gsub(/,/,"",$1); print $1}' || true)"
    page_faults="$(grep 'page-faults' "$file" 2>/dev/null | head -1 | awk '{gsub(/,/,"",$1); print $1}' || true)"
    user_time="$(grep 'seconds user' "$file" 2>/dev/null | head -1 | awk '{printf "%.1f", $1}' || true)"
    sys_time="$(grep 'seconds sys' "$file" 2>/dev/null | head -1 | awk '{printf "%.1f", $1}' || true)"

    echo "${instructions:-},${cycles:-},${ipc:-},${l1_miss_pct:-},${llc_miss_pct:-},${branches:-},${branch_miss_pct:-},${ctx_switches:-},${page_faults:-},${user_time:-},${sys_time:-}"
}

# Extract callgrind total Ir and request count
parse_callgrind() {
    local output_file="$1"
    local ir requests ir_per_req

    ir="$(grep 'I   refs:' "$output_file" 2>/dev/null | tail -1 | sed 's/.*I   refs: *//; s/,//g; s/ //g' || true)"
    requests="$(grep 'RPS:' "$output_file" 2>/dev/null | tail -1 | sed -n 's/.*(\([0-9]*\) requests.*/\1/p' || true)"

    if [[ -n "$ir" && -n "$requests" && "$requests" -gt 0 ]]; then
        ir_per_req="$(awk "BEGIN {printf \"%.0f\", $ir / $requests}")"
    else
        ir_per_req=""
    fi

    echo "${ir:-},${requests:-},${ir_per_req:-}"
}

# ── Deep analysis parsing helpers ─────────────────────────────────────────────

# Extract hashbrown caller data from callgrind_annotate output
# Output: lines of "caller_name\tir" sorted desc by ir, top 10
extract_hashbrown_callers() {
    local annotate_file="$1"
    [[ -f "$annotate_file" ]] || return

    # Lines look like:
    #   5,414,416 ( 0.46%)  /rust/deps/hashbrown-0.16.1/src/raw/mod.rs:quinn_proto::...::ensure_pns
    # Format: after "%) " comes filepath:function [optional binary]
    grep 'hashbrown' "$annotate_file" \
        | grep -v '^[[:space:]]*[0-9,.]*[[:space:]]*(.*) *=>' \
        | awk '{
            ir = $1
            gsub(/,/, "", ir)
            line = $0
            # Extract everything after ")  ", i.e. "filepath:function [binary]"
            idx = index(line, ")  ")
            if (idx > 0) {
                rest = substr(line, idx + 3)
                # Remove leading whitespace
                gsub(/^[ \t]+/, "", rest)
                # Remove binary annotation " [/tmp/...]"
                sub(/ *\[.*\]$/, "", rest)
                # Split on first ":" to separate filepath from function
                cidx = index(rest, ":")
                if (cidx > 0) {
                    func = substr(rest, cidx + 1)
                    if (func != "" && ir+0 > 0) {
                        print func "\t" ir
                    }
                }
            }
        }' \
        | awk -F'\t' '{sums[$1] += $2} END {for (f in sums) print f "\t" sums[f]}' \
        | sort -t$'\t' -k2 -rn
}

# Extract total hashbrown Ir from callgrind_annotate output
# Output: "total_ir\ttotal_program_ir"
extract_hashbrown_totals() {
    local annotate_file="$1"
    [[ -f "$annotate_file" ]] || return

    local total_program_ir
    total_program_ir="$(grep 'PROGRAM TOTALS' "$annotate_file" 2>/dev/null | awk '{gsub(/,/,"",$1); print $1}' || true)"

    local total_hashbrown_ir
    total_hashbrown_ir="$(grep 'hashbrown' "$annotate_file" 2>/dev/null \
        | awk '{gsub(/,/,"",$1); sum += $1} END {printf "%.0f", sum}' || true)"

    echo "${total_hashbrown_ir:-0}	${total_program_ir:-0}"
}

# Extract top quinn-proto functions by Ir from callgrind_annotate output
# Output: lines of "func_name\tir" sorted desc, top 10
extract_top_quinn_ir() {
    local annotate_file="$1"
    [[ -f "$annotate_file" ]] || return

    grep 'quinn-proto/' "$annotate_file" \
        | grep -v '^[[:space:]]*[0-9,.]*[[:space:]]*(.*) *=>' \
        | awk '{
            ir = $1
            gsub(/,/, "", ir)
            line = $0
            # Extract everything after ")  ", i.e. "filepath:function [binary]"
            idx = index(line, ")  ")
            if (idx > 0) {
                rest = substr(line, idx + 3)
                gsub(/^[ \t]+/, "", rest)
                sub(/ *\[.*\]$/, "", rest)
                cidx = index(rest, ":")
                if (cidx > 0) {
                    func = substr(rest, cidx + 1)
                    if (func != "" && ir+0 > 0) {
                        print func "\t" ir
                    }
                }
            }
        }' \
        | awk -F'\t' '{sums[$1] += $2} END {for (f in sums) print f "\t" sums[f]}' \
        | sort -t$'\t' -k2 -rn
}

# Extract top quinn functions by CPU% from perf report --stdio output
# Uses only the last event section (typically cpu_core with more samples)
# Output: lines of "func_short_name\tpct" sorted desc, top 15
extract_top_quinn_cpu() {
    local report_file="$1"
    local binary_name="$2"
    [[ -f "$report_file" ]] || return

    # Lines look like:
    #      3.13%  perf_opti  perf_opti          [.] quinn_proto::connection::Connection::populate_packet
    # perf report may have multiple event sections (cpu_atom, cpu_core);
    # use awk to keep only lines after the last "# Samples:" header
    awk '/^# Samples:/{found=NR; delete lines; n=0} found{lines[n++]=$0} END{for(i=0;i<n;i++) print lines[i]}' "$report_file" \
        | grep "$binary_name" \
        | grep '\[.\] quinn_proto::' \
        | awk '{
            pct = $1
            sub(/%/, "", pct)
            line = $0
            if (match(line, /\[.\] quinn_proto::[^ ]+/)) {
                func = substr(line, RSTART+4, RLENGTH-4)
                if (func != "" && pct+0 > 0) {
                    print func "\t" pct
                }
            }
        }' \
        | sort -t$'\t' -k2 -rn
}

# ── Formatting helpers ────────────────────────────────────────────────────────

# Format large numbers with commas
fmt_num() {
    if [[ -z "$1" ]]; then
        echo "—"
    else
        printf "%'.0f" "$1" 2>/dev/null || echo "$1"
    fi
}

# Format a float with 2 decimals
fmt_float() {
    if [[ -z "$1" ]]; then
        echo "—"
    else
        printf "%.2f" "$1" 2>/dev/null || echo "$1"
    fi
}

# Human-friendly number (74.96B, 33.53B, 10.29B, 13.4M, 1,345)
fmt_human() {
    if [[ -z "$1" ]]; then
        echo "—"
        return
    fi
    awk "BEGIN {
        v = $1 + 0
        if (v >= 1e9)       printf \"%.2fB\", v/1e9
        else if (v >= 1e6)  printf \"%.2fM\", v/1e6
        else if (v >= 1e3)  printf \"%'d\", v
        else                printf \"%.0f\", v
    }" 2>/dev/null || echo "$1"
}

# Compute percentage delta: delta(val, base) -> "+12.3%" or "-5.1%"
fmt_delta() {
    local val="$1" base="$2"
    if [[ -z "$val" || -z "$base" || "$base" == "0" ]]; then
        echo "—"
        return
    fi
    awk "BEGIN {printf \"%+.1f%%\", (($val - $base) / $base) * 100}" 2>/dev/null || echo "—"
}

# Compute multiplier ratio: fmt_ratio(val, base) -> "4.8x" or "0.3x"
fmt_ratio() {
    local val="$1" base="$2"
    if [[ -z "$val" || -z "$base" || "$base" == "0" ]]; then
        echo "—"
        return
    fi
    awk "BEGIN {printf \"%.1fx\", $val / $base}" 2>/dev/null || echo "—"
}

# ── Main profiling loop ──────────────────────────────────────────────────────
declare -A RESULTS  # key: "branch,workload,metric" -> value

run_profile() {
    local branch="$1" workload="$2"
    local bin="${BINARY_MAP[$branch]}"
    local prefix="$OUTPUT_DIR/$branch/${workload}"
    local client_args
    client_args="$(workload_client_args "$workload" "$DURATION")"

    echo ""
    log "${BOLD}━━━ $branch / $workload ━━━${RESET}"

    # ── 1. Plain throughput run ───────────────────────────────────────────
    log "  Throughput run (${DURATION}s, no profiling overhead)..."
    start_server "$bin"
    # shellcheck disable=SC2086
    "$bin" client "127.0.0.1:$PORT" $client_args > "${prefix}_throughput.txt" 2>&1 || true
    stop_server

    local rps p50_data
    rps="$(parse_rps "${prefix}_throughput.txt")"
    p50_data="$(parse_p50 "${prefix}_throughput.txt")"
    RESULTS["$branch,$workload,rps"]="$rps"
    RESULTS["$branch,$workload,p50"]="$p50_data"
    ok "RPS: $rps"

    # ── 2. perf stat ──────────────────────────────────────────────────────
    if tool_enabled stat; then
        log "  perf stat (${DURATION}s)..."
        start_server "$bin"
        # shellcheck disable=SC2086
        perf stat -d -d -o "${prefix}_stat.txt" \
            "$bin" client "127.0.0.1:$PORT" $client_args > "${prefix}_stat_throughput.txt" 2>&1 || true
        stop_server

        local stat_data stat_rps
        stat_data="$(parse_perf_stat "${prefix}_stat.txt")"
        stat_rps="$(parse_rps "${prefix}_stat_throughput.txt")"
        RESULTS["$branch,$workload,stat"]="$stat_data"
        RESULTS["$branch,$workload,stat_rps"]="$stat_rps"
        local stat_ipc
        stat_ipc="$(echo "$stat_data" | cut -d',' -f3)"
        ok "IPC: ${stat_ipc:-N/A}  (stat RPS: ${stat_rps:-N/A})"
    fi

    # ── 3. perf record + flamegraph ───────────────────────────────────────
    if tool_enabled record; then
        log "  perf record (${DURATION}s, -F 997 --call-graph dwarf)..."
        start_server "$bin"
        # shellcheck disable=SC2086
        perf record -g --call-graph dwarf -F 997 -o "${prefix}_record.data" \
            "$bin" client "127.0.0.1:$PORT" $client_args > "${prefix}_record_throughput.txt" 2>&1 || true
        stop_server

        log "  Generating flamegraph..."
        perf script -i "${prefix}_record.data" 2>/dev/null \
            | inferno-collapse-perf 2>/dev/null \
            | inferno-flamegraph --title "$branch / $workload" 2>/dev/null \
            > "${prefix}_flamegraph.svg" || warn "Flamegraph generation failed"
        if [[ -s "${prefix}_flamegraph.svg" ]]; then
            ok "Flamegraph: ${prefix}_flamegraph.svg"
        fi

        log "  perf report (stdio)..."
        perf report -i "${prefix}_record.data" --stdio --no-children -g none --percent-limit 0.3 \
            > "${prefix}_perf_report.txt" 2>/dev/null || true
        if [[ -s "${prefix}_perf_report.txt" ]]; then
            ok "Report: ${prefix}_perf_report.txt"
        fi
    fi

    # ── 4. callgrind ──────────────────────────────────────────────────────
    if tool_enabled callgrind; then
        local cg_args
        if [[ -n "$CALLGRIND_REQUESTS" ]]; then
            # Bound by completed requests, not time. Use a generous duration cap (300s)
            # so the request count is what actually ends the run.
            cg_args="$(workload_client_args "$workload" 300) --requests $CALLGRIND_REQUESTS"
            log "  callgrind (${CALLGRIND_REQUESTS} requests, ~50x slower)..."
        else
            cg_args="$(workload_client_args "$workload" "$CALLGRIND_DURATION")"
            log "  callgrind (${CALLGRIND_DURATION}s, ~50x slower)..."
        fi
        start_server "$bin"
        # shellcheck disable=SC2086
        valgrind --tool=callgrind --callgrind-out-file="${prefix}_callgrind.out" \
            "$bin" client "127.0.0.1:$PORT" $cg_args > "${prefix}_callgrind_output.txt" 2>&1 || true
        stop_server

        local cg_data cg_ir
        cg_data="$(parse_callgrind "${prefix}_callgrind_output.txt")"
        RESULTS["$branch,$workload,callgrind"]="$cg_data"
        cg_ir="$(echo "$cg_data" | cut -d',' -f1)"
        ok "Ir: ${cg_ir:-N/A}"

        # Flat, per-function, self-cost (exclusive) annotation. Good for "which
        # function executes the most instructions", but it cannot see inside a
        # function: code the compiler inlined (e.g. a scan inlined into a hot loop)
        # is lumped into the enclosing function's self-cost.
        log "  callgrind_annotate (flat, self-cost)..."
        callgrind_annotate "${prefix}_callgrind.out" > "${prefix}_callgrind_annotate.txt" 2>/dev/null || true
        if [[ -s "${prefix}_callgrind_annotate.txt" ]]; then
            ok "Annotate: ${prefix}_callgrind_annotate.txt"
        fi

        # Source-line annotation (--auto) splits each hot function's cost across its
        # individual source lines, which is the only way to attribute cost to inlined
        # code. --inclusive rolls callee costs up into the calling line, so a line
        # that calls into a map/queue shows the full lookup cost, not just the call.
        #
        # The .out records workspace source as absolute paths under REPO_ROOT, so
        # --auto resolves them against the working tree — line-accurate only for the
        # branch currently checked out. To annotate another branch's binary, snapshot
        # that branch's source (git archive) and rewrite the paths to point at it.
        # Map a bench branch to its git ref with -S/--src-refs; defaults to the
        # branch name itself.
        log "  callgrind_annotate (--auto, source-line, inclusive)..."
        local ref="${SRC_REF_MAP[$branch]:-$branch}"
        local auto_out="${prefix}_callgrind_annotate_auto.txt"
        if git -C "$REPO_ROOT" rev-parse --verify --quiet "${ref}^{commit}" >/dev/null 2>&1; then
            local snap patched
            snap="$(mktemp -d)"
            patched="$(mktemp)"
            git -C "$REPO_ROOT" archive "$ref" | tar -x -C "$snap"
            sed "s|${REPO_ROOT}|${snap}|g" "${prefix}_callgrind.out" > "$patched"
            callgrind_annotate --inclusive=yes --auto=yes "$patched" > "$auto_out" 2>/dev/null || true
            rm -f "$patched"; rm -rf "$snap"
            [[ -s "$auto_out" ]] && ok "Source-line annotate (ref: $ref): $auto_out"
        else
            callgrind_annotate --inclusive=yes --auto=yes "${prefix}_callgrind.out" > "$auto_out" 2>/dev/null || true
            if [[ -s "$auto_out" ]]; then
                warn "Source ref '$ref' not found; --auto lines reflect the working tree (accurate only for the checked-out branch). Map it with -S $branch=<ref>."
                ok "Source-line annotate (working tree): $auto_out"
            fi
        fi
    fi
}

# Run all combinations
for workload in "${WORKLOAD_LIST[@]}"; do
    for branch in "${BRANCH_LIST[@]}"; do
        run_profile "$branch" "$workload"
    done
done

# ── Generate summary table (stdout + file) ────────────────────────────────────
echo ""
log "${BOLD}━━━ Summary ━━━${RESET}"
echo ""

{
    for workload in "${WORKLOAD_LIST[@]}"; do
        echo "╔══════════════════════════════════════════════════════════════════════════╗"
        echo "║  Workload: $workload  (duration: ${DURATION}s)"
        echo "╚══════════════════════════════════════════════════════════════════════════╝"
        echo ""

        # Header
        printf "%-24s" "Metric"
        for b in "${BRANCH_LIST[@]}"; do
            printf "%16s" "$b"
        done
        echo ""
        printf '%.0s─' {1..24}
        for _ in "${BRANCH_LIST[@]}"; do
            printf '%.0s─' {1..16}
        done
        echo ""

        # RPS
        printf "%-24s" "RPS"
        for b in "${BRANCH_LIST[@]}"; do
            printf "%16s" "$(fmt_float "${RESULTS[$b,$workload,rps]:-}")"
        done
        echo ""

        # P50 metrics
        for idx_label in "1:P50 Upload Dur (µs)" "2:P50 Downl Dur (µs)" "3:P50 Upload (Mb/s)" "4:P50 Downl (Mb/s)"; do
            idx="${idx_label%%:*}"
            label="${idx_label#*:}"
            printf "%-24s" "$label"
            for b in "${BRANCH_LIST[@]}"; do
                val="$(echo "${RESULTS[$b,$workload,p50]:-,,,}" | cut -d',' -f"$idx")"
                printf "%16s" "$(fmt_float "$val")"
            done
            echo ""
        done

        # perf stat metrics
        if tool_enabled stat; then
            printf "%-24s" "stat RPS"
            for b in "${BRANCH_LIST[@]}"; do
                printf "%16s" "$(fmt_float "${RESULTS[$b,$workload,stat_rps]:-}")"
            done
            echo ""
            for idx_label in "3:IPC" "4:L1d Miss %" "5:LLC Miss %" "7:Branch Miss %"; do
                idx="${idx_label%%:*}"
                label="${idx_label#*:}"
                printf "%-24s" "$label"
                for b in "${BRANCH_LIST[@]}"; do
                    val="$(echo "${RESULTS[$b,$workload,stat]:-,,,,,,,,,,}" | cut -d',' -f"$idx")"
                    printf "%16s" "$(fmt_float "$val")"
                done
                echo ""
            done
            printf "%-24s" "Instructions"
            for b in "${BRANCH_LIST[@]}"; do
                val="$(echo "${RESULTS[$b,$workload,stat]:-,,,,,,,,,,}" | cut -d',' -f1)"
                printf "%16s" "$(fmt_human "$val")"
            done
            echo ""
            printf "%-24s" "Cycles"
            for b in "${BRANCH_LIST[@]}"; do
                val="$(echo "${RESULTS[$b,$workload,stat]:-,,,,,,,,,,}" | cut -d',' -f2)"
                printf "%16s" "$(fmt_human "$val")"
            done
            echo ""
            printf "%-24s" "Context Switches"
            for b in "${BRANCH_LIST[@]}"; do
                val="$(echo "${RESULTS[$b,$workload,stat]:-,,,,,,,,,,}" | cut -d',' -f8)"
                printf "%16s" "$(fmt_num "$val")"
            done
            echo ""
            printf "%-24s" "Page Faults"
            for b in "${BRANCH_LIST[@]}"; do
                val="$(echo "${RESULTS[$b,$workload,stat]:-,,,,,,,,,,}" | cut -d',' -f9)"
                printf "%16s" "$(fmt_num "$val")"
            done
            echo ""
        fi

        # Callgrind metrics
        if tool_enabled callgrind; then
            for idx_label in "1:Callgrind Ir" "2:Callgrind Requests" "3:Callgrind Ir/Req"; do
                idx="${idx_label%%:*}"
                label="${idx_label#*:}"
                printf "%-24s" "$label"
                for b in "${BRANCH_LIST[@]}"; do
                    val="$(echo "${RESULTS[$b,$workload,callgrind]:-,,}" | cut -d',' -f"$idx")"
                    printf "%16s" "$(fmt_human "$val")"
                done
                echo ""
            done
        fi
        echo ""
    done
} | tee "$OUTPUT_DIR/summary.txt"

# ── Generate markdown report (ANALYSIS.md style) ─────────────────────────────
generate_report() {
    local baseline="${BRANCH_LIST[0]}"
    local has_delta=false
    [[ ${#BRANCH_LIST[@]} -gt 1 ]] && has_delta=true
    local section=0

    echo "# Performance Analysis: ${BRANCHES//,/ vs }"
    echo ""
    echo "**Date**: $(date +%Y-%m-%d)"
    echo "**Duration**: ${DURATION}s (callgrind: ${CALLGRIND_DURATION}s)"
    echo "**Branches**:"
    for b in "${BRANCH_LIST[@]}"; do
        echo "- \`$b\` → \`${BINARY_MAP[$b]}\`"
    done
    echo ""
    echo "**Environment**: $(uname -sr), perf $(perf version 2>/dev/null | awk '{print $NF}' || echo 'N/A'), valgrind $(valgrind --version 2>/dev/null | sed 's/valgrind-//' || echo 'N/A')"
    echo ""
    echo "---"
    echo ""
    for workload in "${WORKLOAD_LIST[@]}"; do
        local wl_label="$workload"
        [[ "$workload" == "default" ]] && wl_label="default (1M up + 1M down per request)"
        [[ "$workload" == "1m" ]] && wl_label="1m (100M up + 100M down per request)"

        # ── Throughput Summary ────────────────────────────────────────────
        section=$((section + 1))
        echo "## ${section}. Throughput Summary: \`$workload\`"
        echo ""
        echo "Application-level throughput and latency. Higher RPS and lower P50 latency are better."
        echo ""
        echo "### quinn-perf (${DURATION}s, no profiling overhead)"
        echo ""
        echo "Baseline measurement without any profiling tool attached, reflects true production performance."
        echo ""

        # Build header
        printf "| Metric |"
        for b in "${BRANCH_LIST[@]}"; do printf " %s |" "$b"; done
        if $has_delta; then
            for b in "${BRANCH_LIST[@]:1}"; do printf " %s Δ |" "$b"; done
        fi
        echo ""
        printf "|--------|"
        for _ in "${BRANCH_LIST[@]}"; do printf -- "------|"; done
        if $has_delta; then
            for _ in "${BRANCH_LIST[@]:1}"; do printf -- "------|"; done
        fi
        echo ""

        # RPS row
        local base_rps="${RESULTS[$baseline,$workload,rps]:-}"
        printf "| **RPS** |"
        for b in "${BRANCH_LIST[@]}"; do
            printf " **%s** |" "$(fmt_float "${RESULTS[$b,$workload,rps]:-}")"
        done
        if $has_delta; then
            for b in "${BRANCH_LIST[@]:1}"; do
                printf " **%s** |" "$(fmt_delta "${RESULTS[$b,$workload,rps]:-}" "$base_rps")"
            done
        fi
        echo ""

        # P50 rows
        local base_p50="${RESULTS[$baseline,$workload,p50]:-,,,}"
        for idx_label in "1:P50 Upload Duration" "2:P50 Download Duration" "3:P50 Upload Throughput" "4:P50 Download Throughput"; do
            local idx="${idx_label%%:*}"
            local label="${idx_label#*:}"
            local base_val
            base_val="$(echo "$base_p50" | cut -d',' -f"$idx")"

            printf "| %s |" "$label"
            for b in "${BRANCH_LIST[@]}"; do
                local val
                val="$(echo "${RESULTS[$b,$workload,p50]:-,,,}" | cut -d',' -f"$idx")"
                if [[ "$idx" -le 2 ]]; then
                    # Duration in µs -> display as µs or ms
                    if [[ -n "$val" ]] && (( $(echo "$val >= 1000" | bc -l 2>/dev/null || echo 0) )); then
                        printf " %sms |" "$(awk "BEGIN {printf \"%.2f\", $val/1000}")"
                    else
                        printf " %sµs |" "${val:-—}"
                    fi
                else
                    # Throughput in Mb/s -> display with comma formatting
                    printf " %s Mb/s |" "$(fmt_num "${val%%.*}")"
                fi
            done
            if $has_delta; then
                for b in "${BRANCH_LIST[@]:1}"; do
                    local val
                    val="$(echo "${RESULTS[$b,$workload,p50]:-,,,}" | cut -d',' -f"$idx")"
                    printf " %s |" "$(fmt_delta "$val" "$base_val")"
                done
            fi
            echo ""
        done
        echo ""

        # ── perf stat under load ──────────────────────────────────────────
        if tool_enabled stat; then
            local base_stat_rps="${RESULTS[$baseline,$workload,stat_rps]:-}"
            echo "### quinn-perf under \`perf stat\` (${DURATION}s)"
            echo ""
            echo "Same workload running under \`perf stat\` to collect hardware counters. RPS may be slightly lower due to \`perf stat\` overhead."
            echo ""
            printf "| Metric |"
            for b in "${BRANCH_LIST[@]}"; do printf " %s |" "$b"; done
            if $has_delta; then
                for b in "${BRANCH_LIST[@]:1}"; do printf " %s Δ |" "$b"; done
            fi
            echo ""
            printf "|--------|"
            for _ in "${BRANCH_LIST[@]}"; do printf -- "------|"; done
            if $has_delta; then
                for _ in "${BRANCH_LIST[@]:1}"; do printf -- "------|"; done
            fi
            echo ""

            printf "| RPS |"
            for b in "${BRANCH_LIST[@]}"; do
                printf " %s |" "$(fmt_float "${RESULTS[$b,$workload,stat_rps]:-}")"
            done
            if $has_delta; then
                for b in "${BRANCH_LIST[@]:1}"; do
                    printf " %s |" "$(fmt_delta "${RESULTS[$b,$workload,stat_rps]:-}" "$base_stat_rps")"
                done
            fi
            echo ""
            echo ""

            # ── Hardware Counters ─────────────────────────────────────────
            section=$((section + 1))
            echo "## ${section}. Hardware Counters (perf stat, cpu_core events): \`$workload\`"
            echo ""
            echo "CPU-level metrics from performance counters. Look for cache miss regressions and IPC drops that explain throughput changes."
            echo ""
            echo "### Absolute Counters (${DURATION}s runs)"
            echo ""
            echo "Raw totals over the full run. Useful for comparing overall workload magnitude between branches."
            echo ""
            printf "| Counter |"
            for b in "${BRANCH_LIST[@]}"; do printf " %s |" "$b"; done
            echo ""
            printf "|---------|"
            for _ in "${BRANCH_LIST[@]}"; do printf -- "------|"; done
            echo ""

            local base_stat="${RESULTS[$baseline,$workload,stat]:-,,,,,,,,,,}"

            # stat fields: 1=instr, 2=cycles, 3=ipc, 4=l1miss%, 5=llcmiss%, 6=branches, 7=branchmiss%, 8=ctxsw, 9=pagefaults, 10=user, 11=sys
            for idx_label in "1:Instructions" "2:Cycles" "3:IPC" "6:Branches" "7:Branch misses" "4:L1-dcache misses" "5:LLC misses" "8:Context switches" "9:Page faults" "10:User time" "11:Sys time"; do
                local idx="${idx_label%%:*}"
                local label="${idx_label#*:}"
                printf "| %s |" "$label"
                for b in "${BRANCH_LIST[@]}"; do
                    local val
                    val="$(echo "${RESULTS[$b,$workload,stat]:-,,,,,,,,,,}" | cut -d',' -f"$idx")"
                    case "$idx" in
                        1|2|6)   printf " %s |" "$(fmt_human "$val")" ;;
                        3)       printf " **%s** |" "$(fmt_float "$val")" ;;
                        4|5|7)   printf " %s%% |" "$(fmt_float "$val")" ;;
                        8|9)     printf " %s |" "$(fmt_num "$val")" ;;
                        10|11)   printf " %ss |" "${val:-—}" ;;
                    esac
                done
                echo ""
            done
            echo ""

            # ── Per-Request Metrics ───────────────────────────────────────
            echo "### Per-Request Metrics"
            echo ""
            echo "Counters normalized by completed requests. Isolates per-request efficiency from run duration differences."
            echo ""
            printf "| Per-Request |"
            for b in "${BRANCH_LIST[@]}"; do printf " %s |" "$b"; done
            if $has_delta; then
                for b in "${BRANCH_LIST[@]:1}"; do printf " %s Δ |" "$b"; done
            fi
            echo ""
            printf "|-------------|"
            for _ in "${BRANCH_LIST[@]}"; do printf -- "------|"; done
            if $has_delta; then
                for _ in "${BRANCH_LIST[@]:1}"; do printf -- "------|"; done
            fi
            echo ""

            local base_stat_instr base_stat_cycles base_stat_total_req
            base_stat_instr="$(echo "$base_stat" | cut -d',' -f1)"
            base_stat_cycles="$(echo "$base_stat" | cut -d',' -f2)"
            base_stat_total_req="$(parse_total_requests "$OUTPUT_DIR/$baseline/${workload}_stat_throughput.txt" 2>/dev/null)"

            for metric_label in "1:Instructions" "2:Cycles"; do
                local idx="${metric_label%%:*}"
                local label="${metric_label#*:}"
                local base_counter
                base_counter="$(echo "$base_stat" | cut -d',' -f"$idx")"
                local base_per_req=""
                if [[ -n "$base_counter" && -n "$base_stat_total_req" && "$base_stat_total_req" -gt 0 ]]; then
                    base_per_req="$(awk "BEGIN {printf \"%.0f\", $base_counter / $base_stat_total_req}")"
                fi

                printf "| %s |" "$label"
                for b in "${BRANCH_LIST[@]}"; do
                    local val total_req per_req=""
                    val="$(echo "${RESULTS[$b,$workload,stat]:-,,,,,,,,,,}" | cut -d',' -f"$idx")"
                    total_req="$(parse_total_requests "$OUTPUT_DIR/$b/${workload}_stat_throughput.txt" 2>/dev/null)"
                    if [[ -n "$val" && -n "$total_req" && "$total_req" -gt 0 ]]; then
                        per_req="$(awk "BEGIN {printf \"%.0f\", $val / $total_req}")"
                    fi
                    printf " %s |" "$(fmt_human "$per_req")"
                done
                if $has_delta; then
                    for b in "${BRANCH_LIST[@]:1}"; do
                        local val total_req per_req=""
                        val="$(echo "${RESULTS[$b,$workload,stat]:-,,,,,,,,,,}" | cut -d',' -f"$idx")"
                        total_req="$(parse_total_requests "$OUTPUT_DIR/$b/${workload}_stat_throughput.txt" 2>/dev/null)"
                        if [[ -n "$val" && -n "$total_req" && "$total_req" -gt 0 ]]; then
                            per_req="$(awk "BEGIN {printf \"%.0f\", $val / $total_req}")"
                        fi
                        printf " **%s** |" "$(fmt_delta "$per_req" "$base_per_req")"
                    done
                fi
                echo ""
            done
            echo ""
        fi

        # ── Callgrind ─────────────────────────────────────────────────────
        if tool_enabled callgrind; then
            section=$((section + 1))
            echo "## ${section}. Callgrind Instruction Analysis: \`$workload\`"
            echo ""
            echo "Deterministic instruction counts via valgrind/callgrind. Unlike wall-clock time, Ir is fully reproducible across runs. The key metric is **Ir/Request**: lower means less protocol overhead per request."
            echo ""
            echo "### Total Instructions (${CALLGRIND_DURATION}s duration)"
            echo ""

            local base_cg="${RESULTS[$baseline,$workload,callgrind]:-,,}"

            printf "| Branch | Total Ir | Requests | Ir/Request |"
            if $has_delta; then printf " Δ vs %s |" "$baseline"; fi
            echo ""
            printf "|--------|----------|----------|------------|"
            if $has_delta; then printf -- "------|"; fi
            echo ""

            local base_ir_per_req
            base_ir_per_req="$(echo "$base_cg" | cut -d',' -f3)"

            for b in "${BRANCH_LIST[@]}"; do
                local cg="${RESULTS[$b,$workload,callgrind]:-,,}"
                local ir reqs ir_per
                ir="$(echo "$cg" | cut -d',' -f1)"
                reqs="$(echo "$cg" | cut -d',' -f2)"
                ir_per="$(echo "$cg" | cut -d',' -f3)"
                printf "| %s | %s | %s | **%s** |" "$b" "$(fmt_human "$ir")" "${reqs:-—}" "$(fmt_human "$ir_per")"
                if $has_delta && [[ "$b" != "$baseline" ]]; then
                    printf " **%s** |" "$(fmt_delta "$ir_per" "$base_ir_per_req")"
                elif $has_delta; then
                    printf " baseline |"
                fi
                echo ""
            done
            echo ""
        fi

        # ── Hashbrown (HashMap) Overhead ──────────────────────────────────
        if tool_enabled callgrind; then
            local has_annotate=false
            for b in "${BRANCH_LIST[@]}"; do
                [[ -s "$OUTPUT_DIR/$b/${workload}_callgrind_annotate.txt" ]] && has_annotate=true
            done

            if $has_annotate; then
                section=$((section + 1))
                echo "## ${section}. Hashbrown (HashMap) Overhead: \`$workload\`"
                echo ""
                echo "Instructions spent inside hashbrown (the HashMap implementation). A large share indicates heavy map lookups."
                echo ""
                # Summary table
                echo "### Total hashbrown Ir"
                echo ""
                echo "Aggregate hashbrown cost per branch. Compare the % of total to spot if HashMap usage dominates."
                echo ""
                printf "| Branch | Hashbrown Ir | %% of Total |"
                if $has_delta; then printf " vs %s |" "$baseline"; fi
                echo ""
                printf "|--------|-------------|------------|"
                if $has_delta; then printf -- "------|"; fi
                echo ""

                local base_hb_ir=""
                for b in "${BRANCH_LIST[@]}"; do
                    local ann="$OUTPUT_DIR/$b/${workload}_callgrind_annotate.txt"
                    local hb_totals hb_ir prog_ir hb_pct
                    hb_totals="$(extract_hashbrown_totals "$ann" 2>/dev/null)"
                    hb_ir="$(echo "$hb_totals" | cut -f1)"
                    prog_ir="$(echo "$hb_totals" | cut -f2)"
                    if [[ -n "$hb_ir" && -n "$prog_ir" && "$prog_ir" -gt 0 ]]; then
                        hb_pct="$(awk "BEGIN {printf \"%.2f\", ($hb_ir / $prog_ir) * 100}")"
                    else
                        hb_pct=""
                    fi
                    [[ "$b" == "$baseline" ]] && base_hb_ir="$hb_ir"
                    printf "| %s | %s | %s%% |" "$b" "$(fmt_human "$hb_ir")" "${hb_pct:-—}"
                    if $has_delta && [[ "$b" != "$baseline" ]]; then
                        printf " **%s** |" "$(fmt_ratio "$hb_ir" "$base_hb_ir")"
                    elif $has_delta; then
                        printf " baseline |"
                    fi
                    echo ""
                done
                echo ""

                # Top consumers by calling function (cross-branch table)
                echo "### Top Hashbrown Consumers (by calling function)"
                echo ""
                echo "Which quinn functions trigger the most hashbrown instructions. Targets for optimization if HashMap overhead is high."
                echo ""

                # Collect per-branch data into associative arrays
                declare -A hb_data
                local all_hb_funcs=""
                for b in "${BRANCH_LIST[@]}"; do
                    local ann="$OUTPUT_DIR/$b/${workload}_callgrind_annotate.txt"
                    while IFS=$'\t' read -r func ir; do
                        hb_data["$func,$b"]="$ir"
                        all_hb_funcs+="${func}"$'\n'
                    done < <(extract_hashbrown_callers "$ann" 2>/dev/null)
                done
                all_hb_funcs="$(echo "$all_hb_funcs" | sort -u | sed '/^$/d')"

                # Build union of top-10-per-branch so every displayed
                # function has its value filled in for all branches
                local hb_top_union=""
                for b in "${BRANCH_LIST[@]}"; do
                    hb_top_union+="$(
                        while IFS= read -r f; do
                            local v="${hb_data[$f,$b]:-}"
                            if [[ -n "$v" ]]; then echo "${v}	$f"; fi
                        done <<< "$all_hb_funcs" | sort -t$'\t' -k1 -rn | head -10 | cut -f2
                    )"$'\n'
                done
                hb_top_union="$(echo "$hb_top_union" | sort -u | sed '/^$/d')"

                if [[ -n "$hb_top_union" ]]; then
                    printf "| Function |"
                    for b in "${BRANCH_LIST[@]}"; do printf " %s |" "$b"; done
                    echo ""
                    printf "|----------|"
                    for _ in "${BRANCH_LIST[@]}"; do printf -- "------|"; done
                    echo ""

                    # Sort by max value across all branches
                    while IFS= read -r func; do
                        printf "| \`%s\` |" "$func"
                        for b in "${BRANCH_LIST[@]}"; do
                            printf " %s |" "$(fmt_human "${hb_data[$func,$b]:-}")"
                        done
                        echo ""
                    done < <(
                        while IFS= read -r f; do
                            local max_v=0
                            for b in "${BRANCH_LIST[@]}"; do
                                local v="${hb_data[$f,$b]:-0}"
                                (( v > max_v )) && max_v="$v"
                            done
                            echo "${max_v}	$f"
                        done <<< "$hb_top_union" | sort -t$'\t' -k1 -rn | cut -f2
                    )
                    echo ""
                fi
            fi
        fi

        # ── Top Quinn Functions by Instruction Count ─────────────────────
        if tool_enabled callgrind; then
            local has_annotate=false
            for b in "${BRANCH_LIST[@]}"; do
                [[ -s "$OUTPUT_DIR/$b/${workload}_callgrind_annotate.txt" ]] && has_annotate=true
            done

            if $has_annotate; then
                section=$((section + 1))
                echo "## ${section}. Top Quinn Functions by Instruction Count: \`$workload\`"
                echo ""
                echo "Self-cost Ir (instructions directly executed within each function, excluding callees) from callgrind. Shows where the CPU spends the most instructions. Compare across branches to spot regressions or improvements."
                echo ""

                # Collect per-branch data into associative arrays
                declare -A qir_data
                local all_quinn_funcs=""
                for b in "${BRANCH_LIST[@]}"; do
                    local ann="$OUTPUT_DIR/$b/${workload}_callgrind_annotate.txt"
                    while IFS=$'\t' read -r func ir; do
                        qir_data["$func,$b"]="$ir"
                        all_quinn_funcs+="${func}"$'\n'
                    done < <(extract_top_quinn_ir "$ann" 2>/dev/null)
                done
                all_quinn_funcs="$(echo "$all_quinn_funcs" | sort -u | sed '/^$/d')"

                # Build union of top-10-per-branch
                local qir_top_union=""
                for b in "${BRANCH_LIST[@]}"; do
                    qir_top_union+="$(
                        while IFS= read -r f; do
                            local v="${qir_data[$f,$b]:-}"
                            if [[ -n "$v" ]]; then echo "${v}	$f"; fi
                        done <<< "$all_quinn_funcs" | sort -t$'\t' -k1 -rn | head -10 | cut -f2
                    )"$'\n'
                done
                qir_top_union="$(echo "$qir_top_union" | sort -u | sed '/^$/d')"

                if [[ -n "$qir_top_union" ]]; then
                    printf "| Function |"
                    for b in "${BRANCH_LIST[@]}"; do printf " %s |" "$b"; done
                    if $has_delta; then
                        for b in "${BRANCH_LIST[@]:1}"; do printf " %s Δ |" "$b"; done
                    fi
                    echo ""
                    printf "|----------|"
                    for _ in "${BRANCH_LIST[@]}"; do printf -- "------|"; done
                    if $has_delta; then
                        for _ in "${BRANCH_LIST[@]:1}"; do printf -- "------|"; done
                    fi
                    echo ""

                    while IFS= read -r func; do
                        printf "| \`%s\` |" "$func"
                        local base_val=""
                        for b in "${BRANCH_LIST[@]}"; do
                            local val="${qir_data[$func,$b]:-}"
                            [[ "$b" == "$baseline" ]] && base_val="$val"
                            printf " %s |" "$(fmt_human "$val")"
                        done
                        if $has_delta; then
                            for b in "${BRANCH_LIST[@]:1}"; do
                                local val="${qir_data[$func,$b]:-}"
                                printf " **%s** |" "$(fmt_delta "$val" "$base_val")"
                            done
                        fi
                        echo ""
                    done < <(
                        while IFS= read -r f; do
                            local max_v=0
                            for b in "${BRANCH_LIST[@]}"; do
                                local v="${qir_data[$f,$b]:-0}"
                                (( v > max_v )) && max_v="$v"
                            done
                            echo "${max_v}	$f"
                        done <<< "$qir_top_union" | sort -t$'\t' -k1 -rn | cut -f2
                    )
                    echo ""
                fi
            fi
        fi

        # ── Top Quinn Functions by CPU % ─────────────────────────────────
        if tool_enabled record; then
            local has_report=false
            for b in "${BRANCH_LIST[@]}"; do
                [[ -s "$OUTPUT_DIR/$b/${workload}_perf_report.txt" ]] && has_report=true
            done

            if $has_report; then
                section=$((section + 1))
                echo "## ${section}. Top Quinn Functions by CPU % (perf record sampling): \`$workload\`"
                echo ""
                echo "Statistical CPU sampling via \`perf record\`. Unlike Ir, this captures real-world time including cache misses, memory stalls, and branch mispredictions. A function with low Ir but high CPU % is bottlenecked on memory or microarchitectural effects."
                echo ""

                # Collect per-branch data into associative arrays
                declare -A cpu_data
                local all_cpu_funcs=""
                for b in "${BRANCH_LIST[@]}"; do
                    local report_file="$OUTPUT_DIR/$b/${workload}_perf_report.txt"
                    local bin_name
                    bin_name="$(basename "${BINARY_MAP[$b]}")"
                    while IFS=$'\t' read -r func pct; do
                        cpu_data["$func,$b"]="$pct"
                        all_cpu_funcs+="${func}"$'\n'
                    done < <(extract_top_quinn_cpu "$report_file" "$bin_name" 2>/dev/null)
                done
                all_cpu_funcs="$(echo "$all_cpu_funcs" | sort -u | sed '/^$/d')"

                # Build union of top-10-per-branch
                local cpu_top_union=""
                for b in "${BRANCH_LIST[@]}"; do
                    cpu_top_union+="$(
                        while IFS= read -r f; do
                            local v="${cpu_data[$f,$b]:-}"
                            if [[ -n "$v" ]]; then echo "${v}	$f"; fi
                        done <<< "$all_cpu_funcs" | sort -t$'\t' -k1 -rn | head -10 | cut -f2
                    )"$'\n'
                done
                cpu_top_union="$(echo "$cpu_top_union" | sort -u | sed '/^$/d')"

                if [[ -n "$cpu_top_union" ]]; then
                    printf "| Function |"
                    for b in "${BRANCH_LIST[@]}"; do printf " %s |" "$b"; done
                    echo ""
                    printf "|----------|"
                    for _ in "${BRANCH_LIST[@]}"; do printf -- "------|"; done
                    echo ""

                    while IFS= read -r func; do
                        printf "| \`%s\` |" "$func"
                        for b in "${BRANCH_LIST[@]}"; do
                            local val="${cpu_data[$func,$b]:-}"
                            if [[ -n "$val" ]]; then
                                printf " %s%% |" "$val"
                            else
                                printf " — |"
                            fi
                        done
                        echo ""
                    done < <(
                        while IFS= read -r f; do
                            local max_v=0
                            for b in "${BRANCH_LIST[@]}"; do
                                local v="${cpu_data[$f,$b]:-0}"
                                # Use awk for float comparison
                                max_v="$(awk "BEGIN {print ($v > $max_v) ? $v : $max_v}")"
                            done
                            echo "${max_v}	$f"
                        done <<< "$cpu_top_union" | sort -t$'\t' -k1 -rn | cut -f2
                    )
                    echo ""
                fi
            fi
        fi

        # ── Flamegraph links ──────────────────────────────────────────────
        if tool_enabled record; then
            section=$((section + 1))
            echo "## ${section}. Flamegraphs: \`$workload\`"
            echo ""
            echo "Interactive SVGs from \`perf record\`. Open in a browser to visually drill into the call stack. Wide bars indicate hot paths."
            echo ""
            for b in "${BRANCH_LIST[@]}"; do
                svg="$b/${workload}_flamegraph.svg"
                if [[ -s "$OUTPUT_DIR/$svg" ]]; then
                    echo "- [\`$b\`]($svg)"
                fi
            done
            echo ""
        fi

        echo "---"
        echo ""
    done

    # ── How to Reproduce ────────────────────────────────────────────────
    section=$((section + 1))
    echo "## ${section}. How to Reproduce"
    echo ""
    echo "Commands and file mappings to reproduce these results or explore the raw data interactively."
    echo ""
    echo "### Re-run this benchmark"
    echo ""
    echo '```bash'
    echo "./perf/bench.sh -b ${BRANCHES} -w ${WORKLOADS} -d ${DURATION} --callgrind-duration ${CALLGRIND_DURATION}"
    echo '```'
    echo ""
    echo "### Commands used per branch/workload"
    echo ""
    echo "For each branch \`<b>\` and workload \`<w>\`, the following commands were run (files relative to this directory):"
    echo ""
    echo "| Step | Command | Output file | Used for |"
    echo "|------|---------|-------------|----------|"
    echo "| Throughput | \`<binary> client 127.0.0.1:$PORT <workload_args>\` | \`<b>/<w>_throughput.txt\` | RPS, P50 latency and throughput |"
    echo "| perf stat | \`perf stat -d -d -o <b>/<w>_stat.txt <binary> client ...\` | \`<b>/<w>_stat.txt\` | Hardware counters (IPC, cache misses, branch misses) |"
    echo "| perf record | \`perf record -g --call-graph dwarf -F 997 -o <b>/<w>_record.data <binary> client ...\` | \`<b>/<w>_record.data\` | CPU sampling data for flamegraphs and CPU % tables |"
    echo "| perf report | \`perf report -i <b>/<w>_record.data --stdio --no-children -g none --percent-limit 0.3\` | \`<b>/<w>_perf_report.txt\` | Top functions by CPU % |"
    echo "| callgrind | \`valgrind --tool=callgrind --callgrind-out-file=<b>/<w>_callgrind.out <binary> client ...\` | \`<b>/<w>_callgrind.out\` | Deterministic instruction counts |"
    echo "| annotate | \`callgrind_annotate <b>/<w>_callgrind.out\` | \`<b>/<w>_callgrind_annotate.txt\` | Per-function Ir breakdown, hashbrown overhead |"
    echo "| flamegraph | \`perf script -i <b>/<w>_record.data \| inferno-collapse-perf \| inferno-flamegraph\` | \`<b>/<w>_flamegraph.svg\` | Visual call-stack profile |"
    echo ""
    echo "### Explore interactively"
    echo ""
    echo '```bash'
    echo "# Interactive perf report for a specific branch/workload"
    echo "perf report -i <b>/<w>_record.data"
    echo ""
    echo "# Search callgrind annotation for a specific function"
    echo "callgrind_annotate <b>/<w>_callgrind.out | grep -A 5 'function_name'"
    echo ""
    echo "# Open flamegraph in browser"
    echo "firefox <b>/<w>_flamegraph.svg"
    echo '```'
    echo ""
    echo "---"
    echo ""
    echo "## Glossary"
    echo ""
    echo "| Term | Meaning | Why it matters |"
    echo "|------|---------|----------------|"
    echo "| **RPS** | Requests Per Second | Application-level throughput: how many complete upload+download request cycles the client finishes per second. Higher is better. |"
    echo "| **P50** | 50th percentile (median) | The median latency or throughput across all requests. Gives a typical-case view (not skewed by outliers). |"
    echo "| **Ir** | Instruction References (callgrind) | Total number of CPU instructions executed, counted deterministically by valgrind. Unlike wall-clock time, Ir is reproducible across runs and independent of system load. |"
    echo "| **Ir/Request** | Instructions per completed request | The key efficiency metric: how many CPU instructions it takes to process one request end-to-end. Lower means less protocol overhead per request. |"
    echo "| **IPC** | Instructions Per Cycle | How many instructions the CPU retires per clock cycle. Higher IPC means better instruction-level parallelism, i.e. the CPU is doing more useful work per cycle (less stalled on memory, branches, etc.). |"
    echo "| **L1-dcache miss %** | L1 data cache miss rate | Percentage of data loads that miss the fastest CPU cache (L1). Higher means more memory access latency. |"
    echo "| **LLC miss %** | Last-Level Cache miss rate | Percentage of cache accesses that miss all CPU caches and go to main memory. High LLC misses indicate the working set exceeds cache capacity. |"
    echo "| **Branch miss %** | Branch misprediction rate | Percentage of branch instructions the CPU predicted incorrectly. Mispredictions flush the pipeline, wasting cycles. |"
    echo "| **CPU %** | CPU sampling overhead (perf record) | Percentage of CPU time spent in a function, measured by statistical sampling. Unlike Ir, this captures real-world effects (cache misses, stalls, memory latency). |"
    echo "| **Δ** | Delta vs baseline (first branch) | Percentage change relative to the first branch. Negative means fewer instructions/lower latency (usually better for Ir, latency). Positive means more (usually better for RPS, throughput). |"
    echo ""
    echo "---"
    echo ""
    echo "*Generated by \`perf/bench.sh\` on $(date +%Y-%m-%d)*"
}

generate_report > "$OUTPUT_DIR/report.md"
ok "Report: $OUTPUT_DIR/report.md"

# ── Append CSV history ────────────────────────────────────────────────────────
CSV_FILE="$RUNS_DIR/history.csv"
if [[ ! -f "$CSV_FILE" ]]; then
    mkdir -p "$RUNS_DIR"
    echo "timestamp,branch,workload,rps,p50_upload_dur_us,p50_download_dur_us,p50_upload_mbps,p50_download_mbps,instructions,cycles,ipc,l1_dcache_miss_pct,llc_miss_pct,callgrind_ir,callgrind_requests,callgrind_ir_per_req" > "$CSV_FILE"
fi

for workload in "${WORKLOAD_LIST[@]}"; do
    for branch in "${BRANCH_LIST[@]}"; do
        rps="${RESULTS[$branch,$workload,rps]:-}"
        p50="${RESULTS[$branch,$workload,p50]:-,,,}"
        stat_csv="${RESULTS[$branch,$workload,stat]:-,,,,,,,,,,}"
        # Extract first 5 stat fields for CSV compatibility
        stat_instr="$(echo "$stat_csv" | cut -d',' -f1)"
        stat_cycles="$(echo "$stat_csv" | cut -d',' -f2)"
        stat_ipc="$(echo "$stat_csv" | cut -d',' -f3)"
        stat_l1="$(echo "$stat_csv" | cut -d',' -f4)"
        stat_llc="$(echo "$stat_csv" | cut -d',' -f5)"
        cg="${RESULTS[$branch,$workload,callgrind]:-,,}"

        echo "$TIMESTAMP,$branch,$workload,$rps,$p50,$stat_instr,$stat_cycles,$stat_ipc,$stat_l1,$stat_llc,$cg" >> "$CSV_FILE"
    done
done
ok "CSV: $CSV_FILE"

# ── Update latest symlink ────────────────────────────────────────────────────
ln -sfn "$TIMESTAMP" "$RUNS_DIR/latest"
ok "Symlink: $RUNS_DIR/latest -> $TIMESTAMP"

echo ""
log "${GREEN}${BOLD}Done!${RESET} Results in $OUTPUT_DIR"
