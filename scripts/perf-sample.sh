#!/bin/sh
# Samples Blockhead DNS server and optional web UI metrics every 5 min.
# Bounded ring: header + last 576 rows (48 h) in $BLOCKHEAD_DATA/perf.tsv.
set -eu

D="${BLOCKHEAD_DATA:-$HOME/.local/share/blockhead}"
OUT="$D/perf.tsv"
MAX_ROWS=576
BIN="${BLOCKHEAD_BIN:-$D/bin/blockhead}"
QLOG="${BLOCKHEAD_LOG:-$D/query.log}"
WEB_LOG="${BLOCKHEAD_WEB_LOG:-$HOME/blockhead/run/web.log}"
WEB_LABEL="${BLOCKHEAD_WEB_LABEL:-com.blockhead.web}"
WEB_LOCAL_URL="${BLOCKHEAD_WEB_LOCAL_URL:-http://127.0.0.1:3200/_landing}"
WEB_HTTPS_URL="${BLOCKHEAD_WEB_URL:-}"

mkdir -p "$D"

# Parse `top -l 1` footprint (M/K/G/B) to KiB integer, and CPU time string.
proc_stats() {
    pid="$1"
    if [ -z "$pid" ] || [ "$pid" = "-" ]; then
        echo "0	0	-"
        return
    fi
    line="$(top -l 1 -stats pid,mem,time -pid "$pid" 2>/dev/null | awk -v p="$pid" '$1==p {print $2, $3}' | tail -n 1 || true)"
    if [ -z "$line" ]; then
        echo "$pid	0	-"
        return
    fi
    mem_raw="$(echo "$line" | awk '{print $1}')"
    cpu_time="$(echo "$line" | awk '{print $2}')"
    mem_kb="$(echo "$mem_raw" | awk '{
        v = $0
        unit = substr(v, length(v))
        num = substr(v, 1, length(v) - 1) + 0
        if (unit == "G") printf "%.0f", num * 1048576
        else if (unit == "M") printf "%.0f", num * 1024
        else if (unit == "K") printf "%.0f", num
        else if (unit == "B") printf "%.0f", num / 1024
        else printf "%.0f", $0 + 0
    }')"
    echo "$pid	$mem_kb	$cpu_time"
}

ts="$(date +%s)"
iso="$(date '+%Y-%m-%dT%H:%M:%S')"

dns_pid="$(cat "$D/blockhead.pid" 2>/dev/null || echo "")"
web_pid="$(launchctl list 2>/dev/null | awk -v lbl="$WEB_LABEL" '$3==lbl {print $1}' || echo "")"

dns_stat="$(proc_stats "$dns_pid")"
web_stat="$(proc_stats "$web_pid")"

starts="$(wc -l < "$D/starts.log" 2>/dev/null | tr -d ' ' || echo 0)"
web_log_bytes="$(stat -f%z "$WEB_LOG" 2>/dev/null || echo 0)"

# Run `blockhead report` over the last 1 hour.
rep="$("$BIN" report "$QLOG" 1 2>/dev/null || true)"
q_total="$(echo "$rep" | awk '/^last [0-9]+ h:/ {print $4; exit}')"
q_blocked="$(echo "$rep" | awk '/^  blocked / {print $2; exit}')"
q_cached="$(echo "$rep" | awk '/^  from cache / {print $3; exit}')"
q_upstream="$(echo "$rep" | awk '/^  from upstream / {print $3; exit}')"
q_rewritten="$(echo "$rep" | awk '/^  rewritten / {print $2; exit}')"
q_local="$(echo "$rep" | awk '/^  answered here / {print $3; exit}')"
q_refused="$(echo "$rep" | awk '/^  refused / {print $2; exit}')"
q_failed="$(echo "$rep" | awk '/^  failed / {print $2; exit}')"
up_avg="$(echo "$rep" | awk '/^upstream time:/ {print $4; exit}')"
up_p50="$(echo "$rep" | awk '/^upstream time:/ {print $8; exit}')"
up_p99="$(echo "$rep" | awk '/^upstream time:/ {print $12; exit}')"

: "${q_total:=0}" "${q_blocked:=0}" "${q_cached:=0}" "${q_upstream:=0}"
: "${q_rewritten:=0}" "${q_local:=0}" "${q_refused:=0}" "${q_failed:=0}"
: "${up_avg:=0}" "${up_p50:=0}" "${up_p99:=0}"

# Time web endpoints without touching auth or logging headers.
web_local_s="$(curl -s -m 5 -o /dev/null -w '%{http_code}:%{time_total}' "$WEB_LOCAL_URL" 2>/dev/null || echo '000:0')"
if [ -n "$WEB_HTTPS_URL" ]; then
    web_https_s="$(curl -sk -m 5 -o /dev/null -w '%{http_code}:%{time_total}' "$WEB_HTTPS_URL" 2>/dev/null || echo '000:0')"
else
    web_https_s='000:0'
fi

web_local_code="${web_local_s%%:*}"
web_local_ms="$(echo "${web_local_s##*:}" | awk '{printf "%.2f", $1 * 1000}')"
web_https_code="${web_https_s%%:*}"
web_https_ms="$(echo "${web_https_s##*:}" | awk '{printf "%.2f", $1 * 1000}')"

header="ts	time	dns_pid	dns_mem_kb	dns_cpu	starts	web_pid	web_mem_kb	web_cpu	web_log_b	q_1h	blk_1h	cache_1h	up_1h	rw_1h	loc_1h	ref_1h	fail_1h	up_avg_ms	up_p50_ms	up_p99_ms	web_local_code	web_local_ms	web_https_code	web_https_ms"
row="${ts}	${iso}	${dns_stat}	${starts}	${web_stat}	${web_log_bytes}	${q_total}	${q_blocked}	${q_cached}	${q_upstream}	${q_rewritten}	${q_local}	${q_refused}	${q_failed}	${up_avg}	${up_p50}	${up_p99}	${web_local_code}	${web_local_ms}	${web_https_code}	${web_https_ms}"

if [ ! -f "$OUT" ] || [ "$(head -n 1 "$OUT")" != "$header" ]; then
    {
        printf '%s\n' "$header"
        printf '%s\n' "$row"
    } > "$OUT.tmp"
else
    {
        printf '%s\n' "$header"
        tail -n +2 "$OUT" | tail -n "$((MAX_ROWS - 1))"
        printf '%s\n' "$row"
    } > "$OUT.tmp"
fi
mv "$OUT.tmp" "$OUT"
