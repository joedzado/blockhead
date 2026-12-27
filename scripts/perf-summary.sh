#!/bin/sh
# Summarizes ~/.local/share/blockhead/perf.tsv plus current 24h DNS report.
set -eu

D="${BLOCKHEAD_DATA:-$HOME/.local/share/blockhead}"
TSV="$D/perf.tsv"
BIN="${BLOCKHEAD_BIN:-$D/bin/blockhead}"
QLOG="${BLOCKHEAD_LOG:-$D/query.log}"

if [ ! -f "$TSV" ]; then
    echo "No perf samples yet at $TSV"
    exit 1
fi

awk -F'\t' '
NR==1 { next }
{
    n++
    if (n==1) { first=$2; min_starts=$6; min_dm=$4; max_dm=$4; min_wm=$8; max_wm=$8; min_wl=$23; max_wl=$23; min_wh=$25; max_wh=$25 }
    last=$2
    if ($6 < min_starts) min_starts=$6
    if ($6 > max_starts) max_starts=$6
    if ($4 < min_dm) min_dm=$4; if ($4 > max_dm) max_dm=$4; sum_dm+=$4
    if ($8 < min_wm) min_wm=$8; if ($8 > max_wm) max_wm=$8; sum_wm+=$8
    if ($19+0 > max_avg) max_avg=$19+0; sum_avg+=$19+0
    if ($20+0 > max_p50) max_p50=$20+0; sum_p50+=$20+0
    if ($21+0 > max_p99) max_p99=$21+0; sum_p99+=$21+0
    if ($18+0 > max_fail) max_fail=$18+0
    if ($22 != 200) wl_bad++
    if ($24 != 200) wh_bad++
    if ($23+0 < min_wl) min_wl=$23+0; if ($23+0 > max_wl) max_wl=$23+0; sum_wl+=$23+0
    if ($25+0 < min_wh) min_wh=$25+0; if ($25+0 > max_wh) max_wh=$25+0; sum_wh+=$25+0
    last_dcpu=$5; last_wcpu=$9; last_wlog=$10
}
END {
    if (n==0) { print "No samples."; exit }
    printf "samples: %d (%s .. %s)\n", n, first, last
    printf "restarts: %d (starts.log %d -> %d)\n", max_starts-min_starts, min_starts, max_starts
    printf "dns footprint: min %.1f MB, avg %.1f MB, max %.1f MB (cpu %s)\n", min_dm/1024, sum_dm/n/1024, max_dm/1024, last_dcpu
    printf "web footprint: min %.1f MB, avg %.1f MB, max %.1f MB (cpu %s, web.log %d B)\n", min_wm/1024, sum_wm/n/1024, max_wm/1024, last_wcpu, last_wlog
    printf "upstream 1h: avg %.1f ms (max %.1f), p50 %.1f ms (max %.1f), p99 %.1f ms (max %.1f), max_fail_1h %d\n", sum_avg/n, max_avg, sum_p50/n, max_p50, sum_p99/n, max_p99, max_fail
    printf "web local /_landing: min %.2f ms, avg %.2f ms, max %.2f ms (%d non-200)\n", min_wl, sum_wl/n, max_wl, wl_bad+0
    printf "web https /_landing: min %.2f ms, avg %.2f ms, max %.2f ms (%d non-200)\n", min_wh, sum_wh/n, max_wh, wh_bad+0
}' "$TSV"

echo
"$BIN" report "$QLOG" 24
