#!/bin/sh
# Check the C++ matcher against AdGuard Home's own filter, name by name.
# Set AGH_PARITY_DIR to a directory containing AdGuard Home upstream source and filter lists.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
perf=${AGH_PARITY_DIR:?set AGH_PARITY_DIR to an AdGuard Home parity harness checkout}
out="$here/tests/out"
mkdir -p "$out"
# AdGuard Home stores a downloaded list with a newline after every rule; the
# Go engine drops a last line that has none. Give both sides stored-form lists.
root="$out/root"
mkdir -p "$root/lists"
ln -sfn "$perf/data" "$root/data"
lists=""
for n in 1 11 30; do
	awk 1 "$perf/lists/filter_$n.txt" > "$root/lists/filter_$n.txt"
	lists="$lists $root/lists/filter_$n.txt"
done

# Rule forms the three live lists do not hold (hosts-style lines), and the
# names that exercise them.
cat "$here/tests/extra_rules.txt" >> "$root/lists/filter_30.txt"

python3 "$here/tests/gen_names.py" $lists "$perf/data/workload.tsv" "$out/names.txt"
cat "$here/tests/extra_names.txt" >> "$out/names.txt"
cat > "$out/overlay.json" <<JSON
{"Replace": {
 "$perf/upstream/internal/filtering/perf_internal_test.go": "$perf/_overlay/filtering_perf_test.go",
 "$perf/upstream/internal/filtering/parity_internal_test.go": "$here/tests/verdicts_go_test.go"
}}
JSON
(cd "$perf/upstream" && AGH_PERF_ROOT="$root" BLOCKHEAD_NAMES="$out/names.txt" BLOCKHEAD_OUT="$out/want.tsv" \
	go test -overlay "$out/overlay.json" -run 'TestParity_DumpVerdicts' -count 1 ./internal/filtering >/dev/null)
"${BLOCKHEAD:-$here/build/blockhead}" check $lists < "$out/names.txt" > "$out/got.tsv"

total=$(wc -l < "$out/want.tsv" | tr -d ' ')
if cmp -s "$out/want.tsv" "$out/got.tsv"; then
	echo "parity ok: $total names, $(grep -c '	B$' "$out/want.tsv") blocked, $(grep -c '	A$' "$out/want.tsv") allowed"
	exit 0
fi
diff "$out/want.tsv" "$out/got.tsv" | grep '^[<>]' | sort -k2 | head -40
echo "parity FAILED: $(diff "$out/want.tsv" "$out/got.tsv" | grep -c '^<') of $total names differ"
exit 1
