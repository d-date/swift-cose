#!/usr/bin/env bash
# Runs every benchmark in its own process, REPEAT alternating sweeps, and prints per workload the p50
# wall clock, mallocs, bytes allocated and instructions of the COSE call (verify), of swift-crypto alone
# (bare), of the COSE call with the crypto replaced by an accepting stub (null) and of parsing alone
# (parse), the overhead of the package (verify - bare), and the hash throughput. A "-k" workload makes
# 1000 calls per measurement, and its figures cover the 1000 calls.
#   ./run.sh                   all benchmarks, REPEAT=3 sweeps, median of the sweeps
#   ./run.sh '^(1|2)-'         only benchmarks whose name matches this regex
#   REPEAT=5 ./run.sh
#   ARC=1 ./run.sh             count only retains, releases and object allocations, whose runtime hooks
#                              slow every retain and release down, so these sweeps give no time
#   SAMPLES=/path/to/samples.tsv ./run.sh   only summarize a samples file, which may hold both kinds of sweep
set -euo pipefail
cd "$(dirname "$0")"

pattern="${1:-.}"
# Set for the whole run: SwiftPM plans the build again whenever the environment changes.
if [ -n "${ARC:-}" ]; then export COSE_BENCH_ARC=1; else unset COSE_BENCH_ARC; fi
repeat="${REPEAT:-3}"
out="${OUT:-$(mktemp -d)}"
mkdir -p "$out"

samples="$out/samples.tsv"
if [ -n "${SAMPLES:-}" ]; then
  # Summarize samples gathered earlier, for example by several runs of two builds taken in turn.
  samples="$SAMPLES"
else
names=$(swift package benchmark list 2>/dev/null | grep -E '^[0-9]+[ab]?-[A-Za-z0-9-]+/[a-z0-9-]+$' | grep -E "$pattern")

: >"$samples"
for sweep in $(seq "$repeat"); do
  order="$names"
  if [ $((sweep % 2)) -eq 0 ]; then
    order=$(awk '{ line[NR] = $0 } END { for (i = NR; i > 0; i--) print line[i] }' <<<"$names")
  fi
  for name in $order; do
    log="$out/run.log"
    swift package --allow-writing-to-directory "$out" benchmark --quiet --filter "^$name\$" \
      --format influx --time-units nanoseconds --path "$out" >"$log" 2>&1 || {
      echo "FAILED: $name" >&2
      cat "$log" >&2
      exit 1
    }
    work=$(grep -a "^work $name " "$log" | tail -1)
    runs=$(sed -n 's/.* runs=\([0-9]*\) .*/\1/p' <<<"$work")
    errors=$(sed -n 's/.* errors=\([0-9]*\)$/\1/p' <<<"$work")
    if [ -z "$runs" ] || [ "$runs" -eq 0 ] || [ "$errors" != 0 ]; then
      echo "NO WORK OR ERRORS: $name: $work" >&2
      exit 1
    fi
    awk -F, -v name="$name" -v sweep="$sweep" -v runs="$runs" '
      NR > 2 && $10 == "50.0" {
        metric = $7
        if (metric == "Time(wallclock)") time = $11
        else if (metric == "Malloc(total)") mallocs = $11
        else if (metric == "Malloc(bytestotal)") bytes = $11
        else if (metric == "Memory(residentpeak)") rss = $11
        else if (metric == "Instructions") instr = $11
        else if (metric == "Retains") retains = $11
        else if (metric == "Releases") releases = $11
        else if (metric == "Objectallocs") objects = $11
      }
      # -1 marks a metric that the sweep did not measure.
      function v(x) { return x == "" ? -1 : x }
      END { print name "\t" sweep "\t" v(time) "\t" v(mallocs) "\t" v(bytes) "\t" v(rss) "\t" runs "\t" v(instr) "\t" v(retains) "\t" v(releases) "\t" v(objects) }
    ' "$out/Current_run.influx.csv" >>"$samples"
  done
done

fi

awk -F'\t' '
  function median(a, n,   i, j, t) {
    for (i = 2; i <= n; i++) { t = a[i]; for (j = i - 1; j >= 1 && a[j] > t; j--) a[j + 1] = a[j]; a[j + 1] = t }
    return n % 2 ? a[(n + 1) / 2] : (a[n / 2] + a[n / 2 + 1]) / 2
  }
  function val(a, k) { return (k in a) ? a[k] : -1 }
  { k = $1; c[k]++; order[k] = NR }
  # A timed sweep has a time, an ARC sweep retains; each metric is the median over the sweeps that measured it.
  $3 >= 0 { tc[k]++; t[k, tc[k]] = $3; m[k, tc[k]] = $4; b[k, tc[k]] = $5; r[k, tc[k]] = $6; ins[k, tc[k]] = ($8 == "" ? -1 : $8) }
  $9 != "" && $9 >= 0 { ac[k]++; rt[k, ac[k]] = $9; rl[k, ac[k]] = $10; oa[k, ac[k]] = $11 }
  END {
    for (k in tc) {
      n = tc[k]
      for (i = 1; i <= n; i++) a[i] = t[k, i]; time[k] = median(a, n); lo[k] = a[1]; hi[k] = a[n]
      for (i = 1; i <= n; i++) a[i] = m[k, i]; mal[k] = median(a, n)
      for (i = 1; i <= n; i++) a[i] = b[k, i]; byt[k] = median(a, n)
      for (i = 1; i <= n; i++) a[i] = r[k, i]; rss[k] = median(a, n)
      for (i = 1; i <= n; i++) a[i] = ins[k, i]; inst[k] = median(a, n)
    }
    for (k in ac) {
      n = ac[k]
      for (i = 1; i <= n; i++) a[i] = rt[k, i]; ret[k] = median(a, n)
      for (i = 1; i <= n; i++) a[i] = rl[k, i]; rel[k] = median(a, n)
      for (i = 1; i <= n; i++) a[i] = oa[k, i]; obj[k] = median(a, n)
    }
    n = 0
    for (k in c) names[++n] = k
    for (i = 2; i <= n; i++) { v = names[i]; for (j = i - 1; j >= 1 && names[j] > v; j--) names[j + 1] = names[j]; names[j + 1] = v }
    printf "%-34s %11s %13s %9s %10s %9s %11s %9s %9s %9s\n", "benchmark", "p50 ns", "range ns", "mallocs", "bytes", "peak MiB", "instr", "retains", "releases", "objallocs"
    for (i = 1; i <= n; i++) {
      k = names[i]
      printf "%-34s %11d %6d-%-6d %9d %10d %9.1f %11d %9d %9d %9d\n", k, val(time, k), val(lo, k), val(hi, k), val(mal, k), val(byt, k), (k in rss) ? rss[k] / 1048576 : -1, val(inst, k), val(ret, k), val(rel, k), val(obj, k)
    }
    print ""
    printf "%-22s %10s %10s %10s | %9s %9s | %9s %9s %9s %9s\n", "overhead (verify-bare)", "verify ns", "bare ns", "over ns", "mallocs", "bytes", "null ns", "null mal", "parse ns", "cbor ns"
    nw = split("1-issuerauth 2-devicemac 3-devicesignature 4a-ed25519 4b-mldsa65 5a-key 5b-keyset 6-cwt 8a-encrypt0 8b-encrypt-direct 9a-mac-direct 9b-cwt-encrypt0 10a-cwt-encrypt 11-encrypt0-baseiv 12-encrypt0-partialiv", ws, " ")
    for (w = 1; w <= nw; w++) {
      x = ws[w]
      if (!((x "/verify") in time)) continue
      hasBare = ((x "/bare") in time)
      if (hasBare) {
        ov = time[x "/verify"] - time[x "/bare"]
        om = mal[x "/verify"] - mal[x "/bare"]
        ob = byt[x "/verify"] - byt[x "/bare"]
      }
      hasNull = ((x "/null") in time)
      nul = hasNull ? time[x "/null"] : -1
      nm = hasNull ? mal[x "/null"] : -1
      if (hasBare) printf "%-22s %10d %10d %10d | %9d %9d | %9d %9d %9d %9d\n", x, time[x "/verify"], time[x "/bare"], ov, om, ob, nul, nm, ((x "/parse") in time) ? time[x "/parse"] : -1, ((x "/cbor") in time) ? time[x "/cbor"] : -1
      else printf "%-22s %10d %10s %10s | %9s %9s | %9d %9d %9d %9d\n", x, time[x "/verify"], "-", "-", "-", "-", nul, nm, ((x "/parse") in time) ? time[x "/parse"] : -1, ((x "/cbor") in time) ? time[x "/cbor"] : -1
      if (x ~ /^(1|2|3|6)-/ && hasNull && nul > 0) { ng += log(nul); nn++; nmal += nm }
      if (hasBare && x ~ /^(1|2|3|5a|5b|6)-/) { gsum += log(ov > 100 ? ov : 100); gn++; tm += om; tb += ob; if (ov <= 100) warn = warn " " x }
    }
    if (gn > 0) printf "\nPRIMARY geomean overhead ns over %d workloads: %.0f ; total overhead mallocs %d ; bytes %d%s\n", gn, exp(gsum / gn), tm, tb, (warn != "" ? " ; overhead <=100ns (floored):" warn : "")
    if (nn > 0) printf "NULL-CRYPTO geomean ns over %d workloads (crypto stubbed out, no noise from it): %.0f ; total mallocs %d\n", nn, exp(ng / nn), nmal
    print ""
    printf "%-26s %11s %10s %9s %10s\n", "hash", "p50 ns", "MB/s", "mallocs", "bytes"
    for (i = 1; i <= n; i++) {
      k = names[i]
      if (k !~ /^7-hash-/) continue
      size = (k ~ /1MiB/) ? 1048576 : 1024
      printf "%-26s %11d %10.1f %9d %10d\n", k, time[k], size / time[k] * 1000, mal[k], byt[k]
    }
  }
' "$samples"
echo "samples: $samples"
