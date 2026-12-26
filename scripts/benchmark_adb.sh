#!/usr/bin/env bash
set -euo pipefail

PKG="${1:-com.example.dnsblocker.debug}"
ITERATIONS="${2:-20}"
OUT_DIR="benchmark_results/$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUT_DIR"

echo "Collecting reproducible metrics for $PKG -> $OUT_DIR"

{
  echo "Device: $(adb shell getprop ro.product.manufacturer | tr -d '\r') $(adb shell getprop ro.product.model | tr -d '\r')"
  echo "Android: $(adb shell getprop ro.build.version.release | tr -d '\r') (SDK $(adb shell getprop ro.build.version.sdk | tr -d '\r'))"
  echo "PrivateDNS: $(adb shell settings get global private_dns_mode | tr -d '\r')"
  echo "Timestamp: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$OUT_DIR/device_info.txt"

echo "[1/5] Memory PSS & heap breakdown..."
adb shell dumpsys meminfo "$PKG" > "$OUT_DIR/meminfo.txt"

echo "[2/5] CPU snapshot (5 samples)..."
PID="$(adb shell pidof "$PKG" | tr -d '\r' || true)"
if [ -n "$PID" ]; then
  adb shell top -b -n 5 -d 1 -p "$PID" > "$OUT_DIR/cpu_top.txt" || true
else
  echo "Process $PKG is not running" > "$OUT_DIR/cpu_top.txt"
fi

echo "[3/5] DNS latency probe ($ITERATIONS queries to allowed domain)..."
LAT_FILE="$OUT_DIR/dns_latency_ms.txt"
: > "$LAT_FILE"
for i in $(seq 1 "$ITERATIONS"); do
  START_NS=$(date +%s%N)
  adb shell ping -c 1 -W 2 example.com >/dev/null 2>&1 || true
  END_NS=$(date +%s%N)
  MS=$(( (END_NS - START_NS) / 1000000 ))
  echo "$MS" >> "$LAT_FILE"
done
sort -n "$LAT_FILE" | awk '
  { a[NR]=$1; s+=$1 }
  END {
    if (NR > 0) {
      p95 = a[int(NR*0.95 + 0.999999)];
      printf("Samples=%d Avg=%.1fms P95=%dms (includes adb exec overhead)\n", NR, s/NR, p95);
    }
  }
' | tee "$OUT_DIR/dns_latency_summary.txt"

echo "[4/5] Battery stats snapshot..."
adb shell dumpsys batterystats "$PKG" > "$OUT_DIR/batterystats.txt" || true

echo "[5/5] Active TUN routes..."
adb shell ip route show table all | grep -E "10\.111\.222|fd00:111:222|tun0" > "$OUT_DIR/tun_routes.txt" || true

echo "Done. Copy measured values into BENCHMARK_REPORT_TEMPLATE.md."
