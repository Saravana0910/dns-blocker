#!/usr/bin/env bash
set -euo pipefail

PKG="${1:-com.example.dnsblocker.debug}"

echo "=== NullDNS Guard Routing Verification ==="
echo "Android version: $(adb shell getprop ro.build.version.release | tr -d '\r') (API $(adb shell getprop ro.build.version.sdk | tr -d '\r'))"
echo "Device model:    $(adb shell getprop ro.product.model | tr -d '\r')"
echo "Private DNS mode: $(adb shell settings get global private_dns_mode | tr -d '\r')"
echo "Private DNS host: $(adb shell settings get global private_dns_specifier | tr -d '\r')"
echo

echo "--- 1. Active TUN interface & narrow routes ---"
adb shell ip addr show tun0 || echo "tun0 not present (ensure VPN is ACTIVE)"
echo
adb shell ip route show table all | grep -E "10\.111\.222|fd00:111:222|tun0" || echo "No narrow DNS route found"
echo

echo "--- 2. Confirm ordinary traffic does NOT use default tun0 route ---"
adb shell ip route get 1.1.1.1 || true
adb shell ip route get 10.111.222.2 || true
echo

echo "--- 3. Verify blocked test domain vs allowed domain ---"
echo "Test blocked domain (ads-test.invalid):"
adb shell ping -c 1 -W 2 ads-test.invalid || true
echo "Test allowed domain (example.com):"
adb shell ping -c 1 -W 2 example.com || true
echo

echo "--- 4. Process memory snapshot ---"
adb shell dumpsys meminfo "$PKG" | head -n 35 || true
