# NullDNS Guard (Android DNS Ad, Tracker & Malware Blocker — v3.0)

Lightweight, non-root Android DNS filtering app built with **Kotlin**, **Android `VpnService`**, **Jetpack Compose**, **Material 3**, **Coroutines / `StateFlow`**, and **DataStore**.

## Architecture (Narrowly Routed DNS VPN)

- **TUN interface address:** `10.111.222.1/32`
- **VPN DNS server address:** `10.111.222.2`
- **Narrow route:** `10.111.222.2/32` (no default `0.0.0.0/0` or `::/0` route!)
- **Optional IPv6 ULA pair (opt-in toggle):** `fd00:111:222::1/128` and `fd00:111:222::2/128`
- **Hot path (zero per-packet `ByteArray` or `String` allocations for lookup):**
  - Preallocated `ByteArray` + `ByteBuffer` TUN loop
  - Flat sorted reversed-label byte arena (`ReversedDomainSet`): ~220 KB for 10,000 domains, ~2.2 MB for 100,000 domains
  - Blocked domains and cached repeat allowed queries reply synchronously inside the TUN reader thread (sub-millisecond local latency)
  - Uncached allowed queries use 4 pooled protected non-blocking `DatagramChannel`s multiplexed by a single `Selector` thread with `SecureRandom` TXID remapping and strict source IP/port/TXID/question validation. Channels rotate to fresh ephemeral source ports every 128 queries or 5 minutes (only when idle, so no reply is lost)
  - Upstream failures, timeouts, and a saturated query pool are answered immediately with `SERVFAIL` so apps fail fast instead of waiting out multi-second resolver retries
  - Inbound TUN checksums are not re-verified (packets come from the local kernel stack); structural validation is unchanged
- **Cold path:** Domain string decoding, 50-entry bounded in-memory circular log buffer, throttled `StateFlow` updates (250 ms, with a trailing flush) built only while the UI is observing
- **Battery:** the upstream selector sleeps indefinitely when no query is in flight (no idle polling), and sockets/cache reset only on a real network switch or IPv4 address change

### Why "Close to 0 ms" Applies Only Locally
- **Blocked domains:** answered locally in microseconds (~50–200 µs) — no network round-trip. Default sinkhole TTL is 300 s so apps cache blocked answers.
- **Repeat allowed queries (cache hit):** answered locally from the bounded 512-entry TTL-aware cache (record TTL clamped to 10–300 s, ~50–300 µs).
- **First/expired allowed queries:** physically require a UDP round-trip to `1.1.1.1` / `8.8.8.8` / `9.9.9.9` (~10–60 ms depending on your link).

## Rule Precedence
1. Malformed/unsupported query rejection
2. User allowlist (DataStore)
3. User blocklist (DataStore)
4. Bundled allowlist (`assets/allowlist.txt`)
5. Bundled blocklist (`assets/hosts.txt`)
6. Upstream DNS forwarding (never falls back to an unconfigured system resolver)

## Explicit Limitations & Coverage Notes
- **Strict Private DNS (DoT):** Connects directly to the provider hostname's real IP on TCP port 853 and **bypasses** the narrow DNS route.
- **Automatic Private DNS:** Sends TCP 853 probes to `10.111.222.2:853`, which NullDNS Guard immediately rejects with RFC 793 `RST|ACK` to prevent multi-second timeouts.
- **DNS-over-HTTPS (DoH) & app-specific resolvers:** Browser/app built-in encrypted resolvers bypass UDP port 53 filtering.
- **TCP DNS port 53 fallback:** Rejected cleanly with `RST|ACK` in MVP to avoid stalls; EDNS0 responses are clamped to `1232` bytes to minimize truncation (`TC=1`). `TcpDnsHandler` provides the extension hook for full userspace TCP 53 forwarding later.
- **IPv6 dual-stack DNS leaks:** When IPv6 opt-in is OFF, IPv6-capable Wi-Fi/cellular networks may reach upstream IPv6 DNS servers outside the tunnel.
- **Upstream privacy:** Configured resolvers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`) use plaintext UDP port 53.
- **App exclusions (`addDisallowedApplication`):** Excludes the **entire app** from the VPN, not just DNS filtering.
- **Memory target (<20 MB incremental RAM):** Engineering target, **not guaranteed without real-device measurement** via `scripts/benchmark_adb.sh`.
- **Foreground service type:** Uses `specialUse` + `FOREGROUND_SERVICE_SPECIAL_USE` on Android 14/15 rather than assuming `systemExempted` eligibility.
- **Target SDK / Google Play note:** Baseline builds target **API 35** (`minSdk = 26`, `compileSdk = 35`). As of August 31, 2026, Google Play requires new apps/updates to target **Android 16 (API 36)**—verify current Play requirements before store submission.

## Build with GitHub Actions (No Android Studio Needed)
1. Push this repository to GitHub. (`gradle-wrapper.jar` is intentionally not committed as binary text; the workflow runs `gradle wrapper --gradle-version 8.9 --distribution-type bin` automatically.)
2. Open the **Actions** tab → **Android Build & Verify**.
3. Wait for unit tests (`testDebugUnitTest`), lint (`lintDebug`), `assembleDebug`, and `assembleRelease` to complete.
4. Download `nulldns-guard-debug-apk` (ready to sideload directly!).

### Release Signing
Without signing secrets, CI outputs an **unsigned** release APK (validates compilation/R8 shrinking, but **cannot be directly sideloaded** on Android).
To produce a signed release APK, add these GitHub Repository Secrets:
- `SIGNING_KEYSTORE_BASE64` (base64 of your `.jks`/`.keystore`)
- `SIGNING_KEYSTORE_PASSWORD`
- `SIGNING_KEY_ALIAS`
- `SIGNING_KEY_PASSWORD`

Never commit `.jks`, `.keystore`, or `signing.properties`.

## Real-Device Validation Checklist (Android 8, 10, 13, 14, 15)
Run `chmod +x scripts/*.sh` then:
1. `./scripts/verify_dns_routing.sh` — inspect `tun0`, verify `10.111.222.2/32` route, confirm `1.1.1.1` bypasses `tun0`.
2. Test Wi-Fi and mobile data separately, plus Wi-Fi ↔ mobile handoff.
3. Test Private DNS **Off**, **Automatic**, and **Strict**.
4. Test `ads-test.invalid` (blocked) vs `example.com` (allowed) and check Chrome DoH bypass behavior.
5. Run `./scripts/benchmark_adb.sh` and record real numbers in `BENCHMARK_REPORT_TEMPLATE.md`.
6. Optional 10k/100k RAM stress test: run `python3 scripts/generate_benchmark_hosts.py 10000 app/src/main/assets/hosts.txt` (or `100000`).
