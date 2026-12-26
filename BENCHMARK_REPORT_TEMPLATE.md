# NullDNS Guard — Real-Device Benchmark & Validation Report

> Record **actual measured values** only. Do not mix theoretical targets with real device output.

| Field | Value |
| :--- | :--- |
| Device model | `<fill in>` |
| Android version / API | `<e.g., Android 15 / API 35>` |
| Network type | `<Wi-Fi / Mobile Data / Dual-Stack IPv6>` |
| Blocklist size | `<sample / 10,000 / 100,000 domains>` |
| Total PSS (MB) | `<from dumpsys meminfo>` |
| Retained Java Heap (MB) | `<from dumpsys meminfo>` |
| Native Heap (MB) | `<from dumpsys meminfo>` |
| Incremental RAM vs stopped (MB) | `<active PSS - stopped PSS>` |
| Idle CPU usage (%) | `<from top>` |
| Active-load CPU usage (%) | `<from top>` |
| Avg DNS latency (ms) | `<app log µs/ms + end-to-end>` |
| P95 DNS latency (ms) | `<measured P95>` |
| Battery test duration | `<e.g., 4 hours>` |
| Battery drain delta (mAh / %) | `<from batterystats>` |
| DNS interception success rate | `<X / Y queries observed in Activity>` |
| IPv6 leakage status | `<Pass / Bypassed (IPv6 off) / Fail>` |
| Private DNS — Off | `<Pass / Fail + notes>` |
| Private DNS — Automatic | `<Pass / Stall / Fail + RST observed>` |
| Private DNS — Strict | `<Expected bypass documented>` |
| Wi-Fi ↔ Cellular transition | `<Pass / Fail + recovery time>` |
| Test failures / OEM quirks | `<notes>` |
