#!/usr/bin/env python3
"""Generate deterministic 10,000- or 100,000-domain hosts.txt files for RAM benchmarks."""
import sys

def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 10_000
    out_path = sys.argv[2] if len(sys.argv) > 2 else f"hosts_{count}.txt"
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(f"# Synthetic benchmark blocklist ({count} domains)\n")
        for i in range(count):
            f.write(f"0.0.0.0 tracker-{i}.bench-{i % 250}.invalid\n")
    print(f"Wrote {count} entries to {out_path}")

if __name__ == "__main__":
    main()
