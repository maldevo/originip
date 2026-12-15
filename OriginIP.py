#!/usr/bin/env python3
"""OriginIP entry point.

Legacy:  python OriginIP.py -u https://example.com
New CLI: python OriginIP.py --help

Use only against assets you own or have explicit written authorization to
test. Active validation requires --authorized and an explicit allowlist.
"""

from originip.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
