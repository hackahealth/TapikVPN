#!/usr/bin/env python3
"""Entry point of the TapikVPN Linux client (see docs/linux-client.md)."""
import sys

from tapik_bridge.linux_client import main

if __name__ == "__main__":
    sys.exit(main())
