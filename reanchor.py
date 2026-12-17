#!/usr/bin/env python3
"""Entrypoint wrapper for google-ip-reanchor."""

import sys

from google_ip_reanchor.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
