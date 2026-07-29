"""Backward-compatible entry point for CheckSafeURL."""

from check_safe_url.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
