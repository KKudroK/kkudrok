"""Compatibility command; implementation and output follow forensics.

Use kernel_analyzer.forensics for Python APIs.
"""
from kernel_analyzer.forensics.isolation import main


if __name__ == '__main__':
    raise SystemExit(main())
